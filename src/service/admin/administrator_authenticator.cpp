#include "administrator_authenticator.hpp"
#include <service/admin/admin_config.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/core/authpam.hpp>
#include <service/daemon.hpp>
#include <service/httpd/admin_enrollment.hpp>
#include <service/httpd/httpd.hpp>
#include <service/httpd/login_throttle.hpp>

#include <openssl/crypto.h>

#include <mutex>

namespace sx::admin {
namespace {

struct PamCredentials {
    std::string username;
    std::string password;

    ~PamCredentials() {
        if(!password.empty()) OPENSSL_cleanse(password.data(), password.size());
    }
};

} // namespace

bool pam_login_available() {
#ifdef USE_PAM
    return sx::webserver::HttpSessions::pam_login_enabled();
#else
    return false;
#endif
}

LoginResult authenticate(
    const std::string_view source,
    const std::string_view username,
    const std::string_view password) {
    // Charge the attempt before issuing a challenge or doing any expensive
    // password-verifier or PAM work. This also bounds abandoned enrollment
    // conversations created through an exposed SSH frontend.
    auto& throttle = sx::webserver::LoginThrottle::instance();
    const auto throttle_decision = throttle.permit(source, username);
    if(!throttle_decision.allowed) {
        return {
            LoginStatus::throttled,
            {},
            {},
            false,
            throttle_decision.retry_after_seconds,
        };
    }

    // SSH negotiates keyboard-interactive only for an identity with a live
    // enrollment capability. Recheck here so expiry or concurrent reservation
    // between method discovery and authentication fails closed.
    const bool enrollment_available = valid_name(username) &&
        sx::webserver::AdminEnrollmentStore::instance().available_for(username);
    if(password.empty() && enrollment_available) {
        return {
            LoginStatus::challenge_required,
            {},
            {},
            false,
            0,
            AuthenticationChallenge{
                "enrollment",
                {
                    {"enrollment_token", "Enrollment token:", false},
                    {"new_password", "New password:", false},
                    {"confirmation", "Confirm new password:", false},
                },
            },
        };
    }
    if(password.empty()) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    // A same-name managed record is authoritative. Parse or storage failures
    // fail closed and must never silently reopen the PAM path.
    AuthenticationStatus managed_status = AuthenticationStatus::denied;
    try {
        managed_status = CfgFactory::authenticate_administrator(username, password);
    }
    catch(...) {
        return {LoginStatus::unavailable, {}, {}, false, 0};
    }

    const bool managed_authenticated =
        managed_status == AuthenticationStatus::authenticated;
    if(managed_authenticated) {
        throttle.record_success(source, username);
        return {
            LoginStatus::accepted,
            std::string(username),
            "password",
            true,
            0,
        };
    }

    const bool password_is_pam_managed =
        managed_status == AuthenticationStatus::pam_managed;
    const bool pam_enabled = pam_login_available();
    std::string administrator_group;
    {
        const auto guard = std::scoped_lock(CfgFactory::lock());
        administrator_group = CfgFactory::get()->admin_group;
    }
    if(administrator_group.empty()) administrator_group = "root";

    // PAM remains available for names without a managed record. A same-name
    // managed account shadows PAM, including when disabled or denied.
#ifdef USE_PAM
    const PamCredentials credentials{std::string(username), std::string(password)};
    const bool pam_authenticated = pam_enabled && password_is_pam_managed &&
        sx::auth::pam_auth_user_pass(
            credentials.username.c_str(), credentials.password.c_str()) &&
        sx::auth::unix_is_group_member(
            credentials.username.c_str(), administrator_group.c_str());
#else
    const bool pam_authenticated = false;
#endif
    if(!pam_authenticated)
        return {LoginStatus::rejected, {}, {}, false, 0};

    throttle.record_success(source, username);
    return {
        LoginStatus::accepted,
        std::string(username),
        "pam",
        false,
        0,
    };
}

LoginResult answer_challenge(
    const std::string_view source,
    const std::string_view username,
    const std::string_view kind,
    const std::map<std::string, std::string>& answers) {
    if(kind != "enrollment" || !valid_name(username)) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    auto& throttle = sx::webserver::LoginThrottle::instance();
    const auto throttle_decision = throttle.permit(source, username);
    if(!throttle_decision.allowed) {
        return {
            LoginStatus::throttled,
            {},
            {},
            false,
            throttle_decision.retry_after_seconds,
        };
    }

    const auto token = answers.find("enrollment_token");
    const auto password = answers.find("new_password");
    const auto confirmation = answers.find("confirmation");
    const bool complete = token != answers.end() && password != answers.end() &&
        confirmation != answers.end();
    const bool passwords_match = complete && password->second == confirmation->second;
    if(!complete || !passwords_match) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    auto reservation = sx::webserver::AdminEnrollmentStore::instance().reserve(
        token->second);
    const bool token_matches_name = reservation &&
        reservation->administrator() == username;
    if(!token_matches_name) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    const auto result = CfgFactory::enroll_administrator(
        std::string(username), password->second);
    if(!result.ok()) {
        DaemonFactory::instance()->get_log().event(
            WAR,
            "administrator enrollment failed for %.*s: %s",
            static_cast<int>(username.size()), username.data(), result.detail.c_str());
        return result.status == ChangeStatus::persistence_error
            ? LoginResult{LoginStatus::unavailable, {}, {}, false, 0}
            : LoginResult{LoginStatus::rejected, {}, {}, false, 0};
    }

    // The administrator is durable now. A concurrent token-store cleanup must
    // not report the completed enrollment as failed; replay still cannot
    // replace the newly created administrator.
    (void)reservation->commit();

    DaemonFactory::instance()->get_log().event(
        INF,
        "administrator enrolled: %.*s",
        static_cast<int>(username.size()), username.data());

    throttle.record_success(source, username);
    return {
        LoginStatus::accepted,
        std::string(username),
        "enrollment",
        true,
        0,
    };
}

} // namespace sx::admin
