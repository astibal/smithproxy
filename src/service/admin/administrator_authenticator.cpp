#include "administrator_authenticator.hpp"
#include <service/admin/admin_config.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/core/authpam.hpp>
#include <service/httpd/httpd.hpp>
#include <service/httpd/login_throttle.hpp>
#include <utils/input_filter.hpp>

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
    const bool valid_username = sx::validate::text_input(
        username, login_name_input);
    const bool valid_password = sx::validate::text_input(
        password, current_password_input);
    if(!valid_username || !valid_password) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    // Charge the attempt before doing any expensive password-verifier or PAM work.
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

    const bool password_change_required =
        managed_status == AuthenticationStatus::password_change_required;
    if(password_change_required) {
        return {
            LoginStatus::password_change_required,
            std::string(username),
            {},
            true,
            0,
        };
    }

    if(password.empty()) {
        return {LoginStatus::rejected, {}, {}, false, 0};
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

} // namespace sx::admin
