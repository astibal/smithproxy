#include "administrator_authenticator.hpp"
#include <service/admin/admin_config.hpp>
#include <log/logan.hpp>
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

LoginResult authenticate_password(
    PasswordTransport transport,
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

    static const logan_lite log{"admin.auth"};
    const char *via = "http";

    switch (transport) {
        case PasswordTransport::http: break;
        case PasswordTransport::ssh: via = "ssh"; break;
        case PasswordTransport::local: via = "local"; break;
    }

    // Keep diagnostic fields independent of credentials and account names.
    using socle::log::level::DEB;

    // Charge the attempt before doing any expensive password-verifier or PAM work.
    auto& throttle = sx::webserver::LoginThrottle::instance();
    const auto throttle_decision = throttle.permit(source, username);
    if(!throttle_decision.allowed) {
        _deb("transport=%s method=password result=throttled", via);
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
        managed_status = CfgFactory::authenticate_admin_password(username, password, transport);
    }
    catch(...) {
        _deb("transport=%s method=managed result=unavailable", via);
        return {LoginStatus::unavailable, {}, {}, false, 0};
    }

    const bool managed_authenticated =
        managed_status == AuthenticationStatus::authenticated;
    if(managed_authenticated) {
        _deb("transport=%s method=managed result=accepted", via);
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
        _deb("transport=%s method=managed result=password-change-required", via);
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

    const bool pam_candidate =
        managed_status == AuthenticationStatus::pam_candidate;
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
    const bool pam_authenticated = pam_enabled && pam_candidate &&
        sx::auth::pam_auth_user_pass(
            credentials.username.c_str(), credentials.password.c_str()) &&
        sx::auth::unix_is_group_member(
            credentials.username.c_str(), administrator_group.c_str());
#else
    const bool pam_authenticated = false;
#endif
    if(!pam_authenticated) {
        _deb("transport=%s method=%s result=rejected", via, pam_enabled && pam_candidate ? "pam" : "managed");
        return {LoginStatus::rejected, {}, {}, false, 0};
    }
    _deb("transport=%s method=pam result=accepted", via);

    throttle.record_success(source, username);
    return {
        LoginStatus::accepted,
        std::string(username),
        "pam",
        false,
        0,
    };
}

LoginResult authorize_public_key(
    const std::string_view source,
    const std::string_view username,
    const std::string_view public_key) {

    // Reject malformed identity data before it reaches throttling or the
    // persisted administrator configuration.
    const bool valid_username = sx::validate::text_input(
        username, login_name_input);
    const bool valid_key = valid_authorized_key(public_key);
    if(!valid_username || !valid_key) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    // Apply the shared login rate limit before consulting whether the signed
    // key belongs to this administrator.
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

    // The SSH frontend has already authenticated possession of the private
    // key. Core now authorizes its public half against admin.cfg.
    bool authorized = false;
    try {
        authorized = CfgFactory::authorize_admin_public_key(
            username, public_key);
    }
    catch(...) {
        return {LoginStatus::unavailable, {}, {}, false, 0};
    }
    if(!authorized) {
        return {LoginStatus::rejected, {}, {}, false, 0};
    }

    // Success carries the native administrator identity used to mint the
    // transport-bound CLI ticket in the auth-socket layer.
    throttle.record_success(source, username);
    return {
        LoginStatus::accepted,
        std::string(username),
        "public-key",
        true,
        0,
    };
}

} // namespace sx::admin
