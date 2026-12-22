#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace sx::admin {

enum class PasswordTransport;

enum class LoginStatus {
    accepted,
    // The managed identity exists, but policy requires its first password
    // before authentication may create a session or capability.
    password_change_required,
    rejected,
    throttled,
    unavailable,
};

struct LoginResult {
    LoginResult() = default;
    LoginResult(
        LoginStatus status,
        std::string identity,
        std::string authentication_method,
        bool managed_administrator,
        std::int64_t retry_after_seconds = 0):
        status(status),
        identity(std::move(identity)),
        authentication_method(std::move(authentication_method)),
        managed_administrator(managed_administrator),
        retry_after_seconds(retry_after_seconds) {}

    LoginStatus status {LoginStatus::unavailable};
    std::string identity;
    std::string authentication_method;
    bool managed_administrator {false};
    std::int64_t retry_after_seconds {0};
};

// Authenticates one management login from the supplied transport source.
// Authenticates a password. Managed administrators take precedence; PAM is
// considered only when the requested name has no managed record. The result
// also carries throttle timing and the identity metadata needed to create a
// management session.
LoginResult authenticate_password(
    PasswordTransport transport,
    std::string_view source,
    std::string_view username,
    std::string_view password);

// Authorizes a public key whose SSH signature has already been verified by the
// SSH frontend. Only native administrators can own keys; success carries the
// same identity metadata as password login.
LoginResult authorize_public_key(
    std::string_view source,
    std::string_view username,
    std::string_view public_key);

// Reports whether system-account administrator login is available at runtime.
bool pam_login_available();

} // namespace sx::admin
