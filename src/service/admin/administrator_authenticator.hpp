#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sx::admin {

enum class LoginStatus {
    accepted,
    challenge_required,
    rejected,
    throttled,
    unavailable,
};

struct AuthenticationPrompt {
    std::string id;
    std::string text;
    bool echo {false};
};

struct AuthenticationChallenge {
    std::string kind;
    std::vector<AuthenticationPrompt> prompts;
};

struct LoginResult {
    LoginResult() = default;
    LoginResult(
        LoginStatus status,
        std::string identity,
        std::string authentication_method,
        bool managed_administrator,
        std::int64_t retry_after_seconds = 0,
        std::optional<AuthenticationChallenge> challenge = std::nullopt):
        status(status),
        identity(std::move(identity)),
        authentication_method(std::move(authentication_method)),
        managed_administrator(managed_administrator),
        retry_after_seconds(retry_after_seconds),
        challenge(std::move(challenge)) {}

    LoginStatus status {LoginStatus::unavailable};
    std::string identity;
    std::string authentication_method;
    bool managed_administrator {false};
    std::int64_t retry_after_seconds {0};
    std::optional<AuthenticationChallenge> challenge;
};

// Authenticates one management login from the supplied transport source.
// Managed administrators take precedence; PAM is considered only when the
// managed store is not configured. The result also carries throttle timing
// and the identity metadata needed to create a management session.
LoginResult authenticate(
    std::string_view source,
    std::string_view username,
    std::string_view password);

// Completes one challenge produced by authenticate(). Challenge answers stay
// transport-neutral so SSH keyboard-interactive and future management clients
// can share the same Core-owned policy.
LoginResult answer_challenge(
    std::string_view source,
    std::string_view username,
    std::string_view kind,
    const std::map<std::string, std::string>& answers);

// Reports whether system-account administrator login is available at runtime.
bool pam_login_available();

} // namespace sx::admin
