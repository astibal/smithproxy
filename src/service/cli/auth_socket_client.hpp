#pragma once

#include <chrono>
#include <nlohmann/json_fwd.hpp>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace sx::comm::cli {

// One nonblocking request per session; a slow Core cannot stall other SSH clients.
class AuthSocketClient {
public:
    enum class State {
        pending,
        accepted,
        password_change_required,
        password_initialized,
        rejected,
        throttled,
        unavailable,
    };

    AuthSocketClient() = default;
    ~AuthSocketClient();

    AuthSocketClient(const AuthSocketClient&) = delete;
    AuthSocketClient& operator=(const AuthSocketClient&) = delete;

    // Starts a login request over the trusted local authentication socket.
    bool start(
        const std::string& path,
        const char* username,
        const char* password,
        uid_t expected_uid,
        std::string_view remote_address = {},
        std::string_view handoff_proof = {});

    // Starts authentication for a public key whose SSH signature has already
    // been verified by libssh. Core still owns key authorization and tickets.
    bool start_public_key(
        const std::string& path,
        const char* username,
        std::string_view public_key,
        uid_t expected_uid,
        std::string_view remote_address = {},
        std::string_view handoff_proof = {});

    // Starts the one-time transition from an unset to an initialized password.
    // A successful response grants no session or CLI capability.
    bool start_password_initialization(
        const std::string& path,
        const char* username,
        const char* password,
        uid_t expected_uid);

    // Advances nonblocking I/O and returns the current authentication outcome.
    State poll();

    // Closes transport state and cleans all pending credentials and capabilities.
    void reset();

    std::string ticket;
    unsigned retry_after_seconds {0};

private:
    enum class RequestKind {
        authentication,
        password_initialization,
    };

    bool start_request(
        const std::string& path,
        nlohmann::json& document,
        uid_t expected_uid,
        RequestKind kind);
    bool connect(const std::string& path, uid_t expected_uid);
    static bool retryable();
    void clear_request();

    int fd_ {-1};
    std::string request_;
    RequestKind request_kind_ {RequestKind::authentication};
    std::chrono::steady_clock::time_point deadline_;
};

} // namespace sx::comm::cli
