#pragma once

#include <chrono>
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
        rejected,
        throttled,
        unavailable,
    };

    AuthSocketClient() = default;
    ~AuthSocketClient();

    AuthSocketClient(const AuthSocketClient&) = delete;
    AuthSocketClient& operator=(const AuthSocketClient&) = delete;

    // Starts a password request over the trusted local authentication socket.
    bool start(
        const std::string& path,
        const char* username,
        const char* password,
        uid_t expected_uid,
        std::string_view remote_address = {},
        std::string_view handoff_proof = {});

    // Advances nonblocking I/O and returns the current authentication outcome.
    State poll();

    // Closes transport state and cleans all pending credentials and capabilities.
    void reset();

    std::string ticket;
    unsigned retry_after_seconds {0};

private:
    bool connect(const std::string& path, uid_t expected_uid);
    static bool retryable();
    void clear_request();

    int fd_ {-1};
    std::string request_;
    std::chrono::steady_clock::time_point deadline_;
};

} // namespace sx::comm::cli
