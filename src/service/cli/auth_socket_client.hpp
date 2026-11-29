#pragma once

#include <chrono>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json_fwd.hpp>
#include <sys/types.h>

namespace sx::comm::cli {

// One nonblocking request per session; a slow Core cannot stall other SSH clients.
class AuthSocketClient {
public:
    enum class State { pending, accepted, challenge_required, rejected, unavailable };

    struct Prompt {
        std::string id;
        std::string text;
        bool echo {false};
    };

    AuthSocketClient() = default;
    ~AuthSocketClient();

    AuthSocketClient(const AuthSocketClient&) = delete;
    AuthSocketClient& operator=(const AuthSocketClient&) = delete;

    // Starts a password or enrollment-discovery request over the trusted local
    // authentication socket. An empty password explicitly requests enrollment.
    bool start(
        const std::string& path,
        const char* username,
        const char* password,
        uid_t expected_uid,
        std::string_view remote_address = {});

    // Continues the current Core-issued challenge with transport-neutral answers.
    bool start_challenge(
        const std::string& path,
        uid_t expected_uid,
        const std::map<std::string, std::string>& answers);

    // Advances nonblocking I/O and returns the current authentication outcome.
    State poll();

    // Closes transport state and cleans all pending credentials and capabilities.
    void reset();

    std::string ticket;
    std::string challenge_ticket;
    std::string challenge_kind;
    std::vector<Prompt> prompts;

private:
    bool connect(const std::string& path, uid_t expected_uid);
    bool parse_challenge(const nlohmann::json& document);
    static bool retryable();
    void clear_request();

    int fd_ {-1};
    std::string request_;
    std::chrono::steady_clock::time_point deadline_;
};

} // namespace sx::comm::cli
