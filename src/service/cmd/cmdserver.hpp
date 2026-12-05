#pragma once

#include <string>
#include <service/cli/cli_broker.hpp>

// Authenticated identity and transport provenance established before the CLI
// parser sees any terminal input. An empty identity denotes legacy plaintext.
struct CliSessionMetadata {
    std::string authenticated_user;
    std::string source;
    std::string broker;
    sx::comm::cli::Transport transport = sx::comm::cli::Transport::telnet;
};

// Central privilege predicate used when constructing CLI configuration access.
inline bool cli_session_is_authenticated_administrator(
    const CliSessionMetadata& metadata) {
    return !metadata.authenticated_user.empty();
}

class CliSession {
public:
    // Owns one accepted descriptor for the lifetime of its CLI worker.
    explicit CliSession(int fd, CliSessionMetadata metadata = {});
    // Runs the CLI loop synchronously and returns after disconnect/revocation.
    void run();

private:
    int fd_;
    CliSessionMetadata metadata_;
};

void cli_loop(int listener_fd);
std::string cli_id();
