#pragma once

#include <string>
#include <string_view>
#include <service/cli/cli_broker.hpp>

struct CliSessionMetadata {
    std::string authenticated_user;
    std::string source;
    std::string broker;
    sx::comm::cli::Transport transport = sx::comm::cli::Transport::telnet;
};

class CliSession {
public:
    explicit CliSession(int fd, CliSessionMetadata metadata = {});
    void run();

private:
    int fd_;
    CliSessionMetadata metadata_;
};

void cli_loop(int listener_fd);
std::string cli_id();

// Disconnect active authenticated CLI sessions owned by an administrator.
std::size_t revoke_administrator_cli_sessions(std::string_view administrator);
