#pragma once

#include "config_cli2.hpp"

#include <service/libcli/cli.hpp>
#include <service/libcli/fd_transport.hpp>

#include <functional>
#include <string>
#include <string_view>

struct Libcli2SocketOptions {
    std::string banner;
    ConfigCli2Access config_access;
    std::vector<ConfigCli2Document> config_documents;
    std::function<void(libcli2::Cli&)> register_commands;
    std::function<std::string(const libcli2::Context&)> prompt;
    std::function<int(libcli2::Context&)> regular;
    std::function<bool()> session_valid;
};

// Returns zero on a normal disconnect. A regular callback may return 1 to close
// the session; command handlers use the same value for an explicit quit.
int libcli2_socket_loop(libcli2::FdTransport& transport, Libcli2SocketOptions options);
