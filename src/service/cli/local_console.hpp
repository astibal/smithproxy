#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <sys/types.h>

namespace sx::comm::cli {

struct LocalConsoleOptions {
    std::filesystem::path auth_socket_path;
    std::filesystem::path cli_socket_path;
    std::optional<std::string> username;
    int terminal_fd {-1};
};

struct LocalConsolePaths {
    std::filesystem::path auth_socket;
    std::filesystem::path cli_socket;
};

// Both endpoints live in the service-owned directory prepared before setuid.
inline LocalConsolePaths local_console_paths(unsigned tenant_index) {
    auto directory = std::filesystem::path("/run/smithproxy");
    if(tenant_index != 0U) directory /= "tenant-" + std::to_string(tenant_index);
    return {directory / "admin-auth.sock", directory / "cli.sock"};
}

// Authenticate through Core and relay one terminal session. A supplied terminal
// descriptor is borrowed for tests; normal callers pass -1 to open /dev/tty.
int run_local_console(LocalConsoleOptions options);

} // namespace sx::comm::cli
