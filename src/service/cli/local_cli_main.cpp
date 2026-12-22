#include "local_console.hpp"

#include <charconv>
#include <getopt.h>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <sys/un.h>

namespace {

void usage(std::ostream& output) {
    output << "usage: smithproxy-cli [--user USER] [--tenant INDEX]\n"
              "                      [--auth-socket PATH] [--cli-socket PATH]\n"
              "\n"
              "  Common options:\n"
              "\n"
              "    --user USER          use this administrator name\n"
              "    --tenant INDEX       use the tenant-aware default sockets\n"
              "    --help               show this help\n"
              "\n"
              "  Advanced deployment overrides:\n"
              "\n"
              "    You normally do not need these options.\n"
              "    They are intended only for highly customized installations.\n"
              "\n"
              "    --auth-socket PATH   override the authentication socket path\n"
              "    --cli-socket PATH    override the protected CLI socket path\n";
}

std::optional<unsigned> tenant_index(const char* value) {
    if(!value || !*value) return std::nullopt;
    unsigned result = 0;
    const std::string text(value);
    const auto parsed = std::from_chars(
        text.data(), text.data() + text.size(), result);
    const bool valid = parsed.ec == std::errc{} &&
        parsed.ptr == text.data() + text.size() && result <= 65535U;
    return valid ? std::optional<unsigned>(result) : std::nullopt;
}

bool valid_socket_path(const char* value) {
    if(value == nullptr) return false;
    const std::string path(value);
    return !path.empty() && path.front() == '/' &&
        path.size() < sizeof(sockaddr_un::sun_path) &&
        path.find_first_of("\r\n") == std::string::npos;
}

} // namespace

int main(int argc, char* argv[]) {
    constexpr int option_auth_socket = 1000;
    constexpr int option_cli_socket = 1001;
    std::optional<std::string> username;
    std::optional<std::filesystem::path> auth_socket;
    std::optional<std::filesystem::path> cli_socket;
    unsigned tenant = 0;
    static option options[] = {
        {"user", required_argument, nullptr, 'u'},
        {"tenant", required_argument, nullptr, 't'},
        {"auth-socket", required_argument, nullptr, option_auth_socket},
        {"cli-socket", required_argument, nullptr, option_cli_socket},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    int selected = 0;
    while((selected = ::getopt_long(argc, argv, "u:t:h", options, nullptr)) != -1) {
        switch(selected) {
            case 'u': username = optarg; break;
            case 't': {
                const auto parsed = tenant_index(optarg);
                if(!parsed) {
                    std::cerr << "smithproxy-cli: invalid tenant index\n";
                    return 2;
                }
                tenant = *parsed;
                break;
            }
            case 'h': usage(std::cout); return 0;
            case option_auth_socket:
                if(!valid_socket_path(optarg)) {
                    std::cerr << "smithproxy-cli: --auth-socket requires a bounded "
                                 "absolute Unix socket path\n";
                    return 2;
                }
                auth_socket = optarg;
                break;
            case option_cli_socket:
                if(!valid_socket_path(optarg)) {
                    std::cerr << "smithproxy-cli: --cli-socket requires a bounded "
                                 "absolute Unix socket path\n";
                    return 2;
                }
                cli_socket = optarg;
                break;
            default: usage(std::cerr); return 2;
        }
    }
    if(optind != argc) {
        usage(std::cerr);
        return 2;
    }

    auto paths = sx::comm::cli::local_console_paths(tenant);
    if(auth_socket) paths.auth_socket = std::move(*auth_socket);
    if(cli_socket) paths.cli_socket = std::move(*cli_socket);
    return sx::comm::cli::run_local_console({
        std::move(paths.auth_socket),
        std::move(paths.cli_socket),
        std::move(username),
    });
}
