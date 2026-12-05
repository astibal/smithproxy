#include "local_console.hpp"

#include <charconv>
#include <getopt.h>
#include <iostream>
#include <limits>
#include <optional>
#include <string>

namespace {

void usage(std::ostream& output) {
    output << "usage: smithproxy-cli [--user USER] [--tenant INDEX]\n";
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

} // namespace

int main(int argc, char* argv[]) {
    std::optional<std::string> username;
    unsigned tenant = 0;
    static option options[] = {
        {"user", required_argument, nullptr, 'u'},
        {"tenant", required_argument, nullptr, 't'},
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
            default: usage(std::cerr); return 2;
        }
    }
    if(optind != argc) {
        usage(std::cerr);
        return 2;
    }

    auto paths = sx::comm::cli::local_console_paths(tenant);
    return sx::comm::cli::run_local_console({
        std::move(paths.auth_socket),
        std::move(paths.cli_socket),
        std::move(username),
    });
}
