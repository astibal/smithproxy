#include <service/cli/cli_broker.hpp>
#include <service/cfgapi/cfg_archive.hpp>

#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <getopt.h>
#include <iostream>
#include <string_view>
#include <syslog.h>

namespace {

struct Options {
    sx::comm::cli::BrokerConfig plain;
    sx::comm::cli::SshConfig ssh;
    std::string archive = "/etc/smithproxy/smithproxy.cftar";
    bool ssh_requested = false;
};

enum Option {
    address = 1000,
    port,
    interface,
    ssh_address,
    ssh_port,
    ssh_interface,
    tenant,
    config_archive,
    ssh_auth_socket,
    ssh_cli_socket,
    cli_socket,
};

void usage(const char *program) {
    std::cerr << "Usage: " << program
              << " --comm-cli <path> [--listen-address <IPv4>] [--listen-port <port>]\n"
              << "  [--bind-interface <name>] [--config <CFtar>] [--cli-socket <path>]\n"
              << "  [--ssh-address <IP>] [--ssh-port <base>] [--ssh-bind-interface <name>]\n"
              << "  [--tenant-index <offset>] [--ssh-auth-socket <path>] [--ssh-cli-socket <path>]\n";
}

bool parse_port(const char *argument, bool allow_zero, unsigned &result) {
    const std::string_view input(argument);
    unsigned parsed = 0;
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), parsed);

    const bool fully_parsed = error == std::errc{} && end == input.data() + input.size();
    const bool in_range = parsed <= 65535 && (allow_zero || parsed > 0);
    if(!fully_parsed || !in_range) {
        std::cerr << "Invalid port or tenant offset: " << input << '\n';
        return false;
    }

    result = parsed;
    return true;
}

bool set_port(Options &options, int option, const char *argument) {
    unsigned number = 0;
    if(!parse_port(argument, option == tenant, number)) {
        return false;
    }

    switch(option) {
        case port:
            options.plain.listen_port = static_cast<std::uint16_t>(number);
            return true;

        case ssh_port:
            options.ssh.port_base = number;
            break;

        case tenant:
            options.ssh.tenant_index = number;
            break;
    }

    options.ssh_requested = true;
    return true;
}

bool load_host_key(Options &options) {
    try {
        sx::cfg::CfgArchive::Paths paths;
        paths.explicit_archive = options.archive;
        const auto archive = sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), paths);
        const auto resource = archive.resolve(sx::comm::cli::admin_host_key, "");
        options.ssh.host_key_pem = resource.content();
        return true;
    } catch(const std::exception &error) {
        std::cerr << "Cannot load administrative SSH host key: " << error.what() << '\n';
        return false;
    }
}

} // namespace

int main(int argc, char **argv) {
    ::openlog("smithproxy-cli-broker", LOG_PID | LOG_PERROR, LOG_DAEMON);

    static const option long_options[] = {
        {"comm-cli", required_argument, nullptr, 's'},
        {"listen-address", required_argument, nullptr, address},
        {"listen-port", required_argument, nullptr, port},
        {"bind-interface", required_argument, nullptr, interface},
        {"config", required_argument, nullptr, config_archive},
        {"ssh-address", required_argument, nullptr, ssh_address},
        {"ssh-port", required_argument, nullptr, ssh_port},
        {"ssh-bind-interface", required_argument, nullptr, ssh_interface},
        {"tenant-index", required_argument, nullptr, tenant},
        {"cli-socket", required_argument, nullptr, cli_socket},
        {"ssh-auth-socket", required_argument, nullptr, ssh_auth_socket},
        {"ssh-cli-socket", required_argument, nullptr, ssh_cli_socket},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    Options options;
    for(;;) {
        const int selected = ::getopt_long(argc, argv, "hs:", long_options, nullptr);
        if(selected < 0) {
            break;
        }

        switch(selected) {
            case 's':
                options.plain.comm_path = optarg;
                break;

            case 'h':
                usage(argv[0]);
                return EXIT_SUCCESS;

            case address:
                options.plain.listen_address = optarg;
                break;

            case interface:
                options.plain.bind_interface = optarg;
                break;

            case cli_socket:
                options.plain.unix_socket_path = optarg;
                options.plain.unix_socket_owner = ::geteuid();
                options.plain.unix_socket_group = ::getegid();
                options.plain.allowed_unix_uids = {0, ::geteuid()};
                options.plain.filesystem_admitted_unix_peers = true;
                break;

            case ssh_auth_socket:
                options.ssh.auth_socket_path = optarg;
                options.ssh_requested = true;
                break;

            case ssh_cli_socket:
                options.ssh.cli_socket_path = optarg;
                options.ssh_requested = true;
                break;

            case config_archive:
                options.archive = optarg;
                break;

            case ssh_address:
                options.ssh.listen_address = optarg;
                options.ssh_requested = true;
                break;

            case ssh_interface:
                options.ssh.bind_interface = optarg;
                options.ssh_requested = true;
                break;

            case port:
            case ssh_port:
            case tenant:
                if(!set_port(options, selected, optarg)) {
                    return EXIT_FAILURE;
                }
                break;

            default:
                usage(argv[0]);
                return EXIT_FAILURE;
        }
    }

    const bool arguments_valid = !options.plain.comm_path.empty() && optind == argc;
    if(!arguments_valid) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    if(options.ssh_requested) {
        if(options.ssh.auth_socket_path.empty() || options.ssh.cli_socket_path.empty()) {
            std::cerr << "SSH requires --ssh-auth-socket and --ssh-cli-socket\n";
            return EXIT_FAILURE;
        }
        const bool port_valid = options.ssh.tenant_index <= 65535 - options.ssh.port_base;
        if(!port_valid) {
            std::cerr << "Invalid SSH base port plus tenant offset\n";
            return EXIT_FAILURE;
        }

        if(!load_host_key(options)) {
            return EXIT_FAILURE;
        }
    }

    options.plain.preamble = sx::comm::cli::handshake();
    auto *ssh = options.ssh_requested ? &options.ssh : nullptr;
    const int result = sx::comm::cli::run_brokers(std::move(options.plain), ssh);
    if(result != 0) {
        std::cerr << "CLI broker failed (code=" << result << "): " << std::strerror(errno) << '\n';
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
