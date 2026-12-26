#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace sx::networkd {
struct bypass {
    std::string source;
    std::string destination;
    int family = 4;
    int port = 0;
};

// Only the settings consumed by Networkd. CFtar owns the archive, libconfig++
// owns parsing; this is not another configuration schema or persistence layer.
struct configuration {
    // Activation is explicit and independent of listener defaults.
    bool enabled = false;
    bool active() const { return enabled && (tproxy || redirect); }

    // Owned nftables table and ordering relative to existing chains.
    std::string table = "smithproxy_networkd";
    std::string placement = "before";

    // Explicit interfaces or one topology selector; no inside/outside assignment.
    std::vector<std::string> interfaces{"-"};

    // Listener availability and ports inherited from Smithproxy settings.
    bool tproxy = true;
    bool paused = false; // Runtime state, never serialized into configuration.
    bool redirect = true;
    bool quic = false;
    int tcp_port = 50080;
    int tls_port = 50443;
    int udp_port = 50080;
    int dtls_port = 50443;
    int quic_port = 443;
    int quic_target_port = 443;
    int redirect_tcp_port = 51080;
    int redirect_tls_port = 51443;
    int redirect_dns_port = 51053;
    // Specific port matches take precedence over catch-all interception.
    bool tcp_all = true;
    bool udp_all = false;
    bool ipv6_udp = true;
    std::vector<int> tcp_ports{80, 25, 587, 21, 143, 110, 5222, 65000};
    std::vector<int> tls_ports{443, 465, 636, 993, 995, 10443};
    std::vector<int> udp_ports{53};
    std::vector<int> dtls_ports;
    std::vector<int> drop_udp_ports;

    // Exemptions prevent redirect loops and preserve configured bypass paths.
    bool redirect_exempt_lan = false;
    std::vector<int> exempt_uids{0};
    std::vector<bypass> bypasses;

    // Native routing and the host prerequisites formerly applied by sx_network.
    bool manage_routing = true;
    bool manage_sysctls = true;
    int routing_table = 100;
    int routing_priority = 29100;
    bool forwarding = true;
    bool nonlocal_bind = true;
    bool tcp_low_latency = true;
    int tcp_syn_retries = 3;

    // Preserve mark bits outside this mask; bound externally requested leases.
    std::uint32_t mark = 1;
    std::uint32_t mask = 1;
    std::uint32_t maximum_ttl_ms = 86400000;
};

// Compare effective settings independently of their serialized format.
bool same_configuration(const configuration& left, const configuration& right);

// Parse and validate the main configuration without modifying it.
configuration parse_config(const std::string& text);

// Core supplies only the listener projection and the complete network document.
struct config_documents {
    std::string main;
    std::string network;
};

configuration parse_config_files(const config_documents& documents);
} // namespace sx::networkd
