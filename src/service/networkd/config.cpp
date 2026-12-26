#include "config.hpp"
#include <libconfig.h++>
#include <arpa/inet.h>
#include <net/if.h>
#include <algorithm>
#include <array>
#include <stdexcept>
#include <tuple>

namespace sx::networkd {
namespace {
// Report validation errors with the configuration section attached.
[[noreturn]] void invalid(const std::string& message) {
    throw std::runtime_error("network: " + message);
}

// Read an optional typed setting, retaining the default when absent.
template <typename T> void read(const libconfig::Setting& group, const char* key, T& value) {
    if(group.exists(key) && !group.lookupValue(key, value)) {
        invalid(std::string("invalid type: ") + key);
    }
}

// Read an optional integer and enforce its inclusive bounds.
int number(const libconfig::Setting& group, const char* key, int fallback, int low, int high) {
    int result = fallback;
    read(group, key, result);
    if(result < low || result > high) {
        invalid(std::string("out of range: ") + key);
    }
    return result;
}

// Read and deduplicate port lists, or nonnegative UID lists when requested.
void read_integer_list(const libconfig::Setting& group, const char* key, std::vector<int>& values,
                       bool allow_zero = false) {
    if(!group.exists(key)) {
        return;
    }
    const auto& list = group[key];
    if(!list.isArray() && !list.isList()) {
        invalid(std::string("expected list: ") + key);
    }
    if(list.getLength() > 1024) {
        invalid(std::string("list too large: ") + key);
    }
    values.clear();
    for(int i = 0; i < list.getLength(); ++i) {
        const int value = list[i];
        if(value < (allow_zero ? 0 : 1) || value > (allow_zero ? 2147483647 : 65535)) {
            invalid(std::string("out of range: ") + key);
        }
        values.push_back(value);
    }
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
}

// Accept numeric and legacy string ports; reserve the redirect offset of 1000.
int listener(const libconfig::Setting& settings, const char* key, int fallback) {
    if(!settings.exists(key)) {
        return fallback;
    }
    const auto& entry = settings[key];
    if(entry.getType() == libconfig::Setting::TypeInt) {
        return number(settings, key, fallback, 1, 64535);
    }
    const std::string value = static_cast<const char*>(entry);
    if(value.empty() || value.find_first_not_of("0123456789") != std::string::npos) {
        invalid(std::string("invalid listener: ") + key);
    }
    const auto port = std::stoul(value);
    if(port == 0 || port > 64535) {
        invalid(std::string("invalid listener: ") + key);
    }
    return static_cast<int>(port);
}

// Validate and normalize an IP address with an optional CIDR prefix.
std::string parse_network(const std::string& input, int& family) {
    const auto slash = input.find('/');
    const auto address = input.substr(0, slash);
    std::array<unsigned char, 16> bytes{};
    family = address.find(':') == std::string::npos ? 4 : 6;
    const int af = family == 4 ? AF_INET : AF_INET6;
    if(inet_pton(af, address.c_str(), bytes.data()) != 1) {
        invalid("invalid bypass address");
    }

    std::array<char, INET6_ADDRSTRLEN> normalized{};
    inet_ntop(af, bytes.data(), normalized.data(), normalized.size());
    std::string result = normalized.data();
    if(slash != std::string::npos) {
        const auto prefix = input.substr(slash + 1);
        if(prefix.empty() || prefix.size() > 3 ||
           prefix.find_first_not_of("0123456789") != std::string::npos) {
            invalid("invalid prefix");
        }
        const int bits = std::stoi(prefix);
        if(bits > (family == 4 ? 32 : 128)) {
            invalid("invalid prefix length");
        }
        result += "/" + std::to_string(bits);
    }
    return result;
}

// Read the owned table name and its placement relative to other chains.
void read_table_settings(const libconfig::Setting& network, configuration& config) {
    read(network, "table", config.table);
    const bool safe_name =
        !config.table.empty() && config.table.size() <= 40 &&
        config.table.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == std::string::npos;
    if(!safe_name) {
        invalid("invalid table name");
    }

    read(network, "placement", config.placement);
    if(config.placement != "before" && config.placement != "after") {
        invalid("placement must be before or after");
    }
}

// Validate explicit interface names or a single topology selector.
void read_interface_settings(const libconfig::Setting& network, configuration& config) {
    if(!network.exists("interfaces")) {
        return;
    }

    const auto& list = network["interfaces"];
    if(!list.isArray() && !list.isList()) {
        invalid("interfaces must be a list");
    }
    if(list.getLength() > 256) {
        invalid("too many interfaces");
    }
    config.interfaces.clear();
    for(int i = 0; i < list.getLength(); ++i) {
        std::string name = static_cast<const char*>(list[i]);
        // A trailing iptables '+' matches an interface prefix. A lone '+' selects uplinks.
        const bool prefix = name.size() > 1 && name.back() == '+';
        const auto literal = prefix ? name.substr(0, name.size() - 1) : name;
        const bool valid =
            !literal.empty() && literal.size() < IFNAMSIZ &&
            literal.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") ==
                std::string::npos;
        const bool selector = name == "*" || name == "-" || name == "+";
        if(!valid && !selector) {
            invalid("invalid interface name");
        }
        if(selector && list.getLength() != 1) {
            invalid("interface selector must stand alone");
        }
        config.interfaces.push_back(name);
    }
}

// Reuse Smithproxy listener settings so interception targets the same ports.
void read_listener_settings(const libconfig::Setting& settings, configuration& config) {
    read(settings, "accept_tproxy", config.tproxy);
    read(settings, "accept_redirect", config.redirect);
    if(config.tproxy && config.interfaces.empty()) {
        invalid("accept_tproxy requires network.interfaces");
    }

    config.tcp_port = listener(settings, "plaintext_port", 50080);
    config.tls_port = listener(settings, "ssl_port", 50443);
    config.udp_port = listener(settings, "udp_port", 50080);
    config.dtls_port = listener(settings, "dtls_port", 50443);
    config.quic_port = listener(settings, "quic_port", 443);
    config.quic = number(settings, "quic_workers", -1, -1, 65535) >= 0;
}

// A retired scope must never silently turn into a host-wide rule.
void read_activation(const libconfig::Setting& network, configuration& config) {
    if(network.exists("tenant_index") || network.exists("tenant_ranges")) {
        invalid("remove legacy tenant scope before enabling host network");
    }
    read(network, "enabled", config.enabled);
    config.quic_target_port = config.quic_port;
    config.redirect_tcp_port =
        number(network, "redirect_tcp_port", config.tcp_port + 1000, 1, 65535);
    config.redirect_tls_port =
        number(network, "redirect_tls_port", config.tls_port + 1000, 1, 65535);
    config.redirect_dns_port =
        number(network, "redirect_dns_port", config.udp_port + 973, 1, 65535);
}

// Read interception policy, routing mark and the blackhole lease limit.
void read_interception_settings(const libconfig::Setting& network, configuration& config) {
    read(network, "tcp_all", config.tcp_all);
    read(network, "udp_all", config.udp_all);
    read(network, "ipv6_udp", config.ipv6_udp);
    read(network, "redirect_exempt_lan", config.redirect_exempt_lan);

    read_integer_list(network, "tcp_ports", config.tcp_ports);
    read_integer_list(network, "tls_ports", config.tls_ports);
    read_integer_list(network, "udp_ports", config.udp_ports);
    read_integer_list(network, "dtls_ports", config.dtls_ports);
    read_integer_list(network, "drop_udp_ports", config.drop_udp_ports);
    read_integer_list(network, "redirect_exempt_uids", config.exempt_uids, true);
    if(config.redirect && config.exempt_uids.empty()) {
        invalid("redirect requires proxy UID exemptions");
    }

    config.mark = number(network, "mark", 1, 1, 2147483647);
    config.mask = number(network, "mask", 1, 1, 2147483647);
    const bool mark_fits_mask = (config.mark & config.mask) == config.mark;
    if(!mark_fits_mask) {
        invalid("mark must fit mask");
    }

    read(network, "manage_routing", config.manage_routing);
    read(network, "manage_sysctls", config.manage_sysctls);
    config.routing_table = number(network, "routing_table", 100, 1, 2147483647);
    const bool reserved_table = config.routing_table >= 253 && config.routing_table <= 255;
    if(reserved_table) {
        invalid("routing_table must not be a built-in kernel table");
    }
    config.routing_priority = number(network, "routing_priority", config.routing_priority, 1, 32765);
    read(network, "forwarding", config.forwarding);
    read(network, "nonlocal_bind", config.nonlocal_bind);
    read(network, "tcp_low_latency", config.tcp_low_latency);
    config.tcp_syn_retries = number(network, "tcp_syn_retries", 3, 1, 127);

    config.maximum_ttl_ms = number(network, "blackhole_max_ttl_ms", 86400000, 1, 86400000);
}

// Read address pairs exempted from interception in both directions.
void read_bypasses(const libconfig::Setting& network, configuration& config) {
    if(!network.exists("bypass")) {
        return;
    }

    const auto& list = network["bypass"];
    if(!list.isList() || list.getLength() > 1024) {
        invalid("invalid bypass list");
    }
    for(int i = 0; i < list.getLength(); ++i) {
        bypass entry;
        std::string src, dst;
        int destination_family;
        if(!list[i].lookupValue("source", src) || !list[i].lookupValue("destination", dst)) {
            invalid("bypass needs source and destination");
        }
        entry.source = parse_network(src, entry.family);
        entry.destination = parse_network(dst, destination_family);
        if(entry.family != destination_family) {
            invalid("mixed bypass families");
        }
        entry.port = number(list[i], "port", 0, 1, 65535);
        config.bypasses.push_back(entry);
    }
}

} // namespace

// Compare every effective setting, including activation and host policy.
// Formatting and unrelated CFtar entries do not cause a firewall replacement.
bool same_configuration(const configuration& left, const configuration& right) {
    const auto fields = [](const configuration& value) {
        return std::tie(value.table, value.placement, value.interfaces,
                        value.tproxy, value.paused, value.redirect, value.quic,
                        value.tcp_port, value.tls_port, value.udp_port, value.dtls_port,
                        value.quic_port, value.quic_target_port,
                        value.redirect_tcp_port, value.redirect_tls_port, value.redirect_dns_port,
                        value.enabled,
                        value.tcp_all, value.udp_all, value.ipv6_udp,
                        value.tcp_ports, value.tls_ports, value.udp_ports,
                        value.dtls_ports, value.drop_udp_ports,
                        value.redirect_exempt_lan, value.exempt_uids,
                        value.manage_routing, value.manage_sysctls,
                        value.routing_table, value.routing_priority,
                        value.forwarding, value.nonlocal_bind,
                        value.tcp_low_latency, value.tcp_syn_retries,
                        value.mark, value.mask, value.maximum_ttl_ms);
    };

    if(fields(left) != fields(right) || left.bypasses.size() != right.bypasses.size()) {
        return false;
    }
    for(std::size_t i = 0; i < left.bypasses.size(); ++i) {
        const auto& a = left.bypasses[i];
        const auto& b = right.bypasses[i];
        const bool same_bypass = std::tie(a.source, a.destination, a.family, a.port) ==
                                 std::tie(b.source, b.destination, b.family, b.port);

        if(!same_bypass) {
            return false;
        }
    }
    return true;
}

// Build a read-only Networkd configuration from the main config text.
configuration parse_config(const std::string& text) {
    libconfig::Config cfg;
    cfg.readString(text.c_str());
    if(text.find('\0') != std::string::npos) {
        invalid("embedded NUL");
    }
    if(!cfg.exists("network")) {
        invalid("missing network section; migrate startup settings explicitly");
    }
    const auto& network = cfg.lookup("network");
    if(!network.isGroup()) {
        invalid("network must be a group");
    }

    configuration config;
    read_table_settings(network, config);
    read_interface_settings(network, config);
    read_listener_settings(cfg.lookup("settings"), config);
    read_activation(network, config);
    read_interception_settings(network, config);
    read_bypasses(network, config);

    return config;
}

// Validate document ownership before combining them for the shared typed parser.
// Network settings cannot replace proxy listeners or inject other main sections.
configuration parse_config_files(const config_documents& documents) {
    libconfig::Config main;
    main.readString(documents.main.c_str());
    if(main.exists("network")) {
        invalid("embedded network section is ambiguous; use only network.cfg");
    }
    // The broker must never resolve paths supplied in a configuration message.
    if(documents.network.find("@include") != std::string::npos) {
        invalid("network.cfg must be self-contained");
    }

    libconfig::Config network;
    network.readString(documents.network.c_str());
    const bool network_only = network.getRoot().getLength() == 1 && network.exists("network");
    if(!network_only) {
        invalid("network.cfg must contain only the network group");
    }
    return parse_config(documents.main + "\n" + documents.network);
}

} // namespace sx::networkd
