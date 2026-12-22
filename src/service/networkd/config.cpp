#include "config.hpp"
#include "tenant.hpp"
#include <service/cfgapi/cfg_archive.hpp>
#include <libconfig.h++>
#include <arpa/inet.h>
#include <net/if.h>
#include <algorithm>
#include <array>
#include <stdexcept>

namespace sx::networkd {
namespace {
// Report validation errors with the configuration section attached.
[[noreturn]] void invalid(const std::string& message) {
    throw std::runtime_error("networking: " + message);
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
std::string network(const std::string& input, int& family) {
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
void read_table_settings(const libconfig::Setting& networking, configuration& config) {
    read(networking, "table", config.table);
    const bool safe_name =
        !config.table.empty() && config.table.size() <= 40 &&
        config.table.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == std::string::npos;
    if(!safe_name) {
        invalid("invalid table name");
    }

    read(networking, "placement", config.placement);
    if(config.placement != "before" && config.placement != "after") {
        invalid("placement must be before or after");
    }
}

// Validate explicit interface names or a single topology selector.
void read_interface_settings(const libconfig::Setting& networking, configuration& config) {
    if(!networking.exists("interfaces")) {
        return;
    }

    const auto& list = networking["interfaces"];
    if(!list.isArray() && !list.isList()) {
        invalid("interfaces must be a list");
    }
    if(list.getLength() > 256) {
        invalid("too many interfaces");
    }
    config.interfaces.clear();
    for(int i = 0; i < list.getLength(); ++i) {
        std::string name = static_cast<const char*>(list[i]);
        const bool valid =
            !name.empty() && name.size() < IFNAMSIZ &&
            name.find_first_not_of(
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
        invalid("accept_tproxy requires networking.interfaces");
    }

    config.tcp_port = listener(settings, "plaintext_port", 50080);
    config.tls_port = listener(settings, "ssl_port", 50443);
    config.udp_port = listener(settings, "udp_port", 50080);
    config.dtls_port = listener(settings, "dtls_port", 50443);
    config.quic_port = listener(settings, "quic_port", 443);
    config.quic = number(settings, "quic_workers", -1, -1, 65535) >= 0;
}

// Preserve tenant address scoping and TPROXY port offsets in the main archive.
void read_tenant_settings(const libconfig::Setting& networking, configuration& config,
                          const tenant_selection* tenant) {
    config.tenant_index = number(networking, "tenant_index", tenant ? tenant->index : 0, 0, 65534);
    if(tenant && config.tenant_index != tenant->index) {
        invalid("tenant_index disagrees with the tenant registry");
    }
    config.quic_target_port = config.quic_port;
    for(auto* port : {&config.tcp_port, &config.tls_port, &config.udp_port, &config.dtls_port,
                      &config.quic_target_port}) {
        *port += config.tenant_index;
        if(*port > 64535) {
            invalid("tenant listener port leaves no room for redirect offsets");
        }
    }
    config.redirect_tcp_port =
        number(networking, "redirect_tcp_port", config.tcp_port + 1000, 1, 65535);
    config.redirect_tls_port =
        number(networking, "redirect_tls_port", config.tls_port + 1000, 1, 65535);
    config.redirect_dns_port =
        number(networking, "redirect_dns_port", config.udp_port + 973, 1, 65535);
    if(tenant) {
        config.tenant_ranges = tenant->ranges;
        config.excluded_ranges = tenant->excluded_ranges;
    }
    if(networking.exists("tenant_ranges")) {
        const auto& ranges = networking["tenant_ranges"];
        if((!ranges.isArray() && !ranges.isList()) || ranges.getLength() > 256) {
            invalid("tenant_ranges must be a bounded address list");
        }
        std::vector<std::string> specified;
        for(int i = 0; i < ranges.getLength(); ++i) {
            int family;
            specified.push_back(network(static_cast<const char*>(ranges[i]), family));
        }
        if(specified.empty() || (tenant && specified != tenant->ranges)) {
            invalid("tenant_ranges are empty or disagree with the tenant registry");
        }
        config.tenant_ranges = std::move(specified);
    } else if(!tenant && config.tenant_index != 0) {
        invalid("nondefault tenants require explicit tenant_ranges");
    }
}

// Read interception policy, routing mark and the blackhole lease limit.
void read_interception_settings(const libconfig::Setting& networking, configuration& config) {
    read(networking, "tcp_all", config.tcp_all);
    read(networking, "udp_all", config.udp_all);
    read(networking, "ipv6_udp", config.ipv6_udp);
    read(networking, "redirect_exempt_lan", config.redirect_exempt_lan);

    read_integer_list(networking, "tcp_ports", config.tcp_ports);
    read_integer_list(networking, "tls_ports", config.tls_ports);
    read_integer_list(networking, "udp_ports", config.udp_ports);
    read_integer_list(networking, "dtls_ports", config.dtls_ports);
    read_integer_list(networking, "drop_udp_ports", config.drop_udp_ports);
    read_integer_list(networking, "redirect_exempt_uids", config.exempt_uids, true);
    if(config.redirect && config.exempt_uids.empty()) {
        invalid("redirect requires proxy UID exemptions");
    }

    config.mark = number(networking, "mark", 1, 1, 2147483647);
    config.mask = number(networking, "mask", 1, 1, 2147483647);
    const bool mark_fits_mask = (config.mark & config.mask) == config.mark;
    if(!mark_fits_mask) {
        invalid("mark must fit mask");
    }

    read(networking, "manage_routing", config.manage_routing);
    read(networking, "manage_sysctls", config.manage_sysctls);
    config.routing_table = number(networking, "routing_table", 100, 1, 2147483647);
    const bool reserved_table = config.routing_table >= 253 && config.routing_table <= 255;
    if(reserved_table) {
        invalid("routing_table must not be a built-in kernel table");
    }
    config.routing_priority = number(networking, "routing_priority", 10000, 1, 32765);
    read(networking, "forwarding", config.forwarding);
    read(networking, "nonlocal_bind", config.nonlocal_bind);
    read(networking, "tcp_low_latency", config.tcp_low_latency);
    config.tcp_syn_retries = number(networking, "tcp_syn_retries", 3, 1, 127);

    config.maximum_ttl_ms = number(networking, "blackhole_max_ttl_ms", 86400000, 1, 86400000);
}

// Read address pairs exempted from interception in both directions.
void read_bypasses(const libconfig::Setting& networking, configuration& config) {
    if(!networking.exists("bypass")) {
        return;
    }

    const auto& list = networking["bypass"];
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
        entry.source = network(src, entry.family);
        entry.destination = network(dst, destination_family);
        if(entry.family != destination_family) {
            invalid("mixed bypass families");
        }
        entry.port = number(list[i], "port", 0, 1, 65535);
        config.bypasses.push_back(entry);
    }
}

} // namespace

// Build a read-only Networkd configuration from the main config text.
configuration parse_config(const std::string& text, const tenant_selection* tenant) {
    libconfig::Config cfg;
    cfg.readString(text.c_str());
    if(text.find('\0') != std::string::npos) {
        invalid("embedded NUL");
    }
    if(!cfg.exists("networking")) {
        invalid("missing networking section; migrate startup settings explicitly");
    }
    const auto& networking = cfg.lookup("networking");
    if(!networking.isGroup()) {
        invalid("networking must be a group");
    }

    configuration config;
    read_table_settings(networking, config);
    read_interface_settings(networking, config);
    read_listener_settings(cfg.lookup("settings"), config);
    read_tenant_settings(networking, config, tenant);
    read_interception_settings(networking, config);
    read_bypasses(networking, config);

    return config;
}

// Read the main configuration through CFtar without modifying the archive.
configuration load_config(const std::string& path) {
    const auto archive = sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), {path, "", std::nullopt, path});
    return parse_config(std::string(archive.main_config()));
}
} // namespace sx::networkd
