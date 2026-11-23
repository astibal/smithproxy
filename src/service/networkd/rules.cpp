#include "rules.hpp"
#include "address.hpp"
#include "interfaces.hpp"
#include <nlohmann/json.hpp>
#include <arpa/inet.h>
#include <array>
#include <sstream>
#include <set>
#include <stdexcept>

namespace sx::networkd {
namespace {
// Quote interface names as nftables string literals.
std::string quote(const std::string& value) {
    return nlohmann::json(value).dump();
}

// Serialize a validated integer list as an nftables set literal.
std::string set(const std::vector<int>& values) {
    std::string result = "{ ";
    for(auto value : values) {
        if(result.size() > 2) {
            result += ", ";
        }
        result += std::to_string(value);
    }
    return result + " }";
}

// Set only the configured routing-mark bits, preserving unrelated bits.
std::string mark(const configuration& config) {
    return "meta mark set (meta mark & " + std::to_string(~config.mask) + ") | " +
           std::to_string(config.mark);
}

// Append a base chain with an explicit hook priority and accept policy.
void chain(std::ostringstream& commands, const std::string& table, const char* name,
           const char* type, const char* hook, int priority) {
    commands << "add chain inet " << table << " " << name << " { type " << type << " hook " << hook
             << " priority " << priority << "; policy accept; }\n";
}

// Validate and canonicalize an address before embedding it in a command.
std::string address(const std::string& text, int family) {
    std::array<unsigned char, 16> data{};
    std::array<char, INET6_ADDRSTRLEN> out{};
    const int af = family == 4 ? AF_INET : AF_INET6;
    const bool embedded_nul = text.find('\0') != std::string::npos;
    if(embedded_nul || inet_pton(af, text.c_str(), data.data()) != 1) {
        throw std::runtime_error("invalid tuple address");
    }
    if(unspecified_address(data.data(), family)) {
        throw std::runtime_error("blackhole address must not be unspecified");
    }
    inet_ntop(af, data.data(), out.data(), out.size());
    return out.data();
}

// Test a canonical endpoint against the validated CIDRs of the active tenant.
bool matches_ranges(const std::string& endpoint, int family,
                    const std::vector<std::string>& ranges) {
    const int af = family == 4 ? AF_INET : AF_INET6;
    std::array<unsigned char, 16> host{};
    inet_pton(af, endpoint.c_str(), host.data());
    for(const auto& range : ranges) {
        const bool ipv6 = range.find(':') != std::string::npos;
        if(ipv6 != (family == 6)) {
            continue;
        }
        const auto slash = range.find('/');
        std::array<unsigned char, 16> network{};
        const auto network_address = range.substr(0, slash);
        if(inet_pton(af, network_address.c_str(), network.data()) != 1) {
            throw std::runtime_error("invalid tenant network");
        }
        const int prefix =
            slash == std::string::npos ? (ipv6 ? 128 : 32) : std::stoi(range.substr(slash + 1));
        if(prefix < 0 || prefix > (ipv6 ? 128 : 32)) {
            throw std::runtime_error("invalid tenant prefix");
        }
        bool matches = true;
        for(int bit = 0; bit < prefix; ++bit) {
            const auto mask = 1u << (7 - bit % 8);
            if((host[bit / 8] & mask) != (network[bit / 8] & mask)) {
                matches = false;
                break;
            }
        }
        if(matches) {
            return true;
        }
    }
    return false;
}

// Scope interception, redirects and blackhole leases to the active tenant.
// Default excludes registered tenant networks, independent of base-chain ordering.
void append_tenant_scope(std::ostringstream& commands, const std::string& rule,
                         const configuration& config) {
    for(const auto& range : config.excluded_ranges) {
        const std::string ip = range.find(':') == std::string::npos ? "ip" : "ip6";
        commands << rule << ip << " saddr " << range << " return\n";
        commands << rule << ip << " daddr " << range << " return\n";
    }
    for(bool ipv6 : {false, true}) {
        std::string ranges;
        for(const auto& range : config.tenant_ranges) {
            if((range.find(':') != std::string::npos) == ipv6) {
                if(!ranges.empty()) {
                    ranges += ", ";
                }
                ranges += range;
            }
        }
        const std::string ip = ipv6 ? "ip6" : "ip";
        const std::string family = ipv6 ? "ipv6" : "ipv4";
        if(ranges.empty()) {
            commands << rule << "meta nfproto " << family << " return\n";
        } else {
            commands << rule << ip << " saddr != { " << ranges << " } " << ip << " daddr != { "
                     << ranges << " } return\n";
        }
    }
}

// Emit transparent interception in bypass, specific-port and catch-all order.
void append_tproxy_rules(std::ostringstream& commands, const configuration& config,
                         const priorities& hook_priorities) {
    const std::string pre = "add rule inet " + config.table + " prerouting ";
    if(!config.tproxy) {
        return;
    }

    chain(commands, config.table, "prerouting", "filter", "prerouting",
          hook_priorities.at("prerouting"));
    append_tenant_scope(commands, pre, config);
    commands << pre << "meta l4proto { tcp, udp } socket transparent 1 " << mark(config)
             << " accept\n";
    if(config.paused) {
        return;
    }
    commands << pre << "fib daddr type { local, broadcast, multicast } return\n";
    for(const auto& bypass_rule : config.bypasses) {
        for(const auto* proto : {"tcp", "udp"}) {
            const std::string ip = bypass_rule.family == 4 ? "ip" : "ip6";
            commands << pre << ip << " saddr " << bypass_rule.source << " " << ip << " daddr "
                     << bypass_rule.destination << " " << proto << " dport " << bypass_rule.port
                     << " return\n";
            commands << pre << ip << " saddr " << bypass_rule.destination << " " << ip << " daddr "
                     << bypass_rule.source << " " << proto << " sport " << bypass_rule.port
                     << " return\n";
        }
    }

    // Interface selectors have already been expanded by the caller.
    for(const auto& interface : config.interfaces) {
        const std::string rule = pre + "iifname " + quote(interface) + " ";
        if(!config.drop_udp_ports.empty()) {
            commands << rule << "udp dport " << set(config.drop_udp_ports) << " drop\n";
        }
        if(!config.ipv6_udp) {
            commands << rule << "meta nfproto ipv6 udp dport " << config.quic_port << " drop\n";
            commands << rule << "meta nfproto ipv6 meta l4proto udp return\n";
        }
        commands << rule << "udp dport " << config.quic_port;
        if(config.quic) {
            commands << " tproxy to :" << config.quic_target_port << " " << mark(config)
                     << " accept\n";
        } else {
            commands << " drop\n";
        }

        // Specific protocol listeners must precede catch-all interception.
        const auto divert = [&](const char* proto, const std::vector<int>& ports, int target) {
            if(!ports.empty()) {
                commands << rule << proto << " dport " << set(ports) << " tproxy to :" << target
                         << " " << mark(config) << " accept\n";
            }
        };
        divert("tcp", config.tls_ports, config.tls_port);
        divert("tcp", config.tcp_ports, config.tcp_port);
        divert("udp", config.dtls_ports, config.dtls_port);
        divert("udp", config.udp_ports, config.udp_port);
        if(config.tcp_all) {
            commands << rule << "meta l4proto tcp tproxy to :" << config.tcp_port << " "
                     << mark(config) << " accept\n";
        }
        if(config.udp_all) {
            commands << rule << "meta l4proto udp tproxy to :" << config.udp_port << " "
                     << mark(config) << " accept\n";
        }
    }
}

// Emit local-output redirects, exempting proxy processes before matching traffic.
void append_redirect_rules(std::ostringstream& commands, const configuration& config,
                           const priorities& hook_priorities) {
    if(!config.redirect) {
        return;
    }

    chain(commands, config.table, "output", "nat", "output", hook_priorities.at("output"));
    const std::string out = "add rule inet " + config.table + " output ";
    append_tenant_scope(commands, out, config);
    commands << out << "meta skuid 0 return\n";
    commands << out << "ip saddr 127.0.0.0/8 return\n";
    commands << out << "ip6 saddr ::1 return\n";
    commands << out << "meta skuid " << set(config.exempt_uids) << " return\n";
    commands << out << "fib daddr type { local, broadcast, multicast } return\n";
    if(config.redirect_exempt_lan) {
        commands << out << "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return\n";
        commands << out << "ip6 daddr { fc00::/7, fe80::/10 } return\n";
    }
    if(!config.tls_ports.empty()) {
        commands << out << "tcp dport " << set(config.tls_ports)
                 << " redirect to :" << config.redirect_tls_port << "\n";
    }
    if(!config.tcp_ports.empty()) {
        commands << out << "tcp dport " << set(config.tcp_ports)
                 << " redirect to :" << config.redirect_tcp_port << "\n";
    }
    if(config.tcp_all) {
        commands << out << "meta l4proto tcp redirect to :" << config.redirect_tcp_port << "\n";
    }
    commands << out << "udp dport 53 redirect to :" << config.redirect_dns_port << "\n";
}

} // namespace

// Place our hooks before or after existing IPv4/IPv6 chains, ignoring our tables.
priorities choose_priorities(const configuration& config, const std::string& json) {
    priorities hook_priorities{
        {"prerouting", -150}, {"input", 0}, {"forward", 0}, {"output", -100}, {"postrouting", 100}};
    const auto rules = nlohmann::json::parse(json);
    // Sibling Networkd instances are peers, not competing external firewalls.
    // Including their priorities would move all tenants on every periodic refresh.
    std::set<std::string> managed_tables;
    for(const auto& item : rules.at("nftables")) {
        if(!item.contains("table")) {
            continue;
        }
        const auto& table = item.at("table");
        const auto comment = table.value("comment", "");
        const bool managed = comment == "smithproxy-networkd interception" ||
                             comment == "smithproxy-networkd blackhole v1";
        if(table.value("family", "") == "inet" && managed) {
            managed_tables.insert(table.at("name").get<std::string>());
        }
    }
    for(const auto& item : rules.at("nftables")) {
        if(!item.contains("chain")) {
            continue;
        }
        const auto& entry = item.at("chain");
        if(!entry.contains("hook") || !entry.contains("prio")) {
            continue;
        }
        const auto family = entry.value("family", "");
        if(family != "inet" && family != "ip" && family != "ip6") {
            continue;
        }
        const auto table = entry.value("table", "");
        if(family == "inet" && (table == config.table || table == config.table + "_blackhole" ||
                                managed_tables.count(table))) {
            continue;
        }
        const auto hook = entry.at("hook").get<std::string>();
        if(!hook_priorities.count(hook)) {
            continue;
        }
        const int priority = entry.at("prio").get<int>();
        hook_priorities[hook] = config.placement == "before"
                                    ? std::min(hook_priorities[hook], priority)
                                    : std::max(hook_priorities[hook], priority);
    }

    for(auto& [hook, priority] : hook_priorities) {
        // Do not run port matches before defragmentation or overflow priorities.
        if(priority <= -399 || priority >= 30000) {
            throw std::runtime_error("cannot honor placement within supported hook priorities");
        }
        priority += config.placement == "before" ? -1 : 1;
    }
    return hook_priorities;
}

// Build one replacement transaction for the owned interception table.
std::string interception_rules(const configuration& config, const priorities& hook_priorities,
                               bool replacing) {
    std::ostringstream commands;
    if(replacing) {
        commands << "delete table inet " << config.table << "\n";
    }
    commands << "create table inet " << config.table
             << " { flags owner; comment \"smithproxy-networkd interception\"; }\n";
    append_tproxy_rules(commands, config, hook_priorities);
    append_redirect_rules(commands, config, hook_priorities);
    return commands.str();
}

// Create persistent timeout sets and bidirectional drop lookups at every hook.
std::string blackhole_rules(const configuration& config, const priorities& hook_priorities,
                            const std::string& chain_suffix) {
    const std::string table = config.table + "_blackhole";
    std::ostringstream commands;
    commands << "create table inet " << table
             << " { flags owner, persist; comment \"smithproxy-networkd blackhole v1\"; }\n";
    for(int family : {4, 6}) {
        commands << "add set inet " << table << " blocked" << family << " { type inet_proto . ipv"
                 << family << "_addr . inet_service . ipv" << family
                 << "_addr . inet_service; flags timeout; size 65536; }\n";
    }

    for(const auto* hook : {"prerouting", "input", "forward", "output", "postrouting"}) {
        const auto name = std::string(hook) + chain_suffix;
        chain(commands, table, name.c_str(), "filter", hook, hook_priorities.at(hook));
        append_tenant_scope(commands, "add rule inet " + table + " " + name + " ", config);
        // Consult current routing state too: an existing lease must not match
        // this box if an endpoint becomes local after the admission check.
        commands << "add rule inet " << table << " " << name << " fib saddr type local return\n";
        commands << "add rule inet " << table << " " << name << " fib daddr type local return\n";
        for(int family : {4, 6}) {
            const auto* ip = family == 4 ? "ip" : "ip6";
            commands << "add rule inet " << table << " " << name
                     << " meta l4proto { tcp, udp } meta l4proto . " << ip << " saddr . th sport . "
                     << ip << " daddr . th dport @blocked" << family << " counter drop\n";
        }
    }
    return commands.str();
}

// Replace both directions of each tuple; a zero TTL removes the lease.
std::string blackhole_update(const configuration& config, const std::vector<tuple>& tuples,
                             unsigned ttl) {
    if(tuples.empty() || tuples.size() > 2 || ttl > config.maximum_ttl_ms) {
        throw std::runtime_error("invalid blackhole request");
    }
    // Check all local interfaces, not only those selected for interception.
    const auto local_addresses = local_interface_addresses();
    std::ostringstream commands;
    for(const auto& flow : tuples) {
        const bool family_ok = flow.family == 4 || flow.family == 6;
        const bool protocol_ok = flow.protocol == 6 || flow.protocol == 17;
        const bool ports_ok = flow.source_port > 0 && flow.source_port <= 65535 &&
                              flow.destination_port > 0 && flow.destination_port <= 65535;
        if(!family_ok || !protocol_ok || !ports_ok) {
            throw std::runtime_error("invalid blackhole tuple");
        }
        const auto src = address(flow.source, flow.family),
                   dst = address(flow.destination, flow.family);
        const bool targets_box =
            local_address(src, local_addresses) || local_address(dst, local_addresses);
        if(targets_box) {
            throw std::runtime_error("blackhole endpoints must not be local addresses");
        }
        const bool excluded = matches_ranges(src, flow.family, config.excluded_ranges) ||
                              matches_ranges(dst, flow.family, config.excluded_ranges);
        const bool in_scope = matches_ranges(src, flow.family, config.tenant_ranges) ||
                              matches_ranges(dst, flow.family, config.tenant_ranges);
        // Removal stays available after a scope change to clean up an old lease.
        if(ttl && (excluded || !in_scope)) {
            throw std::runtime_error("blackhole endpoints are outside this tenant");
        }
        for(bool reverse : {false, true}) {
            const auto element =
                std::to_string(flow.protocol) + " . " + (reverse ? dst : src) + " . " +
                std::to_string(reverse ? flow.destination_port : flow.source_port) + " . " +
                (reverse ? src : dst) + " . " +
                std::to_string(reverse ? flow.source_port : flow.destination_port);
            const auto target = "inet " + config.table + "_blackhole blocked" +
                                std::to_string(flow.family) + " { " + element;
            commands << "destroy element " << target << " }\n";
            if(ttl) {
                commands << "add element " << target << " timeout " << ttl << "ms }\n";
            }
        }
    }
    return commands.str();
}
} // namespace sx::networkd
