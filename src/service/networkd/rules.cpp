#include "rules.hpp"
#include "address.hpp"
#include "interfaces.hpp"
#include <nlohmann/json.hpp>
#include <arpa/inet.h>
#include <array>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <set>
#include <stdexcept>

namespace sx::networkd {
// Parse the table-level lines emitted by nft itself. Nested chain/set contents
// are intentionally ignored. JSON chain and rule decoding remains unchanged.
std::string table_metadata(const std::string& snapshot) {
    nlohmann::json tables = nlohmann::json::array();
    nlohmann::json* current = nullptr;
    std::istringstream input(snapshot);
    std::string line;

    while(std::getline(input, line)) {
        if(line.rfind("table ", 0) == 0) {
            std::istringstream header(line);
            std::string keyword, family, name;
            header >> keyword >> family >> std::quoted(name);

            if(!header || name.empty()) {
                throw std::runtime_error("invalid native nft table header");
            }
            tables.push_back({{"table", {{"family", family}, {"name", name}}}});
            current = &tables.back().at("table");
        } else if(line == "}") {
            current = nullptr;
        } else if(current && line.rfind("\tcomment ", 0) == 0) {
            std::istringstream comment(line.substr(9));
            std::string value;
            comment >> std::quoted(value);

            if(!comment) throw std::runtime_error("invalid native nft table comment");
            (*current)["comment"] = value;
        } else if(current && line.rfind("\tflags ", 0) == 0) {
            auto flags = line.substr(7);
            std::replace_if(flags.begin(), flags.end(),
                            [](char c) { return c == ',' || c == ';'; }, ' ');
            std::istringstream values(flags);
            std::string flag;
            (*current)["flags"] = nlohmann::json::array();

            while(values >> flag) (*current)["flags"].push_back(flag);
        }
    }
    return nlohmann::json{{"nftables", tables}}.dump();
}

// Keep order and expressions intact. Kernel handles and packet counts are volatile.
std::vector<std::string> rule_lines(const std::string& snapshot) {
    std::vector<std::string> lines;
    auto parsed = nlohmann::json::parse(snapshot);
    for(auto& item : parsed.at("nftables")) {
        if(item.contains("metainfo")) continue;

        for(auto& object : item) {
            if(object.is_object()) object.erase("handle");
        }
        if(item.contains("rule")) {
            for(auto& expression : item.at("rule").at("expr")) {
                if(expression.contains("counter") && expression.at("counter").is_object()) {
                    auto& counter = expression.at("counter");
                    counter.erase("packets");
                    counter.erase("bytes");
                }
            }
        }
        lines.push_back(item.dump());
    }
    return lines;
}

// A one-line lookahead isolates insertions and deletions in linear time.
std::string rule_diff(const std::vector<std::string>& applied, const std::vector<std::string>& live) {
    std::ostringstream out;
    out << "--- applied\n+++ kernel\n";
    std::size_t a = 0, b = 0;
    while(a < applied.size() || b < live.size()) {
        if(a < applied.size() && b < live.size() && applied[a] == live[b]) {
            ++a;
            ++b;
            continue;
        }
        out << "@@ -" << a + 1 << " +" << b + 1 << " @@\n";
        const bool inserted = a < applied.size() && b + 1 < live.size() && applied[a] == live[b+1];
        const bool deleted = b < live.size() && a + 1 < applied.size() && applied[a+1] == live[b];

        if(a < applied.size() && !inserted) out << "- " << applied[a++] << '\n';
        if(b < live.size() && (!deleted || inserted)) out << "+ " << live[b++] << '\n';
    }
    return out.str();
}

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

// Emit transparent interception in bypass, specific-port and catch-all order.
void append_tproxy_rules(std::ostringstream& commands, const configuration& config,
                         const priorities& hook_priorities) {
    const std::string pre = "add rule inet " + config.table + " prerouting ";
    if(!config.tproxy) {
        return;
    }

    chain(commands, config.table, "prerouting", "filter", "prerouting",
          hook_priorities.at("prerouting"));
    commands << pre << "meta l4proto { tcp, udp } socket transparent 1 " << mark(config)
             << " counter accept\n";
    if(config.paused) {
        return;
    }
    commands << pre << "fib daddr type { local, broadcast, multicast } counter return\n";
    for(const auto& bypass_rule : config.bypasses) {
        for(const auto* proto : {"tcp", "udp"}) {
            const std::string ip = bypass_rule.family == 4 ? "ip" : "ip6";
            commands << pre << ip << " saddr " << bypass_rule.source << " " << ip << " daddr "
                     << bypass_rule.destination << " " << proto << " dport " << bypass_rule.port
                     << " counter return\n";
            commands << pre << ip << " saddr " << bypass_rule.destination << " " << ip << " daddr "
                     << bypass_rule.source << " " << proto << " sport " << bypass_rule.port
                     << " counter return\n";
        }
    }

    // Keep prefix matching in the kernel so newly created tunnels match immediately.
    for(const auto& interface : config.interfaces) {
        const bool prefix = interface.size() > 1 && interface.back() == '+';
        const auto pattern = prefix ? interface.substr(0, interface.size() - 1) + "*" : interface;
        const std::string rule = pre + "iifname " + quote(pattern) + " ";
        if(!config.drop_udp_ports.empty()) {
            commands << rule << "udp dport " << set(config.drop_udp_ports) << " counter drop\n";
        }
        if(!config.ipv6_udp) {
            commands << rule << "meta nfproto ipv6 udp dport " << config.quic_port << " counter drop\n";
            commands << rule << "meta nfproto ipv6 meta l4proto udp counter return\n";
        }
        commands << rule << "udp dport " << config.quic_port;
        if(config.quic) {
            commands << " tproxy to :" << config.quic_target_port << " " << mark(config)
                     << " counter accept\n";
        } else {
            commands << " counter drop\n";
        }

        // Specific protocol listeners must precede catch-all interception.
        const auto divert = [&](const char* proto, const std::vector<int>& ports, int target) {
            if(!ports.empty()) {
                commands << rule << proto << " dport " << set(ports) << " tproxy to :" << target
                         << " " << mark(config) << " counter accept\n";
            }
        };
        divert("tcp", config.tls_ports, config.tls_port);
        divert("tcp", config.tcp_ports, config.tcp_port);
        divert("udp", config.dtls_ports, config.dtls_port);
        divert("udp", config.udp_ports, config.udp_port);
        if(config.tcp_all) {
            commands << rule << "meta l4proto tcp tproxy to :" << config.tcp_port << " "
                     << mark(config) << " counter accept\n";
        }
        if(config.udp_all) {
            commands << rule << "meta l4proto udp tproxy to :" << config.udp_port << " "
                     << mark(config) << " counter accept\n";
        }
    }
}

// Emit local-output redirects, exempting proxy processes before matching traffic.
void append_redirect_rules(std::ostringstream& commands, const configuration& config,
                           const priorities& hook_priorities) {
    // Legacy bypass disables new local-output redirects as well as TPROXY.
    if(!config.redirect || config.paused) {
        return;
    }

    chain(commands, config.table, "output", "nat", "output", hook_priorities.at("output"));
    const std::string out = "add rule inet " + config.table + " output ";
    commands << out << "meta skuid 0 counter return\n";
    commands << out << "ip saddr 127.0.0.0/8 counter return\n";
    commands << out << "ip6 saddr ::1 counter return\n";
    commands << out << "meta skuid " << set(config.exempt_uids) << " counter return\n";
    commands << out << "fib daddr type { local, broadcast, multicast } counter return\n";
    if(config.redirect_exempt_lan) {
        commands << out << "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter return\n";
        commands << out << "ip6 daddr { fc00::/7, fe80::/10 } counter return\n";
    }
    if(!config.tls_ports.empty()) {
        commands << out << "tcp dport " << set(config.tls_ports)
                 << " counter redirect to :" << config.redirect_tls_port << "\n";
    }
    if(!config.tcp_ports.empty()) {
        commands << out << "tcp dport " << set(config.tcp_ports)
                 << " counter redirect to :" << config.redirect_tcp_port << "\n";
    }
    if(config.tcp_all) {
        commands << out << "meta l4proto tcp counter redirect to :" << config.redirect_tcp_port << "\n";
    }
    commands << out << "udp dport 53 counter redirect to :" << config.redirect_dns_port << "\n";
}

} // namespace

// Place our hooks before or after existing IPv4/IPv6 chains, ignoring our tables.
priorities choose_priorities(const configuration& config, const std::string& json) {
    priorities hook_priorities{
        {"prerouting", -150}, {"input", 0}, {"forward", 0}, {"output", -100}, {"postrouting", 100}};
    const auto rules = nlohmann::json::parse(json);
    // Ignore owned tables so repeated refreshes keep stable priorities.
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
                            bool owned, const std::string& chain_suffix) {
    const std::string table = config.table + "_blackhole";
    std::ostringstream commands;
    commands << "create table inet " << table << " { ";
    if(owned) {
        commands << "flags owner, persist; ";
    }
    commands << "comment \"smithproxy-networkd blackhole v1\"; }\n";
    for(int family : {4, 6}) {
        commands << "add set inet " << table << " blocked" << family << " { type inet_proto . ipv"
                 << family << "_addr . inet_service . ipv" << family
                 << "_addr . inet_service; flags timeout; size 65536; }\n";
    }

    for(const auto* hook : {"prerouting", "input", "forward", "output", "postrouting"}) {
        const auto name = std::string(hook) + chain_suffix;
        chain(commands, table, name.c_str(), "filter", hook, hook_priorities.at(hook));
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
