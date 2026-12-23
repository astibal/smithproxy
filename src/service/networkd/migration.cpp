#include "migration.hpp"
#include "config.hpp"
#include <service/cfgapi/cfg_archive.hpp>
#include <service/cfgapi/cfg_archive_session.hpp>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace sx::networkd {
namespace {
// Keep diagnostics actionable without echoing potentially sensitive script contents.
[[noreturn]] void reject(unsigned line, const std::string& reason) {
    throw std::runtime_error("startup migration, line " + std::to_string(line) + ": " + reason);
}

// Accept one literal assignment per line. Expansion, commands and shell control flow
// require manual migration; even apparently harmless commands are never executed.
std::map<std::string, std::string> assignments(const std::string& startup) {
    if(startup.size() > 1024 * 1024 || startup.find('\0') != std::string::npos) {
        throw std::runtime_error("invalid or oversized startup configuration");
    }
    const std::regex assignment(
        R"shell(^\s*([A-Z][A-Z0-9_]*)=(?:'([^']*)'|"([^"$`\\]*)"|([A-Za-z0-9_.:/+-]*))(?:[ \t]+#.*)?[ \t\r]*$)shell");
    std::map<std::string, std::string> result;
    std::istringstream input(startup);
    unsigned number = 0;
    for(std::string line; std::getline(input, line);) {
        ++number;
        if(line.size() > 4096) {
            reject(number, "line too long");
        }
        const auto first = line.find_first_not_of(" \t\r");
        if(first == std::string::npos || line[first] == '#') {
            continue;
        }
        std::smatch match;
        if(!std::regex_match(line, match, assignment)) {
            reject(number, "expected a literal assignment; shell logic needs manual migration");
        }
        const std::string key = match[1];
        const std::string value = match[2].matched   ? match[2].str()
                                  : match[3].matched ? match[3].str()
                                                     : match[4].str();
        // Unknown names are rejected here, before any output can be published.
        static const std::regex known(
            R"(SMITH_(INTERFACE|TCP_PORTS|TLS_PORTS|UDP_PORTS|DTLS_PORTS|TCP_PORTS_ALL|UDP_PORTS_ALL|IPV6_UDP_BYPASS|TCP_TPROXY|TLS_TPROXY|UDP_TPROXY|DTLS_TPROXY|RUN_TRANSPARENT|RUN_REDIRECT|RUN_SOCKS|QUIC_ENABLED|QUIC_PORTS)|DIVERT_(FWMARK|FWMASK|IP_RULE|RULE_PRIORITY)|REDIRECT_(TCP_PORT|TLS_PORT|DNS_PORT|EXEMPT_LAN|EXEMPT_USERS)|TEMP_DTLS_DROP|BYPASS_CONNECTIONS)");
        if(!std::regex_match(key, known)) {
            reject(number, "unsupported setting " + key);
        }
        result[key] = value; // The last literal assignment wins, like the old script.
    }
    return result;
}

// Parse bounded decimal values only: avoid shell octal/arithmetic ambiguities.
int decimal(const std::string& text, int maximum = 2147483647) {
    const bool digits = !text.empty() && text.size() <= 10 &&
                        text.find_first_not_of("0123456789") == std::string::npos;
    if(!digits || (text.size() > 1 && text.front() == '0')) {
        throw std::runtime_error("migration expects an unambiguous decimal number");
    }
    const auto value = std::stoll(text);
    if(value > maximum) {
        throw std::runtime_error("migration number out of range");
    }
    return static_cast<int>(value);
}

// Split legacy space-delimited lists; no wildcard expansion or name resolution.
std::vector<std::string> words(const std::string& text) {
    std::vector<std::string> result;
    std::istringstream input(text);
    for(std::string word; input >> word;) {
        result.push_back(word);
    }
    return result;
}

// Read an override or retain the legacy script default.
std::string value(const std::map<std::string, std::string>& values, const std::string& key,
                  const std::string& fallback) {
    const auto found = values.find(key);
    return found == values.end() ? fallback : found->second;
}

// Reject listener mismatches without changing proxy settings.
void validate_listeners(const std::map<std::string, std::string>& values,
                        const configuration& base) {
    // The legacy script had fixed listener defaults, independent of main settings.
    // Refuse mismatches rather than silently changing either the proxy or routing.
    for(const auto& entry : std::vector<std::pair<std::string, int>>{{"TCP", base.tcp_port},
                                                                     {"TLS", base.tls_port},
                                                                     {"UDP", base.udp_port},
                                                                     {"DTLS", base.dtls_port}}) {
        const auto fallback = entry.first == "TCP" || entry.first == "UDP" ? "50080" : "50443";
        if(decimal(value(values, "SMITH_" + entry.first + "_TPROXY", fallback), 65535) !=
           entry.second) {
            throw std::runtime_error("legacy TPROXY target disagrees with main listener: " +
                                     entry.first);
        }
    }
    // RUN overrides must agree with main settings. Migration does not alter proxy
    // listener availability to accommodate an inconsistent startup script.
    for(const auto& entry :
        std::vector<std::pair<std::string, bool>>{{"SMITH_RUN_TRANSPARENT", base.tproxy},
                                                  {"SMITH_RUN_REDIRECT", base.redirect},
                                                  {"SMITH_QUIC_ENABLED", base.quic}}) {
        if(decimal(value(values, entry.first, entry.second ? "1" : "0"), 1) != entry.second) {
            throw std::runtime_error("startup override disagrees with main settings: " +
                                     entry.first);
        }
    }
    // RUN_SOCKS had no firewall effect. Validate its literal without changing settings.
    if(values.count("SMITH_RUN_SOCKS")) {
        decimal(values.at("SMITH_RUN_SOCKS"), 1);
    }
    if(value(values, "SMITH_QUIC_PORTS", std::to_string(base.quic_port)) !=
       std::to_string(base.quic_port)) {
        throw std::runtime_error("custom QUIC port lists need manual migration");
    }
}

// Translate interface literals without expanding shell expressions.
void append_interfaces(const std::map<std::string, std::string>& values, std::ostream& output) {
    output << "  interfaces = [";
    bool first = true;
    for(const auto& name : words(value(values, "SMITH_INTERFACE", "-"))) {
        if(name.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:+-*") !=
           std::string::npos) {
            throw std::runtime_error("unsupported interface expression");
        }
        output << (first ? "" : ", ") << '"' << name << '"';
        first = false;
    }
    output << "];\n";
}

// Translate port and numeric UID lists, including explicitly empty lists.
void append_lists(const std::map<std::string, std::string>& values, std::ostream& output) {
    for(const auto& entry :
        std::map<std::string, std::string>{{"SMITH_TCP_PORTS", "tcp_ports"},
                                           {"SMITH_TLS_PORTS", "tls_ports"},
                                           {"SMITH_UDP_PORTS", "udp_ports"},
                                           {"SMITH_DTLS_PORTS", "dtls_ports"},
                                           {"TEMP_DTLS_DROP", "drop_udp_ports"},
                                           {"REDIRECT_EXEMPT_USERS", "redirect_exempt_uids"}}) {
        if(!values.count(entry.first)) {
            continue;
        }
        output << "  " << entry.second << " = [";
        bool first = true;
        for(const auto& word : words(values.at(entry.first))) {
            output << (first ? "" : ", ") << decimal(word);
            first = false;
        }
        output << "];\n";
    }
}

// Translate literal boolean overrides; IPv6 bypass has inverse meaning.
void append_switches(const std::map<std::string, std::string>& values, std::ostream& output) {
    for(const auto& entry :
        std::map<std::string, std::string>{{"SMITH_TCP_PORTS_ALL", "tcp_all"},
                                           {"SMITH_UDP_PORTS_ALL", "udp_all"},
                                           {"SMITH_IPV6_UDP_BYPASS", "ipv6_udp"},
                                           {"REDIRECT_EXEMPT_LAN", "redirect_exempt_lan"}}) {
        if(values.count(entry.first)) {
            bool enabled = decimal(values.at(entry.first), 1) != 0;
            if(entry.first == "SMITH_IPV6_UDP_BYPASS") {
                enabled = !enabled;
            }
            output << "  " << entry.second << " = " << (enabled ? "true" : "false") << ";\n";
        }
    }
}

// Preserve absolute redirect targets and shared routing identifiers.
void append_targets(const std::map<std::string, std::string>& values, std::ostream& output) {
    // Redirect targets were absolute, including for legacy configurations. Always emit
    // them so Networkd cannot substitute its listener-derived, offset defaults.
    for(const auto& entry : std::map<std::string, std::pair<std::string, std::string>>{
            {"REDIRECT_TCP_PORT", {"redirect_tcp_port", "51080"}},
            {"REDIRECT_TLS_PORT", {"redirect_tls_port", "51443"}},
            {"REDIRECT_DNS_PORT", {"redirect_dns_port", "51053"}},
            {"DIVERT_FWMARK", {"mark", "1"}},
            {"DIVERT_FWMASK", {"mask", "1"}},
            {"DIVERT_RULE_PRIORITY", {"routing_priority", "29100"}},
            {"DIVERT_IP_RULE", {"routing_table", "100"}}}) {
        output << "  " << entry.second.first << " = "
               << decimal(value(values, entry.first, entry.second.second)) << ";\n";
    }
}

// Translate IPv4/IPv6 bypass triples; daemon validation checks their semantics.
void append_bypasses(const std::map<std::string, std::string>& values, std::ostream& output) {
    output << "  bypass = (";
    bool first = true;
    for(const auto& word : words(value(values, "BYPASS_CONNECTIONS", ""))) {
        const auto a = word.find(';'), b = word.find(';', a == std::string::npos ? 0 : a + 1);
        const bool valid =
            a != std::string::npos && b != std::string::npos &&
            word.find(';', b + 1) == std::string::npos &&
            word.find_first_not_of("0123456789abcdefABCDEF.:/;") == std::string::npos;
        if(!valid) {
            throw std::runtime_error("invalid legacy bypass tuple");
        }
        output << (first ? "" : ", ") << "{ source = \"" << word.substr(0, a)
               << "\"; destination = \"" << word.substr(a + 1, b - a - 1)
               << "\"; port = " << decimal(word.substr(b + 1), 65535) << "; }";
        first = false;
    }
    output << ");\n";
}

} // namespace

// Produce only network.cfg; main proxy settings remain owned by the proxy.
std::string migration_preview(const std::string& main, const std::string& startup) {
    // Duplicate sections are errors: never overwrite existing network settings.
    const auto base = parse_config_files({main, "network = {};"});
    const auto values = assignments(startup);
    validate_listeners(values, base);

    std::ostringstream output;
    output
        << "// Migrated literal sx_network settings; review before activation.\nnetwork = {\n  enabled = false;\n";
    append_interfaces(values, output);
    append_lists(values, output);
    append_switches(values, output);
    append_targets(values, output);
    append_bypasses(values, output);
    output << "};\n";
    const auto result = output.str();
    parse_config_files({main, result}); // Validate against the same listener snapshot.
    return result;
}

// Read a validated archive snapshot; neither the archive nor services are modified.
std::string migration_preview_archive(const std::string& path) {
    const auto archive = sx::cfg::CfgArchive::open(sx::cfg::smithproxy_schema(), {path, "", std::nullopt, path});
    if(archive.archive().contains("network.cfg")) {
        throw std::runtime_error("network.cfg already exists; refusing to overwrite it");
    }
    return migration_preview(std::string(archive.main_config()),
                             std::string(archive.startup_config()));
}

// Reuse the existing session protocol: lock, generation check, durable recovery,
// atomic replacement. Only network.cfg changes; startup remains recoverable.
bool migrate_config_session(sx::cfg::CfgArchiveSession& session) {
    if(session.dirty()) {
        throw std::runtime_error("network migration requires a clean archive session");
    }
    const auto& archive = session.archive();
    const auto& main = archive.at("smithproxy.cfg").data;
    if(archive.contains("network.cfg")) {
        parse_config_files({main, archive.at("network.cfg").data});
        return false; // Do not rewrite the archive or rotate its recovery backup.
    }
    const auto candidate = migration_preview(main, archive.at("smithproxy.startup.cfg").data);
    session.put("network.cfg", candidate);
    session.save();
    return true;
}

// Work from the exact bytes captured by this session, including noncanonical TARs.
bool migrate_config_archive(const std::string& path) {
    auto session = sx::cfg::CfgArchiveSession::open(sx::cfg::smithproxy_schema(), path);
    return migrate_config_session(session);
}
} // namespace sx::networkd
