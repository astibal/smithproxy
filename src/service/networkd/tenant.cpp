#include "tenant.hpp"
#include "client.hpp"
#include <service/cfgapi/cfg_archive.hpp>
#include <libconfig.h++>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <array>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace sx::networkd {
namespace {
struct subnet {
    int family;
    unsigned prefix;
    std::array<unsigned char, 16> bytes{};
    std::string text;
};

// Canonical numeric CIDRs only; no shell expressions or DNS in the registry.
subnet parse_subnet(const std::string& input, int family) {
    subnet result{family, family == AF_INET ? 32U : 128U, {}, {}};
    const auto slash = input.find('/');
    if(slash != std::string::npos) {
        const auto bits = input.substr(slash + 1);
        const bool numeric = !bits.empty() && bits.size() <= 3 &&
                             bits.find_first_not_of("0123456789") == std::string::npos;
        if(!numeric || std::stoul(bits) > result.prefix) {
            throw std::runtime_error("invalid tenant CIDR prefix");
        }
        result.prefix = std::stoul(bits);
    }
    if(inet_pton(family, input.substr(0, slash).c_str(), result.bytes.data()) != 1) {
        throw std::runtime_error("invalid tenant address");
    }
    const unsigned size = family == AF_INET ? 4 : 16;
    for(unsigned bit = result.prefix; bit < size * 8; ++bit) {
        result.bytes[bit / 8] &= ~(1U << (7 - bit % 8));
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    inet_ntop(family, result.bytes.data(), text.data(), text.size());
    result.text = std::string(text.data()) + "/" + std::to_string(result.prefix);
    return result;
}

// Reject overlapping named tenants; their base-chain ordering must not select the winner.
bool overlaps(const subnet& left, const subnet& right) {
    if(left.family != right.family) {
        return false;
    }
    const auto bits = std::min(left.prefix, right.prefix);
    for(unsigned bit = 0; bit < bits; ++bit) {
        const auto mask = 1U << (7 - bit % 8);
        if((left.bytes[bit / 8] & mask) != (right.bytes[bit / 8] & mask)) {
            return false;
        }
    }
    return true;
}

// Presence errors and dangling links must never select a different tenant's archive.
bool present(const std::string& path) {
    struct stat state{};
    const bool exists = ::lstat(path.c_str(), &state) == 0;
    const bool missing = !exists && errno == ENOENT;
    return !missing;
}

// CFtar validates the whole snapshot before we consume the main configuration.
std::string main_config(const std::string& path) {
    const auto archive = sx::cfg::CfgArchive::open({path, "", std::nullopt, path});
    return std::string(archive.main_config());
}

// Host fields have one authority. Explicit conflicting tenant settings are errors.
void inherit_host_policy(configuration& config, const configuration& host,
                         const libconfig::Setting& networking) {
    const auto inherit = [&](const char* name, auto member) {
        if(networking.exists(name) && config.*member != host.*member) {
            throw std::runtime_error(std::string("tenant conflicts with host networking.") + name);
        }
        config.*member = host.*member;
    };
    inherit("mark", &configuration::mark);
    inherit("mask", &configuration::mask);
    inherit("routing_table", &configuration::routing_table);
    inherit("routing_priority", &configuration::routing_priority);
    inherit("manage_routing", &configuration::manage_routing);
    inherit("manage_sysctls", &configuration::manage_sysctls);
    inherit("forwarding", &configuration::forwarding);
    inherit("nonlocal_bind", &configuration::nonlocal_bind);
    inherit("tcp_low_latency", &configuration::tcp_low_latency);
    inherit("tcp_syn_retries", &configuration::tcp_syn_retries);
}
} // namespace

// Preserve the existing semicolon-separated registry, with strict ambiguity checks.
tenant_selection select_tenant(const std::string& registry, const std::string& name) {
    if(!valid_tenant_name(name)) {
        throw std::runtime_error("invalid tenant name");
    }
    if(!present(registry)) {
        if(name == "default") {
            return {};
        }
        throw std::runtime_error("tenant registry is missing");
    }
    std::ifstream input(registry);
    if(!input) {
        throw std::runtime_error("cannot read tenant registry");
    }
    std::set<std::string> names;
    std::set<unsigned> indexes;
    std::vector<subnet> allocated;
    tenant_selection selected;
    bool found = name == "default";
    std::string line;
    unsigned records = 0;
    while(std::getline(input, line)) {
        line.erase(std::remove_if(line.begin(), line.end(),
                                  [](unsigned char c) { return std::isspace(c); }),
                   line.end());
        if(line.empty() || line.front() == '#') {
            continue;
        }
        if(++records > 256 || line.size() > 1024) {
            throw std::runtime_error("tenant registry too large");
        }
        std::vector<std::string> fields;
        std::istringstream record(line);
        for(std::string field; std::getline(record, field, ';');) {
            fields.push_back(field);
        }
        if(fields.size() < 3 || fields.size() > 4 || fields[0].empty() || fields[0].size() > 5 ||
           fields[0].find_first_not_of("0123456789") != std::string::npos ||
           !valid_tenant_name(fields[1])) {
            throw std::runtime_error("invalid tenant registry record");
        }
        const unsigned index = std::stoul(fields[0]);
        const bool default_entry = fields[1] == "default";
        if(index > 65534 || (index == 0) != default_entry || !names.insert(fields[1]).second ||
           !indexes.insert(index).second) {
            throw std::runtime_error("duplicate or reserved tenant identity");
        }
        if(default_entry) {
            continue;
        }
        std::vector<std::string> ranges;
        for(std::size_t i = 2; i < fields.size(); ++i) {
            if(fields[i].empty()) {
                continue;
            }
            const auto range = parse_subnet(fields[i], i == 2 ? AF_INET : AF_INET6);
            for(const auto& existing : allocated) {
                if(overlaps(existing, range)) {
                    throw std::runtime_error("overlapping tenant ranges");
                }
            }
            allocated.push_back(range);
            ranges.push_back(range.text);
        }
        if(ranges.empty()) {
            throw std::runtime_error("tenant needs an address range");
        }
        if(fields[1] == name) {
            selected.index = index;
            selected.ranges = ranges;
            found = true;
        }
    }
    if(input.bad()) {
        throw std::runtime_error("tenant registry read failed");
    }
    if(!found) {
        throw std::runtime_error("tenant is not registered");
    }
    if(name == "default") {
        for(const auto& range : allocated) {
            selected.excluded_ranges.push_back(range.text);
        }
    }
    return selected;
}

// The canonical shared archive owns host policy, even with the default proxy stopped.
configuration load_host_config(const std::string& archive) {
    auto result = load_config(archive);
    result.tproxy = true;
    return result;
}

// Keep shared policy fixed while dependents run; reload may only repair drift.
bool same_host_policy(const configuration& left, const configuration& right) {
    return left.mark == right.mark && left.mask == right.mask &&
           left.routing_table == right.routing_table &&
           left.routing_priority == right.routing_priority &&
           left.manage_routing == right.manage_routing &&
           left.manage_sysctls == right.manage_sysctls && left.forwarding == right.forwarding &&
           left.nonlocal_bind == right.nonlocal_bind &&
           left.tcp_low_latency == right.tcp_low_latency &&
           left.tcp_syn_retries == right.tcp_syn_retries;
}

// Resolve the archive exactly once per reload; tenant services never write configuration.
configuration load_tenant_config(const std::string& directory, const std::string& name) {
    const auto tenant = select_tenant(directory + "/smithproxy.tenants.cfg", name);
    const auto prefix = directory + "/smithproxy." + name;
    const bool has_source =
        present(prefix + ".cftar") || present(prefix + ".cfg") || present(prefix + ".cfg.old");
    const auto shared = directory + "/smithproxy.cftar";
    const auto text = main_config(has_source ? prefix + ".cftar" : shared);
    auto config = parse_config(text, &tenant);
    libconfig::Config parsed;
    parsed.readString(text.c_str());
    inherit_host_policy(config, load_host_config(shared), parsed.lookup("networking"));
    config.table += "_t" + std::to_string(tenant.index);
    return config;
}
} // namespace sx::networkd
