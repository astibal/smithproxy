#pragma once
#include "config.hpp"
#include <map>
#include <string>
#include <vector>

namespace sx::networkd {
using priorities = std::map<std::string, int>;

struct tuple {
    int family = 4;
    int protocol = 6;
    std::string source;
    std::string destination;
    unsigned source_port = 0;
    unsigned destination_port = 0;
};

// Extract only table headers, flags and comments from native nft output.
std::string table_metadata(const std::string& snapshot);
// Normalize live nft JSON and compare chain/rule order with the applied snapshot.
std::vector<std::string> rule_lines(const std::string& snapshot);
std::string rule_diff(const std::vector<std::string>& applied, const std::vector<std::string>& live);

// Choose hook priorities relative to existing chains in an nftables JSON snapshot.
priorities choose_priorities(const configuration&, const std::string& ruleset_json);

// Generate the owned interception table; interfaces must already be resolved.
std::string interception_rules(const configuration&, const priorities&, bool replacing);

// Generate persistent timed sets and their drop chains.
std::string blackhole_rules(const configuration&, const priorities&, bool owned,
                            const std::string& chain_suffix = "");

// Generate a bidirectional lease update; zero TTL removes the entries.
std::string blackhole_update(const configuration&, const std::vector<tuple>&, unsigned ttl_ms);
} // namespace sx::networkd
