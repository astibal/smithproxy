#pragma once

#include "protocol.hpp"

namespace sx::networkd {
// Only these fixed queries cross the privilege boundary. Lifecycle commands
// are coordinated by Core and never interpreted as shell or nft input.
struct query {
    const char* name;
    operation code;
    const char* help;
};

inline constexpr query queries[] = {
    {"status", operation_status, "Show child state and applied interception interfaces"},
    {"rules list", operation_rules_list, "List live rule definitions without counter values"},
    {"rules counters", operation_rules_counters, "List live rules with packet/byte counters (reset on rebuild)"},
    {"rules generated", operation_rules_generated, "Preview rules for current topology"},
    {"rules check", operation_rules_check, "Check the live interception table"},
    {"rules diff", operation_rules_diff, "Compare last applied and live interception rules"},
    {"routing list", operation_routing_list, "Show relevant kernel routes and policy rules"},
    {"routing generated", operation_routing_generated, "Show desired policy routing"},
    {"routing check", operation_routing_check, "Check policy routing and flag mark overlaps"},
    {"routing diff", operation_routing_diff, "Show missing and conflicting routes and rules"},
    {"sysctl list", operation_sysctl_list, "Compare managed kernel settings"},
    {"sysctl check", operation_sysctl_check, "Show kernel setting mismatches"},
    {"stats", operation_stats, "Show worker and firewall counters"},
};
} // namespace sx::networkd
