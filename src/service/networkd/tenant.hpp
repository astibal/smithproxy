#pragma once
#include "config.hpp"

namespace sx::networkd {
// The registry remains the authority shared with Smithproxy's --tenant-name.
struct tenant_selection {
    int index = 0;
    std::vector<std::string> ranges{"0.0.0.0/0", "::/0"};
    std::vector<std::string> excluded_ranges;
};

// Validate the complete registry before selecting a tenant; missing is allowed for default only.
tenant_selection select_tenant(const std::string& registry, const std::string& name);

// Select a tenant archive without falling back after retirement or corruption.
configuration load_tenant_config(const std::string& directory, const std::string& name);

// Host prerequisites are independent of whether the default proxy accepts TPROXY.
configuration load_host_config(const std::string& archive);

// Shared identifiers and sysctl policy may change only during a coordinated restart.
bool same_host_policy(const configuration& left, const configuration& right);
} // namespace sx::networkd
