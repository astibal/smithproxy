#pragma once
#include <string>
#include <vector>

namespace sx::networkd {
// Expand only the configured selector. Does not assign Smithproxy interface
// roles, update NetworkCtx, or write configuration.
std::vector<std::string> resolve_interfaces(const std::vector<std::string>& selectors);

// Snapshot every assigned IPv4/IPv6 address, including loopback and down links.
// Failure throws: callers must not proceed with an incomplete protection list.
std::vector<std::string> local_interface_addresses();

// Match exact host addresses, normalizing mapped IPv4; always protect loopback.
bool local_address(const std::string& address, const std::vector<std::string>& local_addresses);

// Notification only: the caller rereads topology and applies its configured
// selectors. Subscribe before taking the initial topology snapshot.
class topology_monitor {
  public:
    topology_monitor();
    ~topology_monitor();
    topology_monitor(const topology_monitor&) = delete;
    topology_monitor& operator=(const topology_monitor&) = delete;

    int fd() const noexcept {
        return fd_;
    }

    // Drain a bounded batch. Lost or malformed kernel events require a rescan.
    bool drain();

  private:
    int fd_ = -1;
};
} // namespace sx::networkd
