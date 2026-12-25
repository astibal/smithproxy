#pragma once
#include "config.hpp"
#include "protocol.hpp"
#include <functional>
#include <memory>

namespace sx::networkd {
// Prepare host prerequisites before publishing interception rules. Only routes
// created by this broker or recovered after a crash are removed on clean shutdown; borrowed state survives.
class host_network {
  public:
    host_network();
    ~host_network();
    host_network(const host_network&) = delete;
    host_network& operator=(const host_network&) = delete;

    // Commit nftables last; failed preparation rolls back this attempt's changes.
    void configure(const configuration& config, const std::function<void()>& commit);
    // Read-only drift check; never silently overwrites administrator changes.
    std::string inspect(operation op, const configuration& config) const;
    void check(const configuration& config) const;

  private:
    struct state;
    std::unique_ptr<state> state_;
};
} // namespace sx::networkd
