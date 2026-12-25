#pragma once
#include "config.hpp"
#include "protocol.hpp"
#include "rules.hpp"
#include <memory>
#include <string>

struct nft_ctx;

namespace sx::networkd {

// One context owns the netlink socket and therefore our nftables owner tables.
class nft_backend {
  public:
    nft_backend();
    ~nft_backend();
    nft_backend(const nft_backend&) = delete;
    nft_backend& operator=(const nft_backend&) = delete;

    // Commit all changes before returning; exceptions leave the previous config active.
    void configure(configuration config, bool force = false);
    std::string inspect(operation op, configuration config);
    // Validate the live interception table against the last committed snapshot.
    void check();
    // Return only after kernel acknowledgement. Both directions share one transaction.
    void blackhole(const tuple& flow, unsigned ttl_ms);

  private:
    std::string execute(const std::string& commands);
    std::string read_native(const std::string& command, unsigned output_flags = 0);
    std::string topology_snapshot();
    std::string read_snapshot(const std::string& command);
    bool supports_persistent_owner(const std::string& table);
    nft_ctx* context_ = nullptr;
    std::unique_ptr<configuration> active_;
    bool persistent_owner_ = false;
    std::uint64_t transactions_ = 0;
    std::string last_rules_;
    std::string expected_table_;
};

} // namespace sx::networkd
