#ifndef SMITHPROXY_NETWORKD_CLIENT_H
#define SMITHPROXY_NETWORKD_CLIENT_H

#include <array>
#include <cstdint>
#include <mutex>
#include <string>
#include <stdexcept>

namespace sx::networkd {

inline constexpr const char* default_control_socket = "/run/smithproxy-networkd/default/control.sock";

// Restrict instance names before using them in filesystem paths or systemd instances.
inline bool valid_tenant_name(const std::string& name) {
    return !name.empty() && name.size() <= 32 &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") ==
               std::string::npos;
}

// An implicit/default instance and --tenant-name default use the same endpoint.
inline std::string tenant_control_socket(const std::string& name) {
    const auto tenant = name.empty() ? std::string("default") : name;
    if(!valid_tenant_name(tenant)) {
        throw std::invalid_argument("invalid Networkd tenant name");
    }
    return "/run/smithproxy-networkd/" + tenant + "/control.sock";
}

struct flow_tuple {
    std::string source_address;
    std::uint16_t source_port;
    std::string destination_address;
    std::uint16_t destination_port;
    std::uint8_t protocol;
};

class client {
  public:
    explicit client(const std::string& socket_path = default_control_socket,
                    std::uint32_t timeout_ms = 2000);
    ~client();

    client(const client&) = delete;
    client& operator=(const client&) = delete;

    bool connect();
    void close();
    bool is_connected() const;

    bool blackhole_add(const flow_tuple& tuple, std::uint32_t ttl_ms);
    bool blackhole_remove(const flow_tuple& tuple);
    bool blackhole_add_socket(int socket_fd, std::uint32_t ttl_ms);
    bool ping();
    // Success acknowledges that the current configuration was applied.
    bool reload();
    // Inspect live prerequisites or pause/resume new transparent interception.
    bool check();
    bool pause();
    bool resume();

    std::string last_error() const;

  private:
    struct endpoint {
        std::uint8_t family;
        std::array<std::uint8_t, 16> address;
        std::uint16_t port;
    };

    bool connect_locked();
    void close_locked();
    bool make_endpoint(const std::string& address, std::uint16_t port, endpoint& output);
    bool endpoint_from_socket(int socket_fd, bool peer, endpoint& output);
    bool transact(std::uint16_t operation, const flow_tuple* tuple, std::uint32_t ttl_ms,
                  bool reverse);
    bool transact_locked(std::uint16_t operation, const flow_tuple* tuple, std::uint32_t ttl_ms,
                         bool reverse, bool allow_reconnect);

    std::string socket_path_;
    std::uint32_t timeout_ms_;
    int socket_fd_;
    std::uint32_t next_request_id_;
    mutable std::mutex mutex_;
    std::string last_error_;
};

} // namespace sx::networkd

#endif
