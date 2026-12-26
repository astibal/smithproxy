#ifndef SMITHPROXY_NETWORKD_CLIENT_H
#define SMITHPROXY_NETWORKD_CLIENT_H

#include "events.hpp"
#include <array>
#include <cstdint>
#include <mutex>
#include <string>
#include <stdexcept>

namespace sx::networkd {

struct config_documents;

struct flow_tuple {
    std::string source_address;
    std::uint16_t source_port;
    std::string destination_address;
    std::uint16_t destination_port;
    std::uint8_t protocol;
};

class client {
  public:
    explicit client(int socket_fd,
                    std::uint32_t timeout_ms = 2000);
    ~client();

    client(const client&) = delete;
    client& operator=(const client&) = delete;

    void close();
    bool is_connected() const;

    bool blackhole_add(const flow_tuple& tuple, std::uint32_t ttl_ms);
    bool blackhole_remove(const flow_tuple& tuple);
    bool blackhole_add_socket(int socket_fd, std::uint32_t ttl_ms);
    bool ping();
    // Success acknowledges that the current configuration was applied.
    bool configure(const config_documents& documents, bool paused = false);
    // Inspect live prerequisites or pause/resume new TPROXY and REDIRECT interception.
    bool check();
    bool rebuild();
    std::string inspect(operation op);
    bool pause();
    bool resume();

    // Fetch one event without consuming it for other readers. On transport failure
    // the caller retains its old cursor and may retry against a restarted daemon.
    bool read_event(const event_cursor& cursor, event_result& result);

    std::string last_error() const;

  private:
    struct endpoint {
        std::uint8_t family;
        std::array<std::uint8_t, 16> address;
        std::uint16_t port;
    };

    void close_locked();
    bool make_endpoint(const std::string& address, std::uint16_t port, endpoint& output);
    bool endpoint_from_socket(int socket_fd, bool peer, endpoint& output);
    bool transact(std::uint16_t operation, const flow_tuple* tuple, std::uint32_t ttl_ms,
                  bool reverse);
    bool transact_locked(std::uint16_t operation, const flow_tuple* tuple, std::uint32_t ttl_ms,
                         bool reverse, const config_documents* documents);

    std::uint32_t timeout_ms_;
    int socket_fd_;
    std::uint32_t next_request_id_;
    mutable std::mutex mutex_;
    std::string last_error_;
};

} // namespace sx::networkd

#endif
