#include "client.hpp"
#include "address.hpp"
#include "channel.hpp"
#include "config.hpp"

#include "protocol.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>

namespace sx::networkd {

namespace {

// Wait for socket readiness, retrying interrupted poll calls.
bool wait_for_fd(int fd, short events, std::uint32_t timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    pollfd descriptor{fd, events, 0};
    for(;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   deadline - std::chrono::steady_clock::now())
                                   .count();
        const int result =
            poll(&descriptor, 1, static_cast<int>(std::max<std::int64_t>(0, remaining)));
        if(result < 0 && errno == EINTR) {
            if(std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            continue;
        }
        const bool failed = (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0;
        return result > 0 && !failed && (descriptor.revents & events) != 0;
    }
}

} // namespace

// The supervisor transfers ownership of its private socketpair endpoint.
client::client(int socket_fd, std::uint32_t timeout_ms)
    : timeout_ms_(timeout_ms), socket_fd_(socket_fd), next_request_id_(1) {}

// Close the control connection while holding the client lock.
client::~client() {
    std::lock_guard<std::mutex> lock(mutex_);
    close_locked();
}

// Close the control connection under the client lock.
void client::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    close_locked();
}

// Release the socket and clear its cached descriptor; caller holds the lock.
void client::close_locked() {
    if(socket_fd_ >= 0) {
        ::close(socket_fd_);
        socket_fd_ = -1;
    }
}

// Report whether a descriptor is open; this does not probe daemon liveness.
bool client::is_connected() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return socket_fd_ >= 0;
}

// Parse a numeric address and normalize IPv4-mapped IPv6 to IPv4.
bool client::make_endpoint(const std::string& address, std::uint16_t port, endpoint& output) {
    if(address.find('\0') != std::string::npos) {
        last_error_ = "invalid embedded NUL in address";
        return false;
    }
    output.address.fill(0);
    output.port = port;

    if(inet_pton(AF_INET, address.c_str(), output.address.data()) == 1) {
        output.family = 4;
        return true;
    }
    if(inet_pton(AF_INET6, address.c_str(), output.address.data()) == 1) {
        const struct in6_addr* address_ipv6;

        address_ipv6 = reinterpret_cast<const struct in6_addr*>(output.address.data());
        if(IN6_IS_ADDR_V4MAPPED(address_ipv6)) {
            std::memmove(output.address.data(), output.address.data() + 12, 4);
            std::memset(output.address.data() + 4, 0, 12);
            output.family = 4;
        } else {
            output.family = 6;
        }
        return true;
    }

    last_error_ = "invalid IPv4 or IPv6 address: " + address;
    return false;
}

// Read a local or peer endpoint without taking ownership of the socket.
bool client::endpoint_from_socket(int socket_fd, bool peer, endpoint& output) {
    struct sockaddr_storage address;
    socklen_t address_length;
    int result;

    std::memset(&address, 0, sizeof(address));
    address_length = sizeof(address);

    if(peer) {
        result =
            getpeername(socket_fd, reinterpret_cast<struct sockaddr*>(&address), &address_length);
    } else {
        result =
            getsockname(socket_fd, reinterpret_cast<struct sockaddr*>(&address), &address_length);
    }
    if(result != 0) {
        last_error_ = peer ? "getpeername() failed: " : "getsockname() failed: ";
        last_error_ += std::strerror(errno);
        return false;
    }

    output.address.fill(0);
    if(address.ss_family == AF_INET) {
        const struct sockaddr_in* address_ipv4;

        address_ipv4 = reinterpret_cast<const struct sockaddr_in*>(&address);
        output.family = 4;
        output.port = ntohs(address_ipv4->sin_port);
        std::memcpy(output.address.data(), &address_ipv4->sin_addr, 4);
        return true;
    }
    if(address.ss_family == AF_INET6) {
        const struct sockaddr_in6* address_ipv6;

        address_ipv6 = reinterpret_cast<const struct sockaddr_in6*>(&address);
        output.port = ntohs(address_ipv6->sin6_port);
        if(IN6_IS_ADDR_V4MAPPED(&address_ipv6->sin6_addr)) {
            output.family = 4;
            std::memcpy(output.address.data(), &address_ipv6->sin6_addr.s6_addr[12], 4);
        } else {
            output.family = 6;
            std::memcpy(output.address.data(), &address_ipv6->sin6_addr, 16);
        }
        return true;
    }

    last_error_ =
        peer ? "unsupported peer socket address family" : "unsupported local socket address family";
    return false;
}

// Request a timed blackhole lease covering both directions.
bool client::blackhole_add(const flow_tuple& tuple, std::uint32_t ttl_ms) {
    return transact(operation_blackhole_add, &tuple, ttl_ms, true);
}

// Remove both directions of a tuple lease.
bool client::blackhole_remove(const flow_tuple& tuple) {
    return transact(operation_blackhole_remove, &tuple, 0, true);
}

// Derive the flow tuple from a connected socket and request a blackhole lease.
bool client::blackhole_add_socket(int socket_fd, std::uint32_t ttl_ms) {
    endpoint source;
    endpoint destination;
    flow_tuple tuple;
    std::array<char, INET6_ADDRSTRLEN> source_text;
    std::array<char, INET6_ADDRSTRLEN> destination_text;
    socklen_t type_length;
    int socket_type;

    std::lock_guard<std::mutex> lock(mutex_);

    if(!endpoint_from_socket(socket_fd, true, source) ||
       !endpoint_from_socket(socket_fd, false, destination)) {
        return false;
    }
    if(source.family != destination.family) {
        last_error_ = "socket endpoints use different address families";
        return false;
    }

    socket_type = 0;
    type_length = sizeof(socket_type);
    if(getsockopt(socket_fd, SOL_SOCKET, SO_TYPE, &socket_type, &type_length) != 0) {
        last_error_ = "getsockopt(SO_TYPE) failed: ";
        last_error_ += std::strerror(errno);
        return false;
    }
    if(socket_type == SOCK_STREAM) {
        tuple.protocol = IPPROTO_TCP;
    } else if(socket_type == SOCK_DGRAM) {
        tuple.protocol = IPPROTO_UDP;
    } else {
        last_error_ = "only TCP and UDP sockets are supported";
        return false;
    }

    source_text.fill(0);
    destination_text.fill(0);
    if(inet_ntop(source.family == 4 ? AF_INET : AF_INET6, source.address.data(), source_text.data(),
                 source_text.size()) == nullptr ||
       inet_ntop(destination.family == 4 ? AF_INET : AF_INET6, destination.address.data(),
                 destination_text.data(), destination_text.size()) == nullptr) {
        last_error_ = "inet_ntop() failed: ";
        last_error_ += std::strerror(errno);
        return false;
    }

    tuple.source_address = source_text.data();
    tuple.source_port = source.port;
    tuple.destination_address = destination_text.data();
    tuple.destination_port = destination.port;

    return transact_locked(operation_blackhole_add, &tuple, ttl_ms, true, nullptr);
}

// Request a configuration reload and wait for its acknowledgement.
bool client::configure(const config_documents& documents, bool paused) {
    std::lock_guard<std::mutex> lock(mutex_);
    return transact_locked(paused ? operation_reload_paused : operation_reload, nullptr, 0, false, &documents);
}

// Hold the channel until both records are consumed, including the last chunk.
std::string client::inspect(operation op) {
    if(!diagnostic_request(op)) throw std::invalid_argument("invalid diagnostic operation");

    std::lock_guard<std::mutex> lock(mutex_);
    if(!transact_locked(op, nullptr, 0, false, nullptr)) {
        throw std::runtime_error(last_error_);
    }

    try {
        return channel::receive_document(socket_fd_, diagnostic_limit);
    } catch(...) {
        close_locked();
        throw;
    }
}

bool client::rebuild() {
    return transact(operation_rebuild, nullptr, 0, false);
}

// Request a read-only inspection of live network state.
bool client::check() {
    return transact(operation_check, nullptr, 0, false);
}

// Pause new interception while retaining established transparent sockets.
bool client::pause() {
    return transact(operation_pause, nullptr, 0, false);
}

// Resume new interception using the current configuration.
bool client::resume() {
    return transact(operation_resume, nullptr, 0, false);
}

// Probe daemon responsiveness with a request/response exchange.
bool client::ping() {
    return transact(operation_ping, nullptr, 0, false);
}

// Serialize a complete exchange under the client lock.
bool client::transact(std::uint16_t operation_value, const flow_tuple* tuple, std::uint32_t ttl_ms,
                      bool reverse) {
    std::lock_guard<std::mutex> lock(mutex_);
    return transact_locked(operation_value, tuple, ttl_ms, reverse, nullptr);
}

// Encode one request, validate its response.
// The caller holds the lock throughout the exchange.
bool client::transact_locked(std::uint16_t operation_value, const flow_tuple* tuple,
                             std::uint32_t ttl_ms, bool reverse, const config_documents* documents) {
    wire_request request;
    wire_response response;
    endpoint source;
    endpoint destination;
    ssize_t count;
    int saved_error;

    std::memset(&request, 0, sizeof(request));
    request.magic = htonl(protocol_magic);
    request.version = htons(protocol_version);
    request.operation = htons(operation_value);
    request.request_id = htonl(next_request_id_++);

    if(tuple != nullptr) {
        if(!make_endpoint(tuple->source_address, tuple->source_port, source) ||
           !make_endpoint(tuple->destination_address, tuple->destination_port, destination)) {
            return false;
        }
        const bool unspecified_endpoint =
            unspecified_address(source.address.data(), source.family) ||
            unspecified_address(destination.address.data(), destination.family);
        if(unspecified_endpoint) {
            last_error_ = "blackhole address must not be unspecified";
            return false;
        }
        if(source.family != destination.family) {
            last_error_ = "tuple endpoints use different address families";
            return false;
        }
        if(tuple->protocol != IPPROTO_TCP && tuple->protocol != IPPROTO_UDP) {
            last_error_ = "tuple protocol must be TCP(6) or UDP(17)";
            return false;
        }
        if(source.port == 0 || destination.port == 0) {
            last_error_ = "tuple ports must be non-zero";
            return false;
        }

        request.family = source.family;
        request.protocol = tuple->protocol;
        request.flags = htons(reverse ? request_flag_reverse : 0);
        request.source_port = htons(source.port);
        request.destination_port = htons(destination.port);
        request.ttl_ms = htonl(ttl_ms);
        std::memcpy(request.source_address, source.address.data(), source.family == 4 ? 4 : 16);
        std::memcpy(request.destination_address, destination.address.data(),
                    destination.family == 4 ? 4 : 16);
    }

    if(socket_fd_ < 0) {
        return false;
    }
    if(!wait_for_fd(socket_fd_, POLLOUT, timeout_ms_)) {
        close_locked();
        last_error_ = "control socket send timeout";
        return false;
    }

    count = send(socket_fd_, &request, sizeof(request), MSG_NOSIGNAL);
    if(count != static_cast<ssize_t>(sizeof(request))) {
        saved_error = count < 0 ? errno : EIO;
        close_locked();
        last_error_ = "control socket send failed: ";
        last_error_ += std::strerror(saved_error);
        return false;
    }

    if(documents) {
        try {
            channel::send_document(socket_fd_, documents->main);
            channel::send_document(socket_fd_, documents->network);
        } catch(const std::exception& error) {
            last_error_ = error.what();
            close_locked();
            return false;
        }
    }

    if(!wait_for_fd(socket_fd_, POLLIN, timeout_ms_)) {
        last_error_ = "control socket response timeout";
        close_locked();
        return false;
    }

    std::memset(&response, 0, sizeof(response));
    count = recv(socket_fd_, &response, sizeof(response), MSG_TRUNC);
    if(count != static_cast<ssize_t>(sizeof(response))) {
        saved_error = count < 0 ? errno : ECONNRESET;
        close_locked();
        last_error_ = "control socket response failed: ";
        last_error_ += std::strerror(saved_error);
        return false;
    }
    if(ntohl(response.magic) != protocol_magic || ntohs(response.version) != protocol_version ||
       ntohl(response.request_id) != ntohl(request.request_id)) {
        last_error_ = "invalid control socket response";
        close_locked();
        return false;
    }

    response.message[response_message_size - 1] = '\0';
    if(ntohs(response.status) != status_ok) {
        last_error_.assign(response.message);
        if(last_error_.empty()) {
            last_error_ = "daemon rejected request";
        }
        return false;
    }

    last_error_.clear();
    return true;
}

// Use the existing authenticated endpoint with a bounded, operation-specific reply.
// On failure, leave the cursor unchanged.
bool client::read_event(const event_cursor& cursor, event_result& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto id = next_request_id_++;
    const auto request = event_request(cursor, id);
    if(socket_fd_ < 0) return false;
    if(!wait_for_fd(socket_fd_, POLLOUT, timeout_ms_) ||
       send(socket_fd_, &request, sizeof(request), MSG_NOSIGNAL) != sizeof(request)) {
        last_error_ = "event request send failed or timed out";
        close_locked();
        return false;
    }
    if(!wait_for_fd(socket_fd_, POLLIN, timeout_ms_)) {
        last_error_ = "event response timeout";
        close_locked();
        return false;
    }
    wire_event_response response{};
    const auto received = recv(socket_fd_, &response, sizeof(response), MSG_TRUNC);
    if(received != sizeof(response) || !decode_event_response(response, id, result)) {
        last_error_ = "invalid or unsupported event response";
        close_locked();
        return false;
    }
    last_error_.clear();
    return true;
}

// Return a snapshot of the most recent client error under the lock.
std::string client::last_error() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return last_error_;
}

} // namespace sx::networkd
