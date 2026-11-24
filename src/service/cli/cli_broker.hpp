#pragma once

#include <service/cli/ssh_cli.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <sys/types.h>

namespace sx::comm::stream {

struct BrokerConfig {
    std::string listen_address = "127.0.0.1";
    std::uint16_t listen_port = 50000;
    std::string comm_path;
    std::string preamble;
    std::vector<std::string> allowed_ips{"*"};
    std::string bind_interface;
    std::size_t max_active_sessions = 256;
};

// One named counter per catch-all site; no allocation or logging on failure.
struct ExceptionCounters {
    std::atomic<std::uint64_t> session_storage_failed{0};
    std::atomic<std::uint64_t> session_worker_failed{0};
    std::atomic<std::uint64_t> ssh_worker_start_failed{0};
    std::atomic<std::uint64_t> ssh_listener_failed{0};
    std::atomic<std::uint64_t> plain_listener_failed{0};
    std::atomic<std::uint64_t> broker_monitor_failed{0};
    std::atomic<std::uint64_t> ssh_authentication_failed{0};
    std::atomic<std::uint64_t> ssh_session_failed{0};
};

struct ExceptionStats {
    std::uint64_t session_storage_failed = 0;
    std::uint64_t session_worker_failed = 0;
    std::uint64_t ssh_worker_start_failed = 0;
    std::uint64_t ssh_listener_failed = 0;
    std::uint64_t plain_listener_failed = 0;
    std::uint64_t broker_monitor_failed = 0;
    std::uint64_t ssh_authentication_failed = 0;
    std::uint64_t ssh_session_failed = 0;
};

struct Stats {
    std::uint64_t accepted = 0;
    std::uint64_t rejected = 0;
    std::uint64_t core_connect_errors = 0;
    std::uint64_t active = 0;
    std::uint64_t peak_active = 0;
    std::uint64_t completed = 0;
    std::uint64_t relay_errors = 0;
    std::uint64_t bytes_to_core = 0;
    std::uint64_t bytes_from_core = 0;
    ExceptionStats exceptions;
};

class SharedStats;

// Stable diagnostic codes: also returned when an exception stops a listener.
enum class Failure : int {
    session_storage = -100,
    session_worker = -101,
    ssh_worker_start = -102,
    ssh_listener = -103,
    plain_listener = -104,
    broker_monitor = -105,
    ssh_authentication = -106,
    ssh_session = -107,
};

// A process-local fallback also counts failures without an internal broker.
ExceptionCounters& exception_counters(SharedStats* stats = nullptr) noexcept;

class DuplexRelay {
public:
    int run(int left, int right, const std::atomic<bool>& stop,
            SharedStats* stats = nullptr,
            std::atomic<std::uint64_t>* bytes_left_to_right = nullptr,
            std::atomic<std::uint64_t>* bytes_right_to_left = nullptr,
            int idle_timeout_ms = 0) const;
};

class BrokerServer {
public:
    explicit BrokerServer(BrokerConfig config, SharedStats* stats = nullptr)
        : config_(std::move(config)), stats_(stats) {}
    int run(int stop_fd = -1, const std::atomic<bool>* stop = nullptr);

private:
    BrokerConfig config_;
    SharedStats* stats_ = nullptr;
};

int create_unix_listener(const std::string& path);
SharedStats* create_shared_stats();
void destroy_shared_stats(SharedStats* stats);
Stats snapshot(const SharedStats* stats) noexcept;

} // namespace sx::comm::stream

namespace sx::comm::cli {

using DuplexRelay = sx::comm::stream::DuplexRelay;
using CliBrokerServer = sx::comm::stream::BrokerServer;
using BrokerConfig = sx::comm::stream::BrokerConfig;

// Transport metadata only; it must never grant authentication or privileges.
enum class Transport : std::uint8_t { telnet = 0, ssh = 1 };

std::string handshake(Transport transport = Transport::telnet);

int run_brokers(BrokerConfig config, const SshConfig* ssh = nullptr, int stop_fd = -1,
                sx::comm::stream::SharedStats* stats = nullptr);
int start_internal_broker(std::uint16_t port, const SshConfig* ssh = nullptr);
int start_internal_broker(BrokerConfig config, const SshConfig* ssh = nullptr);
int prepare_external_ingress(const std::string& path);
int stop_broker();
int ingress_fd();
bool receive_handshake(int fd, int timeout_ms = 5000, Transport* transport = nullptr);
void set_internal_failure_handler(std::function<void()> handler);
pid_t internal_broker_pid() noexcept;
sx::comm::stream::Stats stats() noexcept;
bool uses_external_broker() noexcept;
std::string external_path();

} // namespace sx::comm::cli
