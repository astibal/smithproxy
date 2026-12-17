#pragma once

#include <service/cli/ssh_cli.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

namespace sx::comm::stream {

struct BrokerConfig {
    BrokerConfig() = default;
    BrokerConfig(std::string address, std::uint16_t port, std::string core_path,
                 std::string core_preamble, std::vector<std::string> permitted_ips,
                 std::string interface, std::size_t session_limit)
        : listen_address(std::move(address)), listen_port(port),
          comm_path(std::move(core_path)), preamble(std::move(core_preamble)),
          allowed_ips(std::move(permitted_ips)), bind_interface(std::move(interface)),
          max_active_sessions(session_limit) {}

    std::string listen_address = "127.0.0.1";
    std::uint16_t listen_port = 50000;
    std::string comm_path;
    std::string preamble;
    std::vector<std::string> allowed_ips{"*"};
    std::string bind_interface;
    std::size_t max_active_sessions = 256;
    // Public local-console ingress. Filesystem ownership and mode admit the
    // local client before its ticket/proof is validated.
    std::string unix_socket_path;
    std::vector<uid_t> allowed_unix_uids;
    uid_t unix_socket_owner = static_cast<uid_t>(-1);
    gid_t unix_socket_group = static_cast<gid_t>(-1);
    bool tcp_enabled = true;
    // When true, successful filesystem admission replaces an explicit UID
    // allow-list; SO_PEERCRED still requires a live kernel process identity.
    bool filesystem_admitted_unix_peers = false;
    // Shared only inside the broker process to authenticate its SSH frontend.
    std::shared_ptr<sx::comm::cli::RotatingComponentCredential> ssh_component_credential;
};

// One named counter per catch-all site; no allocation or logging on failure.
struct ExceptionCounters {
    std::atomic<std::uint64_t> session_storage_failed{0};
    std::atomic<std::uint64_t> session_worker_failed{0};
    std::atomic<std::uint64_t> session_relay_failed{0};
    std::atomic<std::uint64_t> ssh_worker_start_failed{0};
    std::atomic<std::uint64_t> ssh_listener_failed{0};
    std::atomic<std::uint64_t> plain_listener_failed{0};
    std::atomic<std::uint64_t> broker_monitor_failed{0};
    std::atomic<std::uint64_t> stats_snapshot_failed{0};
    std::atomic<std::uint64_t> ssh_authentication_failed{0};
    std::atomic<std::uint64_t> ssh_session_failed{0};
};

struct ExceptionStats {
    std::uint64_t session_storage_failed = 0;
    std::uint64_t session_worker_failed = 0;
    std::uint64_t session_relay_failed = 0;
    std::uint64_t ssh_worker_start_failed = 0;
    std::uint64_t ssh_listener_failed = 0;
    std::uint64_t plain_listener_failed = 0;
    std::uint64_t broker_monitor_failed = 0;
    std::uint64_t stats_snapshot_failed = 0;
    std::uint64_t ssh_authentication_failed = 0;
    std::uint64_t ssh_session_failed = 0;
};

struct SshBanStats {
    std::string address;
    std::uint64_t remaining_seconds = 0;
};

struct SshAdmissionStats {
    std::uint64_t tracked_addresses = 0;
    std::uint64_t active_sessions = 0;
    std::uint64_t recent_failures = 0;
    std::uint64_t total_failures = 0;
    std::uint64_t bans_started = 0;
    std::uint64_t banned_rejections = 0;
    std::uint64_t terminal_violations = 0;
    std::vector<SshBanStats> bans;
};

struct SshBanEvent {
    std::string address;
    std::string reason;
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
    SshAdmissionStats ssh_admission;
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
    // Relays both half-duplex directions until EOF, stop, error or idle timeout.
    // Direction counters observe only bytes successfully forwarded.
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
    // Owns listener and worker lifetimes for one broker process. Public Unix
    // ingress is authenticated before its preamble or payload reaches Core.
    int run(int stop_fd = -1, const std::atomic<bool>* stop = nullptr);

private:
    BrokerConfig config_;
    SharedStats* stats_ = nullptr;
};

// Creates a private stream listener used for broker/Core communication.
int create_unix_listener(const std::string& path);
SharedStats* create_shared_stats();
void destroy_shared_stats(SharedStats* stats);
Stats snapshot(const SharedStats* stats);
void publish_ssh_admission(SharedStats* stats, const SshAdmissionStats& admission) noexcept;
void publish_ssh_ban_event(SharedStats* stats, std::string_view address,
                           std::string_view reason) noexcept;
std::vector<SshBanEvent> ssh_ban_events(const SharedStats* stats,
                                        std::uint64_t& cursor);

// Validate kernel-supplied Unix peer identity. A usable process ID and an
// explicitly trusted effective UID are both required.
bool unix_peer_allowed(pid_t peer_pid, uid_t peer_uid,
                       const std::vector<uid_t>& allowed_uids) noexcept;

} // namespace sx::comm::stream

namespace sx::comm::cli {

using DuplexRelay = sx::comm::stream::DuplexRelay;
using CliBrokerServer = sx::comm::stream::BrokerServer;
using BrokerConfig = sx::comm::stream::BrokerConfig;

// Transport metadata only; it must never grant authentication or privileges.
// Explicit values preserve the authenticated handoff wire format.
enum class Transport : std::uint8_t { ssh = 1, gui = 2, local = 3 };

std::string handshake(Transport transport);

// Runs the authenticated local broker and optional SSH frontend under one
// lifecycle. CLI callers cannot enable the generic broker's TCP listener.
int run_brokers(BrokerConfig config, SshConfig* ssh = nullptr, int stop_fd = -1,
                sx::comm::stream::SharedStats* stats = nullptr);
int start_internal_broker(BrokerConfig config, SshConfig* ssh = nullptr);
int prepare_external_ingress(const std::string& path);
int stop_broker();
int ingress_fd();
bool ingress_peer_allowed(int fd) noexcept;
bool receive_handshake(int fd, Transport& transport, int timeout_ms = 5000);
void set_internal_failure_handler(std::function<void()> handler);
void set_ssh_ban_event_handler(
    std::function<void(const sx::comm::stream::SshBanEvent&)> handler);
pid_t internal_broker_pid() noexcept;
// True only while peer_pid names the live child broker created by Core.
bool trusted_internal_broker_peer(pid_t peer_pid) noexcept;
sx::comm::stream::Stats stats() noexcept;
bool uses_external_broker() noexcept;
std::string external_path();

} // namespace sx::comm::cli
