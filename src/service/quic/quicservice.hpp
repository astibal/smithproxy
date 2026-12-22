#ifndef SMITHPROXY_QUICSERVICE_HPP
#define SMITHPROXY_QUICSERVICE_HPP

#include <service/quic/capacity_log.hpp>
#include "proxy/quic/resource.hpp"

#include "proxy/quic/transport.hpp"
#include "proxy/proxymaker_connect.hpp"
#include "proxy/multiflow/mfmitmproxy.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <functional>
#include <memory>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

class CaptureProtocolTracer;

namespace sx::quic {

class worker_dispatcher;

namespace detail {
/** Internal guard against allocator reuse of a borrowed OpenSSL handle. */
bool same_certificate_callback_identity(std::string const& staged_server_name,
                                        std::uint64_t staged_generation,
                                        std::string const& current_server_name,
                                        std::uint64_t current_generation);
/** True only when callback re-entry still belongs to the same live QUIC tuple. */
bool same_dispatcher_callback_association(std::uint64_t staged_association,
                                          std::uint64_t current_association);
}

using flow_proxy_factory = std::function<std::unique_ptr<multiflow::flow_proxy>(
    std::shared_ptr<multiflow::connection>, std::shared_ptr<multiflow::connection>,
    multiflow::proxy_limits, multiflow::flow_proxy_context)>;

/** Time bounds for each externally observable session lifecycle phase. */
struct lifecycle_options {
    std::chrono::milliseconds handshake_timeout { std::chrono::seconds(10) }; ///< Both legs.
    std::chrono::milliseconds idle_timeout { std::chrono::minutes(5) }; ///< No forwarded bytes.
    std::chrono::milliseconds drain_timeout { std::chrono::seconds(3) }; ///< Shutdown grace.
};

/** Hard per-listener/per-session bounds that fail closed when exhausted. */
struct resource_limits {
    std::size_t max_sessions = 4096;              ///< Includes draining sessions.
    std::size_t max_streams_per_session = 256;    ///< Simultaneously paired flows.
    std::size_t stream_buffer_bytes = 16 * 1024;  ///< Per flow and direction.
    std::size_t max_certificate_jobs = 64;        ///< Concurrent origin verification jobs.
    std::size_t max_pending_capture_sessions = 64; ///< Unaccepted CID journals.
    std::size_t native_capture_buffer_bytes = 512 * 1024; ///< Before policy installs a logger.
};

/** Lock-free copy of cumulative listener counters for logs/metrics/tests. */
struct diagnostics_snapshot {
    std::size_t current_sessions = 0;
    std::uint64_t accepted_sessions = 0;
    std::uint64_t completed_sessions = 0;
    std::uint64_t handshake_timeouts = 0;
    std::uint64_t handshake_failures = 0;
    std::uint64_t idle_timeouts = 0;
    std::uint64_t upstream_failures = 0;
    std::uint64_t alpn_failures = 0;
    std::uint64_t session_limit_rejections = 0;
    std::uint64_t stream_limit_rejections = 0;
    std::uint64_t certificate_job_limit_rejections = 0;
};

/** TLS evidence copied on the owning QUIC worker; never expose SSL handles to CLI. */
struct tls_snapshot {
    bool available = false;
    bool established = false;
    bool ended = false; ///< Session is draining; no further handshake progress is possible.
    const char* handshake_status() const noexcept {
        if (!available) return "not started";
        if (established) return "completed";
        return ended ? "ended before completion" : "pending";
    }
    std::string version;
    std::string cipher;
    std::string server_name;
    std::string state;
    bool resumed = false;
    bool has_ticket = false;
    unsigned long ticket_lifetime_hint = 0;
    bool verify_peer = false;
    long verify_result = 0;
    std::string verify_error;
};

/** Value-only session data published for management-plane diagnostics. */
struct session_snapshot {
    std::uint64_t id = 0;              ///< Listener-local monotonic identifier.
    std::string state;                 ///< handshake, active, or draining.
    std::string handshake_phase;       ///< Current or last handshake phase.
    std::string end_reason;            ///< Why draining began, if applicable.
    std::string client;                ///< Numeric downstream endpoint, when exposed.
    std::string target;                ///< Original or configured upstream endpoint.
    std::string server_name;           ///< SNI presented by the downstream client.
    std::string downstream_alpn;       ///< Protocol negotiated with the client.
    std::string upstream_alpn;         ///< Protocol negotiated with the origin.
    multiflow::flow_summary stream_summary;
    std::vector<std::string> sift_classifications;
    tls_snapshot downstream_tls;
    tls_snapshot upstream_tls;
    std::uint64_t age_ms = 0;          ///< Milliseconds since the session was accepted.
    std::uint64_t idle_ms = 0;         ///< Milliseconds since bytes were last forwarded.
    std::uint64_t forwarded_bytes = 0; ///< Bytes moved across all paired streams.
    std::uint64_t replacement_bytes = 0; ///< Client/local responder I/O, never forwarded.
    bool local_replacement = false;
    std::size_t streams = 0;           ///< Currently paired logical streams.
    std::size_t queued_bytes = 0;       ///< Bytes held due to stream backpressure.
    std::size_t stream_limit_rejections = 0; ///< Streams refused by the resource limit.
};

/**
 * Daemon-facing transparent QUIC MITM service.
 *
 * One instance owns one UDP listener and one worker-affine session loop. For a
 * verified production handshake it recovers the original destination, verifies
 * the real origin certificate against SNI on the owning I/O worker, and
 * only then installs a Smithproxy-derived downstream certificate. Established
 * downstream/upstream connections are joined by the configured flow-proxy
 * factory. The daemon installs a MitmProxy-per-stream implementation, while
 * isolated protocol tests may use the direct MFProxy bridge. The class owns
 * connection lifecycle; callers only prepare, run, stop, and read metrics.
 */
class listener_service final {
public:
    /** Configure the listener without opening sockets or starting its loop. */
    listener_service(std::uint16_t port, std::string certificate,
                     std::string private_key, bool transparent,
                     std::uint16_t upstream_port = 443,
                     bool verify_upstream = true,
                     lifecycle_options lifecycle = {},
                     resource_limits limits = {},
                     std::string upstream_host = {},
                     flow_proxy_factory proxy_factory = {},
                     bool capture_native = false,
                     proxymaker::SessionSetupFactory setup_factory = {},
                     std::optional<std::string> certificate_pem = std::nullopt,
                     std::optional<std::string> private_key_pem = std::nullopt,
                     int address_family = AF_INET,
                     int receive_buffer = 1024 * 1024);
    ~listener_service();

    listener_service(listener_service const&) = delete;
    listener_service& operator=(listener_service const&) = delete;

    /** Join a receiver before prepare(); each index has one session owner. */
    void assign_worker(std::shared_ptr<worker_dispatcher> dispatcher, std::size_t index);
    // Evaluate for each new session so capture changes do not require listener restart.
    void protocol_event_capture(std::function<bool()> enabled) {
        protocol_event_capture_ = std::move(enabled);
    }
    std::size_t worker_index() const { return worker_index_; }
    std::size_t worker_count() const;
    std::uint64_t dropped_datagrams() const;

    /** Allocate contexts/socket/listener. Safe to call again after success. */
    bool prepare();
    /** Run the single-thread event loop until stop() or a fatal listener error. */
    void run();
    /** Request loop termination; cleanup occurs in run() before it returns. */
    void stop();
    /** Refuse new sessions and return after all active sessions finish. */
    void drain();

    bool ready() const { return ready_; }
    int address_family() const { return address_family_; }
    // Kernel-reported bytes, sampled during prepare; shared workers see one socket.
    int receive_buffer() const { return receive_buffer_actual_; }
    int receive_buffer_requested() const { return receive_buffer_requested_; }
    std::uint16_t bound_port() const { return bound_port_; }
    std::string const& last_error() const { return last_error_; }
    std::size_t connection_count() const { return connection_count_; }
    /** Atomically sample operational counters without touching session state. */
    diagnostics_snapshot diagnostics() const;
    /** Copy periodically sampled diagnostics; lifecycle changes bypass sampling. */
    std::vector<session_snapshot> session_diagnostics() const;
    using session_details = std::map<std::uint64_t, std::vector<std::string>>;
    // Render live stream details on their owner, only when explicitly requested.
    std::future<session_details> request_session_details(multiflow::flow_proxy::detail_renderer renderer);

#ifdef SMITHPROXY_QUIC_LIFECYCLE_PROBE
    // Install before run(); the observer is called only on the owning worker.
    // Tests retain evidence independently of the replaceable CLI snapshot.
    using lifecycle_probe = std::function<void(char const*, std::uint64_t,
        std::chrono::steady_clock::time_point, std::string_view, std::string_view, std::string_view)>;
    void set_lifecycle_probe(lifecycle_probe observer) { lifecycle_probe_ = std::move(observer); }
#endif

private:
    friend struct listener_capture_test_access;
#ifdef SMITHPROXY_QUIC_LIFECYCLE_PROBE
    lifecycle_probe lifecycle_probe_;
    void probe_lifecycle(char const* event, std::uint64_t id,
                         std::chrono::steady_clock::time_point logical_time,
                         std::string_view phase, std::string_view state, std::string_view reason) const {
        if (lifecycle_probe_) lifecycle_probe_(event, id, logical_time, phase, state, reason);
    }
#endif
    struct detail_request {
        multiflow::flow_proxy::detail_renderer renderer;
        std::promise<session_details> result;
    };
    std::mutex detail_requests_lock_;
    std::vector<detail_request> detail_requests_;
    void process_detail_requests();
    /** Create, configure, and bind the nonblocking UDP listener socket. */
    bool open_socket();
#if SMITHPROXY_OPENSSL_QUIC
    /** Test/non-transparent connector which resolves SNI as a host name. */
    std::shared_ptr<transport_connection> connect_upstream(
        std::string const& host, proxymaker::SessionSetup* setup);
    /** Production connector to the captured original destination. */
    std::shared_ptr<transport_connection> connect_upstream(
        datagram_endpoint const& target, std::string const& server_name,
        proxymaker::SessionSetup* setup);
    /** OpenSSL trampoline; return -1 while nonblocking preparation is pending. */
    static int certificate_callback(SSL* ssl, void* argument);
    /** Bind a newly parsed ClientHello to the dispatcher's stable CID family. */
    static int client_hello_callback(SSL* ssl, int* alert, void* argument);
    int bind_capture_session(SSL* downstream);
    /** Apply the selected profile before OpenSSL can accept a session ticket. */
    bool prepare_tls_policy(SSL* downstream);
    /** Start or collect one origin-verification job for a downstream handshake. */
    int prepare_verified_certificate(SSL* downstream);
    struct verified_certificate;
    /** Progress pending upstreams; true asks the engine to resume a changed job. */
    bool progress_certificate_jobs();
    /** Verify the final upstream identity and derive its downstream certificate. */
    verified_certificate verify_and_spoof(
        std::shared_ptr<transport_connection> const& upstream,
        datagram_endpoint destination, std::string const& server_name);
    /** Install already-owned key material back on the listener thread. */
    bool install_verified_certificate(SSL* downstream,
                                      verified_certificate const& verified);
#endif
    /** Record a fatal listener error and make ready() false. */
    void fail(std::string message);

    std::shared_ptr<worker_dispatcher> dispatcher_; ///< Shared ingress, never shared SSL state.
    std::size_t worker_index_ = 0;                ///< Stable index throughout this generation.
    const int receive_buffer_requested_;         ///< Zero leaves the kernel default unchanged.
    int receive_buffer_actual_ = 0;              ///< SO_RCVBUF readback, including kernel accounting.
    int address_family_;                         ///< Separate IPv4/IPv6 sockets avoid mapped-address ambiguity.
    std::uint16_t port_;                         ///< Requested local service port.
    std::uint16_t bound_port_ = 0;               ///< Actual port, relevant when port_ is zero.
    std::string certificate_;                    ///< Bootstrap/default certificate chain.
    std::string private_key_;                    ///< Bootstrap/default private key.
    std::optional<std::string> certificate_pem_; ///< Authoritative in-memory CfgTar certificate.
    std::optional<std::string> private_key_pem_; ///< Authoritative in-memory CfgTar private key.
    bool transparent_;                           ///< Enable Linux transparent metadata/options.
    std::uint16_t upstream_port_;                ///< Non-transparent test fallback port.
    std::string upstream_host_;                  ///< Optional explicit non-transparent target.
    bool verify_upstream_;                       ///< Require origin-backed certificate creation.
    lifecycle_options lifecycle_;                ///< Session timing policy.
    resource_limits limits_;                     ///< Resource-exhaustion policy.
    proxymaker::SessionSetupFactory setup_factory_;
    flow_proxy_factory proxy_factory_;           ///< Production per-stream proxy strategy.
    std::function<bool()> protocol_event_capture_;
    bool capture_native_;                        ///< Buffer downstream wire records for policy.
    socle::raw::var<int> udp_fd_ {-1, close_descriptor};                            ///< Socket owned by this service.
    socle::raw::var<int> wake_fd_ {-1, close_descriptor};                           ///< eventfd used to interrupt an idle poll.
    std::atomic_bool stopping_ = false;           ///< Cross-thread stop request.
    std::atomic_size_t connection_count_ = 0;     ///< Sessions currently retained by the loop.
    mutable std::mutex snapshots_mutex_;          ///< Protects only copied diagnostics.
    std::vector<session_snapshot> snapshots_;     ///< Last worker-published view.
    std::chrono::steady_clock::time_point next_snapshot_ {}; ///< Worker-owned sampling deadline.
    bool snapshots_dirty_ = true;                ///< Lifecycle changes must be visible immediately.
    static inline std::atomic_uint64_t next_session_id_ {1}; ///< Unique across IPv4/IPv6 listeners.

    // Monotonic atomics back diagnostics(); writers live in the worker except
    // for certificate results, while readers may sample from management code.
    std::atomic_uint64_t accepted_sessions_ = 0;
    std::atomic_uint64_t completed_sessions_ = 0;
    std::atomic_bool draining_ = false;
    std::atomic_uint64_t handshake_timeouts_ = 0;
    std::atomic_uint64_t handshake_failures_ = 0;
    std::atomic_uint64_t idle_timeouts_ = 0;
    std::atomic_uint64_t upstream_failures_ = 0;
    std::atomic_uint64_t alpn_failures_ = 0;
    DiagThrottle session_capacity_report_;
    DiagThrottle stream_capacity_report_;
    DiagThrottle certificate_capacity_report_;
    std::atomic_uint64_t session_limit_rejections_ = 0;
    std::atomic_uint64_t stream_limit_rejections_ = 0;
    std::atomic_uint64_t certificate_job_limit_rejections_ = 0;
    bool ready_ = false;                         ///< prepare() completed successfully.
    std::string last_error_;                     ///< Fatal setup/event-loop diagnostic.

#if SMITHPROXY_OPENSSL_QUIC
    unique_ssl_ctx context_;                     ///< Downstream QUIC server context.
    unique_ssl_ctx client_context_;              ///< Verified upstream QUIC client context.
    transport_backend backend_ = transport_backend::openssl;
    std::unique_ptr<worker_transport> listener_; ///< Both legs, owned by this worker.
    /** Session phases are explicit so shutdown resources remain bounded. */
    enum class session_state { handshake, active, draining };
    /** All state owned by one downstream/upstream connection pair. */
    struct session {
        std::shared_ptr<proxymaker::SessionSetup> setup;
        std::uint64_t id = 0;
        session_state state = session_state::handshake;
        std::chrono::steady_clock::time_point created = std::chrono::steady_clock::now();
        std::chrono::steady_clock::time_point last_activity = created;
        std::chrono::steady_clock::time_point draining_since {};
        std::shared_ptr<transport_connection> downstream;
        std::shared_ptr<transport_connection> upstream;
        multiflow::flow_summary stream_summary;
        std::vector<std::string> sift_classifications; ///< Retained after the stream bridge closes.
        std::string last_handshake_phase;
        std::string end_reason;
        tls_snapshot draining_downstream_tls; ///< Evidence retained before shutdown.
        tls_snapshot draining_upstream_tls;
        std::shared_ptr<keylog_store> keylog; ///< Downstream secrets for capture export.
        std::shared_ptr<sx::session_traffic_log> capture_log; ///< Policy-bound wire journal.
        std::unique_ptr<CaptureProtocolTracer> protocol_tracer; ///< Buffered SXPP events.
        bool upstream_handshake_traced = false;
        std::uint64_t capture_association = 0; ///< Downstream dispatcher CID family.
        std::size_t keylog_cursor = 0; ///< Number of keylog records already published.
        bool local_replacement = false; ///< Local responder never receives an upstream endpoint.
        std::unique_ptr<multiflow::flow_proxy> proxy;
        unsigned ingress_ifindex = 0; ///< Interface captured at admission.
        datagram_endpoint client_endpoint;
        datagram_endpoint target_endpoint;
        std::uint64_t forwarded_bytes = 0;
        std::uint64_t replacement_bytes = 0;
        std::size_t reported_stream_limit_rejections = 0; ///< Counter delta cursor.
    };
    std::vector<session> sessions_;              ///< Worker-owned live/draining sessions.
    /** Verified upstream waiting to be attached to its downstream session. */
    struct staged_upstream {
        std::shared_ptr<proxymaker::SessionSetup> setup;
        datagram_endpoint client;
        datagram_endpoint destination;
        std::string server_name;
        std::uint64_t callback_generation = 0;
        std::chrono::steady_clock::time_point created = std::chrono::steady_clock::now();
        std::shared_ptr<transport_connection> connection;
    };
    std::map<SSL*, staged_upstream> staged_upstreams_; ///< Key is borrowed downstream SSL.
    /** Retained certificate material for the downstream callback. */
    struct verified_certificate {
        std::shared_ptr<X509> certificate;
        std::shared_ptr<EVP_PKEY> private_key;
        std::vector<std::shared_ptr<X509>> issuers;
    };
    enum class certificate_state { queued, upstream_handshake, certificate_check, certificate_ready, failed };
    /** Worker-owned upstream and result for a suspended certificate callback. */
    struct certificate_job {
        std::shared_ptr<proxymaker::SessionSetup> setup;
        verified_certificate result;
        datagram_endpoint client;
        datagram_endpoint destination;
        std::string server_name;
        std::uint64_t callback_generation = 0;
        std::chrono::steady_clock::time_point created = std::chrono::steady_clock::now();
        std::shared_ptr<transport_connection> upstream;
        certificate_state state = certificate_state::queued;
    };
    std::map<SSL*, certificate_job> certificate_jobs_; ///< Bounded pending verifications.
    /** Wire journal created by an Initial before OpenSSL publishes its session. */
    struct pending_capture {
        std::shared_ptr<sx::session_traffic_log> log;
        std::chrono::steady_clock::time_point updated = std::chrono::steady_clock::now();
    };
    std::map<std::uint64_t, pending_capture> pending_captures_; ///< CID family -> journal.
    std::map<std::uint64_t, std::weak_ptr<sx::session_traffic_log>> capture_routes_;
    struct dispatcher_binding {
        unsigned ingress_ifindex = 0;
        datagram_endpoint client;
        datagram_endpoint destination;
        std::uint64_t association = 0;
        std::uint64_t generation = 0;
        std::chrono::steady_clock::time_point updated = std::chrono::steady_clock::now();
        std::shared_ptr<proxymaker::SessionSetup> setup;
    };
    std::map<SSL*, dispatcher_binding> dispatcher_bindings_; ///< ClientHello until accept.
    std::uint64_t next_dispatcher_binding_generation_ = 1;

    /** Adopt late ClientHello capture routing before its binding is consumed. */
    void attach_capture_session(session& value, SSL* ssl);
    /** Transfer verified upstream ownership to the matching accepted session. */
    void attach_staged_upstream(session& value);
    /** Restore the forwarding leg when resumption skips certificate selection. */
    bool prepare_resumed_upstream(session& value);
    /** Record one downstream datagram without exposing QUIC to the logger API. */
    void observe_datagram(datagram_view const& datagram);
    /** Publish keylog records added since the previous session-loop pass. */
    void publish_capture_secrets(session& value);
    /** Dequeue available connections; true includes rejections needing a close frame. */
    bool accept_connections();
    /** Progress one session according to its explicit lifecycle state. */
    void progress_session(session& value, std::chrono::steady_clock::time_point now);
    /** Complete both handshakes and construct the per-stream proxy bridge. */
    void progress_handshake(session& value, std::chrono::steady_clock::time_point now);
    /** Pump established streams and enforce the session idle timeout. */
    void progress_active(session& value, std::chrono::steady_clock::time_point now);
    /** Flush OpenSSL output with this session's unambiguous UDP tuple. */
    bool flush_session_output(session& value);
    /** Tick the shared outgoing engine once; false stops the worker on failure. */
    bool progress_upstream_engine();
    /** Wait for network/deadline/control readiness; false ends the worker loop. */
    bool wait_for_work();
    /** Release expired sessions/jobs; true requests a final transport cleanup pass. */
    bool reap_expired(std::chrono::steady_clock::time_point now);
    /** Stop proxying and begin bounded nonblocking shutdown of both legs. */
    void start_draining(session& value, std::chrono::steady_clock::time_point now,
                        std::uint64_t protocol_error = 0,
                        const char* reason = "transport closed");
    std::string handshake_phase(session const& value) const;
    /** Close and release all session/job state when the worker exits. */
    void cleanup_sessions();
    /** Replace the CLI-visible value copy from the worker-owned live state. */
    void publish_session_snapshots(std::chrono::steady_clock::time_point now);
#endif
};

} // namespace sx::quic

#endif
