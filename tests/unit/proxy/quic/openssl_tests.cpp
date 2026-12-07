#include <gtest/gtest.h>

#include "proxy/multiflow/mfflowcom.hpp"
#include "proxy/quic/openssl.hpp"
#include "proxy/quic/socket_io_detail.hpp"
#include "proxy/trafficcapture.hpp"
#include <sslcertstore.hpp>

#include <traflog/pcapapi.hpp>
#include <traflog/pcaplog.hpp>
#include <traflog/threadedpoolwriter.hpp>

#if SMITHPROXY_OPENSSL_QUIC
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>
#endif

namespace quic = sx::quic;
namespace mf = sx::multiflow;

#if SMITHPROXY_OPENSSL_QUIC
TEST(OpenSslQuicKeylog, RepublishesCompleteSecretsOnlyWhenTheyChange) {
    quic::keylog_store store;
    EXPECT_TRUE(store.snapshot().empty());
    store.append("handshake-secret");
    EXPECT_EQ(store.snapshot(), (std::vector<std::string>{"handshake-secret"}));
    EXPECT_TRUE(store.snapshot(1).empty());

    // A later key update must produce a complete block, including the earlier
    // handshake material needed to decrypt the same capture independently.
    store.append("application-secret");
    EXPECT_EQ(store.snapshot(1),
              (std::vector<std::string>{"handshake-secret", "application-secret"}));
    store.append("application-secret");
    EXPECT_TRUE(store.snapshot(2).empty());
}
#endif

TEST(OpenSslQuicSocketIo, TreatsKernelQueueExhaustionAsBackpressure) {
    using result = quic::detail::datagram_send_result;
    EXPECT_EQ(quic::detail::classify_datagram_send(-1, EAGAIN, 1200),
              result::blocked);
    EXPECT_EQ(quic::detail::classify_datagram_send(-1, EWOULDBLOCK, 1200),
              result::blocked);
    EXPECT_EQ(quic::detail::classify_datagram_send(-1, ENOBUFS, 1200),
              result::blocked);
    EXPECT_EQ(quic::detail::classify_datagram_send(-1, ENOMEM, 1200),
              result::blocked);
    EXPECT_EQ(quic::detail::classify_datagram_send(1200, 0, 1200),
              result::sent);
    EXPECT_EQ(quic::detail::classify_datagram_send(1199, 0, 1200),
              result::failed);
    EXPECT_EQ(quic::detail::classify_datagram_send(-1, EINVAL, 1200),
              result::failed);

    EXPECT_TRUE(quic::detail::datagram_receive_would_block(EAGAIN));
    EXPECT_TRUE(quic::detail::datagram_receive_would_block(EWOULDBLOCK));
    EXPECT_TRUE(quic::detail::datagram_receive_would_block(ENOBUFS));
    EXPECT_TRUE(quic::detail::datagram_receive_would_block(ENOMEM));
    EXPECT_FALSE(quic::detail::datagram_receive_would_block(EBADF));
}

TEST(OpenSslQuicSocketIo, RetriesInterruptedSocketOperations) {
    int attempts = 0;
    const auto result = quic::detail::retry_on_eintr([&]() -> ssize_t {
        ++attempts;
        if(attempts < 3) {
            errno = EINTR;
            return -1;
        }
        return 73;
    });
    EXPECT_EQ(result, 73);
    EXPECT_EQ(attempts, 3);

    attempts = 0;
    EXPECT_EQ(quic::detail::retry_on_eintr([&]() -> ssize_t {
        ++attempts;
        errno = EINVAL;
        return -1;
    }), -1);
    EXPECT_EQ(attempts, 1);
}

class OpenSslQuic : public ::testing::Test {
protected:
    static inline std::string saved_ca_file;
    static inline std::string saved_ca_path;
    static inline bool saved_initialized = false;

    static void SetUpTestSuite() {
        auto& factory = SSLFactory::factory();
        saved_ca_file = factory.ca_file();
        saved_ca_path = factory.ca_path();
        saved_initialized = factory.is_initialized.load();
        factory.destroy();
        factory.ca_file() = "etc/certs/default/ca-cert.pem";
        factory.ca_path().clear();
        ASSERT_TRUE(factory.load_trust_store());
    }

    static void TearDownTestSuite() {
        auto& factory = SSLFactory::factory();
        factory.destroy();
        factory.ca_file() = saved_ca_file;
        factory.ca_path() = saved_ca_path;
        if (saved_initialized) factory.init();
    }
};

TEST(OpenSslQuicEndpoint, RequiresACompleteSupportedSocketAddress) {
    quic::datagram_endpoint endpoint;
    EXPECT_FALSE(endpoint.valid());

    endpoint.address.ss_family = AF_INET;
    endpoint.size = sizeof(sockaddr_in) - 1;
    EXPECT_FALSE(endpoint.valid());
    endpoint.size = sizeof(sockaddr_in);
    EXPECT_TRUE(endpoint.valid());

    endpoint.address.ss_family = AF_INET6;
    EXPECT_FALSE(endpoint.valid());
    endpoint.size = sizeof(sockaddr_in6);
    EXPECT_TRUE(endpoint.valid());

    endpoint.address.ss_family = AF_UNSPEC;
    EXPECT_FALSE(endpoint.valid());
}

TEST_F(OpenSslQuic, CapabilityMatchesBuildVersion) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L && !defined(OPENSSL_NO_QUIC)
    EXPECT_TRUE(quic::openssl_quic_available());
#else
    EXPECT_FALSE(quic::openssl_quic_available());
#endif
}

TEST_F(OpenSslQuic, CreatesClientAndServerContextsWhenAvailable) {
    auto client = quic::make_openssl_quic_context(false);
    auto server = quic::make_openssl_quic_context(true);

    if (quic::openssl_quic_available()) {
        ASSERT_NE(client, nullptr) << quic::openssl_error_stack();
        ASSERT_NE(server, nullptr) << quic::openssl_error_stack();
#if SMITHPROXY_OPENSSL_QUIC
        EXPECT_EQ(SSL_CTX_get_ssl_method(client.get()), OSSL_QUIC_client_method());
        EXPECT_EQ(SSL_CTX_get_ssl_method(server.get()), OSSL_QUIC_server_method());
        ASSERT_NE(SSLFactory::factory().trust_store(), nullptr);
        EXPECT_EQ(SSL_CTX_get_cert_store(client.get()),
                  SSLFactory::factory().trust_store());
        EXPECT_EQ(SSL_CTX_get_cert_store(server.get()),
                  SSLFactory::factory().trust_store());
#endif
    } else {
        EXPECT_EQ(client, nullptr);
        EXPECT_EQ(server, nullptr);
    }
}

#if SMITHPROXY_OPENSSL_QUIC
TEST_F(OpenSslQuic, RejectsNonQuicConnectionObjectsAtConstruction) {
    quic::unique_ssl_ctx context(SSL_CTX_new(TLS_method()));
    ASSERT_NE(context, nullptr);
    quic::unique_ssl ordinary_tls(SSL_new(context.get()));
    ASSERT_NE(ordinary_tls, nullptr);

    quic::openssl_connection connection(std::move(ordinary_tls));
    EXPECT_TRUE(connection.closed());
    EXPECT_FALSE(connection.contains(connection.open_flow(
        sx::multiflow::direction::bidirectional)));
}

namespace {

int select_h3(SSL*, const unsigned char** output, unsigned char* output_size,
              const unsigned char* input, unsigned input_size, void*) {
    static constexpr unsigned char supported[] = { 2, 'h', '3' };
    return SSL_select_next_proto(const_cast<unsigned char**>(output), output_size,
                                 supported, sizeof(supported), input, input_size)
            == OPENSSL_NPN_NEGOTIATED
        ? SSL_TLSEXT_ERR_OK
        : SSL_TLSEXT_ERR_ALERT_FATAL;
}

bool make_nonblocking(int fd) {
    auto const flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

quic::datagram_endpoint loopback_endpoint(std::uint16_t port) {
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);

    quic::datagram_endpoint result;
    std::memcpy(&result.address, &address, sizeof(address));
    result.size = sizeof(address);
    return result;
}

buffer complete_udp_packet(quic::datagram_view const& datagram) {
    auto const& source = datagram.direction == quic::datagram_direction::ingress
        ? datagram.peer : datagram.local;
    auto const& destination = datagram.direction == quic::datagram_direction::ingress
        ? datagram.local : datagram.peer;
    socle::pcap::connection_details details {};
    details.next_proto = socle::pcap::connection_details::UDP;
    details.source = source.address;
    details.destination = destination.address;

    auto const* payload = reinterpret_cast<char const*>(datagram.data);
    buffer packet;
    socle::pcap::append_IP_header(packet, details, 0, datagram.size);
    socle::pcap::append_UDP_header(packet, details, 0, payload, datagram.size);
    packet.append(payload, datagram.size);
    return packet;
}

bool flush_capture_writer(socle::traflog::PcapLog& capture) {
    // PcapLog queues records in the shared threaded writer, while flush()
    // itself only touches the backing stream. Wait under the queue lock so the
    // worker has finished the last accepted write before closing the file.
    if (auto* threaded = dynamic_cast<socle::threadedPoolFileWriter*>(capture.writer_)) {
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (std::chrono::steady_clock::now() < deadline) {
            std::unique_lock lock(threaded->queue_lock());
            if (threaded->queue().empty()) {
                return capture.writer_->flush(capture.FS.filename_full)
                    && capture.writer_->close(capture.FS.filename_full);
            }
            lock.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }
    return capture.writer_->flush(capture.FS.filename_full)
        && capture.writer_->close(capture.FS.filename_full);
}

std::pair<int, std::string> tshark_quic_stream_data(std::string const& path) {
    std::string const command = "HOME=/tmp tshark -r '" + path
        + "' -d udp.port==0-65535,quic"
          " -Y 'quic.stream_data' -T fields -e quic.stream_data 2>/dev/null";
    auto* pipe = ::popen(command.c_str(), "r");
    if (!pipe) return {-1, {}};

    std::ostringstream output;
    char chunk[4096] {};
    while (std::fgets(chunk, sizeof(chunk), pipe)) output << chunk;
    return {::pclose(pipe), output.str()};
}

} // namespace

TEST(OpenSslQuicDispatcher, ResolvesOutputPeerOnlyWhenItsTupleIsUnambiguous) {
    quic::detail::datagram_route_table routes;
    auto const peer = loopback_endpoint(12345);
    routes.remember({1}, {peer, loopback_endpoint(443), 7});
    routes.remember({2}, {peer, loopback_endpoint(443), 7});
    ASSERT_TRUE(routes.resolve_peer(peer));
    EXPECT_EQ(routes.resolve_peer(peer)->association, 7U);
    EXPECT_FALSE(routes.resolve_peer(loopback_endpoint(12346)));
    // A reused client socket is still routable to the same local address;
    // only attribution to one retained connection becomes ambiguous.
    routes.remember({3}, {peer, loopback_endpoint(443), 8});
    ASSERT_TRUE(routes.resolve_peer(peer));
    EXPECT_EQ(routes.resolve_peer(peer)->association, 0U);
    routes.remember({4}, {peer, loopback_endpoint(8443), 9});
    EXPECT_FALSE(routes.resolve_peer(peer));
}

TEST(OpenSslQuicDispatcher, IgnoresZeroLengthConnectionIds) {
    quic::detail::datagram_route_table routes;
    routes.remember({}, {loopback_endpoint(10001), loopback_endpoint(443)});

    EXPECT_EQ(routes.size(), 0U);

    // This is a valid v1 Initial prefix with an empty source CID. Learning it
    // must retain only its non-empty destination CID.
    std::vector<unsigned char> initial {
        0xc0, 0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb,
        0x00,
        0x00, 0x01, 0x00,
    };
    routes.learn(initial.data(), initial.size(),
                 {loopback_endpoint(10001), loopback_endpoint(443)});
    EXPECT_EQ(routes.size(), 1U);
}

TEST(OpenSslQuicDispatcher, LearnsRotatedCidWithoutConfusingASharedClientPort) {
    quic::detail::datagram_route_table routes;
    auto const peer = loopback_endpoint(41001);
    auto const first = quic::detail::datagram_route {peer, loopback_endpoint(443), 1};
    auto second = first;
    reinterpret_cast<sockaddr_in*>(&second.local.address)->sin_addr.s_addr = htonl(0x7f000002);
    second.association = 2;
    routes.remember({0x01}, first);
    routes.remember({0x02}, second);
    EXPECT_FALSE(routes.resolve_peer(peer));

    // type=NEW_CONNECTION_ID, sequence=1, retire_prior_to=0, length=2.
    std::vector<unsigned char> frame(6 + 16, 0); // Header plus stateless reset token.
    const unsigned char header[] {0x18, 1, 0, 2, 0xab, 0xcd};
    std::copy(std::begin(header), std::end(header), frame.begin());
    ASSERT_TRUE(routes.learn_new_connection_id(frame.data(), frame.size(), second));
    std::vector<unsigned char> packet {0x40, 0xab, 0xcd, 0x10};
    auto route = routes.resolve(packet.data(), packet.size());
    ASSERT_TRUE(route);
    EXPECT_EQ(route->association, 2U);
    EXPECT_EQ(reinterpret_cast<sockaddr_in const*>(&route->local.address)->sin_addr.s_addr,
              htonl(0x7f000002));
    EXPECT_FALSE(routes.learn_new_connection_id(frame.data(), frame.size() - 1, first));
    frame[3] = 21;
    EXPECT_FALSE(routes.learn_new_connection_id(frame.data(), frame.size(), first));

    // A colliding CID may not redirect packets to the newly learned owner.
    routes.remember({0xab, 0xcd}, first);
    route = routes.resolve(packet.data(), packet.size());
    ASSERT_TRUE(route);
    EXPECT_FALSE(route->peer.valid());
    EXPECT_FALSE(route->local.valid());
}

TEST(OpenSslQuicDispatcher, ResolvesOnlyUnambiguousKnownRoutes) {
    quic::detail::datagram_route_table routes;
    auto const first = quic::detail::datagram_route {
        loopback_endpoint(10001), loopback_endpoint(443),
    };
    auto const second = quic::detail::datagram_route {
        loopback_endpoint(10002), loopback_endpoint(443),
    };

    routes.remember({0xaa}, first);
    routes.remember({0xaa, 0xbb}, second);

    // Both known CID prefixes match, but they belong to different clients.
    // Returning no route is the fail-closed behavior that prevents a leak.
    std::vector<unsigned char> ambiguous {0x40, 0xaa, 0xbb, 0x01};
    EXPECT_FALSE(routes.resolve(ambiguous.data(), ambiguous.size()));

    std::vector<unsigned char> unknown {0x40, 0xcc, 0xdd, 0x01};
    EXPECT_FALSE(routes.resolve(unknown.data(), unknown.size()));

    std::vector<unsigned char> known {0x40, 0xaa, 0x01};
    auto const resolved = routes.resolve(known.data(), known.size());
    ASSERT_TRUE(resolved);
    EXPECT_EQ(reinterpret_cast<sockaddr_in const*>(&resolved->peer.address)->sin_port,
              htons(10001));
}

TEST(OpenSslQuicDispatcher, EvictsOldRoutesAtItsConfiguredBound) {
    quic::detail::datagram_route_table routes(2);
    auto const route = quic::detail::datagram_route {
        loopback_endpoint(10001), loopback_endpoint(443),
    };

    routes.remember({0x01}, route);
    routes.remember({0x02}, route);
    routes.remember({0x03}, route);

    EXPECT_EQ(routes.size(), 2U);
    std::vector<unsigned char> evicted {0x40, 0x01, 0x00};
    EXPECT_FALSE(routes.resolve(evicted.data(), evicted.size()));
}

TEST(OpenSslQuicDispatcher, SeparatesCidFamiliesSharingOneUdpTuple) {
    quic::detail::datagram_route_table routes;
    auto const peer = loopback_endpoint(10001);
    auto const local = loopback_endpoint(443);
    routes.remember({0xaa}, {peer, local, 11});
    routes.remember({0xaa, 0xbb}, {peer, local, 12});

    // Short headers do not encode CID length. Even with an identical tuple,
    // overlapping prefixes from different QUIC sessions are ambiguous.
    std::vector<unsigned char> packet {0x40, 0xaa, 0xbb, 0x01};
    EXPECT_FALSE(routes.resolve(packet.data(), packet.size()));
}

TEST(OpenSslQuicDispatcher, ExistingCidCannotBeReboundByAnotherTuple) {
    quic::detail::datagram_route_table routes;
    auto const original = quic::detail::datagram_route {
        loopback_endpoint(10001), loopback_endpoint(443), 41,
    };
    auto const attacker = quic::detail::datagram_route {
        loopback_endpoint(10002), loopback_endpoint(443), 41,
    };
    std::vector<unsigned char> initial {
        0xc0, 0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb,
        0x02, 0xcc, 0xdd,
        0x00, 0x01, 0x00,
    };

    ASSERT_TRUE(routes.learn(initial.data(), initial.size(), original));
    EXPECT_FALSE(routes.learn(initial.data(), initial.size(), attacker));

    std::vector<unsigned char> short_packet {0x40, 0xaa, 0xbb, 0x01};
    auto const resolved = routes.resolve(short_packet.data(), short_packet.size());
    ASSERT_TRUE(resolved);
    EXPECT_EQ(reinterpret_cast<sockaddr_in const*>(&resolved->peer.address)->sin_port,
              htons(10001));
    EXPECT_EQ(resolved->association, 41u);
}

TEST_F(OpenSslQuic, CreatesNonBlockingServerListenerObject) {
    auto context = quic::make_openssl_quic_context(true);
    ASSERT_NE(context, nullptr) << quic::openssl_error_stack();

    quic::unique_ssl listener(SSL_new_listener(context.get(), 0));
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();
    EXPECT_EQ(SSL_is_listener(listener.get()), 1);
    EXPECT_EQ(SSL_set_blocking_mode(listener.get(), 0), 1);
    EXPECT_EQ(SSL_get_blocking_mode(listener.get()), 0);
}

TEST_F(OpenSslQuic, EmptyUdpDatagramDoesNotFailTheSharedListener) {
    auto server_context = quic::make_openssl_quic_context(true);
    ASSERT_NE(server_context, nullptr) << quic::openssl_error_stack();
    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                 "etc/certs/default/srv-cert.pem"), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                         "etc/certs/default/srv-key.pem",
                                         SSL_FILETYPE_PEM), 1);

    auto const server_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    auto const client_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(server_fd, 0);
    ASSERT_GE(client_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    sockaddr_in server_address {};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                   sizeof(server_address)), 0);
    socklen_t address_size = sizeof(server_address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                          &address_size), 0);

    auto listener = quic::openssl_listener::create(server_context.get(), server_fd, true);
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();
    ASSERT_EQ(sendto(client_fd, nullptr, 0, 0,
                     reinterpret_cast<sockaddr*>(&server_address),
                     sizeof(server_address)), 0);
    EXPECT_TRUE(listener->handle_events()) << listener->last_error();
    EXPECT_EQ(listener->accept(), nullptr);

    close(client_fd);
    close(server_fd);
}

TEST_F(OpenSslQuic, EmptyAcceptDoesNotDriveTheListenerEngine) {
    auto context = quic::make_openssl_quic_context(true);
    ASSERT_NE(context, nullptr);
    auto const fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_UDP);
    ASSERT_GE(fd, 0);
    auto listener = quic::openssl_listener::create(context.get(), fd, false);
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();

    // Count transport operations, not elapsed time: a speculative accept must
    // not repeat the owner's receive/timer pass when no connection is queued.
    std::size_t network_calls = 0;
    auto* bio = SSL_get_rbio(listener->handle_native());
    BIO_set_callback_arg(bio, reinterpret_cast<char*>(&network_calls));
    BIO_set_callback_ex(bio, [](BIO* observed, int operation, const char*, std::size_t,
                                int, long, int result, std::size_t*) -> long {
        if (operation == BIO_CB_READ || operation == BIO_CB_WRITE
            || operation == BIO_CB_RECVMMSG || operation == BIO_CB_SENDMMSG)
            ++*reinterpret_cast<std::size_t*>(BIO_get_callback_arg(observed));
        return result;
    });
    for (int attempt = 0; attempt < 8; ++attempt) EXPECT_EQ(listener->accept(), nullptr);
    EXPECT_EQ(network_calls, 0U);

    // The explicit driver must still poll the socket even with an empty queue.
    EXPECT_TRUE(listener->handle_events()) << listener->last_error();
    EXPECT_GT(network_calls, 0U);
    BIO_set_callback_ex(bio, nullptr);
    listener.reset();
    close(fd);
}

TEST_F(OpenSslQuic, CreatesTransparentIpv6Listener) {
    auto server_context = quic::make_openssl_quic_context(true);
    ASSERT_NE(server_context, nullptr) << quic::openssl_error_stack();

    auto const server_fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (server_fd < 0 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)) {
        GTEST_SKIP() << "IPv6 is unavailable";
    }
    ASSERT_GE(server_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    sockaddr_in6 server_address {};
    server_address.sin6_family = AF_INET6;
    server_address.sin6_addr = in6addr_loopback;
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                   sizeof(server_address)), 0);
    socklen_t address_size = sizeof(server_address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                          &address_size), 0);

    auto listener = quic::openssl_listener::create(server_context.get(), server_fd, true);
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();
    auto const client_fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(client_fd, 0);
    unsigned char invalid_quic_packet = 0;
    ASSERT_EQ(sendto(client_fd, &invalid_quic_packet, sizeof(invalid_quic_packet), 0,
                     reinterpret_cast<sockaddr*>(&server_address),
                     sizeof(server_address)), 1);
    EXPECT_TRUE(listener->handle_events()) << listener->last_error();
    listener.reset();
    EXPECT_GE(fcntl(server_fd, F_GETFD), 0);
    close(client_fd);
    close(server_fd);
}

TEST_F(OpenSslQuic, NumericPeerIdentityUsesIpVerificationWithoutSni) {
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(client_context, nullptr) << quic::openssl_error_stack();
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);

    auto peer_fd = std::unique_ptr<int, void(*)(int*)>(
        new int(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)),
        [](int* fd) { if (fd && *fd >= 0) close(*fd); delete fd; });
    ASSERT_GE(*peer_fd, 0);
    sockaddr_in peer {};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(*peer_fd, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)), 0);
    socklen_t peer_size = sizeof(peer);
    ASSERT_EQ(getsockname(*peer_fd, reinterpret_cast<sockaddr*>(&peer), &peer_size), 0);

    std::string error;
    auto connection = quic::connect_openssl_quic(
        client_context.get(), reinterpret_cast<sockaddr*>(&peer), sizeof(peer),
        "127.0.0.1", &error);
    ASSERT_NE(connection, nullptr) << error;
    const int connection_fd = SSL_get_fd(connection->handle_native());
    ASSERT_GE(connection_fd, 0);
    EXPECT_NE(fcntl(connection_fd, F_GETFD, 0) & FD_CLOEXEC, 0);
    EXPECT_EQ(SSL_get_servername(connection->handle_native(),
                                 TLSEXT_NAMETYPE_host_name), nullptr);
    EXPECT_EQ(X509_VERIFY_PARAM_get0_host(
                  SSL_get0_param(connection->handle_native()), 0), nullptr);

    connection.reset();
    errno = 0;
    EXPECT_EQ(fcntl(connection_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
    EXPECT_GE(fcntl(*peer_fd, F_GETFD), 0); // Borrowed peer socket stays live.
}

TEST_F(OpenSslQuic, OutgoingAdapterCompletesHandshake) {
    auto server_context = quic::make_openssl_quic_context(true);
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(server_context, nullptr);
    ASSERT_NE(client_context, nullptr);
    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                 "etc/certs/default/srv-cert.pem"), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                         "etc/certs/default/srv-key.pem", SSL_FILETYPE_PEM), 1);
    SSL_CTX_set_alpn_select_cb(server_context.get(), select_h3, nullptr);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);

    auto const server_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(server_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    sockaddr_in server_address {};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                   sizeof(server_address)), 0);
    socklen_t address_size = sizeof(server_address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                          &address_size), 0);

    quic::datagram_endpoint observed_destination;
    std::uint64_t ingress_association = 0;
    std::uint64_t egress_association = 0;
    auto listener = quic::openssl_listener::create(
        server_context.get(), server_fd, true,
        [&observed_destination, &ingress_association, &egress_association](
            quic::datagram_view const& datagram) {
            if (datagram.direction == quic::datagram_direction::ingress) {
                observed_destination = datagram.local;
                if (ingress_association == 0) ingress_association = datagram.association;
            } else if (egress_association == 0) {
                egress_association = datagram.association;
            }
        });
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();
    std::string error;
    auto client = quic::connect_openssl_quic(
        client_context.get(), reinterpret_cast<sockaddr*>(&server_address),
        sizeof(server_address), "localhost", &error);
    ASSERT_NE(client, nullptr) << error;

    std::unique_ptr<quic::openssl_connection> server;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline
           && (!client->handshake_complete() || !server || !server->handshake_complete())) {
        client->drain_events();
        listener->handle_events();
        if (!server) server = listener->accept();
        if (server) server->drain_events();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    EXPECT_TRUE(client->handshake_complete()) << quic::openssl_error_stack();
    ASSERT_NE(server, nullptr);
    EXPECT_TRUE(server->handshake_complete()) << quic::openssl_error_stack();
    EXPECT_EQ(client->negotiated_alpn(), "h3");
    EXPECT_EQ(server->negotiated_alpn(), "h3");
    EXPECT_EQ(server->server_name(), "localhost");
    ASSERT_TRUE(observed_destination.valid());
    auto const* observed = reinterpret_cast<sockaddr_in const*>(&observed_destination.address);
    EXPECT_EQ(observed->sin_family, AF_INET);
    EXPECT_EQ(observed->sin_port, server_address.sin_port);
    EXPECT_NE(ingress_association, 0U);
    EXPECT_EQ(egress_association, ingress_association);

    auto const zero_flow = client->open_flow(mf::direction::bidirectional);
    ASSERT_NE(zero_flow.generation, 0U);
    auto const zero_write = client->write(zero_flow, nullptr, 0);
    EXPECT_EQ(zero_write.size, 0U);
    EXPECT_EQ(zero_write.status, mf::io_status::ok);
    auto const zero_read = client->read(zero_flow, nullptr, 0);
    EXPECT_EQ(zero_read.size, 0U);
    EXPECT_EQ(zero_read.status, mf::io_status::ok);

    unsigned char pending_byte = 0;
    ERR_put_error(ERR_LIB_SSL, 0, SSL_R_BAD_DATA, __FILE__, __LINE__);
    auto const pending_read = client->read(zero_flow, &pending_byte, 1);
    EXPECT_EQ(pending_read.size, 0U);
    EXPECT_EQ(pending_read.status, mf::io_status::would_block);

    std::string rejected_error;
    auto rejected = quic::connect_openssl_quic(
        client_context.get(), reinterpret_cast<sockaddr*>(&server_address),
        sizeof(server_address), "localhost", "hq-interop", &rejected_error);
    std::unique_ptr<quic::openssl_connection> rejected_server;
    auto const reject_deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(500);
    while (rejected && std::chrono::steady_clock::now() < reject_deadline
           && !rejected->closed() && !rejected->handshake_complete()) {
        rejected->drain_events();
        listener->handle_events();
        if (!rejected_server) rejected_server = listener->accept();
        if (rejected_server) rejected_server->drain_events();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(!rejected || rejected->closed());
    if (rejected) {
        EXPECT_FALSE(rejected->handshake_complete());
    }
    if (rejected_server) rejected_server->close();
    client->close();
    server->close();
    close(server_fd);
}

TEST_F(OpenSslQuic, WorkerDomainOwnsIndependentOutgoingConnections) {
    auto server_context = quic::make_openssl_quic_context(true);
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(server_context, nullptr);
    ASSERT_NE(client_context, nullptr);
    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                "etc/certs/default/srv-cert.pem"), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                        "etc/certs/default/srv-key.pem", SSL_FILETYPE_PEM), 1);
    SSL_CTX_set_alpn_select_cb(server_context.get(), select_h3, nullptr);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);
    auto const fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(fd, 0);
    auto close_fd = std::shared_ptr<int>(new int(fd), [](int* value) { close(*value); delete value; });
    ASSERT_TRUE(make_nonblocking(fd));
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    socklen_t size = sizeof(address);
    ASSERT_EQ(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size), 0);
    auto listener = quic::openssl_listener::create(server_context.get(), fd);
    ASSERT_NE(listener, nullptr);

    std::size_t network_calls = 0;
    auto engine = quic::make_openssl_quic_client_engine(client_context.get(), AF_INET);
    ASSERT_NE(engine, nullptr);
    auto* domain = SSL_get0_domain(engine.get());
    ASSERT_NE(domain, nullptr);
    std::array<std::unique_ptr<quic::openssl_connection>, 2> clients;
    for (auto& client : clients) {
        std::string error;
        client = quic::connect_openssl_quic(client_context.get(),
            reinterpret_cast<sockaddr*>(&address), size, "localhost", "h3", &error,
            nullptr, {}, engine.get());
        ASSERT_NE(client, nullptr) << error;
        // OpenSSL 3.5 exposes the domain through the port; the outgoing child
        // does not populate the direct SSL_get0_domain() backlink.
        EXPECT_EQ(SSL_get0_domain(SSL_get0_listener(client->handle_native())), domain);
    }
    auto* first_port = SSL_get0_listener(clients[0]->handle_native());
    auto* second_port = SSL_get0_listener(clients[1]->handle_native());
    ASSERT_NE(first_port, nullptr);
    ASSERT_NE(second_port, nullptr);
    EXPECT_EQ(first_port, engine.get());
    EXPECT_EQ(second_port, engine.get());
    EXPECT_EQ(SSL_get_fd(first_port), SSL_get_fd(second_port));

    // Starting a channel bootstraps its Initial. Afterwards session polling
    // must not secretly run the shared engine or touch its network BIO.
    auto* bio = SSL_get_rbio(engine.get());
    BIO_set_callback_arg(bio, reinterpret_cast<char*>(&network_calls));
    BIO_set_callback_ex(bio, [](BIO* observed, int operation, const char*, std::size_t,
                                int, long, int result, std::size_t*) -> long {
        if (operation == BIO_CB_READ || operation == BIO_CB_WRITE
            || operation == BIO_CB_RECVMMSG || operation == BIO_CB_SENDMMSG)
            ++*reinterpret_cast<std::size_t*>(BIO_get_callback_arg(observed));
        return result;
    });
    for (int i = 0; i < 8; ++i) for (auto& client : clients) client->drain_events();
    EXPECT_EQ(network_calls, 0U);

    std::vector<std::unique_ptr<quic::openssl_connection>> servers;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        ASSERT_EQ(SSL_handle_events(engine.get()), 1);
        ASSERT_TRUE(listener->handle_events());
        while (auto accepted = listener->accept()) servers.push_back(std::move(accepted));
        for (auto& client : clients) client->drain_events();
        for (auto& server : servers) server->drain_events();
        if (servers.size() == 2 && clients[0]->handshake_complete()
            && clients[1]->handshake_complete()
            && servers[0]->handshake_complete() && servers[1]->handshake_complete()) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_EQ(servers.size(), 2U);
    for (auto const& client : clients) ASSERT_TRUE(client->handshake_complete());

    // An owner may sleep after consuming progress, even though the connection
    // and its streams remain writable. Merely sampling events is passive.
    clients[1]->take_application_progress();
    clients[1]->drain_events();
    EXPECT_FALSE(clients[1]->take_application_progress());

    // Destroy one B, then exercise application I/O on its sibling. Its socket,
    // domain and stream state must survive the other connection's destruction.
    clients[0]->close();
    clients[0].reset();
    EXPECT_EQ(SSL_get0_domain(SSL_get0_listener(clients[1]->handle_native())), domain);
    auto flow = clients[1]->open_flow(mf::direction::bidirectional);
    EXPECT_TRUE(clients[1]->take_application_progress());
    EXPECT_FALSE(clients[1]->take_application_progress());
    std::string const payload = "the sibling still owns its connection";
    auto const calls_before_write = network_calls;
    EXPECT_EQ(clients[1]->write(flow, payload.data(), 0).size, 0U);
    EXPECT_FALSE(clients[1]->take_application_progress());
    ASSERT_EQ(clients[1]->write(flow, payload.data(), payload.size()).size, payload.size());
    EXPECT_TRUE(clients[1]->take_application_progress());
    clients[1]->drain_events();
    EXPECT_FALSE(clients[1]->take_application_progress());
    EXPECT_EQ(network_calls, calls_before_write);
    // Control-only output needs the same immediate owner pass as payload.
    ASSERT_EQ(clients[1]->finish(flow), mf::io_status::ok);
    EXPECT_TRUE(clients[1]->take_application_progress());
    ASSERT_EQ(clients[1]->finish(flow), mf::io_status::ok);
    EXPECT_FALSE(clients[1]->take_application_progress());
    std::string received;
    auto const data_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (received.empty() && std::chrono::steady_clock::now() < data_deadline) {
        ASSERT_EQ(SSL_handle_events(engine.get()), 1);
        ASSERT_TRUE(listener->handle_events());
        for (auto& server : servers) {
            for (auto const& event : server->drain_events()) {
                if (!event.flow) continue;
                char buffer[128];
                server->take_application_progress();
                auto read = server->read(*event.flow, buffer, sizeof(buffer));
                if (read.size != 0) {
                    EXPECT_TRUE(server->take_application_progress());
                }
                received.append(buffer, read.size);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_EQ(received, payload);
}

TEST_F(OpenSslQuic, TransparentDispatcherKeepsConcurrentHandshakesIsolated) {
    auto server_context = quic::make_openssl_quic_context(true);
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(server_context, nullptr);
    ASSERT_NE(client_context, nullptr);
    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                 "etc/certs/default/srv-cert.pem"), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                         "etc/certs/default/srv-key.pem", SSL_FILETYPE_PEM), 1);
    SSL_CTX_set_alpn_select_cb(server_context.get(), select_h3, nullptr);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);

    auto const server_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(server_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    sockaddr_in server_address {};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                   sizeof(server_address)), 0);
    socklen_t address_size = sizeof(server_address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                          &address_size), 0);

    auto listener = quic::openssl_listener::create(server_context.get(), server_fd, true);
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();

    // OpenSSL clients currently send an empty source CID in their first
    // Initial. Starting them together exercises the scoped tuple fallback and
    // catches the old failure mode where one client's output reached another.
    constexpr std::size_t client_count = 8;
    std::vector<std::unique_ptr<quic::openssl_connection>> clients;
    for (std::size_t index = 0; index < client_count; ++index) {
        std::string error;
        auto client = quic::connect_openssl_quic(
            client_context.get(), reinterpret_cast<sockaddr*>(&server_address),
            sizeof(server_address), "client-" + std::to_string(index) + ".test", &error);
        ASSERT_NE(client, nullptr) << error;
        clients.push_back(std::move(client));
    }

    std::vector<std::unique_ptr<quic::openssl_connection>> servers;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        for (auto& client : clients) client->drain_events();
        ASSERT_TRUE(listener->handle_events()) << listener->last_error();
        while (auto accepted = listener->accept()) servers.push_back(std::move(accepted));
        for (auto& server : servers) server->drain_events();

        auto const clients_ready = std::all_of(clients.begin(), clients.end(),
            [](auto const& value) { return value->handshake_complete(); });
        auto const servers_ready = servers.size() == client_count
            && std::all_of(servers.begin(), servers.end(),
                [](auto const& value) { return value->handshake_complete(); });
        if (clients_ready && servers_ready) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    ASSERT_EQ(servers.size(), client_count);
    for (auto const& client : clients) {
        EXPECT_TRUE(client->handshake_complete()) << quic::openssl_error_stack();
        EXPECT_EQ(client->negotiated_alpn(), "h3");
    }
    for (auto const& server : servers) {
        EXPECT_TRUE(server->handshake_complete()) << quic::openssl_error_stack();
        EXPECT_EQ(server->negotiated_alpn(), "h3");
    }

    // Exercise mixed-client datagram batches and one shared output phase.
    // Each SNI identifies the expected payload, so cross-client routing cannot
    // pass merely because every transfer happens to have the same length.
    std::vector<mf::flow_handle> client_flows;
    std::vector<mf::flow_handle> server_flows(client_count);
    std::vector<std::string> requests(client_count), replies(client_count);
    std::vector<bool> echoed(client_count, false);
    for (std::size_t i = 0; i < client_count; ++i) {
        auto flow = clients[i]->open_flow(mf::direction::bidirectional);
        ASSERT_NE(flow.generation, 0U);
        client_flows.push_back(flow);
        std::string payload(8192, static_cast<char>('A' + i));
        ASSERT_EQ(clients[i]->write(flow, payload.data(), payload.size()).size, payload.size());
    }
    auto const transfer_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < transfer_deadline) {
        for (auto& client : clients) client->drain_events();
        ASSERT_TRUE(listener->handle_events());
        for (std::size_t i = 0; i < client_count; ++i) {
            for (auto const& event : servers[i]->drain_events()) {
                if (event.type == mf::event_type::flow_open && event.flow) server_flows[i] = *event.flow;
            }
            if (!server_flows[i].generation) continue;
            char data[8192] {};
            auto read = servers[i]->read(server_flows[i], data, sizeof(data));
            requests[i].append(data, read.size);
            if (requests[i].size() == 8192 && !echoed[i]) {
                auto const client_index = std::stoul(servers[i]->server_name().substr(7));
                EXPECT_EQ(requests[i], std::string(8192, static_cast<char>('A' + client_index)));
                ASSERT_EQ(servers[i]->write(server_flows[i], requests[i].data(), requests[i].size()).size,
                          requests[i].size());
                echoed[i] = true;
            }
        }
        ASSERT_TRUE(listener->finish_events());
        for (std::size_t i = 0; i < client_count; ++i) {
            clients[i]->drain_events();
            char data[8192] {};
            auto read = clients[i]->read(client_flows[i], data, sizeof(data));
            replies[i].append(data, read.size);
        }
        if (std::all_of(replies.begin(), replies.end(), [](auto const& reply) { return reply.size() == 8192; })) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    for (std::size_t i = 0; i < client_count; ++i)
        EXPECT_EQ(replies[i], std::string(8192, static_cast<char>('A' + i)));

    // Saturate a send buffer without draining the receiver. A socket adapter
    // must expose partial consumption and allow a different next write, rather
    // than retaining an invisible all-or-nothing OpenSSL retry operation.
    std::string oversized(4 * 1024 * 1024, 'x');
    auto const partial = clients.front()->write(client_flows.front(),
                                                oversized.data(), oversized.size());
    ASSERT_EQ(partial.status, mf::io_status::ok);
    EXPECT_GT(partial.size, 0U);
    EXPECT_LT(partial.size, oversized.size());
    std::string changed_queue(1024, 'y');
    auto const retry = clients.front()->write(client_flows.front(),
                                              changed_queue.data(), changed_queue.size());
    EXPECT_TRUE(retry.status == mf::io_status::ok || retry.status == mf::io_status::would_block);

    for (auto& client : clients) client->close();
    for (auto& server : servers) server->close();
    close(server_fd);
}

TEST_F(OpenSslQuic, OutgoingAdapterVerifiesChainAndServerName) {
    auto server_context = quic::make_openssl_quic_context(true);
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(server_context, nullptr);
    ASSERT_NE(client_context, nullptr);
    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                 "etc/certs/default/srv-cert.pem"), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                         "etc/certs/default/srv-key.pem", SSL_FILETYPE_PEM), 1);
    SSL_CTX_set_alpn_select_cb(server_context.get(), select_h3, nullptr);
    ASSERT_EQ(SSL_CTX_load_verify_locations(client_context.get(),
                                            "etc/certs/default/ca-cert.pem", nullptr), 1);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_PEER, nullptr);
    // Repository fixtures are intentionally old; this test targets chain and
    // hostname wiring rather than fixture renewal policy.
    ASSERT_EQ(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(client_context.get()),
                                          X509_V_FLAG_NO_CHECK_TIME), 1);

    auto const server_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(server_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    socklen_t address_size = sizeof(address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&address), &address_size), 0);
    auto listener = quic::openssl_listener::create(server_context.get(), server_fd, true);
    ASSERT_NE(listener, nullptr);

    std::string error;
    auto client = quic::connect_openssl_quic(
        client_context.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address),
        "Smithproxy-Server-Certificate", &error);
    ASSERT_NE(client, nullptr) << error;
    std::unique_ptr<quic::openssl_connection> server;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline
           && (!client->handshake_complete() || !server || !server->handshake_complete())) {
        client->drain_events();
        listener->handle_events();
        if (!server) server = listener->accept();
        if (server) server->drain_events();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(client->handshake_complete()) << quic::openssl_error_stack();
    EXPECT_EQ(SSL_get_verify_result(client->handle_native()), X509_V_OK);
    EXPECT_EQ(client->negotiated_alpn(), "h3");
    client->close();
    if (server) server->close();
    close(server_fd);
}

TEST_F(OpenSslQuic, LoopbackStreamProducesSelfDecryptingPcapng) {
    if (::system("command -v tshark >/dev/null 2>&1") != 0) {
        GTEST_SKIP() << "tshark is required to verify embedded QUIC secrets";
    }

    auto server_context = quic::make_openssl_quic_context(true);
    auto client_context = quic::make_openssl_quic_context(false);
    ASSERT_NE(server_context, nullptr) << quic::openssl_error_stack();
    ASSERT_NE(client_context, nullptr) << quic::openssl_error_stack();

    ASSERT_EQ(SSL_CTX_use_certificate_chain_file(server_context.get(),
                                                 "etc/certs/default/srv-cert.pem"), 1)
        << quic::openssl_error_stack();
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(server_context.get(),
                                         "etc/certs/default/srv-key.pem", SSL_FILETYPE_PEM), 1)
        << quic::openssl_error_stack();
    SSL_CTX_set_alpn_select_cb(server_context.get(), select_h3, nullptr);
    SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);

    auto const server_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    auto const client_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_GE(server_fd, 0);
    ASSERT_GE(client_fd, 0);
    ASSERT_TRUE(make_nonblocking(server_fd));
    ASSERT_TRUE(make_nonblocking(client_fd));

    sockaddr_in server_address {};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_address.sin_port = 0;
    ASSERT_EQ(bind(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                   sizeof(server_address)), 0);
    socklen_t address_size = sizeof(server_address);
    ASSERT_EQ(getsockname(server_fd, reinterpret_cast<sockaddr*>(&server_address),
                          &address_size), 0);
    ASSERT_EQ(connect(client_fd, reinterpret_cast<sockaddr*>(&server_address),
                      sizeof(server_address)), 0);

    auto const prefix = "smithproxy-quic-native-"
        + std::to_string(static_cast<unsigned long long>(::getpid())) + "-";
    auto capture = std::make_shared<socle::traflog::PcapLog>(
        nullptr, "/tmp", prefix.c_str(), "pcapng", false);
    auto journal = std::make_shared<sx::session_traffic_log>(1024 * 1024);
    auto const capture_path = capture->FS.filename_full;
    ::unlink(capture_path.c_str());

    std::size_t egress_datagrams = 0;
    auto listener = quic::openssl_listener::create(
        server_context.get(), server_fd, true,
        [journal, &egress_datagrams](quic::datagram_view const& datagram) {
            if (datagram.direction == quic::datagram_direction::egress) ++egress_datagrams;
            auto packet = complete_udp_packet(datagram);
            journal->write_packet(datagram.direction == quic::datagram_direction::ingress
                                      ? socle::side_t::LEFT : socle::side_t::RIGHT,
                                  packet);
        });
    ASSERT_NE(listener, nullptr) << quic::openssl_error_stack();
    EXPECT_TRUE(listener->local_address_enabled());

    quic::unique_ssl client(SSL_new(client_context.get()));
    ASSERT_NE(client, nullptr) << quic::openssl_error_stack();
    ASSERT_EQ(SSL_set_fd(client.get(), client_fd), 1);
    ASSERT_EQ(SSL_set_blocking_mode(client.get(), 0), 1);
    ASSERT_EQ(SSL_set_tlsext_host_name(client.get(), "localhost"), 1);
    static constexpr unsigned char alpn[] = { 2, 'h', '3' };
    ASSERT_EQ(SSL_set_alpn_protos(client.get(), alpn, sizeof(alpn)), 0);

    std::unique_ptr<quic::openssl_connection> server;
    std::shared_ptr<quic::keylog_store> early_keylog;
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline
           && (!SSL_is_init_finished(client.get())
               || !server || !SSL_is_init_finished(server->handle_native()))) {
        SSL_connect(client.get());
        listener->handle_events();
        if (!server) {
            server = listener->accept();
            // Production keeps this handle at accept time, before handshake
            // completion. It must receive the same secrets as a later lookup.
            if (server) early_keylog = server->keylog();
        }
        if (server) SSL_do_handshake(server->handle_native());
        SSL_handle_events(client.get());
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_TRUE(SSL_is_init_finished(client.get())) << quic::openssl_error_stack();
    ASSERT_NE(server, nullptr) << quic::openssl_error_stack();
    ASSERT_TRUE(SSL_is_init_finished(server->handle_native())) << quic::openssl_error_stack();
    EXPECT_EQ(server->negotiated_alpn(), "h3");

    // Internal retention must not depend on the optional SSLKEYLOGFILE lab aid.
    auto const keylog = server->keylog();
    ASSERT_NE(keylog, nullptr);
    ASSERT_EQ(early_keylog, keylog);
    auto const secrets = keylog->snapshot();
    EXPECT_FALSE(secrets.empty());
    EXPECT_TRUE(std::any_of(secrets.begin(), secrets.end(), [](auto const& line) {
        return line.rfind("SERVER_HANDSHAKE_TRAFFIC_SECRET ", 0) == 0;
    }));

    // Queue one complete DSB before attaching PcapLog. The session journal
    // emits secrets before the buffered handshake packets, matching the
    // production pre-policy capture path.
    std::string embedded_keylog;
    for (auto const& line : secrets) {
        embedded_keylog.append(line);
        embedded_keylog.push_back('\n');
    }
    buffer secret(embedded_keylog.data(), embedded_keylog.size());
    journal->write_secret(socle::traffic_secret_format::tls_key_log, secret);
    ASSERT_TRUE(journal->install(capture));

    auto client_connection = std::make_shared<quic::openssl_connection>(std::move(client));
    std::shared_ptr<quic::openssl_connection> server_connection(std::move(server));
    auto const client_flow = client_connection->open_flow(mf::direction::bidirectional);
    ASSERT_NE(client_flow.generation, 0U) << quic::openssl_error_stack();
    mf::MFFlowCom client_com(client_connection, client_flow);
    static constexpr char message[] = "smithproxy-quic";

    // The independent client/upstream engine follows the same explicit rule:
    // writes and readiness queries must not send the new stream by themselves.
    // The receive loop below then proves that the owner's transport tick does.
    ASSERT_EQ(client_com.write(client_com.token(), message, sizeof(message) - 1, 0),
              static_cast<ssize_t>(sizeof(message) - 1));
    for (int pass = 0; pass < 8; ++pass) {
        client_connection->readable(client_flow);
        client_connection->writable(client_flow);
    }
    ASSERT_TRUE(listener->handle_events()) << listener->last_error();
    for (auto const& event : server_connection->drain_events()) {
        EXPECT_NE(event.type, mf::event_type::flow_open);
    }

    mf::flow_handle server_flow;
    std::unique_ptr<mf::MFFlowCom> server_com;
    std::string received;
    auto const stream_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < stream_deadline && received.empty()) {
        client_connection->drain_events();
        ASSERT_TRUE(listener->handle_events()) << listener->last_error();
        for (auto const& event : server_connection->drain_events()) {
            if (event.type == mf::event_type::flow_open && event.flow) {
                server_flow = *event.flow;
                server_com = std::make_unique<mf::MFFlowCom>(server_connection, server_flow);
            }
        }
        if (server_com) {
            char buffer[64] {};
            auto const read_size = server_com->read(server_com->token(), buffer, sizeof(buffer), 0);
            if (read_size > 0) received.assign(buffer, static_cast<std::size_t>(read_size));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_EQ(received, message);

    // Stream operations must not drive the listener's shared engine. Queue a
    // reply, repeatedly collect events, and verify only the listener send phase
    // releases it. This also catches a missing final tick before poll().
    ASSERT_TRUE(listener->finish_events());
    auto const before_reply = egress_datagrams;
    static constexpr char reply[] = "listener-owned-output";
    ASSERT_EQ(server_connection->write(server_flow, reply, sizeof(reply) - 1).size,
              sizeof(reply) - 1);
    for (int pass = 0; pass < 8; ++pass) server_connection->drain_events();
    ASSERT_TRUE(listener->flush_output(listener->current_peer(),
                                      listener->current_local()));
    EXPECT_EQ(egress_datagrams, before_reply);
    ASSERT_TRUE(listener->finish_events());
    EXPECT_GT(egress_datagrams, before_reply);
    std::string response;
    auto const reply_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (response.size() < sizeof(reply) - 1
           && std::chrono::steady_clock::now() < reply_deadline) {
        client_connection->drain_events();
        ASSERT_TRUE(listener->handle_events());
        char data[64] {};
        auto const read = client_connection->read(client_flow, data, sizeof(data));
        response.append(data, read.size);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_EQ(response, reply);

    ASSERT_EQ(client_connection->finish(client_flow), mf::io_status::ok);
    static constexpr char after_fin[] = "must-not-be-written";
    auto const rejected_after_fin = client_connection->write(
        client_flow, after_fin, sizeof(after_fin) - 1);
    EXPECT_EQ(rejected_after_fin.size, 0U);
    EXPECT_EQ(rejected_after_fin.status, mf::io_status::eof);

    bool saw_fin = false;
    auto const fin_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < fin_deadline && !saw_fin) {
        client_connection->drain_events();
        ASSERT_TRUE(listener->handle_events()) << listener->last_error();
        char byte = 0;
        auto const read_result = server_connection->read(server_flow, &byte, sizeof(byte));
        if (read_result.status == mf::io_status::eof) {
            for (auto const& event : server_connection->drain_events()) {
                if (event.type == mf::event_type::peer_fin && event.flow == server_flow) {
                    saw_fin = true;
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(saw_fin);

    auto const reset_flow = client_connection->open_flow(mf::direction::bidirectional);
    ASSERT_NE(reset_flow.generation, 0U);
    static constexpr char reset_payload[] = "reset-me";
    ASSERT_EQ(client_connection->write(reset_flow, reset_payload,
                                       sizeof(reset_payload) - 1).status,
              mf::io_status::ok);
    mf::flow_handle reset_peer_flow;
    auto const reset_open_deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < reset_open_deadline
           && reset_peer_flow.generation == 0) {
        client_connection->drain_events();
        ASSERT_TRUE(listener->handle_events()) << listener->last_error();
        for (auto const& event : server_connection->drain_events()) {
            if (event.type == mf::event_type::flow_open && event.flow) {
                reset_peer_flow = *event.flow;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_NE(reset_peer_flow.generation, 0U);
    ASSERT_EQ(client_connection->reset(reset_flow, 0x107), mf::io_status::ok);

    bool saw_reset = false;
    auto const reset_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < reset_deadline && !saw_reset) {
        client_connection->drain_events();
        ASSERT_TRUE(listener->handle_events()) << listener->last_error();
        for (auto const& event : server_connection->drain_events()) {
            if (event.type == mf::event_type::reset && event.flow == reset_peer_flow
                && event.protocol_error == 0x107) {
                saw_reset = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(saw_reset);
    EXPECT_FALSE(client_connection->contains(reset_flow));
    EXPECT_FALSE(server_connection->contains(reset_peer_flow));

    // tshark receives no external keylog file, so finding the encrypted
    // STREAM marker proves decryption from the PCAPNG DSB itself.
    ASSERT_TRUE(flush_capture_writer(*capture));
    auto const [status, stream_data] = tshark_quic_stream_data(capture_path);
    EXPECT_EQ(status, 0);
    EXPECT_NE(stream_data.find("736d69746870726f78792d71756963"), std::string::npos)
        << "tshark did not decrypt the smithproxy-quic STREAM payload";

    client_connection->close();
    server_connection->close();
    close(client_fd);
    close(server_fd);
    if (!::testing::Test::HasFailure()) ::unlink(capture_path.c_str());
}
#endif
