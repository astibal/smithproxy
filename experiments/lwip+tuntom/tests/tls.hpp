#pragma once

#include "tunnel.hpp"
#include "benchmark.hpp"
#include <sslmitmcom.hpp>
#include <ossl_util.hpp>
#include <proxy/mitmproxy.hpp>
#include <openssl/err.h>
#include <fcntl.h>

namespace demo {

// Trust the temporary test CA for this process only.
inline void init_tls(const std::string& path) {

    auto& factory = SSLFactory::factory();
    factory.certs_path() = path + "/";
    factory.ca_file() = path + "/ca-cert.pem";
    factory.ca_path().clear();
    factory.init();
}

// A tunnel peer exchanges TLS records via memory BIOs. The loopback server
// uses OpenSSL directly on the accepted kernel descriptor.
class TlsPeer {
    socle::ossl::ssl_ctx_ptr ctx_;
    socle::ossl::ssl_ptr ssl_{nullptr, SSL_free};

public:
    // The test client verifies both the issuing CA and the DNS name.
    TlsPeer(const std::string& path, bool client_side, int fd = -1)
        : ctx_(SSL_CTX_new(TLS_method()), SSL_CTX_free) {

        auto* ctx = ctx_.get();
        check(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION), "TLS context");

        if(client_side) {
            check(SSL_CTX_load_verify_locations(ctx, (path + "/ca-cert.pem").c_str(), nullptr), "CA");
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        } else {
            check(SSL_CTX_use_certificate_file(ctx, (path + "/peer-cert.pem").c_str(), SSL_FILETYPE_PEM), "cert");
            check(SSL_CTX_use_PrivateKey_file(ctx, (path + "/peer-key.pem").c_str(), SSL_FILETYPE_PEM), "key");
        }

        ssl_.reset(SSL_new(ctx));
        auto* ssl = ssl_.get();
        check(ssl, "TLS peer");

        if(fd >= 0) {
            check(fcntl(fd, F_SETFL, O_NONBLOCK) == 0, "nonblocking server");
            check(SSL_set_fd(ssl, fd), "server socket");
        } else {
            SSL_set0_rbio(ssl, BIO_new(BIO_s_mem()));
            SSL_set0_wbio(ssl, BIO_new(BIO_s_mem()));
            check(SSL_get_rbio(ssl) && SSL_get_wbio(ssl), "TLS BIO");
        }

        if(client_side) {
            SSL_set_connect_state(ssl);
            check(SSL_set_tlsext_host_name(ssl, "endpoint.test"), "SNI");
            check(SSL_set1_host(ssl, "endpoint.test"), "hostname");
        } else SSL_set_accept_state(ssl);
    }

    bool ready() const { return SSL_is_init_finished(ssl_.get()); }

    // Advance one nonblocking handshake.
    void advance() {

        if(ready()) return;
        ERR_clear_error();
        const int result = SSL_do_handshake(ssl_.get());

        if(result != 1) retry(result);
    }

    // Surface terminal OpenSSL errors before any further calls.
    void retry(int result) {

        const auto error = SSL_get_error(ssl_.get(), result);
        const bool waiting = error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;

        if(!waiting) {
            ERR_print_errors_fp(stderr);
            throw std::runtime_error("TLS peer failure");
        }
    }

    void send(std::string_view text) {
        check(SSL_write(ssl_.get(), text.data(), text.size()) == int(text.size()), "TLS write");
    }

    // The test sender writes exactly one small application record.
    bool received(std::string_view expected) {

        char bytes[1500];
        ERR_clear_error();
        const int count = SSL_read(ssl_.get(), bytes, sizeof(bytes));

        if(count <= 0) {
            retry(count);
            return false;
        }
        check(std::string_view(bytes, count) == expected, "TLS plaintext");
        return true;
    }

    // Carry one TLS chunk or a standalone TCP ACK through V5.
    void pump(TuntomAdapter& tunnel) {

        auto packets = tunnel.output();
        std::string payload;

        if(!packets.empty()) payload = tunnel.receive(std::move(packets), ack);

        if(!payload.empty()) {
            auto* input = SSL_get_rbio(ssl_.get());
            check(BIO_write(input, payload.data(), payload.size()) == int(payload.size()), "TLS input");
        }

        auto* output = SSL_get_wbio(ssl_.get());
        const bool pending = BIO_ctrl_pending(output) > 0;

        if(payload.empty() && !pending) return;

        char chunk[1440];
        int size = pending ? BIO_read(output, chunk, sizeof(chunk)) : 0;
        check(size >= 0, "TLS output");
        tunnel.input(ack, {chunk, size_t(size)});
    }
};

// Inspect the plaintext before invoking the actual Smithproxy callbacks.
inline bool relay(MitmProxy& proxy, baseHostCX& from, baseHostCX& to, bool request,
                  std::string_view expected) {

    from.read();
    auto* buffer = from.readbuf();
    if(buffer->empty()) return false;
    const auto* data = reinterpret_cast<const char*>(buffer->data());
    check(std::string_view(data, buffer->size()) == expected, "proxy plaintext");
    if(request) proxy.on_left_bytes(&from);
    else proxy.on_right_bytes(&from);
    check(to.write() == static_cast<ssize_t>(expected.size()), "proxy TLS write");
    return true;
}

// Keep the packet pumps and both endpoints alive across measured exchanges.
struct TlsLink {
    Engine& engine;
    MitmProxy& proxy;
    TuntomAdapter& ingress;
    TuntomAdapter* egress;
    TlsPeer& origin;
    TlsPeer& destination;
    baseHostCX& left;
    baseHostCX& right;

    // Drive both directions on the owner thread.
    void pump() {

        origin.advance();
        destination.advance();
        origin.pump(ingress);

        if(egress) destination.pump(*egress);
        engine.step();
    }

    // One request and one response on an already authenticated connection.
    void operator()() {

        origin.send("ping");
        bool forwarded = false, replied = false, returned = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

        while(std::chrono::steady_clock::now() < deadline) {
            pump();

            if(!forwarded) forwarded = relay(proxy, left, right, true, "ping");
            if(forwarded && !replied && destination.received("ping")) {
                destination.send("pong");
                replied = true;
            }
            if(replied && !returned) returned = relay(proxy, right, left, false, "pong");

            if(returned && origin.received("pong")) return;
        }

        throw std::runtime_error("TLS exchange timeout");
    }
};

// Verify each numbered application record at the proxy and final peer.
struct TlsStream {
    TlsLink& link;
    bool upload;

    void stream(std::string_view bytes) {

        auto& sender = upload ? link.origin : link.destination;
        auto& receiver = upload ? link.destination : link.origin;
        auto& from = upload ? link.left : link.right;
        auto& to = upload ? link.right : link.left;

        sender.send(bytes);
        bool forwarded = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

        while(std::chrono::steady_clock::now() < deadline) {
            link.pump();

            if(!forwarded) forwarded = relay(link.proxy, from, to, upload, bytes);
            if(forwarded && receiver.received(bytes)) return;
        }

        throw std::runtime_error("TLS block timeout");
    }
};

// Exactly one endpoint is active on the responder side.
struct TlsRoute {
    TuntomAdapter* tunnel;
    int fd;
};

// Establish both legs before timing. A separate process owns each test CA.
inline void tls_exchange(const std::string& path, Engine& engine, MitmProxy& proxy,
                         TuntomAdapter& ingress, TlsRoute route, const std::string& section) {

    auto* egress = route.tunnel;
    TlsPeer origin(path, true);
    TlsPeer destination(path, false, route.fd);
    auto& left = *proxy.ls().at(0);
    auto& right = *proxy.rs().at(0);
    auto& a = dynamic_cast<SSLMitmCom&>(*left.com());
    auto& b = dynamic_cast<SSLMitmCom&>(*right.com());
    b.opt.ct_enable = false; // Disposable private CA, no public transparency log.
    b.opt.cert.failed_check_replacement = false;
    check(b.upgrade_client_socket(right.socket()) >= 0, "TLS upgrade");

    TlsLink link{engine, proxy, ingress, egress, origin, destination, left, right};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    while(std::chrono::steady_clock::now() < deadline) {
        link.pump();

        if(!b.com_status()) right.read();

        if(!b.com_status()) continue;

        if(!a.com_status()) left.read();

        if(!a.com_status() || !origin.ready() || !destination.ready()) continue;

        check(a.get_sni() == "endpoint.test" && b.get_sni() == a.get_sni(), "SNI propagation");
        check(SSL_get_verify_result(b.get_SSL()) == X509_V_OK, "upstream trust");
        check(!b.verify_bitcheck(SSLCom::verify_status_t::VRF_HOSTNAME_FAILED), "upstream name");

        if(section == "tls-upload" || section == "tls-download") {
            link();
            TlsStream stream{link, section == "tls-upload"};
            throughput(section.c_str(), stream);
        } else if(section == "tls-bench" || section == "tls-bench-symmetric")
            benchmark(egress ? "tls-symmetric" : "tls", link);
        else link();

        std::cout << SSL_get_version(a.get_SSL()) << " -> MitmProxy -> "
                  << SSL_get_version(b.get_SSL()) << " verified ping/pong\n";
        return;
    }

    throw std::runtime_error("TLS handshake timeout");
}

}
