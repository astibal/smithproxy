#include "packet_factory.hpp"
#include "tests/benchmark.hpp"
#include "tests/server.hpp"
#include "tests/tunnel.hpp"

#include <log/logger.hpp>
#include <masterproxy.hpp>
#include <proxy/mitmproxy.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <tcpcom.hpp>
#include <iostream>
#include "tests/tls.hpp"
#include "tests/iperf.hpp"

namespace demo {
void admission();
}

namespace {

using namespace demo;

// Only the demo owner maps the original destination to the isolated listener.
// An ordinary Smithproxy route can leave the host and port unchanged.
void connect_server(PendingProxy& pending, const Server& endpoint, bool tls) {

    auto& host = pending.responder();
    check(host.host() == "203.0.113.9" && host.port() == "8080", "original destination");
    check(host.socket() == 0 && endpoint.idle(), "premature outbound connection");

    host.host("127.0.0.1");
    host.port(std::to_string(endpoint.port()));
    // Defer TLS on both routes until the master owns the pair.
    auto& tcp = dynamic_cast<TCPCom&>(*host.com());
    const int fd = tls ? tcp.TCPCom::connect("127.0.0.1", host.port().c_str()) : host.connect();
    if(tls) host.socket(fd);
    check(fd > 0, "start TCP connect");
    wait_for(fd, POLLOUT);
}

// A second tunnel uses the same inner tuple, with the peer roles reversed.
struct Remote {
    Engine& engine;
    TuntomAdapter& tunnel;

    void connect(PendingProxy& pending) {

        const auto id = pending.source().id;
        check(engine.start_responder(id), "open second tunnel");
        check(engine.take_responder(id) < 0, "premature responder");
        tunnel.receive(tunnel.output(), syn);
        tunnel.input(syn | ack);
        tunnel.receive(tunnel.output(), ack);

        const int stream = engine.take_responder(id);
        check(stream > 0, "missing responder stream");
        pending.responder().socket(stream);
    }

    // Verify one complete block at the destination.
    void verify_block(std::string_view expected) {

        engine.step();
        check(tunnel.receive(tunnel.output(), ack) == expected, "stream mismatch");
        tunnel.input(ack);
    }

    void reply() {

        engine.step();
        check(tunnel.receive(tunnel.output(), ack) == "ping", "request mismatch");
        tunnel.input(ack, "pong");
        engine.step();
    }
};

// Both topologies drive exactly the same MitmProxy callbacks.
template<class Endpoint>
struct RoundTrip {
    PacketFactory& factory;
    Engine& engine;
    TuntomAdapter& tunnel;
    MitmProxy& proxy;
    Endpoint& endpoint;

    void forward(std::string_view bytes) {

        auto* left = proxy.ls().at(0);
        auto* right = proxy.rs().at(0);
        const auto size = static_cast<ssize_t>(bytes.size());

        tunnel.input(ack, bytes);
        check(!factory.accept(), "duplicate request flow");
        engine.step();
        check(left->read() == size, "read request");
        proxy.on_left_bytes(left);
        check(right->write() == size, "forward request");
    }

    // Drain pure ACKs without sending an application reply.
    void stream(std::string_view bytes) {

        forward(bytes);
        endpoint.verify_block(bytes);
        auto packets = tunnel.output();
        if(!packets.empty())
            check(tunnel.receive(std::move(packets), ack).empty(), "unexpected reverse data");
    }

    void operator()() {

        auto* left = proxy.ls().at(0);
        auto* right = proxy.rs().at(0);
        forward("ping");
        endpoint.reply();
        wait_for(right->socket(), POLLIN);
        check(right->read() == 4, "read response");
        proxy.on_right_bytes(right);
        check(left->write() == 4, "forward response");

        engine.step();
        check(tunnel.expect(ack) == "pong", "reply mismatch");
    }
};

// Upload uses RoundTrip::stream. For downloads the TCP server sends first.
struct Download {
    RoundTrip<Server>& link;

    void stream(std::string_view bytes) {

        auto* left = link.proxy.ls().at(0);
        auto* right = link.proxy.rs().at(0);
        const auto size = static_cast<ssize_t>(bytes.size());
        const int fd = link.endpoint.stream_fd();
        check(send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) == size, "server write");

        wait_for(right->socket(), POLLIN);
        check(right->read() == size, "download read");
        link.proxy.on_right_bytes(right);
        check(left->write() == size, "download forward");

        link.engine.step();
        check(link.tunnel.expect(ack) == bytes, "download mismatch");
        link.tunnel.input(ack);
    }
};

// Hand off the fully connected pair once, outside the measured interval.
template<class Endpoint>
void exercise(RoundTrip<Endpoint> link, const std::string& section) {

    auto& proxy = link.proxy;
    auto* left = proxy.ls().at(0);
    auto* right = proxy.rs().at(0);
    check(left->host() == "198.51.100.7", "client address");
    std::cout << left->host() << " -> MitmProxy -> " << right->host() << ':' << right->port() << '\n';

    if(section == "bulk" || section == "bulk-symmetric")
        throughput(section.c_str(), link);
    else if(section == "bench" || section == "bench-symmetric")
        benchmark(section.c_str(), link);
    else
        link();
}

// The owner chooses a route only after the client handshake.
void run_exchange(const std::string& section, const std::string& path) {

    // Scripted remote peers and the in-memory V5 links are test fixtures.
    auto client_peer = originator();
    TuntomAdapter tunnel(client_peer, 1);
    Peer server_peer{server, client, target, source, 8000};
    std::optional<TuntomAdapter> upstream;

    Engine engine(target);
    tunnel.attach(engine);
    const bool tls = !path.empty();
    PacketFactory factory(engine, tls ? Transport::tls : Transport::tcp);
    MasterProxy master(new TCPCom());

    tunnel.input(syn);
    check(!factory.accept(), "premature accept");
    tunnel.expect(syn | ack);
    tunnel.input(ack);
    auto pending = factory.accept();
    check(pending && tunnel.output().empty(), "accept client");

    const bool symmetric = section.find("symmetric") != std::string::npos;

    if(symmetric) {
        upstream.emplace(server_peer, 2);
        upstream->attach(engine, Side::responder);
        Remote endpoint{engine, *upstream};
        endpoint.connect(*pending);
        auto& proxy = dynamic_cast<MitmProxy&>(pending->handoff(master));
        pending.reset();

        if(tls) tls_exchange(path, engine, proxy, tunnel, {&endpoint.tunnel, -1}, section);
        else exercise(RoundTrip<Remote>{factory, engine, tunnel, proxy, endpoint}, section);
    } else {
        Server endpoint;
        endpoint.start();
        connect_server(*pending, endpoint, tls);
        endpoint.accept_client();
        auto& proxy = dynamic_cast<MitmProxy&>(pending->handoff(master));
        pending.reset();

        if(tls) tls_exchange(path, engine, proxy, tunnel, {nullptr, endpoint.stream_fd()}, section);
        else {
            RoundTrip<Server> link{factory, engine, tunnel, proxy, endpoint};

            if(section == "download") {
                link();
                Download download{link};
                throughput("download", download);
            } else exercise(link, section);
        }
    }

    check(master.proxies().size() == 1 && !engine.failures(), "proxy ownership or TCP failure");
}

}

// A single, process-local experiment. No daemon or TUN device.
int main(int argc, char** argv) {

    const std::string section = argc > 1 ? argv[1] : "exchange";

    try {
        Log::init();
        CfgFactory::init();

        const bool functional = section == "exchange" || section == "symmetric";
        const bool measured = section == "bench" || section == "bench-symmetric";

        const bool bulk = section == "download" || section == "bulk" || section == "bulk-symmetric";
        const bool tls = section == "tls-upload" || section == "tls-download" ||
                         section == "tls" || section == "tls-symmetric" ||
                         section == "tls-bench" || section == "tls-bench-symmetric";

        if(tls) {
            demo::check(argc == 3 && *argv[2], "expected disposable certificate directory");
            demo::init_tls(argv[2]);
            run_exchange(section, argv[2]);
        } else if(functional || measured || bulk) run_exchange(section, {});
        else if(section == "iperf") demo::iperf();
        else if(section == "admission") demo::admission();
        else throw std::invalid_argument("unknown section");

        std::cout << "suite=mitm section=" << section << " PASS\n";
    } catch(const std::exception& e) {
        std::cerr << "suite=mitm section=" << section << " FAIL " << e.what() << '\n';
        return 1;
    }
}
