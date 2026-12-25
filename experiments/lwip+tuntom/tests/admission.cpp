#include "../packet_factory.hpp"
#include "tunnel.hpp"
#include "server.hpp"

#include <masterproxy.hpp>
#include <tcpcom.hpp>
#include <sys/resource.h>
#include <system_error>
#include <unistd.h>

namespace demo {

// Leave enough slots for the engine's first pair, but none for the host's
// duplicate. This scenario runs in its own short-lived process.
static void refuse_duplicate(PacketFactory& factory, TuntomAdapter& a) {

    a.input(syn);
    check(!factory.accept(), "premature accept");
    a.expect(syn | ack);

    int slots[2];
    rlimit limit{};
    check(getrlimit(RLIMIT_NOFILE, &limit) == 0, "getrlimit");
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, slots) == 0, "probe descriptor slots");
    const auto original = limit;
    limit.rlim_cur = slots[1] + 1;
    close(slots[0]);
    close(slots[1]);

    check(setrlimit(RLIMIT_NOFILE, &limit) == 0, "restrict descriptor limit");

    try {
        a.input(ack);
        factory.accept();
    } catch(const std::system_error& error) {
        check(setrlimit(RLIMIT_NOFILE, &original) == 0, "restore descriptor limit");

        if(error.code().value() == EMFILE) return;
        throw;
    }

    throw std::runtime_error("descriptor exhaustion did not prevent handoff");
}

// A bound but non-listening loopback port cannot accept this connection.
// An asynchronous ECONNREFUSED must not be mistaken for writable success.
static void connection_refused(TuntomAdapter& tunnel, PacketFactory& factory, MasterProxy& master) {

    Server offline;

    tunnel.input(syn);
    check(!factory.accept(), "early claim");
    tunnel.expect(syn | ack);
    tunnel.input(ack);
    auto pending = factory.accept();
    check(bool(pending), "missing proxy");

    auto& host = pending->responder();
    host.host("127.0.0.1");
    host.port(std::to_string(offline.port()));
    const int fd = host.connect();

    if(fd > 0) wait_for(fd, POLLOUT | POLLERR);

    try {
        pending->handoff(master);
    } catch(const std::logic_error&) {
        check(master.proxies().empty(), "failed connect reached master");
        pending.reset();
        tunnel.expect(rst | ack);
        return;
    }

    throw std::runtime_error("accepted a failed connection");
}

// Finish two handshakes on the same link without polling the factory.
// Dropping both pending proxies must cancel both flows before any connect.
static void accept_burst(PacketFactory& factory, TuntomAdapter& tunnel, Peer& peer) {

    for(unsigned i = 0; i < 2; ++i) {
        peer = originator(server + 3 + i);
        tunnel.input(syn);
        tunnel.expect(syn | ack);
        tunnel.input(ack);
    }

    unsigned count = 0;

    while(auto pending = factory.accept()) {
        const auto& source = pending->source();
        check(source.target_ip == htonl(server + 3 + count), "wrong pending destination");
        check(pending->responder().socket() == 0, "early connect");
        ++count;
    }

    check(count == 2, "pending proxy left behind");
    check(tunnel.output().size() == 2, "missing cancellation replies");
}

// Neither a denied connection nor a failed allocation may contact B.
void admission() {

    auto peer = originator();
    TuntomAdapter tunnel(peer, 1);
    Engine engine(target);
    tunnel.attach(engine);
    PacketFactory factory(engine);
    MasterProxy master(new TCPCom());

    tunnel.input(syn);
    check(!factory.accept(), "premature accept");
    tunnel.expect(syn | ack);
    tunnel.input(ack);
    auto pending = factory.accept();
    check(pending && tunnel.output().empty(), "unexpected IP output");
    check(pending->responder().socket() == 0, "premature outbound socket");

    bool refused = false;

    try {
        pending->handoff(master);
    } catch(const std::logic_error&) {
        refused = true;
    }

    check(refused && master.proxies().empty(), "premature handoff");
    const auto id = pending->source().id;
    pending.reset();
    check(!engine.release_original(id), "stale decision");
    tunnel.expect(rst | ack);

    peer = originator(server + 1);
    refuse_duplicate(factory, tunnel);
    check(!engine.active(), "claim not rolled back");
    tunnel.expect(rst | ack);

    peer = originator(server + 2);
    connection_refused(tunnel, factory, master);

    accept_burst(factory, tunnel, peer);
    check(!engine.active(), "pending flow leaked");
}

}
