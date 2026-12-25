#include "peers.hpp"
#include <arpa/inet.h>
#include <array>
#include <utility>
#include <barrier>
#include <chrono>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <sys/resource.h>
#include <poll.h>
#include <unistd.h>

namespace {

using namespace demo;
using namespace std::chrono_literals;

// Stand in for a link whose writable capacity can change between bursts.
struct Capture : Adapter {
    LinkType kind = LinkType::ip;
    size_t limit = 512;
    size_t ip_mtu = 1500;
    std::vector<Bytes> packets;

    LinkType type() const override { return kind; }
    size_t mtu() const override { return ip_mtu; }

    size_t transmit(std::vector<Bytes>& batch) override {

        const auto count = std::min(limit, batch.size());

        for(size_t i = 0; i < count; ++i)
            packets.push_back(std::move(batch[i]));

        return count;
    }
};

// The synthetic transport and the stack share the test owner's thread.
struct Fixture {
    Capture wire;
    Engine engine;
    Interface& link;

    explicit Fixture(uint16_t port, int buffer = 0)
        : engine(port, buffer), link(engine.attach(wire)) {}

    std::vector<Bytes> output() {

        check(link.flush(), "unexpected backpressure");
        return std::exchange(wire.packets, {});
    }
};

// Feed raw IP directly, without the V5 harness.
struct ScriptedPeer : Peer {
    Fixture& fixture;

    void send_segment(uint8_t flags, std::string_view text = {}, int offset = 0) {

        check(fixture.link.input(segment(flags, text, offset)), "IP input");
    }

    std::string expect(uint8_t flags) {

        auto packets = fixture.output();
        check(packets.size() == 1, "expected exactly one output packet");
        return receive(packets.front(), flags);
    }
};

// Check that peeking does not remove any bytes from the client stream.
void read_stream(int fd, std::string_view expected) {

    char data[256];
    const auto size = static_cast<ssize_t>(expected.size());
    check(recv(fd, data, sizeof(data), MSG_PEEK) == size, "peek size");
    check(read(fd, data, sizeof(data)) == size, "read size");
    check(std::string_view(data, size) == expected, "stream contents");
}

// Exercise the sole lwIP connection independently of the outbound server.
struct Connection {
    Fixture& fixture;
    ScriptedPeer a;

    explicit Connection(Fixture& stack, uint32_t host = server)
        : fixture(stack), a{originator(host), stack} {}

    // Deliver optional application bytes on the final handshake ACK.
    Session begin(std::string_view early = {}) {

        a.send_segment(syn);
        a.expect(syn | ack);
        a.send_segment(ack, early);
        auto claim = fixture.engine.accept();
        check(claim && !fixture.engine.accept(), "expected exactly one claim");

        const bool addresses = claim->source_ip == htonl(client) && claim->target_ip == htonl(a.remote);
        const bool ports = claim->source_port == source && claim->target_port == target;
        check(addresses && ports, "original client tuple");
        return *claim;
    }

    // Force reassembly before reading, then close one direction at a time.
    void exchange() {

        const auto s = begin();

        a.send_segment(ack, "world", 6);
        a.expect(ack);
        fixture.engine.step();
        char byte;
        check(read(s.left, &byte, 1) < 0 && errno == EAGAIN, "gap leaked");

        a.send_segment(ack, "hello ");
        a.seq += 5;
        a.send_segment(ack, "hello world", -11);
        fixture.engine.step();
        read_stream(s.left, "hello world");
        fixture.output(); // A can receive immediate or delayed duplicate ACKs.
        check(write(s.left, "response", 8) == 8, "queue response");
        fixture.engine.step();
        check(a.expect(ack) == "response", "reply");

        a.send_segment(fin | ack);
        fixture.engine.step();
        check(read(s.left, &byte, 1) == 0, "client EOF");
        fixture.output();
        shutdown(s.left, SHUT_WR);
        fixture.engine.step();
        a.expect(fin | ack);
        a.send_segment(ack);
        fixture.engine.step();
        check(fixture.engine.active() == 0 && !fixture.engine.failures(), "graceful teardown");
    }

    // Silently drop a data segment. Only the monotonic timer can retry it.
    void loss() {

        const auto s = begin();
        check(write(s.left, "retry", 5) == 5, "queue retry");
        fixture.engine.step();
        const auto first = a.next;
        check(a.expect(ack) == "retry", "first transmission");
        a.next = first;

        const auto deadline = std::chrono::steady_clock::now() + 8s;

        while(std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(10ms);
            fixture.engine.step();
            auto packets = fixture.output();

            if(packets.empty()) continue;

            check(a.receive(packets.at(0), ack) == "retry", "retransmit");
            a.send_segment(ack);
            return;
        }

        throw std::runtime_error("retransmission timeout");
    }

    // Withhold all application reads while the originator fills its window.
    void pressure() {

        const auto s = begin();
        const std::string chunk(1000, 'x');
        size_t accepted = 0;
        bool closed = false;

        for(int i = 0; i < 500 && !closed; ++i) {
            a.send_segment(ack, chunk);
            fixture.engine.step();

            for(const auto& packet : fixture.output()) {
                accepted = get32(packet, 28) - 1001;
                closed = get16(packet, 34) == 0;
            }
        }

        check(closed && accepted > 0, "window did not close");
        std::string received;
        char data[4096];

        for(int round = 0; round < 500 && received.size() < accepted; ++round) {
            const auto count = read(s.left, data, sizeof(data));

            if(count > 0) received.append(data, count);
            fixture.engine.step();
        }

        check(received == std::string(accepted, 'x'), "data after backpressure");
        const auto updates = fixture.output();
        check(!updates.empty() && get16(updates.back(), 34) > 0, "window update");
    }
};

// Keep the same client endpoint across all tuples. With one bucket this
// exercises removal of the first, interior and final PCB in a single run.
void index_test(Fixture& fixture) {

    constexpr unsigned count = 32;
    for(unsigned round = 0; round < 2; ++round) {
        std::vector<Connection> links;
        links.reserve(count);
        std::array<Session, count> sessions{};

        for(unsigned i = 0; i < count; ++i) {
            links.emplace_back(fixture, server + i);
            sessions[i] = links.back().begin();
        }

        // Reset in a different order each round. The next round reuses
        // every tuple, including the last cached match.
        for(unsigned step = 0; step < count; ++step) {
            const unsigned victim = (step * 13 + round) % count;
            links[victim].a.send_segment(rst | ack);
            fixture.engine.step();
            sessions[victim].left = -1;
            check(fixture.engine.active() == count - step - 1, "wrong flow count");

            for(unsigned i = 0; i < count; ++i) {
                if(sessions[i].left < 0) continue;

                const auto tag = std::to_string(i);
                links[i].a.send_segment(ack, tag);
                fixture.engine.step();
                read_stream(sessions[i].left, tag);
            }

            fixture.output(); // Discard delayed ACKs before reusing the tuples.
        }

        check(fixture.engine.failures() == (round + 1) * count, "unexpected reset count");
    }
}

// A second connection uses the same client endpoint but another server.
void reset_test(Fixture& fixture) {

    Connection first(fixture);
    const auto live = first.begin();
    Connection second(fixture, server + 1);
    const auto stale = second.begin();
    second.a.send_segment(rst | ack);
    fixture.engine.step();

    check(fixture.engine.active() == 1 && !fixture.engine.cancel(stale.id), "flow isolation");
    check(fixture.engine.failures() == 1, "peer reset");
    check(write(live.left, "ok", 2) == 2, "surviving flow");
    fixture.engine.step();
    check(first.a.expect(ack) == "ok", "surviving stream");

    first.a.send_segment(rst | ack);
    fixture.engine.step();
    check(fixture.engine.failures() == 2 && !fixture.engine.active(), "reset cleanup");
}

// A socketpair needs two free descriptors. Leave only one before accepting.
// Only this test process changes its soft limit, restoring it before retry.
void limits_test(Fixture& fixture) {

    Connection refused(fixture);
    refused.a.send_segment(syn);
    refused.a.expect(syn | ack);
    struct rlimit original{};
    check(getrlimit(RLIMIT_NOFILE, &original) == 0, "getrlimit");

    int probe[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, probe) == 0, "probe pair");
    auto limited = original;
    limited.rlim_cur = probe[0] + 1;
    close(probe[0]);
    close(probe[1]);

    check(setrlimit(RLIMIT_NOFILE, &limited) == 0, "lower limit");
    refused.a.send_segment(ack);
    check(!fixture.engine.accept(), "socketpair should fail");
    check(setrlimit(RLIMIT_NOFILE, &original) == 0, "restore limit");
    check(fixture.engine.failures() == 1 && fixture.engine.active() == 0, "partial setup");
    fixture.output();

    for(unsigned i = 0; i < 64; ++i) {
        Connection link(fixture, server + i + 1);
        link.begin();
    }

    Connection extra(fixture, server + 70);
    extra.a.send_segment(syn);
    extra.a.expect(syn | ack);
    extra.a.send_segment(ack);
    fixture.engine.step();
    check(fixture.engine.failures() == 2 && fixture.engine.active() == 64, "flow cap");
}

// Reject invalid topologies without reserving either interface slot.
void topology_test() {

    Capture client_link, server_link;
    Engine engine(target);
    bool missing_originator = false;

    try {
        engine.attach(server_link, Side::responder);
    } catch(const std::logic_error&) {
        missing_originator = true;
    }

    check(missing_originator, "responder accepted before originator");
    auto& ingress = engine.attach(client_link);
    bool invalid_side = false;

    try {
        engine.attach(server_link, static_cast<Side>(99));
    } catch(const std::invalid_argument&) {
        invalid_side = true;
    }

    check(invalid_side, "unknown side accepted as responder");
    auto& egress = engine.attach(server_link, Side::responder);
    check(ingress.id() != egress.id(), "interface slots overlap");
}

// Check metadata and buffer identity while the borrowed view is live.
struct ProtocolProbe final : Capture {
    Bytes packet;
    unsigned network = 0, transport = 0;

    void unknown_network(uint8_t version, PacketView view) override {

        check(version == 7, "unexpected IP version");
        check(view.data == packet.data() && view.size == packet.size(), "network view");
        ++network;
    }

    void unknown_transport(IpVersion version, uint8_t protocol, PacketView view) override {

        check(view.data == packet.data() && view.size == packet.size(), "transport view");
        check(static_cast<uint8_t>(version) == packet[0] >> 4, "wrong family");
        check(protocol == 253, "unexpected protocol");
        ++transport;
    }
};

// Known stubs stay silent. Other discriminators notify only their own layer.
void protocol_test() {

    ProtocolProbe probe;
    Engine engine(target);
    auto& link = engine.attach(probe);
    auto& packet = probe.packet;

    packet = {0x70};
    check(!link.input(packet) && probe.network == 1, "unknown network");

    packet = {0x60};
    check(!link.input(packet), "truncated IPv6");
    packet.resize(60);
    packet[6] = 6;
    check(!link.input(packet), "TCP/IPv6 stub");
    packet[6] = 17;
    check(!link.input(packet), "UDP/IPv6 stub");
    packet[6] = 253;
    check(!link.input(packet) && probe.transport == 1, "IPv6 next header");

    packet = originator().segment(syn);
    packet[9] = 17;
    check(!link.input(packet), "UDP/IPv4 stub");
    packet[9] = 253;
    check(!link.input(packet) && probe.transport == 2, "IPv4 protocol");

    check(probe.network == 1, "spurious network hook");
    check(link.flush() && probe.packets.empty(), "unexpected output");
    check(!engine.active() && !engine.accept(), "unexpected session");
}

// Invalid attachments leave the existing interface untouched.
void check_attachment_errors(Engine& engine, Capture& wire) {

    bool duplicate = false;

    try {
        engine.attach(wire);
    } catch(const std::logic_error&) {
        duplicate = true;
    }

    check(duplicate, "duplicate attachment");

    Capture unsupported;
    unsupported.ip_mtu = 0;
    bool invalid_mtu = false;

    try {
        engine.attach(unsupported, Side::responder);
    } catch(const std::invalid_argument&) {
        invalid_mtu = true;
    }

    check(invalid_mtu, "zero MTU");
    unsupported.ip_mtu = 1500;
    unsupported.kind = LinkType::ethernet;

    try {
        engine.attach(unsupported, Side::responder);
    } catch(const std::invalid_argument&) {
        return;
    }

    throw std::runtime_error("unexpected Ethernet support");
}

// A blocked SYN-ACK and a partial batch must preserve ordering. Both
// handshakes complete before the owner takes the first session.
void adapter_test(Fixture& fixture) {

    auto& link = fixture.link;
    auto& wire = fixture.wire;
    auto& engine = fixture.engine;
    auto first = originator();
    auto second = originator(server + 1);

    wire.limit = 0;
    check(link.input(first.segment(syn)), "first SYN");
    check(!link.flush() && wire.packets.empty(), "blocked adapter");
    check(link.input(second.segment(syn)), "second SYN");

    wire.limit = 1;
    check(!link.flush() && wire.packets.size() == 1, "partial batch");
    first.receive(wire.packets[0], syn | ack);
    check(link.flush() && wire.packets.size() == 2, "retry suffix");
    second.receive(wire.packets[1], syn | ack);

    check(link.input(first.segment(ack)), "first ACK");
    check(link.input(second.segment(ack)), "second ACK");
    unsigned count = 0;

    while(auto session = engine.accept()) {
        check(session->interface_id == link.id(), "interface lost");
        check(session->target_ip == htonl(server + count), "wrong session");
        ++count;
    }

    check(count == 2, "accept burst");

    check(!link.input(nullptr, 40), "null input");
    check(!link.input(Bytes(1501)), "oversized input");
    check(link.flush(), "empty flush");

    check_attachment_errors(engine, wire);
}

// Ignore corrupted inputs and retain first payload arriving on the final ACK.
void early_test(Fixture& fixture) {

    Bytes invalid(40);
    check(!fixture.link.input(invalid), "invalid IP");
    invalid[0] = 0x45;
    invalid[3] = 40;
    invalid[9] = 6;
    invalid[16] = 203;
    check(fixture.link.input(invalid), "checksum path");
    check(fixture.output().empty(), "bad checksum produced a reply");

    Connection link(fixture);
    const auto session = link.begin("early");
    fixture.engine.step();
    read_stream(session.left, "early");
}

// Accumulate nearly a whole TCP window before pumping into a small pair.
// New segments must fit in the already credited prefix of the RX buffer.
void partial_test(Fixture& fixture) {

    Connection link(fixture);
    const auto session = link.begin();
    std::string expected, actual;

    for(int i = 0; i < 23; ++i) {
        const std::string chunk(1000, 'A' + i);
        link.a.send_segment(ack, chunk);
        expected += chunk;
    }

    fixture.engine.step();
    pollfd ready{session.left, POLLIN, 0};
    check(poll(&ready, 1, 0) == 1 && (ready.revents & POLLIN), "descriptor readiness");

    char data[25000];
    const auto first = read(session.left, data, sizeof(data));
    check(first > 1000 && first < 23000, "expected a partial send");
    actual.append(data, first);

    link.a.send_segment(ack, std::string(1000, 'Z'));
    expected.append(1000, 'Z');

    for(int i = 0; i < 32 && actual.size() < expected.size(); ++i) {
        fixture.engine.step();
        const auto count = read(session.left, data, sizeof(data));

        if(count > 0) actual.append(data, count);
    }

    check(actual == expected, "corruption after partial send");

    // An application that refuses further input must not kill the process.
    shutdown(session.left, SHUT_RD);
    link.a.send_segment(ack, "last");
    fixture.engine.step();
    check(fixture.engine.failures() == 1 && fixture.engine.active() == 0, "broken pipe");
}

#ifdef VTCP_TEST_ISOLATION
// Give each copy identical addresses, ports, ISNs and local flow IDs.
// Keep all four sessions live before resetting exactly one of them.
void isolated_worker(unsigned index, std::barrier<>& gate) {

    try {
        Fixture fixture(target);
        Connection link(fixture);
        const auto session = link.begin();
        check(session.id == 1, "unexpected initial flow ID");
        gate.arrive_and_wait();

        const std::string tag = "worker-" + std::to_string(index);
        link.a.send_segment(ack, tag);
        fixture.engine.step();
        read_stream(session.left, tag);
        fixture.output();
        gate.arrive_and_wait();

        if(index == 0) {
            link.a.send_segment(rst | ack);
            fixture.engine.step();
            check(fixture.engine.failures() == 1 && !fixture.engine.active(), "reset not handled");
        }

        gate.arrive_and_wait();
        if(index == 0) return;

        const auto sent = write(session.left, tag.data(), tag.size());
        check(sent == static_cast<ssize_t>(tag.size()), "worker write");
        fixture.engine.step();
        check(link.a.expect(ack) == tag, "worker response");
        check(fixture.engine.failures() == 0 && fixture.engine.active() == 1, "reset crossed namespace");
    } catch(...) {
        gate.arrive_and_drop();
        throw;
    }
}

// Recreate the worker group in one process to exercise module teardown.
void isolation_test() {

    constexpr unsigned count = 4;
    for(unsigned round = 0; round < 4; ++round) {
        std::barrier gate(count);
        std::array<std::future<void>, count> workers;

        unsigned launched = 0;
        try {
            for(; launched < count; ++launched) {
                workers[launched] = std::async(std::launch::async, isolated_worker,
                                               launched, std::ref(gate));
            }
        } catch(...) {
            // Release already running peers if thread creation fails.
            for(unsigned i = launched; i < count; ++i) gate.arrive_and_drop();
            throw;
        }

        for(auto& worker : workers) worker.get();
    }

    std::cout << "dlmopen: 4 rounds x 4 concurrent engines, identical tuple, independent reset\n";
}
#endif

} // namespace

// Each ordinary scenario runs with a fresh engine.
int main(int argc, char** argv) {

    const std::string section = argc > 1 ? argv[1] : "stream";

    try {
#ifdef VTCP_TEST_ISOLATION
        if(section == "isolation") {
            isolation_test();
            std::cout << "suite=tcp section=isolation PASS\n";
            return 0;
        }
#endif
        if(section == "protocol") {
            protocol_test();
            std::cout << "suite=tcp section=protocol PASS\n";
            return 0;
        }

        if(section == "topology") {
            topology_test();
            std::cout << "suite=tcp section=topology PASS\n";
            return 0;
        }

        Fixture fixture(target, section == "partial" ? 4096 : 0);
        Connection link(fixture);

        if(section == "stream") link.exchange();
        else if(section == "index") index_test(fixture);
        else if(section == "adapter") adapter_test(fixture);
        else if(section == "loss") link.loss();
        else if(section == "reset") reset_test(fixture);
        else if(section == "partial") partial_test(fixture);
        else if(section == "limits") limits_test(fixture);
        else if(section == "early") early_test(fixture);
        else if(section == "pressure") link.pressure();
        else throw std::runtime_error("unknown section");

        std::cout << "suite=tcp section=" << section << " PASS\n";
    } catch(const std::exception& e) {
        std::cerr << "suite=tcp section=" << section << " FAIL " << e.what() << '\n';
        return 1;
    }
}
