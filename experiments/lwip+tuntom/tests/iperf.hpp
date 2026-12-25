#pragma once

#include "server.hpp"
#include "tunnel.hpp"
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <csignal>
#include <cstring>
#include <fcntl.h>

namespace demo {

// Each iperf control or data stream is a separate proxy owned by the master.
struct IperfFlow {
    MitmProxy& proxy;
    bool request_done = false;
    bool response_done = false;

    // Apply backpressure before reading a new block. Retry buffered writes.
    bool transfer(baseHostCX& from, baseHostCX& to, bool request, bool& done) {

        if(done) return false;

        if(!to.writebuf()->empty()) return to.write() > 0;

        pollfd input{from.socket(), POLLIN, 0};
        if(poll(&input, 1, 0) <= 0) return false;

        const auto count = from.read();
        if(count <= 0) {
            if(from.read_eof() || count == 0) {
                shutdown(to.socket(), SHUT_WR);
                done = true;
            }
            return false;
        }

        if(request) proxy.on_left_bytes(&from);
        else proxy.on_right_bytes(&from);

        to.write();
        return true;
    }

    // Give each direction one turn per pass.
    bool step() {

        auto& left = *proxy.ls().at(0);
        auto& right = *proxy.rs().at(0);
        const bool sent = transfer(left, right, true, request_done);
        const bool received = transfer(right, left, false, response_done);
        return sent || received;
    }
};

// The only permitted destination is the private namespace's loopback server.
inline void attach_iperf(PendingProxy& pending, MasterProxy& master, std::vector<IperfFlow>& flows) {

    auto& host = pending.responder();
    check(host.host() == "203.0.113.9" && host.port() == "8080", "iperf target");
    host.host("127.0.0.1");
    host.port("5201");
    const int fd = host.connect();
    check(fd > 0, "iperf connect");
    wait_for(fd, POLLOUT);
    flows.push_back({dynamic_cast<MitmProxy&>(pending.handoff(master))});
}

inline volatile std::sig_atomic_t stopping = 0;
inline void stop_iperf(int) { stopping = 1; }

// TUN supplies Linux TCP packets for the real iperf client only.
// The proxy still accepts plain IP buffers after the in-memory V5 round trip.
inline void iperf() {

    Socket device(open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC));
    ifreq config{};
    config.ifr_flags = IFF_TUN | IFF_NO_PI;
    std::strcpy(config.ifr_name, "vt0");
    check(ioctl(device.fd, TUNSETIFF, &config) == 0, "attach test TUN");

    auto peer = originator();
    TuntomAdapter tunnel(peer, 1);
    Engine engine(target);
    tunnel.attach(engine);
    PacketFactory factory(engine);
    MasterProxy master(new TCPCom());
    std::vector<IperfFlow> flows;
    std::signal(SIGTERM, stop_iperf);
    std::signal(SIGPIPE, SIG_IGN);
    uint64_t reads = 0, packets_in = 0, writes = 0, resets = 0;
    using Clock = std::chrono::steady_clock;
    Clock::time_point start{};
    unsigned failures = 0;
    std::cout << "ready" << std::endl;

    while(!stopping) {
        bool active = false;

        // Limit each burst so reverse traffic and timers cannot starve.
        for(int i = 0; i < 32; ++i) {
            Bytes packet(1500);
            ++reads;
            const auto count = read(device.fd, packet.data(), packet.size());
            if(count < 0) {
                const bool retry = errno == EAGAIN || errno == EINTR;
                check(retry, "read test TUN");
                break;
            }

            check(count > 0, "TUN EOF");
            if(!packets_in) {
                start = Clock::now();
                reads = 1;
            }

            ++packets_in;
            active = true;
            packet.resize(count);
            if(count < 40 || packet[0] != 0x45 || packet[9] != 6) continue;

            if(packet[33] & rst) {
                ++resets;
                const std::chrono::duration<double> elapsed = Clock::now() - start;
                std::cout << "client_rst=" << get16(packet, 20) << " at=" << elapsed.count() << std::endl;
            }
            tunnel.inject(std::move(packet));
        }

        while(auto pending = factory.accept()) {
            std::cout << "client_port=" << pending->source().source_port << std::endl;
            attach_iperf(*pending, master, flows);
        }

        engine.step();
        for(auto& flow : flows) active |= flow.step();
        if(active) engine.step();

        if(failures != engine.failures()) {
            failures = engine.failures();
            const std::chrono::duration<double> elapsed = Clock::now() - start;
            std::cout << "engine_error_at=" << elapsed.count() << std::endl;
        }

        for(const auto& data : tunnel.output()) {
            ++writes;
            active = true;
            const auto count = write(device.fd, data.data(), data.size());
            check(count == static_cast<ssize_t>(data.size()), "write test TUN");
        }

        if(!active) {
            pollfd input{device.fd, POLLIN, 0};
            poll(&input, 1, 1);
        }
    }

    const std::chrono::duration<double> elapsed = Clock::now() - start;
    std::cout << "calls=" << reads + writes << " reads=" << reads << " packets_in=" << packets_in
              << " writes=" << writes << " resets=" << resets << " seconds=" << elapsed.count() << std::endl;
    std::cout << "flows=" << flows.size() << " splits=" << tunnel.split_count() << " failures=" << engine.failures() << std::endl;
}

}
