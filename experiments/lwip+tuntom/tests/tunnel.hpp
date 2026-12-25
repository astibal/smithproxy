#pragma once

#include "peers.hpp"
#include <src/protocol.hpp>
#include <src/fragmentation.hpp>
#include <src/reassembly.hpp>
#include <src/replay.hpp>
#include <openssl/rand.h>
#include <utility>
#include <cstdlib>

namespace demo {

// Each direction has its own disposable key. No tunnel secrets or live sockets.
struct TestKeys {
    tuntom::Secret<tuntom::ascon::key_size> inbound, outbound;

    TestKeys() {

        for(auto* key : {&inbound.bytes, &outbound.bytes})
            check(RAND_bytes(key->data(), key->size()) == 1, "test key generation");
    }
};

// A single established V5 link, with both ends in this process. The wire
// carries actual encrypted DATA frames. Only complete IP packets reach lwIP.
class TuntomAdapter final : public Adapter {
public:
    explicit TuntomAdapter(Peer& peer, uint16_t id, const TestKeys& keys = TestKeys{})
        : peer_(peer), remote_(id, keys.inbound.bytes, keys.outbound.bytes, true),
          local_(id, keys.outbound.bytes, keys.inbound.bytes, true) {}

    // External IP peers handle their own TCP framing, ACKs and sequence numbers.
    Bytes transit(Bytes packet, bool inbound) {

        if(raw_control_) return packet;

        if(limit_mtu_ && packet.size() > fragment_capacity + extension)
            return split_packet(packet, inbound);

        if(inbound) return decode(local_, local_rx_, encode(remote_, std::move(packet)));
        return decode(remote_, remote_rx_, encode(local_, std::move(packet)));
    }

    size_t split_count() const { return splits_; }

    LinkType type() const override { return LinkType::ip; }
    size_t mtu() const override { return 1500; }

    void attach(Engine& engine, Side side = Side::originator) {

        interface_ = &engine.attach(*this, side);
    }

    // The local V5 endpoint passes only reassembled IP to VTCP.
    bool inject(Bytes packet) {

        return interface_->input(transit(std::move(packet), true));
    }

    void input(uint8_t flags, std::string_view text = {}) {

        check(inject(peer_.segment(flags, text)), "tunnel input");
    }

    // Complete the reverse trip before the simulated remote peer reads.
    size_t transmit(std::vector<Bytes>& packets) override {

        for(auto& packet : packets)
            received_.push_back(transit(std::move(packet), false));

        return packets.size();
    }

    std::vector<Bytes> output() {

        check(interface_->flush(), "tunnel blocked");
        return std::exchange(received_, {});
    }

    // Drain one TCP reply through the reverse V5 direction.
    std::string expect(uint8_t flags) {

        return receive(output(), flags);
    }

    std::string receive(std::vector<Bytes> packets, uint8_t flags) {

        check(!packets.empty(), "missing output packet");
        if(flags != ack) check(packets.size() == 1, "unexpected handshake packets");

        // A timer or window update may send a standalone ACK before data.
        // Validate every IP packet, including the sequence of empty ACKs.
        std::string payload;

        for(const auto& packet : packets)
            payload += peer_.receive(packet, flags);

        return payload;
    }

private:
    // The test uses complete DATA frames within the tunnel MTU.
    Bytes encode(tuntom::ProtocolV5& protocol, Bytes ip) {

        tuntom::Packet packet;
        packet.sequence = sequence_.next();
        packet.original_length = ip.size();
        packet.payload = std::move(ip);
        return protocol.encode(packet);
    }

    // Mirror the receive boundary immediately before device delivery.
    struct Receiver {
        tuntom::ReplayWindow replay;
        tuntom::Reassembler reassembly{1500};
    };

    // Model IPv4/UDP transport without a relay. Only the test peer sees fragments.
    static constexpr size_t outer_headers = 20 + tuntom::udp_header_size;
    static constexpr size_t fragment_capacity = 1500 - outer_headers - tuntom::protocol_fragment_v5_size;
    static constexpr size_t extension = tuntom::protocol_fragment_v5_size - tuntom::protocol_header_v5_size;
    const bool limit_mtu_ = std::getenv("VTCP_MTU1500") != nullptr;
    size_t splits_ = 0;

    // Use the production fragment plan and verify the wire budget per frame.
    Bytes split_packet(const Bytes& ip, bool inbound) {

        auto& sender = inbound ? remote_ : local_;
        auto& receiver = inbound ? local_ : remote_;
        auto& rx = inbound ? local_rx_ : remote_rx_;
        const auto plan = tuntom::make_v5_fragment_plan(ip.size(), fragment_capacity);
        tuntom::Packet fragment;
        fragment.message_id = ++splits_;
        fragment.original_length = ip.size();

        Bytes complete;
        size_t offset = 0;

        for(size_t i = 0; i < plan.count; ++i) {
            const size_t size = plan.base_size + (i < plan.larger_fragments);
            fragment.sequence = sequence_.next();
            fragment.fragment_offset = offset;
            fragment.payload.assign(ip.begin() + offset, ip.begin() + offset + size);
            offset += size;

            const auto wire = sender.encode(fragment);
            check(wire.size() + outer_headers <= 1500, "transport MTU");
            const bool ready = accept_frame(receiver, rx, wire, complete);
            check(ready == (i + 1 == plan.count), "fragment completion");
        }

        check(complete == ip, "reassembled packet mismatch");
        return complete;
    }

    // Authenticate before advancing the replay window or submitting a fragment.
    static bool accept_frame(tuntom::ProtocolV5& protocol, Receiver& rx, const Bytes& wire, Bytes& ip) {

        tuntom::Packet packet;
        check(protocol.decode(wire.data(), wire.size(), packet), "V5 decode");
        check(packet.type == tuntom::PacketType::data, "expected DATA");
        check(rx.replay.accept(packet.sequence), "unexpected duplicate");

        return rx.reassembly.accept(packet, ip);
    }

    static Bytes decode(tuntom::ProtocolV5& protocol, Receiver& rx, const Bytes& wire) {

        Bytes ip;
        check(accept_frame(protocol, rx, wire, ip), "expected a complete IP packet");
        return ip;
    }

    // Benchmark control only. Keep the same TCP packets and proxy callbacks.
    const bool raw_control_ = std::getenv("VTCP_RAW_CONTROL") != nullptr;
    Interface* interface_ = nullptr;
    std::vector<Bytes> received_;
    Peer& peer_;
    tuntom::ProtocolV5 remote_, local_;
    tuntom::SequenceGenerator sequence_;
    Receiver local_rx_, remote_rx_;
};

}
