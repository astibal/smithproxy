#pragma once

#include "../stack/engine.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <stdexcept>
#include <string>
#include <string_view>

namespace demo {

using namespace vtcp;
constexpr uint8_t fin = 1, syn = 2, rst = 4, ack = 16;
constexpr uint32_t client = 0xc6336407;
constexpr uint32_t server = 0xcb007109;
constexpr uint16_t source = 41000, target = 8080;

inline void check(bool ok, const char* message) {

    if(!ok) throw std::runtime_error(message);
}

inline void put16(Bytes& data, size_t pos, uint16_t value) {

    data[pos] = value >> 8;
    data[pos + 1] = value;
}

inline void put32(Bytes& data, size_t pos, uint32_t value) {

    put16(data, pos, value >> 16);
    put16(data, pos + 2, value);
}

inline uint16_t get16(const Bytes& data, size_t pos) {

    return data.at(pos) * 256 + data.at(pos + 1);
}

inline uint32_t get32(const Bytes& data, size_t pos) {

    return (uint32_t(get16(data, pos)) << 16) | get16(data, pos + 2);
}

// Independent Internet checksum, including odd-length TCP payloads.
inline uint16_t checksum(const uint8_t* bytes, size_t size, uint32_t sum = 0) {

    for(size_t i = 0; i < size; ++i)
        sum += bytes[i] << (i % 2 ? 0 : 8);

    while(sum >> 16) sum = (sum & 65535) + (sum >> 16);
    return ~sum;
}

inline uint16_t tcp_checksum(const Bytes& packet) {

    const auto pseudo = 6 + packet.size() - 20;
    return checksum(packet.data() + 12, packet.size() - 12, pseudo);
}

// A scripted peer builds whole IP packets and tracks the other side's ISN.
struct Peer {
    uint32_t local, remote;
    uint16_t port, destination;
    uint32_t seq, next = 0;

    // An offset injects a gap or duplicate without advancing our cursor.
    Bytes segment(uint8_t flags, std::string_view text = {}, int offset = 0) {

        Bytes packet(40 + text.size());
        packet[0] = 0x45;
        put16(packet, 2, packet.size());
        packet[8] = 64;
        packet[9] = 6;
        put32(packet, 12, local);
        put32(packet, 16, remote);
        put16(packet, 10, checksum(packet.data(), 20));

        put16(packet, 20, port);
        put16(packet, 22, destination);
        put32(packet, 24, seq + offset);
        put32(packet, 28, next);
        packet[32] = 0x50;
        packet[33] = flags;
        put16(packet, 34, 65535);
        std::copy(text.begin(), text.end(), packet.begin() + 40);
        put16(packet, 36, tcp_checksum(packet));

        if(!offset) seq += text.size() + bool(flags & syn) + bool(flags & fin);
        return packet;
    }

    // Validate the wire representation independently of the stream API.
    std::string receive(const Bytes& p, uint8_t flags) {

        check(p.size() >= 40, "truncated TCP packet");
        check(p[0] == 0x45, "unexpected IP header");
        check(get16(p, 2) == p.size() && p[9] == 6, "IP length or protocol");
        check(checksum(p.data(), 20) == 0 && tcp_checksum(p) == 0, "checksum");
        check(get32(p, 12) == remote && get32(p, 16) == local, "address mismatch");
        check(get16(p, 20) == destination && get16(p, 22) == port, "port mismatch");
        check((p.at(33) & 23) == flags, "TCP flags");

        const bool acknowledges = flags & ack;

        if(acknowledges && get32(p, 28) != seq) {
            throw std::runtime_error("expected ACK " + std::to_string(seq)
                                     + ", received " + std::to_string(get32(p, 28))
                                     + ", window " + std::to_string(get16(p, 34)));
        }

        if(flags & syn) next = get32(p, 24);

        check(get32(p, 24) == next, "TCP sequence");
        const size_t start = 20 + (p.at(32) >> 4) * 4;
        check(start >= 40 && start <= p.size(), "TCP header length");
        next += p.size() - start + bool(flags & syn) + bool(flags & fin);
        return {p.begin() + start, p.end()};
    }
};

// Synthesize just the tunnel client. The server uses the host TCP stack.
inline Peer originator(uint32_t host = server) {

    return {client, host, source, target, 1000};
}

}
