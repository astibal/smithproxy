#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace vtcp {

using Bytes = std::vector<uint8_t>;
enum class LinkType { ip, ethernet };
enum class IpVersion : uint8_t { v4 = 4, v6 = 6 };

// Complete input buffer, borrowed only during a hook. Contents are unverified.
struct PacketView {
    const uint8_t* data;
    std::size_t size;
};

// One logical link. The adapter outlives its engine. Calls run on the owner
// thread. Never re-enter the engine from transmit().
class Adapter {
public:
    virtual ~Adapter() = default;
    virtual LinkType type() const = 0;
    virtual std::size_t mtu() const = 0;

    // Take a prefix, in order. Only accepted buffers may be moved from.
    // Return zero for backpressure. Do not resize the batch or retain references.
    virtual std::size_t transmit(std::vector<Bytes>& packets) = 0;

    // Optional observers. Neither hook accepts a packet into the stack.
    virtual void unknown_network(uint8_t, PacketView) {}
    virtual void unknown_transport(IpVersion, uint8_t, PacketView) {}
};

// Engine-owned endpoint. The adapter supplies complete packets and the
// owner flushes replies after a burst or timer tick, outside lwIP callbacks.
class Interface {
public:
    ~Interface();
    Interface(const Interface&) = delete;
    Interface& operator=(const Interface&) = delete;

    // Borrows the packet only for the duration of this call.
    bool input(const uint8_t* data, std::size_t size);
    bool input(const Bytes& packet) { return input(packet.data(), packet.size()); }
    bool flush(); // false if the adapter still has work to retry
    unsigned id() const;

private:
    friend class Engine;
    struct State;
    explicit Interface(std::unique_ptr<State> state);
    std::unique_ptr<State> state_;
};

}
