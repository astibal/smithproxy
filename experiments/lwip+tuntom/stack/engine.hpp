#pragma once
#include "session.hpp"
#include "adapter.hpp"
#include <cstddef>
#include <memory>
#include <optional>

namespace vtcp {

enum class Side { originator = 1, responder = 2 };

// One NO_SYS instance per module. Call all methods on the owner thread.
// Feed complete IP packets and drive step() regularly even without input.
class Engine {
public:
    // A nonzero pump_buffer requests SO_SNDBUF on the engine endpoints.
    explicit Engine(uint16_t port, int pump_buffer = 0);
    ~Engine();

    // Attach the listening originator first, then optionally one responder.
    Interface& attach(Adapter& adapter, Side side = Side::originator);

    // A claim borrows the stream until cancellation, teardown or release.
    std::optional<Session> accept();
    bool cancel(uint64_t id);

    // After dup(), leave the application as the sole owner of its endpoint.
    bool release_original(uint64_t id);

    // Optional responder interface. Only a completed handshake transfers its FD.
    bool start_responder(uint64_t id);
    int take_responder(uint64_t id);

    void step();
    std::size_t active() const;
    unsigned failures() const;

private:
    struct Core;
    std::unique_ptr<Core> core_;
};

}
