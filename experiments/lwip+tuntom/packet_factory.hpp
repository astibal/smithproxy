#pragma once

#include "stack/engine.hpp"

class baseProxy;
class baseHostCX;
class MasterProxy;

namespace vtcp {

enum class Transport { tcp, tls };

// A owns a socket after its handshake. B is only a destination until
// the caller authorizes connect(). Keep the engine alive through handoff.
class PendingProxy {
public:
    ~PendingProxy();
    PendingProxy(const PendingProxy&) = delete;
    PendingProxy& operator=(const PendingProxy&) = delete;

    const Session& source() const { return session_; }

    // Only the owner may select a route and initiate a kernel TCP connection.
    baseHostCX& responder() const;

    // Attach both streams to the master after B has connected.
    baseProxy& handoff(MasterProxy& master);

private:
    friend class PacketFactory;
    PendingProxy(Engine& engine, Session session, Transport mode);

    Engine& engine_;
    Session session_;
    std::unique_ptr<baseProxy> proxy_;
    std::unique_ptr<baseHostCX> left_, right_;
};

// Drain completed sessions after each input burst. TCP control packets
// stay on the originating interface, independent of proxy creation.
class PacketFactory {
public:
    explicit PacketFactory(Engine& engine, Transport mode = Transport::tcp)
        : engine_(engine), mode_(mode) {}

    std::unique_ptr<PendingProxy> accept();

private:
    Engine& engine_;
    Transport mode_;
};

}
