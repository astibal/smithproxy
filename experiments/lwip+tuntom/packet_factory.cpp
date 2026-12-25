#include "packet_factory.hpp"

#include <masterproxy.hpp>
#include <tcpcom.hpp>
#include <sslmitmcom.hpp>
#include <proxy/mitmhost.hpp>
#include <proxy/mitmproxy.hpp>
#include <arpa/inet.h>
#include <fcntl.h>
#include <system_error>

namespace vtcp {
namespace {

// The socketpair carries bytes. Only the original TCP tuple identifies a host.
std::unique_ptr<MitmHostCX> context(uint32_t ip, uint16_t port, Transport mode) {

    char address[INET_ADDRSTRLEN];

    if(!inet_ntop(AF_INET, &ip, address, sizeof(address)))
        throw std::system_error(errno, std::generic_category(), "inet_ntop");

    const bool tls = mode == Transport::tls;
    TCPCom* com = tls ? new SSLMitmCom() : new TCPCom();
    auto cx = std::make_unique<MitmHostCX>(com, 0);
    cx->is_ssl = tls;
    cx->is_ssl_port = tls;
    cx->host(address);
    cx->port(std::to_string(port));
    return cx;
}

// The engine keeps its original descriptor. The host closes the duplicate.
int duplicate(int fd) {

    const int owned = fcntl(fd, F_DUPFD_CLOEXEC, 3);

    if(owned < 0) throw std::system_error(errno, std::generic_category(), "duplicate stream");

    return owned;
}

}

// Keep both hosts off the poller until the owner commits the connection.
PendingProxy::PendingProxy(Engine& engine, Session session, Transport mode)
    : engine_(engine), session_(session), proxy_(std::make_unique<MitmProxy>(new TCPCom())),
      left_(context(session.source_ip, session.source_port, mode)),
      right_(context(session.target_ip, session.target_port, mode)) {

    left_->socket(duplicate(session.left));
    left_->opening(false);
    right_->opening(true);
    left_->peer(right_.get());
    right_->peer(left_.get());

    if(mode == Transport::tls) {
        left_->waiting_for_peercom(true);
        left_->on_delay_socket(left_->socket());
    }
}

PendingProxy::~PendingProxy() {

    if(proxy_) engine_.cancel(session_.id);
}

// The raw accept callback has returned before any C++ proxy is allocated.
std::unique_ptr<PendingProxy> PacketFactory::accept() {

    const auto accepted = engine_.accept();

    if(!accepted) return {};

    try {
        return std::unique_ptr<PendingProxy>(new PendingProxy(engine_, *accepted, mode_));
    } catch(...) {
        engine_.cancel(accepted->id);
        throw;
    }
}

// Policy may override the destination before calling baseHostCX::connect().
baseHostCX& PendingProxy::responder() const {

    if(!right_) throw std::logic_error("proxy already handed off");

    return *right_;
}

// TCPCom verifies completion of the nonblocking kernel connect. A duplicate
// of the client stream is already owned by the left context.
baseProxy& PendingProxy::handoff(MasterProxy& master) {

    // TLS negotiation follows handoff. Only require an established TCP stream here.
    auto& outgoing = dynamic_cast<TCPCom&>(*responder().com());
    if(!outgoing.TCPCom::com_status()) throw std::logic_error("responder is not connected");
    if(!engine_.release_original(session_.id)) throw std::logic_error("client stream is gone");

    session_.left = -1;
    auto& proxy = *proxy_;
    right_->opening(false);

    proxy.com()->master(master.com());
    left_->com()->master(master.com());
    right_->com()->master(master.com());

    proxy.ladd(left_.get());
    left_.release();
    proxy.radd(right_.get());
    right_.release();

    master.add_proxy(std::move(proxy_));
    return proxy;
}

}
