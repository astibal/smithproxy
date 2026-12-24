#include <proxy/startstoptls.hpp>

#include <proxy/mitmcom.hpp>
#include <proxy/mitmhost.hpp>
#include <proxy/mitmproxy.hpp>
#include <service/cfgapi/cfgapi.hpp>

#include <sslcom.hpp>

MitmHostCX* StartStopTls::checked_peer(MitmHostCX& client, bool expect_tls) const {
    auto* peer = MitmHostCX::from_baseHostCX(client.peer());
    PairState const state {
        .has_peer = peer != nullptr,
        .client_owned = client.parent_proxy() == &owner_,
        .peer_owned = peer and peer->parent_proxy() == &owner_,
        .client_tls = dynamic_cast<SSLCom*>(client.com()) != nullptr,
        .peer_tls = peer and dynamic_cast<SSLCom*>(peer->com()) != nullptr
    };

    const auto status = validate(state, expect_tls);

    if(status != PairStatus::Ready) {
        static const logan_lite log{"proxy.tls"};
        _deb("STARTTLS phase=pair-check result=%d", static_cast<int>(status));
        return nullptr;
    }

    return peer;
}

bool StartStopTls::start(MitmHostCX& client) {
    auto* peer = checked_peer(client, false);
    if(not peer) {
        return false;
    }

    // Both halves of a proxied connection intentionally share one master
    // transport.  Preserve it before replacing either baseCom: the old peer
    // transport can own references which become invalid during replacement.
    auto* master = client.com()->master();

    auto* new_client_com = new MySSLMitmCom();
    auto* new_peer_com = new MySSLMitmCom();
    client.com(new_client_com);
    peer->com(new_peer_com);

    // Replacing baseHostCX::com() does not initialize the new transport.
    // Do it explicitly so STARTTLS also works when no SSL listener happened
    // to initialize the process-wide TLS factory beforehand.
    new_client_com->init(&client);
    new_peer_com->init(peer);

    // Replacement transports inherit this session's explicit observation opt-in.
    new_client_com->protocol_hooks_enabled(owner_.tls_observer_enabled());
    new_peer_com->protocol_hooks_enabled(owner_.tls_observer_enabled());

    client.peer(peer);
    peer->peer(&client);

    client.com()->master(master);
    peer->com()->master(master);

    // TLS policy must be complete before either side can enter SSL_connect or
    // SSL_accept.  Applying it afterwards made STARTTLS behaviour depend on
    // whether the upstream handshake completed synchronously.
    static const logan_lite log{"proxy.tls"};
    const bool client_policy = CfgFactory::get()->policy_apply_tls(client.matched_policy(), client.com());
    const bool peer_policy = client_policy &&
        CfgFactory::get()->policy_apply_tls(client.matched_policy(), client.peercom());

    if(!peer_policy) {
        _deb("STARTTLS phase=apply-policy side=%s result=failed", client_policy ? "upstream" : "client");
        client.error(true);
        peer->error(true);
        return false;
    }

    // The accepted/client side cannot start its server handshake before the
    // upstream/client side has enough information to spoof the certificate.
    client.waiting_for_peercom(true);

    const bool peer_upgraded = new_peer_com->upgrade_client_socket(peer->socket()) >= 0;
    const bool client_upgraded = peer_upgraded &&
        new_client_com->upgrade_server_socket(client.socket()) >= 0;

    if(!client_upgraded) {
        _deb("STARTTLS phase=upgrade-socket side=%s result=failed", peer_upgraded ? "client" : "upstream");
        client.error(true);
        peer->error(true);
        return false;
    }

    // Preserve the existing STARTTLS behaviour: spoofing may initialize the
    // accepted side once more after the upstream hello is available.
    new_client_com->upgraded(false);

    client.comlog().append(
            "\n STARTTLS: plain connection upgraded to SSL/TLS, continuing with inspection.\n\n");
    client.opening(true);
    _deb("STARTTLS phase=upgrade-socket result=started");

    return true;
}
