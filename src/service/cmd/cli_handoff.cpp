#include "cli_handoff.hpp"

#include <service/admin/cli_tickets.hpp>
#include <service/cli/ssh_handoff.hpp>
#include <service/httpd/httpd.hpp>

#include <log/logger.hpp>
#include <utils/crypto.hpp>

#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>

namespace {

// Binding requirements derived from the transport selected by the broker.
// Empty optionals mean that the corresponding kernel identity is deliberately
// not part of that component's ticket contract.
struct HandoffContext {
    sx::comm::cli::HandoffComponent component;
    std::optional<uid_t> bound_uid;
    std::optional<pid_t> bound_pid;
    std::string_view bound_proof;
};

// Translate transport metadata into the exact bindings with which AuthSocket
// issued the ticket. This is the single policy table for broker-to-Core handoff.
std::optional<HandoffContext> handoff_context(
    const sx::comm::cli::Transport transport,
    const std::string_view proof,
    const uid_t peer_uid,
    const pid_t peer_pid) {
    switch(transport) {
        case sx::comm::cli::Transport::gui:
            if(sx::webserver::HttpSessions::has_gui_runtime_proof(proof)) {
                return HandoffContext{
                    sx::comm::cli::HandoffComponent::gui, std::nullopt,
                    std::nullopt, {}};
            }
            break;
        case sx::comm::cli::Transport::ssh:
            return HandoffContext{
                sx::comm::cli::HandoffComponent::ssh, peer_uid,
                std::nullopt, {}};
        case sx::comm::cli::Transport::local:
            return HandoffContext{
                sx::comm::cli::HandoffComponent::local, peer_uid,
                peer_pid, proof};
        case sx::comm::cli::Transport::telnet:
            break;
    }
    return std::nullopt;
}

// Render the closed transport enum for security audit events.
const char* transport_name(const sx::comm::cli::Transport transport) {
    switch(transport) {
        case sx::comm::cli::Transport::telnet: return "telnet";
        case sx::comm::cli::Transport::ssh: return "ssh";
        case sx::comm::cli::Transport::gui: return "gui";
        case sx::comm::cli::Transport::local: return "local";
    }
    return "unknown";
}

} // namespace

// Completes the security boundary between an unprivileged broker and Core:
// read fixed-size metadata, derive required bindings, redeem the single-use
// ticket, publish the authenticated identity, and only then acknowledge.
bool accept_cli_handoff(const int client, CliSessionMetadata& metadata) {
    // Read one fixed-size message before any terminal bytes. The buffer and
    // extracted ticket are cleansed on every return path.
    std::array<char, sx::comm::cli::internal_handoff_size> handoff{};
    sx::crypto::Cleanse handoff_cleanse{handoff};
    if(!sx::comm::cli::receive_exact(client, handoff.data(), handoff.size(), 1000)) {
        if(metadata.transport == sx::comm::cli::Transport::local) {
            Log::get()->events().insert(
                socle::log::level::WAR, "rejected local CLI handoff: incomplete request");
        }
        return false;
    }

    std::uint32_t uid = 0;
    std::uint32_t pid = 0;
    std::memcpy(&uid, handoff.data(), sizeof(uid));
    std::memcpy(&pid, handoff.data() + sizeof(uid), sizeof(pid));
    const auto peer_uid = static_cast<uid_t>(ntohl(uid));
    const auto decoded_pid = ntohl(pid);
    const bool valid_pid = decoded_pid > 0 &&
        decoded_pid <= static_cast<std::uint32_t>(std::numeric_limits<pid_t>::max());
    if(!valid_pid) {
        if(metadata.transport == sx::comm::cli::Transport::local) {
            Log::get()->events().insert(
                socle::log::level::WAR, "rejected local CLI handoff: invalid peer PID");
        }
        return false;
    }
    const auto peer_pid = static_cast<pid_t>(decoded_pid);

    const std::string_view proof(
        handoff.data() + sizeof(uid) + sizeof(pid),
        sx::comm::cli::component_proof_size);
    std::string ticket(
        handoff.data() + sizeof(uid) + sizeof(pid) +
            sx::comm::cli::component_proof_size,
        sx::comm::cli::cli_ticket_size);
    sx::crypto::Cleanse ticket_cleanse{ticket};
    const auto context = handoff_context(
        metadata.transport, proof, peer_uid, peer_pid);
    if(!context) {
        Log::get()->events().insert(
            socle::log::level::WAR,
            "rejected %s CLI handoff uid=%u pid=%d: invalid component proof",
            transport_name(metadata.transport), static_cast<unsigned>(peer_uid),
            static_cast<int>(peer_pid));
        return false;
    }

    // Core, not the broker, makes the final authorization decision. Redemption
    // atomically validates component/peer bindings and destroys the ticket.
    const auto identity = sx::admin::CliTickets::instance().redeem_ticket(
        ticket, context->component, context->bound_uid,
        context->bound_pid, context->bound_proof);
    if(!identity) {
        Log::get()->events().insert(
            socle::log::level::WAR,
            "rejected %s CLI handoff uid=%u pid=%d: ticket binding failed",
            transport_name(metadata.transport), static_cast<unsigned>(peer_uid),
            static_cast<int>(peer_pid));
        return false;
    }

    metadata.authenticated_user = identity->username;
    if(metadata.transport == sx::comm::cli::Transport::local) {
        metadata.source = "unix:uid=" + std::to_string(peer_uid) +
            ",pid=" + std::to_string(peer_pid);
    }
    // Acknowledge only after metadata is authoritative. The frontend must not
    // enter terminal relay mode unless this acknowledgement reaches it.
    const auto ack = sx::comm::cli::handoff_ack;
    const bool acknowledged = sx::comm::cli::send_exact(
        client, ack.data(), ack.size(), 1000);
    auto log_level = socle::log::level::WAR;
    const char* result_text = "rejected";
    if(acknowledged) {
        log_level = socle::log::level::NOT;
        result_text = "accepted";
    }
    Log::get()->events().insert(
        log_level,
        "%s %s CLI handoff uid=%u pid=%d user=%s",
        result_text,
        transport_name(metadata.transport), static_cast<unsigned>(peer_uid),
        static_cast<int>(peer_pid), metadata.authenticated_user.c_str());
    return acknowledged;
}
