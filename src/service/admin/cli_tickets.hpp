#pragma once

#include <array>
#include <cstdint>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <sys/types.h>

#include <service/cli/ssh_handoff.hpp>
#include <utils/crypto.hpp>

namespace sx::admin {

// Bind a new CLI connection to an administrator authenticated through SSH,
// the local console, or GUI. SSH and the local console obtain their ticket
// from AuthSocket; GUI obtains one from the
// administrator-only HTTP endpoint. The frontend sends it before terminal data
// to the public Unix listener, which forwards it to Core with component metadata.
// Core consumes the ticket, copies Identity into CliSessionMetadata and
// acknowledges the handoff.
// The identity survives for the session lifetime; the ticket is single-use.
//
// Unix peer checks already restrict access to trusted local processes. Tickets
// additionally identify the authenticated administrator without forwarding a
// password or trusting a claimed name. This Core-only store binds each ticket to
// its frontend component. SSH binds it to the frontend UID; the local console
// additionally binds it to the authenticating PID and an ephemeral proof.
// Tickets expire after 30 seconds and the store holds at most 256 outstanding
// entries. Only digests of the random wire value and proof remain in Core;
// administrator metadata never leaves Core.
class CliTickets {
public:
    using Clock = std::chrono::steady_clock;
    using ClockSource = std::function<Clock::time_point()>;

    // Administrator identity recovered by Core after successful redemption.
    // No frontend may supply this value during the handoff itself.
    struct Identity {
        std::string username;
    };

    explicit CliTickets(ClockSource clock = [] { return Clock::now(); })
        : clock_(std::move(clock)) {}

    static CliTickets& instance() {
        static CliTickets tickets;
        return tickets;
    }

    // Issues a random wire capability while retaining only its digest and the
    // bindings required for Core to recognize the same frontend instance.
    std::optional<std::string> issue(
        const sx::comm::cli::HandoffComponent component,
        std::optional<uid_t> uid,
        std::optional<pid_t> pid,
        const std::string_view proof,
        Identity identity) {
        // A ticket represents an already authenticated administrator. Reject
        // an empty identity before allocating capability material or state.
        if(identity.username.empty()) return std::nullopt;

        const auto now = clock_();
        const auto guard = std::scoped_lock(mutex_);
        for(auto it = entries_.begin(); it != entries_.end();) {
            if(it->second.expires <= now) {
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }
        if(entries_.size() >= 256) {
            return std::nullopt;
        }

        auto ticket = sx::crypto::random_hex(sx::comm::cli::cli_ticket_bytes);
        std::optional<std::string> ticket_digest;
        if(ticket) ticket_digest = sx::crypto::sha256(*ticket);

        std::optional<std::string> proof_digest;
        if(!proof.empty()) proof_digest = sx::crypto::sha256(proof);
        const bool digests_ready = ticket_digest &&
            (proof.empty() || proof_digest.has_value());
        if(!digests_ready) return std::nullopt;

        const auto inserted = entries_.emplace(*ticket_digest, Entry{
            component, uid, pid, std::move(proof_digest), std::move(identity),
            now + std::chrono::seconds(30)}).second;
        if(!inserted) return std::nullopt;
        return ticket;
    }

    std::optional<std::string> issue(
        const sx::comm::cli::HandoffComponent component,
        std::optional<uid_t> uid,
        Identity identity) {
        return issue(component, uid, std::nullopt, {}, std::move(identity));
    }

    std::optional<std::string> issue(const uid_t uid, Identity identity) {
        return issue(
            sx::comm::cli::HandoffComponent::ssh, uid, std::move(identity));
    }

    // Redeems one ticket after validating every transport binding. Success
    // erases the stored digest atomically, making replay fail.
    std::optional<Identity> redeem_ticket(
        const std::string& ticket,
        const sx::comm::cli::HandoffComponent component,
        const std::optional<uid_t> uid,
        const std::optional<pid_t> pid,
        const std::string_view proof) {
        // Lookup and validation share one critical section. A successful
        // identity move and erase therefore make concurrent replay impossible.
        const auto now = clock_();
        const auto ticket_digest = sx::crypto::sha256(ticket);
        std::optional<std::string> proof_digest;
        if(!proof.empty()) proof_digest = sx::crypto::sha256(proof);
        const bool digests_ready = ticket_digest &&
            (proof.empty() || proof_digest.has_value());
        if(!digests_ready) return std::nullopt;

        const auto guard = std::scoped_lock(mutex_);
        const auto it = entries_.find(*ticket_digest);
        if(it == entries_.end()) {
            return std::nullopt;
        }
        const bool valid = it->second.component == component &&
            it->second.uid == uid && it->second.pid == pid &&
            it->second.proof_digest == proof_digest &&
            it->second.expires > now;
        if(!valid) {
            return std::nullopt;
        }
        auto identity = std::move(it->second.identity);
        entries_.erase(it);
        return identity;
    }

    // Convenience overload for frontends without PID or proof binding.
    std::optional<Identity> redeem_ticket(
        const std::string& ticket,
        const sx::comm::cli::HandoffComponent component,
        const std::optional<uid_t> uid) {
        return redeem_ticket(ticket, component, uid, std::nullopt, {});
    }

    // Convenience overload for the SSH component's UID-bound ticket.
    std::optional<Identity> redeem_ticket(
        const std::string& ticket, const uid_t uid) {
        return redeem_ticket(
            ticket, sx::comm::cli::HandoffComponent::ssh, uid);
    }

    std::size_t revoke(std::string_view username) {
        // Remove unused capabilities as part of the same access-revocation
        // operation that terminates established HTTP and CLI sessions.
        const auto guard = std::scoped_lock(mutex_);
        std::size_t revoked = 0;
        for(auto entry = entries_.begin(); entry != entries_.end();) {
            if(entry->second.identity.username == username) {
                entry = entries_.erase(entry);
                ++revoked;
            }
            else {
                ++entry;
            }
        }
        return revoked;
    }

private:
    // Core-only record keyed by the ticket digest. Optional bindings are part
    // of equality: a ticket issued without a binding cannot satisfy one later.
    struct Entry {
        sx::comm::cli::HandoffComponent component;
        std::optional<uid_t> uid;
        std::optional<pid_t> pid;
        std::optional<std::string> proof_digest;
        Identity identity;
        Clock::time_point expires;
    };
    ClockSource clock_;
    std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace sx::admin
