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
#include <openssl/rand.h>
#include <sys/types.h>

#include <service/cli/ssh_handoff.hpp>

namespace sx::admin {

// Bind a new CLI connection to an administrator authenticated through SSH or
// GUI. SSH obtains its ticket from AuthSocket; GUI obtains one from the
// administrator-only HTTP endpoint. The frontend sends it before terminal data
// to the public Unix listener, which forwards it to Core with component metadata.
// Core consumes the ticket, copies Identity into CliSessionMetadata and
// acknowledges the handoff.
// The identity survives for the session lifetime; the ticket is single-use.
//
// Unix peer checks already restrict access to trusted local processes. Tickets
// additionally identify the authenticated administrator without forwarding a
// password or trusting a claimed name. This Core-only store binds each ticket to
// its frontend component and, for SSH, its kernel UID. Tickets expire after 30
// seconds and the store holds at most 256 outstanding entries. The wire value is
// random hex; administrator metadata remains in Core.
class CliTickets {
public:
    using Clock = std::chrono::steady_clock;
    using ClockSource = std::function<Clock::time_point()>;
    struct Identity {
        std::string username;
    };

    explicit CliTickets(ClockSource clock = [] { return Clock::now(); })
        : clock_(std::move(clock)) {}

    static CliTickets& instance() {
        static CliTickets tickets;
        return tickets;
    }

    std::optional<std::string> issue(
        const sx::comm::cli::HandoffComponent component,
        std::optional<uid_t> uid,
        Identity identity) {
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

        std::array<unsigned char, sx::comm::cli::cli_ticket_bytes> random{};
        if(RAND_bytes(random.data(), random.size()) != 1) {
            return std::nullopt;
        }
        constexpr char hex[] = "0123456789abcdef";
        std::string ticket;
        ticket.reserve(sx::comm::cli::cli_ticket_size);
        for(const auto byte : random) {
            ticket += hex[byte >> 4];
            ticket += hex[byte & 15];
        }
        const auto inserted = entries_.emplace(ticket, Entry{
            component, uid, std::move(identity), now + std::chrono::seconds(30)}).second;
        return inserted ? std::optional<std::string>(ticket) : std::nullopt;
    }

    std::optional<std::string> issue(const uid_t uid, Identity identity) {
        return issue(
            sx::comm::cli::HandoffComponent::ssh, uid, std::move(identity));
    }

    std::optional<Identity> consume(
        const std::string& ticket,
        const sx::comm::cli::HandoffComponent component,
        const std::optional<uid_t> uid) {
        const auto now = clock_();
        const auto guard = std::scoped_lock(mutex_);
        const auto it = entries_.find(ticket);
        if(it == entries_.end()) {
            return std::nullopt;
        }
        const bool valid = it->second.component == component &&
            it->second.uid == uid && it->second.expires > now;
        if(!valid) {
            return std::nullopt;
        }
        auto identity = std::move(it->second.identity);
        entries_.erase(it);
        return identity;
    }

    std::optional<Identity> consume(const std::string& ticket, const uid_t uid) {
        return consume(
            ticket, sx::comm::cli::HandoffComponent::ssh, uid);
    }

    std::size_t revoke(std::string_view username) {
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
    struct Entry {
        sx::comm::cli::HandoffComponent component;
        std::optional<uid_t> uid;
        Identity identity;
        Clock::time_point expires;
    };
    ClockSource clock_;
    std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace sx::admin
