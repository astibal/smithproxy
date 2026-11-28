#pragma once

#include <array>
#include <cstdint>
#include <chrono>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <openssl/rand.h>
#include <sys/types.h>

#include <service/cli/ssh_handoff.hpp>

namespace sx::admin {

// Bind a new CLI connection to an administrator authenticated on a separate socket.
// After a successful purpose="cli" login, Core's AuthSocket issues an opaque ticket
// to the SSH frontend. The frontend sends it before terminal data to the public
// Unix CLI listener; BrokerServer forwards it to Core with the frontend's kernel-
// supplied peer UID. Core consumes the ticket and checks the account generation
// before copying Identity into CliSessionMetadata and acknowledging the handoff.
// The identity survives for the session lifetime; the ticket is single-use.
//
// Unix peer UID checks already restrict access to trusted local processes. Tickets
// additionally identify the authenticated administrator behind each connection,
// without forwarding passwords through the CLI stream or trusting a claimed name.
// This Core-only store binds tickets to the requesting UID, expires them after
// 30 seconds and holds at most 256 outstanding entries. The wire token contains
// only random bytes encoded as hex; administrator metadata stays in this store.
class CliTickets {
public:
    using Clock = std::chrono::steady_clock;
    struct Identity {
        std::string username;
        std::uint64_t generation = 0;
    };

    static CliTickets& instance() {
        static CliTickets tickets;
        return tickets;
    }

    std::optional<std::string> issue(uid_t uid, Identity identity, Clock::time_point now = Clock::now()) {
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
            uid, std::move(identity), now + std::chrono::seconds(30)}).second;
        return inserted ? std::optional<std::string>(ticket) : std::nullopt;
    }

    std::optional<Identity> consume(const std::string& ticket, uid_t uid, Clock::time_point now = Clock::now()) {
        const auto guard = std::scoped_lock(mutex_);
        const auto it = entries_.find(ticket);
        if(it == entries_.end()) {
            return std::nullopt;
        }
        const bool valid = it->second.uid == uid && it->second.expires > now;
        if(!valid) {
            return std::nullopt;
        }
        auto identity = std::move(it->second.identity);
        entries_.erase(it);
        return identity;
    }

private:
    struct Entry {
        uid_t uid;
        Identity identity;
        Clock::time_point expires;
    };
    std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace sx::admin
