#pragma once

#include <utils/crypto.hpp>

#include <chrono>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <sys/types.h>

namespace sx::admin {

// Carries no credential material. A short-lived ticket binds a multi-round
// authentication conversation to the local frontend UID and the identity,
// source and challenge selected by Core in its first response.
class AuthChallenges {
public:
    using Clock = std::chrono::steady_clock;

    struct Context {
        std::string source;
        std::string username;
        std::string kind;
    };

    static AuthChallenges& instance() {
        static AuthChallenges challenges;
        return challenges;
    }

    std::optional<std::string> issue(
        uid_t uid,
        Context context,
        Clock::time_point now = Clock::now()) {
        const auto guard = std::scoped_lock(mutex_);
        prune(now);
        if(entries_.size() >= capacity) return std::nullopt;

        auto ticket = sx::crypto::random_hex(32);
        if(!ticket) return std::nullopt;
        const auto inserted = entries_.emplace(
            *ticket,
            Entry{uid, std::move(context), now + lifetime}).second;
        return inserted ? ticket : std::nullopt;
    }

    std::optional<Context> consume(
        std::string_view ticket,
        uid_t uid,
        Clock::time_point now = Clock::now()) {
        const auto guard = std::scoped_lock(mutex_);
        const auto found = entries_.find(std::string(ticket));
        if(found == entries_.end()) return std::nullopt;

        const bool valid = found->second.uid == uid && found->second.expires > now;
        if(!valid) return std::nullopt;
        auto context = std::move(found->second.context);
        entries_.erase(found);
        return context;
    }

    void clear() {
        const auto guard = std::scoped_lock(mutex_);
        entries_.clear();
    }

private:
    static constexpr std::size_t capacity = 256;
    static constexpr auto lifetime = std::chrono::minutes(2);

    struct Entry {
        uid_t uid;
        Context context;
        Clock::time_point expires;
    };

    void prune(Clock::time_point now) {
        for(auto entry = entries_.begin(); entry != entries_.end();) {
            if(entry->second.expires <= now)
                entry = entries_.erase(entry);
            else
                ++entry;
        }
    }

    std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
};

} // namespace sx::admin
