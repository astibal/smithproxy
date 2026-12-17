#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sx::comm::cli {

using SshClock = std::chrono::steady_clock;

inline bool printable_login(std::string_view value, std::size_t maximum) {
    if(value.size() > maximum) {
        return false;
    }
    for(unsigned char byte : value) {
        if(byte < 0x20 || byte > 0x7e) {
            return false;
        }
    }
    return true;
}

// Owned by one tenant's SSH listener worker; no session accesses it concurrently.
class SshAdmission {
  public:
    static constexpr auto window = std::chrono::minutes(3);
    static constexpr auto ban_time = std::chrono::minutes(3);
    static constexpr std::size_t capacity = 4096;

    struct Ban {
        std::string address;
        std::chrono::seconds remaining{};
    };

    struct Snapshot {
        std::size_t tracked_addresses = 0;
        std::size_t active_sessions = 0;
        std::size_t recent_failures = 0;
        std::uint64_t total_failures = 0;
        std::uint64_t bans_started = 0;
        std::uint64_t banned_rejections = 0;
        std::uint64_t terminal_violations = 0;
        std::vector<Ban> bans;
    };

    using BanObserver = std::function<void(std::string_view, std::string_view)>;

    explicit SshAdmission(BanObserver observer = {})
        : observer_(std::move(observer)) {}

    bool blocked(const std::string& ip, SshClock::time_point now) {
        const auto it = entries_.find(ip);
        if(it == entries_.end()) {
            return false;
        }
        expire(it->second, now);
        return it->second.until > now;
    }

    // Reserve before allocating an SSH session. Never evict a live ban to make
    // room for an attacker cycling through source addresses.
    bool admit(const std::string& ip, SshClock::time_point now) {
        if(blocked(ip, now)) {
            ++banned_rejections_;
            return false;
        }
        if(auto it = entries_.find(ip); it != entries_.end()) {
            ++it->second.active;
            return true;
        }
        if(entries_.size() >= capacity) {
            for(auto it = entries_.begin(); it != entries_.end();) {
                expire(it->second, now);
                const bool unused = it->second.active == 0 && it->second.failures.empty() &&
                                    it->second.until <= now;
                if(unused) {
                    it = entries_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if(entries_.size() >= capacity) {
            return false;
        }
        entries_.try_emplace(ip).first->second.active = 1;
        return true;
    }

    void release(const std::string& ip) {
        const auto it = entries_.find(ip);
        if(it != entries_.end() && it->second.active > 0) {
            --it->second.active;
        }
    }

    void fail(const std::string& ip, SshClock::time_point now) {
        const auto it = entries_.find(ip);
        if(it == entries_.end()) {
            return;
        }
        auto& entry = it->second;
        ++total_failures_;
        expire(entry, now);
        if(entry.until > now) {
            return;
        }
        entry.failures.push_back(now);
        if(entry.failures.size() >= 5) {
            start_ban(ip, entry, now, "authentication failures");
        }
    }

    void ban(const std::string& ip, SshClock::time_point now) {
        const auto it = entries_.find(ip);
        if(it == entries_.end()) {
            return;
        }
        start_ban(ip, it->second, now, "administrative request");
    }

    void terminal_violation(const std::string& ip, SshClock::time_point now) {
        ++terminal_violations_;
        const auto it = entries_.find(ip);
        if(it == entries_.end()) return;
        start_ban(ip, it->second, now, "invalid terminal input");
    }

    Snapshot snapshot(SshClock::time_point now) {
        Snapshot result;
        result.total_failures = total_failures_;
        result.bans_started = bans_started_;
        result.banned_rejections = banned_rejections_;
        result.terminal_violations = terminal_violations_;
        result.bans.reserve(entries_.size());

        for(auto& [address, entry] : entries_) {
            expire(entry, now);
            result.active_sessions += entry.active;
            result.recent_failures += entry.failures.size();
            if(entry.until <= now) continue;
            result.bans.push_back({
                address,
                std::chrono::duration_cast<std::chrono::seconds>(entry.until - now)});
        }
        result.tracked_addresses = entries_.size();
        return result;
    }

  private:
    struct Entry {
        std::size_t active = 0;
        std::deque<SshClock::time_point> failures;
        SshClock::time_point until{};
    };

    void start_ban(
        const std::string& ip,
        Entry& entry,
        SshClock::time_point now,
        const std::string_view reason) {

        if(entry.until > now) return;
        entry.failures.clear();
        entry.until = now + ban_time;
        ++bans_started_;
        if(observer_) observer_(ip, reason);
    }
    static void expire(Entry& entry, SshClock::time_point now) {
        if(entry.until != SshClock::time_point{} && now >= entry.until) {
            entry.until = {};
            entry.failures.clear();
        }
        while(!entry.failures.empty() && now - entry.failures.front() >= window) {
            entry.failures.pop_front();
        }
    }
    std::unordered_map<std::string, Entry> entries_;
    BanObserver observer_;
    std::uint64_t total_failures_ = 0;
    std::uint64_t bans_started_ = 0;
    std::uint64_t banned_rejections_ = 0;
    std::uint64_t terminal_violations_ = 0;
};

// Only sequences understood by SocketEditor are allowed. A partial escape is
// held here, never forwarded to the core before it has been validated in full.
class SshInputFilter {
  public:
    bool append(std::string_view input, std::string& output, SshClock::time_point now) {
        if(expired(now)) {
            return false;
        }
        for(unsigned char byte : input) {
            if(pending()) {
                if(!append_escape(byte, output)) return false;
                continue;
            }
            if(byte == 0x1b) {
                escape_.clear();
                escape_.push_back('\033');
                escape_started_ = now;
                continue;
            }
            const bool printable = byte >= 0x20 && byte <= 0x7e;
            const bool editor_control = byte == 1 || byte == 3 || byte == 4 || byte == 5 ||
                                        byte == 8 || byte == 9 || byte == 10 || byte == 13 ||
                                        byte == 21 || byte == 127;
            if(!printable && !editor_control) {
                return false;
            }
            output += static_cast<char>(byte);
        }
        return true;
    }
    bool pending() const {
        return !escape_.empty();
    }
    bool expired(SshClock::time_point now) const {
        return pending() && now - escape_started_ >= std::chrono::seconds(2);
    }

  private:
    bool append_escape(unsigned char byte, std::string& output) {
        const bool arrow = byte >= 'A' && byte <= 'D';
        const bool introducer = escape_.size() == 1 && byte == '[';
        const bool modifier_prefix = escape_ == "\033[" && byte == '1';
        const bool modifier_separator = escape_ == "\033[1" && byte == ';';
        const bool modifier = escape_ == "\033[1;" && byte >= '2' && byte <= '8';
        const bool plain_arrow = escape_ == "\033[" && arrow;
        const bool modified_arrow = escape_.size() == 5 &&
                                    escape_.compare(0, 4, "\033[1;") == 0 && arrow;

        if(plain_arrow || modified_arrow) {
            escape_.push_back(static_cast<char>(byte));
            output += escape_;
            escape_.clear();
            return true;
        }
        if(!introducer && !modifier_prefix && !modifier_separator && !modifier) return false;
        escape_.push_back(static_cast<char>(byte));
        return true;
    }

    std::string escape_;
    SshClock::time_point escape_started_{};
};

} // namespace sx::comm::cli
