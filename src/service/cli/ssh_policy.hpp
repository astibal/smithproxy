#pragma once

#include <array>
#include <chrono>
#include <deque>
#include <string>
#include <string_view>
#include <unordered_map>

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
        expire(entry, now);
        if(entry.until > now) {
            return;
        }
        entry.failures.push_back(now);
        if(entry.failures.size() >= 5) {
            ban(ip, now);
        }
    }

    void ban(const std::string& ip, SshClock::time_point now) {
        const auto it = entries_.find(ip);
        if(it == entries_.end()) {
            return;
        }
        auto& entry = it->second;
        if(entry.until > now) {
            return;
        }
        entry.failures.clear();
        entry.until = now + ban_time;
    }

  private:
    struct Entry {
        std::size_t active = 0;
        std::deque<SshClock::time_point> failures;
        SshClock::time_point until{};
    };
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
            if(escape_size_ != 0) {
                if(escape_size_ == 1 && byte == '[') {
                    escape_size_ = 2;
                    continue;
                }
                const bool arrow = byte >= 'A' && byte <= 'D';
                if(escape_size_ == 2 && arrow) {
                    output += "\033[";
                    output += static_cast<char>(byte);
                    escape_size_ = 0;
                    continue;
                }
                return false;
            }
            if(byte == 0x1b) {
                escape_size_ = 1;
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
        return escape_size_ != 0;
    }
    bool expired(SshClock::time_point now) const {
        return pending() && now - escape_started_ >= std::chrono::seconds(2);
    }

  private:
    unsigned escape_size_ = 0;
    SshClock::time_point escape_started_{};
};

} // namespace sx::comm::cli
