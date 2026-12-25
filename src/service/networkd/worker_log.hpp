#pragma once

#include "events.hpp"
#include <cstdio>
#include <cstdarg>
#include <map>

namespace sx::networkd {

// One worker loop owns the log. Producers never perform IPC or wait for Core.
// Debug bursts cannot evict warnings from the operational event history.
class worker_log {
  public:
    explicit worker_log(event_buffer& events) : events_(events) { current_ = this; }
    ~worker_log() { current_ = nullptr; }
    worker_log(const worker_log&) = delete;
    worker_log& operator=(const worker_log&) = delete;

    // Fixed-size formatting keeps tracing independent of rule and payload size.
    [[gnu::format(printf, 2, 3)]]
    static void debug(const char* topic, const char* format, ...) noexcept {
        if(!current_ || !current_->enabled_) return;
        try {
            char text[event_message_size]{};
            va_list args;
            va_start(args, format);
            std::vsnprintf(text, sizeof(text), format, args);
            va_end(args);
            for(char& c : text) {
                if(!c) break;
                if(c < ' ' || c > '~') c = '?';
            }

            auto& lines = current_->lines_;
            if(lines.size() == 64) {
                lines.pop_front();
                ++current_->dropped_;
            }
            lines.emplace_back(std::string(topic) + '\t' + text + '\n');
        } catch(...) {
            ++current_->dropped_;
        }
    }

    // Log a repeated warning once per topic per interval, even during retries.
    static void warn(const char* topic, const char* text) noexcept {
        if(!current_) return;
        try {
            const auto now = std::chrono::steady_clock::now();
            auto& last = current_->warnings_[topic];
            if(last.first == text && now < last.second) return;

            current_->events_.append(event_level::warning, std::string("network.") + topic + ": " + text);
            last = {text, now + std::chrono::seconds(30)};
        } catch(...) {
            // Diagnostics must not interrupt a kernel transaction or its rollback.
        }
    }

    // Only the collector drains this queue. A disabled session leaves no backlog.
    std::string drain(bool enable) {
        enabled_ = enable;
        std::string batch;
        if(enable) {
            if(dropped_) batch = "ipc\tdropped " + std::to_string(dropped_) + " debug records\n";
            for(const auto& line : lines_) batch += line;
        }
        lines_.clear();
        dropped_ = 0;
        return batch.empty() ? "\n" : batch;
    }

  private:
    inline static thread_local worker_log* current_ = nullptr;
    event_buffer& events_;
    bool enabled_ = false;
    unsigned dropped_ = 0;
    std::deque<std::string> lines_;
    std::map<std::string, std::pair<std::string, std::chrono::steady_clock::time_point>> warnings_;
};
} // namespace sx::networkd
