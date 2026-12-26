#pragma once

#include "protocol.hpp"
#include <array>
#include <chrono>
#include <deque>
#include <string>

namespace sx::networkd {

// Each reader owns its cursor. Reading never consumes another reader's events.
struct event_cursor {
    std::array<std::uint8_t, 16> generation{};
    std::uint64_t sequence = 0;
};

enum class event_level : std::uint16_t { info = 1, warning = 2, error = 3 };

struct event_record {
    std::uint64_t sequence = 0;
    std::uint64_t timestamp_ms = 0;
    event_level level = event_level::info;
    std::string message;
};

struct event_result {
    event_cursor cursor;
    event_record record;
    bool present = false;
    bool restarted = false;
    bool gap = false;
};

// Daemon-loop-owned memory, bounded independently of client count or read rate.
// Core tracks the child generation and the last delivered event sequence.
class event_buffer {
  public:
    static constexpr std::size_t capacity = 256;
    explicit event_buffer(std::array<std::uint8_t, 16> generation);
    void append(event_level level, const std::string& message);
    event_result read(const event_cursor& cursor) const;

  private:
    std::array<std::uint8_t, 16> generation_;
    std::uint64_t sequence_ = 0;
    std::deque<event_record> records_;
};

// Fixed-size wire records keep malformed peers from requesting unbounded replies.
wire_request event_request(const event_cursor& cursor, std::uint32_t request_id);
wire_event_response handle_event_request(const wire_request& request, const event_buffer& events);
bool decode_event_response(const wire_event_response& response, std::uint32_t request_id,
                           event_result& result);

} // namespace sx::networkd
