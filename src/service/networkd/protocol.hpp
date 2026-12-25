#ifndef SMITHPROXY_NETWORKD_PROTOCOL_H
#define SMITHPROXY_NETWORKD_PROTOCOL_H

#include <cstddef>
#include <cstdint>

namespace sx::networkd {

constexpr std::uint32_t protocol_magic = 0x53584e44U; // "SXND"
constexpr std::uint16_t protocol_version = 1;
constexpr std::size_t response_message_size = 128;

// Keep daemon control and feature-specific commands in separate opcode ranges.
enum operation : std::uint16_t {
    operation_ping = 3,
    operation_reload = 4,
    operation_check = 5,
    operation_pause = 6,
    operation_resume = 7,
    operation_event_read = 8,
    operation_rebuild = 9,
    operation_reload_paused = 10,

    // Successful diagnostic replies carry one bounded text document after the ACK.
    operation_status = 100,
    operation_rules_list,
    operation_rules_generated,
    operation_rules_check,
    operation_rules_diff,
    operation_routing_list,
    operation_routing_generated,
    operation_routing_check,
    operation_routing_diff,
    operation_sysctl_list,
    operation_sysctl_check,
    operation_stats,
    operation_rules_counters,

    operation_debug_read = 120,
    operation_debug_off = 121,

    // Blackhole commands occupy the 10000 range.
    operation_blackhole_add = 10001,
    operation_blackhole_remove = 10002
};

constexpr bool diagnostic_request(std::uint16_t op) {
    return (op >= operation_status && op <= operation_rules_counters) ||
           op == operation_debug_read || op == operation_debug_off;
}

constexpr std::size_t diagnostic_limit = 512 * 1024;

enum request_flags : std::uint16_t { request_flag_reverse = 1U << 0 };

enum status_code : std::uint16_t {
    status_ok = 0,
    status_bad_request = 1,
    status_unauthorized = 2,
    status_not_ready = 3,
    status_backend_error = 4,
    status_internal_error = 5
};

// One SOCK_SEQPACKET record carries exactly one request or response.
// Multibyte numeric fields use network byte order; addresses contain raw bytes.
#pragma pack(push, 1)

// Request IDs correlate acknowledgements; unused tuple fields are zeroed.
struct wire_request {
    std::uint32_t magic;
    std::uint16_t version;
    std::uint16_t operation;
    std::uint32_t request_id;
    std::uint8_t family;
    std::uint8_t protocol;
    std::uint16_t flags;
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint32_t ttl_ms;
    std::uint8_t source_address[16];
    std::uint8_t destination_address[16];
};

// Status and optional diagnostic text describe the result of one request.
struct wire_response {
    std::uint32_t magic;
    std::uint16_t version;
    std::uint16_t status;
    std::uint32_t request_id;
    std::int32_t system_error;
    char message[response_message_size];
};

// Event reads reuse the 56-byte request envelope: source_address carries the
// daemon generation and destination_address[0..7] the last sequence (big endian).
// All remaining payload fields must be zero. Other operations retain v1 framing.
constexpr std::size_t event_message_size = 256;
enum event_flags : std::uint16_t {
    event_present = 1U << 0,
    event_restarted = 1U << 1,
    event_gap = 1U << 2
};
struct wire_event_response {
    wire_response header;
    std::uint8_t generation[16];
    std::uint8_t sequence[8];
    std::uint8_t timestamp_ms[8];
    std::uint16_t flags;
    std::uint16_t level;
    char message[event_message_size];
};

#pragma pack(pop)

static_assert(sizeof(wire_event_response) == 436, "wire_event_response layout changed");
static_assert(sizeof(wire_request) == 56, "wire_request layout changed");
static_assert(sizeof(wire_response) == 144, "wire_response layout changed");

} // namespace sx::networkd

#endif
