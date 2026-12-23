#include "events.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace sx::networkd {
namespace {
// Byte-wise conversion avoids unaligned packed uint64_t accesses.
std::uint64_t read_integer(const std::uint8_t* bytes) {
    std::uint64_t result = 0;
    for(unsigned i = 0; i < 8; ++i) {
        result = (result << 8) | bytes[i];
    }
    return result;
}

void write_integer(std::uint8_t* bytes, std::uint64_t value) {
    for(unsigned i = 8; i > 0; --i) {
        bytes[i - 1] = value & 255;
        value >>= 8;
    }
}
} // namespace

// A zero generation is reserved for a reader that has never connected.
event_buffer::event_buffer(std::array<std::uint8_t, 16> generation) : generation_(generation) {
    if(std::all_of(generation.begin(), generation.end(), [](auto byte) { return byte == 0; })) {
        throw std::invalid_argument("event generation must not be zero");
    }
}

// Store bounded single-line diagnostics, preventing terminal/control injection.
void event_buffer::append(event_level level, const std::string& message) {
    std::string sanitized;
    for(unsigned char byte : message) {
        if(sanitized.size() == event_message_size - 1) {
            break;
        }
        sanitized += byte >= 32 && byte < 127 ? static_cast<char>(byte) : '?';
    }
    const auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    records_.push_back(
        {++sequence_, static_cast<std::uint64_t>(timestamp), level, std::move(sanitized)});
    if(records_.size() > capacity) {
        records_.pop_front();
    }
}

// Return one next record, explicitly reporting a restart or unavailable history.
event_result event_buffer::read(const event_cursor& cursor) const {
    const bool fresh = std::all_of(cursor.generation.begin(), cursor.generation.end(),
                                   [](auto byte) { return byte == 0; });
    event_result result;
    result.restarted = !fresh && cursor.generation != generation_;
    const auto after = fresh || result.restarted ? 0 : cursor.sequence;
    result.cursor = {generation_, after};
    const bool future_cursor = after > sequence_;
    const bool evicted = !records_.empty() && after < records_.front().sequence - 1;
    result.gap = future_cursor || evicted;
    for(const auto& record : records_) {
        if(record.sequence > after || future_cursor) {
            result.record = record;
            result.present = true;
            result.cursor.sequence = record.sequence;
            return result;
        }
    }
    result.cursor.sequence = sequence_;
    return result;
}

// Encode a read-only request without borrowing tuple semantics for other commands.
wire_request event_request(const event_cursor& cursor, std::uint32_t request_id) {
    wire_request request{};
    request.magic = htonl(protocol_magic);
    request.version = htons(protocol_version);
    request.operation = htons(operation_event_read);
    request.request_id = htonl(request_id);
    std::copy(cursor.generation.begin(), cursor.generation.end(), request.source_address);
    write_integer(request.destination_address, cursor.sequence);
    return request;
}

namespace {

// Event reads share the request envelope, but may only carry a cursor.
bool valid_event_request(const wire_request& request) {
    const bool valid_protocol = ntohl(request.magic) == protocol_magic &&
                                ntohs(request.version) == protocol_version &&
                                ntohs(request.operation) == operation_event_read;

    const bool reserved_address =
        std::any_of(request.destination_address + 8, request.destination_address + 16,
                    [](auto byte) { return byte != 0; });
    const bool reserved_fields = request.family || request.protocol || request.flags ||
                                 request.source_port || request.destination_port ||
                                 request.ttl_ms || reserved_address;

    return valid_protocol && !reserved_fields;
}

// Extract the reader position only after the envelope has been validated.
event_cursor decode_request_cursor(const wire_request& request) {
    event_cursor cursor;
    std::copy(std::begin(request.source_address), std::end(request.source_address),
              cursor.generation.begin());
    cursor.sequence = read_integer(request.destination_address);
    return cursor;
}

// Fill a successful reply's payload; its correlation header is already initialized.
void encode_event_result(const event_result& result, wire_event_response& response) {
    std::copy(result.cursor.generation.begin(), result.cursor.generation.end(),
              response.generation);
    write_integer(response.sequence, result.cursor.sequence);

    const auto flags = (result.present ? event_present : 0) |
                       (result.restarted ? event_restarted : 0) | (result.gap ? event_gap : 0);
    response.flags = htons(flags);

    write_integer(response.timestamp_ms, result.record.timestamp_ms);
    response.level = htons(static_cast<std::uint16_t>(result.record.level));
    std::copy(result.record.message.begin(), result.record.message.end(), response.message);
}

// Check correlation and all payload bounds before constructing a public result.
bool valid_event_response(const wire_event_response& response, std::uint32_t request_id) {
    const bool valid_header = ntohl(response.header.magic) == protocol_magic &&
                              ntohs(response.header.version) == protocol_version &&
                              ntohl(response.header.request_id) == request_id &&
                              ntohs(response.header.status) == status_ok;

    const auto flags = ntohs(response.flags);
    const auto level = ntohs(response.level);
    const bool valid_flags = (flags & ~(event_present | event_restarted | event_gap)) == 0;
    const bool valid_level = level >= 1 && level <= 3;

    const bool terminated = std::memchr(response.message, '\0', sizeof(response.message));
    const bool valid_generation =
        std::any_of(std::begin(response.generation), std::end(response.generation),
                    [](auto byte) { return byte != 0; });

    return valid_header && valid_flags && valid_level && terminated && valid_generation;
}

// Convert a validated payload into host values, without mutating caller state.
event_result decode_event_payload(const wire_event_response& response) {
    event_result decoded;
    std::copy(std::begin(response.generation), std::end(response.generation),
              decoded.cursor.generation.begin());
    decoded.cursor.sequence = read_integer(response.sequence);

    const auto flags = ntohs(response.flags);
    decoded.present = flags & event_present;
    decoded.restarted = flags & event_restarted;
    decoded.gap = flags & event_gap;

    decoded.record.sequence = decoded.cursor.sequence;
    decoded.record.timestamp_ms = read_integer(response.timestamp_ms);
    decoded.record.level = static_cast<event_level>(ntohs(response.level));
    decoded.record.message = response.message;
    return decoded;
}

} // namespace

// Validate the request, read the ring, then encode the correlated reply.
// Reads never add events or consume another reader's position.
wire_event_response handle_event_request(const wire_request& request, const event_buffer& events) {
    wire_event_response response{};
    response.header.magic = htonl(protocol_magic);
    response.header.version = htons(protocol_version);
    response.header.request_id = request.request_id;

    if(!valid_event_request(request)) {
        response.header.status = htons(status_bad_request);
        std::strcpy(response.header.message, "invalid event read request");
        return response;
    }

    const auto cursor = decode_request_cursor(request);
    const auto result = events.read(cursor);
    encode_event_result(result, response);
    return response;
}

// Reject malformed replies without advancing the caller's cursor.
bool decode_event_response(const wire_event_response& response, std::uint32_t request_id,
                           event_result& result) {
    if(!valid_event_response(response, request_id)) {
        return false;
    }

    result = decode_event_payload(response);
    return true;
}
} // namespace sx::networkd
