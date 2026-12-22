#include "proxy/quic/spq1.hpp"
#include "proxy/capture_log.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <stdexcept>

#include <traflog/pcaplog.hpp>

namespace sx::quic::spq1 {
namespace {

constexpr unsigned char version[] {'S', 'P', 'Q', '1'};
constexpr unsigned char header_end[] {'>', '>', '>'};
constexpr std::uint64_t h3_data_frame = 0x00;

// Synthetic plaintext belongs only to legacy remote/traffic export. Never
// call PcapLog::write here: it would also persist SPQ1 in the local capture.
bool needs_synthetic_output(socle::baseTrafficLogger* output) {
    auto* pcap = dynamic_cast<socle::traflog::PcapLog*>(output);
    if (!pcap) return output != nullptr;
    auto& sink = pcap->single_only ? socle::traflog::PcapLog::single_instance() : *pcap;
    return sink.ip_packet_hook != nullptr;
}

void write_synthetic(socle::baseTrafficLogger& output, socle::side_t side,
                     buffer const& packet) {
    auto* pcap = dynamic_cast<socle::traflog::PcapLog*>(&output);
    if (!pcap) {
        output.write(side, packet);
        return;
    }
    auto& sink = pcap->single_only ? socle::traflog::PcapLog::single_instance() : *pcap;
    if (!sink.ip_packet_hook) return;

    // Build the legacy UDP envelope solely for its IP hook. The serialized
    // EPB is discarded; native packets and DSB keep their independent route.
    socle::pcapng::pcapng_epb frame;
    frame.ip_packet_hook = sink.ip_packet_hook;
    buffer unused;
    frame.append_UDP(unused, reinterpret_cast<char const*>(packet.data()), packet.size(),
                     side == socle::side_t::RIGHT, pcap->details);
}

std::optional<std::pair<std::uint64_t, std::size_t>> read_varint(
    unsigned char const* data, std::size_t size) {
    if(!data || size == 0) return std::nullopt;
    auto const width = std::size_t{1} << (data[0] >> 6U);
    if(size < width) return std::nullopt;

    std::uint64_t value = data[0] & 0x3fU;
    for(std::size_t i = 1; i < width; ++i)
        value = (value << 8U) | data[i];
    return std::pair{value, width};
}

void append_u32(std::vector<unsigned char>& output, std::uint32_t value) {
    output.push_back(static_cast<unsigned char>(value >> 24));
    output.push_back(static_cast<unsigned char>(value >> 16));
    output.push_back(static_cast<unsigned char>(value >> 8));
    output.push_back(static_cast<unsigned char>(value));
}

void append_u64(std::vector<unsigned char>& output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<unsigned char>(value >> shift));
    }
}

void append_varint(std::vector<unsigned char>& output, std::uint64_t value) {
    if (value < (std::uint64_t{1} << 6)) {
        output.push_back(static_cast<unsigned char>(value));
    } else if (value < (std::uint64_t{1} << 14)) {
        auto const encoded = static_cast<std::uint16_t>(value | 0x4000U);
        output.push_back(static_cast<unsigned char>(encoded >> 8));
        output.push_back(static_cast<unsigned char>(encoded));
    } else if (value < (std::uint64_t{1} << 30)) {
        append_u32(output, static_cast<std::uint32_t>(value | 0x80000000ULL));
    } else if (value < (std::uint64_t{1} << 62)) {
        append_u64(output, value | 0xC000000000000000ULL);
    } else {
        throw std::out_of_range("SPQ1 QUIC variable integer exceeds 62 bits");
    }
}

std::vector<unsigned char> wrap_packet(
    connection_context& context, std::vector<unsigned char> const& frame) {
    auto const packet_number = context.next_packet_number.fetch_add(
        1, std::memory_order_relaxed);
    auto const payload_length = 4 + 1 + context.alpn.size() + frame.size();

    std::vector<unsigned char> output;
    output.reserve(payload_length + 24);
    output.push_back(0xD3); // Long header, fixed bit, private data type, 4-byte PN.
    output.insert(output.end(), std::begin(version), std::end(version));
    output.push_back(8); // The destination ID is the full listener session ID.
    append_u64(output, context.session_id);
    output.push_back(0); // Synthetic packets do not need a source connection ID.
    append_varint(output, payload_length);
    append_u32(output, packet_number);
    output.push_back(static_cast<unsigned char>(context.alpn.size()));
    output.insert(output.end(), context.alpn.begin(), context.alpn.end());
    output.insert(output.end(), frame.begin(), frame.end());
    return output;
}

} // namespace

std::uint64_t connection_context::stream_side_key(
    socle::side_t side, std::uint64_t stream_id) {
    // QUIC stream IDs use at most 62 bits, leaving one safe bit for direction.
    return (stream_id << 1U) | (side == socle::side_t::RIGHT ? 1U : 0U);
}

void connection_context::content_encoding(
    socle::side_t side, std::uint64_t stream_id, std::string value) {
    std::lock_guard lock(content_encoding_lock);
    content_encodings[stream_side_key(side, stream_id)] = std::move(value);
}

std::string connection_context::content_encoding(
    socle::side_t side, std::uint64_t stream_id) const {
    std::lock_guard lock(content_encoding_lock);
    auto const found = content_encodings.find(stream_side_key(side, stream_id));
    return found == content_encodings.end() ? std::string{} : found->second;
}

std::unordered_map<std::string, std::string> h3_flow_observations(
    h3_headers_record const& record) {
    if(record.side != socle::side_t::LEFT) return {};

    std::unordered_map<std::string, std::string> headers;

    for(auto const& field : record.fields) {
        if(field.name == ":method" || field.name == ":scheme" ||
           field.name == ":authority" || field.name == ":path" ||
           field.name == "content-type" || field.name == "accept") {
            headers[field.name] = field.value;
        }
    }

    if(headers.find(":method") == headers.end()) return {};

    std::unordered_map<std::string, std::string> result{{"flow.http3", "true"}};

    auto copy = [&](char const* header, char const* field) {
        if(auto const found = headers.find(header);
           found != headers.end() && !found->second.empty()) {
            result[field] = found->second;
        }
    };

    copy(":method", "flow.http3.method");
    copy(":scheme", "flow.http3.scheme");
    copy(":authority", "flow.http3.authority");
    copy(":path", "flow.http3.path");
    copy("content-type", "flow.http3.content_type");
    copy("accept", "flow.http3.accept");

    auto const scheme = headers.find(":scheme");
    auto const authority = headers.find(":authority");

    if(scheme != headers.end() && !scheme->second.empty() &&
       authority != headers.end() && !authority->second.empty()) {
        auto url = scheme->second + "://" + authority->second;

        if(auto const path = headers.find(":path"); path != headers.end()) {
            url += path->second;
        }

        result["flow.http3.url"] = std::move(url);
    }

    return result;
}

std::vector<unsigned char> encode_stream_packet(
    stream_context const& context, std::uint64_t offset,
    unsigned char const* data, std::size_t size, bool fin) {
    if (!context.connection) throw std::invalid_argument("SPQ1 connection context is missing");
    if (size != 0 && !data) throw std::invalid_argument("SPQ1 plaintext pointer is missing");
    if (context.connection->alpn.size() > std::numeric_limits<unsigned char>::max()) {
        throw std::length_error("SPQ1 ALPN identifier exceeds 255 bytes");
    }

    // Build the STREAM frame separately because the QUIC-shaped long header
    // carries its complete encoded length before the packet number.
    std::vector<unsigned char> frame;
    // Validate before adding framing headroom: a wrapped reservation would
    // hide an invalid payload length and undermine the capacity estimate.
    constexpr std::size_t framing_headroom = 32;
    if (size > frame.max_size() - framing_headroom) {
        throw std::length_error("SPQ1 STREAM payload exceeds buffer capacity");
    }
    frame.reserve(size + framing_headroom);
    frame.push_back(static_cast<unsigned char>(0x0E | (fin ? 0x01 : 0x00)));
    append_varint(frame, context.stream_id);
    append_varint(frame, offset);
    append_varint(frame, size);
    frame.insert(frame.end(), std::begin(header_end), std::end(header_end));
    if (size != 0) frame.insert(frame.end(), data, data + size);

    return wrap_packet(*context.connection, frame);
}

std::vector<unsigned char> encode_h3_headers_packet(
    connection_context& context, h3_headers_record const& record) {
    if (context.alpn.size() > std::numeric_limits<unsigned char>::max()) {
        throw std::length_error("SPQ1 ALPN identifier exceeds 255 bytes");
    }

    // Private extension 0xFACE carries the QPACK result. Keeping this separate
    // from the raw STREAM frame preserves byte-exact capture and lets older
    // dissectors safely ignore semantic records they do not understand.
    std::vector<unsigned char> payload;
    payload.push_back(1); // Semantic record type: decoded H3 HEADERS.
    append_varint(payload, record.stream_id);
    append_varint(payload, record.fields.size());
    for (auto const& field : record.fields) {
        append_varint(payload, field.name.size());
        payload.insert(payload.end(), field.name.begin(), field.name.end());
        append_varint(payload, field.value.size());
        payload.insert(payload.end(), field.value.begin(), field.value.end());
    }
    payload.insert(payload.end(), std::begin(header_end), std::end(header_end));

    std::vector<unsigned char> frame;
    append_varint(frame, 0xFACE);
    append_varint(frame, payload.size());
    frame.insert(frame.end(), payload.begin(), payload.end());
    return wrap_packet(context, frame);
}

stream_log::stream_log(std::unique_ptr<socle::baseTrafficLogger> output,
                       stream_context context)
    : stream_log(std::shared_ptr<socle::baseTrafficLogger>(std::move(output)),
                 std::move(context), shared_output_tag {}) {}

stream_log::stream_log(std::shared_ptr<socle::baseTrafficLogger> output,
                       stream_context context, shared_output_tag)
    : output_(std::move(output)), context_(std::move(context)) {}

std::optional<std::uint64_t> stream_log::capture_packets() const {
    // Native packets belong to the QUIC connection, not an individual H3 stream.
    if (context_.connection && context_.connection->native_log)
        return context_.connection->native_log->capture_packets();
    return output_ ? output_->capture_packets() : std::nullopt;
}

stream_log::~stream_log() {
    // A MitmProxy is destroyed only after its buffered stream data has been
    // handled. Emit synthetic FIN records last so Wireshark can close streams.
    for (auto side : {socle::side_t::LEFT, socle::side_t::RIGHT}) {
        auto const index = side_index(side);
        if (observed_[index] && !finished_[index]) finish(side);
    }
}

void stream_log::write(socle::side_t side, buffer const& data) {
    if (!needs_synthetic_output(output_.get())) return;
    auto const* cursor = static_cast<unsigned char const*>(data.data());
    std::size_t remaining = data.size();
    while (remaining != 0) {
        auto const chunk = std::min(remaining, max_plaintext_per_packet);
        emit(side, cursor, chunk, false);
        cursor += chunk;
        remaining -= chunk;
    }

    // Semantic decoding is observational. Malformed H3/QPACK must never alter
    // forwarding or suppress the byte-exact SPQ1 STREAM record above.
    try {
        if (context_.connection && context_.connection->h3_decoder) {
            auto records = context_.connection->h3_decoder->ingest(
                side, context_.stream_id,
                static_cast<unsigned char const*>(data.data()), data.size());
            for (auto const& record : records) emit(record);
        }
    } catch (std::exception const&) {
        // Drop semantic enrichment only; raw stream capture is already stored.
    }
}

void stream_log::write(socle::side_t side, std::string const& comment) {
    if (output_) output_->write(side, comment);
}

void stream_log::write_packet(socle::side_t side, buffer const& data) {
    if (status() && output_) output_->write_packet(side, data);
}

void stream_log::write_secret(socle::traffic_secret_format format,
                              buffer const& data) {
    if (status() && output_) output_->write_secret(format, data);
}

void stream_log::write_metadata(buffer const& block) {
    if(status() && output_) output_->write_metadata(block);
}

void stream_log::finish(socle::side_t side) {
    auto const index = side_index(side);
    if (finished_[index]) return;
    finished_[index] = true;
    emit(side, nullptr, 0, true);
}

void stream_log::emit(socle::side_t side, unsigned char const* data,
                      std::size_t size, bool fin) {
    // Honour the regular capture kill switch even for FIN records emitted by
    // our destructor, which bypass baseTrafficLogger::write_left/write_right.
    if (!status() || !output_ || !context_.connection) return;
    auto const index = side_index(side);
    try {
        auto encoded = encode_stream_packet(context_, offsets_[index], data, size, fin);
        buffer packet(encoded.data(), encoded.size());
        write_synthetic(*output_, side, packet);
        offsets_[index] += size;
        observed_[index] = observed_[index] || size != 0;
    } catch (std::exception const&) {
        // Capture must never break the proxied data path. Invalid metadata or
        // allocation failure drops only this synthetic export record.
        sx::proxy::report_capture_loss(sx::proxy::CaptureLoss::spq1_data);
    }
}

void stream_log::emit(h3_headers_record const& record) {
    if (!status() || !output_ || !context_.connection) return;
    try {
        auto encoded = encode_h3_headers_packet(*context_.connection, record);
        buffer packet(encoded.data(), encoded.size());
        write_synthetic(*output_, record.side, packet);
    } catch (std::exception const&) {
        // As above, semantic capture is never allowed to affect proxy traffic.
        sx::proxy::report_capture_loss(sx::proxy::CaptureLoss::spq1_headers);
    }
}

std::size_t stream_log::side_index(socle::side_t side) {
    return side == socle::side_t::RIGHT ? 1U : 0U;
}

std::unique_ptr<socle::baseTrafficLogger> stream_log_adapter::wrap(
    std::unique_ptr<socle::baseTrafficLogger> output) {
    // SPQ1 is a packet-capture representation. Stream-oriented sinks retain
    // their normal payload format and pass through unchanged.
    auto* pcap = dynamic_cast<socle::traflog::PcapLog*>(output.get());
    if (!pcap || !context_.connection) return output;

    pcap->details.next_proto = socle::pcap::connection_details::UDP;
    pcap->details.gre_key = static_cast<std::uint32_t>(
        context_.connection->session_id & 0xFFFFFFFFULL);

    auto shared_output = std::shared_ptr<socle::baseTrafficLogger>(std::move(output));

    if (context_.connection->native_log) {
        context_.connection->native_log->install(shared_output);
    }

    return std::unique_ptr<stream_log>(
        new stream_log(std::move(shared_output), context_, stream_log::shared_output_tag {}));
}

void stream_log_adapter::protocol_tracing(bool enabled) noexcept {
    if (context_.connection && context_.connection->native_log)
        context_.connection->native_log->protocol_tracing(enabled);
}

std::optional<std::uint64_t>
stream_log_adapter::protocol_trace_subject() const noexcept {
    if (!context_.connection) return std::nullopt;
    return context_.stream_id;
}

socle::ProtocolTracer*
stream_log_adapter::session_protocol_tracer() const noexcept {
    return context_.connection ? context_.connection->protocol_tracer : nullptr;
}

std::size_t stream_log_adapter::side_index(socle::side_t side) {
    return side == socle::side_t::RIGHT ? 1U : 0U;
}

std::vector<std::pair<std::int64_t, std::int64_t>>
stream_log_adapter::data_ranges(socle::side_t side, buffer const& data) {
    std::vector<std::pair<std::int64_t, std::int64_t>> ranges;
    if(data.empty() || (context_.stream_id & 0x02U) != 0) return {{0, 0}};

    auto& state = frames_[side_index(side)];
    auto const* bytes = static_cast<unsigned char const*>(data.data());
    std::size_t cursor = 0;

    while(cursor < data.size()) {
        if(!state.type) {
            while(cursor < data.size() && state.header.size() < 16) {
                state.header.push_back(bytes[cursor++]);
                auto const type = read_varint(state.header.data(), state.header.size());
                if(!type) continue;
                auto const length = read_varint(
                    state.header.data() + type->second,
                    state.header.size() - type->second);
                if(!length) continue;
                state.type = type->first;
                state.remaining = length->first;
                state.header.clear();
                break;
            }
            if(!state.type) break;
            if(state.remaining == 0) {
                state.type.reset();
                continue;
            }
        }

        auto const count = static_cast<std::size_t>(
            std::min<std::uint64_t>(state.remaining, data.size() - cursor));
        if(*state.type == h3_data_frame && count != 0) {
            auto const start = static_cast<std::int64_t>(cursor);
            auto const end = static_cast<std::int64_t>(cursor + count);
            if(!ranges.empty() && ranges.back().second == start)
                ranges.back().second = end;
            else
                ranges.emplace_back(start, end);
        }
        cursor += count;
        state.remaining -= count;
        if(state.remaining == 0) state.type.reset();
    }

    if(ranges.empty()) ranges.emplace_back(0, 0);
    return ranges;
}

std::optional<traffic_log_adapter::content_metadata>
stream_log_adapter::inspect_content(socle::side_t side, buffer const& data) {
    auto const connection = context_.connection;

    if(!connection || !connection->h3_observer_decoder || data.empty())
        return std::nullopt;

    try {
        // QPACK state is connection-wide: encoder instructions received on a
        // unidirectional stream may unblock headers belonging to another one.
        auto records = connection->h3_observer_decoder->ingest(
            side, context_.stream_id,
            static_cast<unsigned char const*>(data.data()), data.size());

        for(auto const& record : records) {
            for(auto const& field : record.fields) {
                if(field.name == "content-encoding") {
                    connection->content_encoding(
                        record.side, record.stream_id, field.value);
                }
            }
            auto fields = h3_flow_observations(record);

            if(!fields.empty() && observation_hook_) {
                observation_hook_(std::move(fields));
            }
        }
    } catch(std::exception const&) {
        // Semantic enrichment must never alter HTTP/3 forwarding.
    }

    // Ranges deliberately refer to this exact buffer. They can therefore
    // start at zero when an H3 DATA frame began in the previous message.
    content_metadata result;
    result.payload_layer = "http3";
    result.payload_ranges = data_ranges(side, data);
    auto const encoding = connection->content_encoding(side, context_.stream_id);
    result.encodings.assign(result.payload_ranges.size(),
        result.payload_ranges.front() == std::pair<std::int64_t, std::int64_t>{0, 0}
            ? std::string{} : encoding);
    return result;
}

} // namespace sx::quic::spq1
