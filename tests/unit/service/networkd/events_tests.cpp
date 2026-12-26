#include <gtest/gtest.h>
#include <service/networkd/events.hpp>
#include <service/networkd/worker_log.hpp>
#include <arpa/inet.h>
#include <cstring>

using namespace sx::networkd;

TEST(NetworkdEvents, ReadersAreIndependentAndEmptyPollDoesNotAdvance) {
    event_buffer events({1});
    const auto empty = events.read({});
    EXPECT_FALSE(empty.present);
    EXPECT_FALSE(empty.restarted);
    events.append(event_level::info, "ready");
    const auto first = events.read(empty.cursor);
    EXPECT_EQ(first.record.message, "ready");
    EXPECT_EQ(events.read({}).record.sequence, first.record.sequence);
    EXPECT_FALSE(events.read(first.cursor).present);
    EXPECT_EQ(events.read(first.cursor).cursor.sequence, first.cursor.sequence);
}

TEST(NetworkdEvents, OverflowAndRestartAreExplicit) {
    event_buffer events({1});
    events.append(event_level::info, "first");
    const auto cursor = events.read({}).cursor;
    for(unsigned i = 0; i < event_buffer::capacity + 1; ++i) {
        events.append(event_level::warning, "next");
    }
    const auto next = events.read(cursor);
    EXPECT_TRUE(next.gap);
    EXPECT_FALSE(next.restarted);
    EXPECT_EQ(next.cursor.sequence, 3U);
    EXPECT_TRUE(events.read({}).gap);
    event_buffer restarted({2});
    const auto empty = restarted.read(next.cursor);
    EXPECT_TRUE(empty.restarted);
    EXPECT_FALSE(empty.present);
    restarted.append(event_level::info, "new daemon");
    EXPECT_EQ(restarted.read(empty.cursor).record.message, "new daemon");
}

TEST(NetworkdEvents, FutureCursorRecoversWithoutStalling) {
    event_buffer events({1});
    events.append(event_level::info, "ready");
    const auto next = events.read({{1}, UINT64_MAX});
    EXPECT_TRUE(next.gap);
    EXPECT_TRUE(next.present);
    EXPECT_EQ(next.cursor.sequence, 1U);
}

TEST(NetworkdEvents, DiagnosticsAreBoundedAndCannotInjectControlSequences) {
    event_buffer events({1});
    events.append(event_level::error, "bad\n\033[31m" + std::string(300, 'x'));
    const auto result = events.read({});
    EXPECT_EQ(result.record.message.size(), event_message_size - 1);
    EXPECT_EQ(result.record.message.find('\n'), std::string::npos);
    EXPECT_EQ(result.record.message.find('\033'), std::string::npos);
    EXPECT_GT(result.record.timestamp_ms, 0U);
    EXPECT_THROW(event_buffer({}), std::invalid_argument);
}

TEST(NetworkdEvents, WireRoundTripAndMalformedRequests) {
    event_buffer events({1, 2, 3});
    events.append(event_level::error, "reload rejected");
    auto request = event_request({}, 123);
    event_result decoded;
    EXPECT_TRUE(decode_event_response(handle_event_request(request, events), 123, decoded));
    EXPECT_EQ(decoded.record.message, "reload rejected");
    EXPECT_EQ(decoded.record.level, event_level::error);
    EXPECT_TRUE(decoded.present);
    EXPECT_FALSE(decode_event_response(handle_event_request(request, events), 124, decoded));
    // Every reserved byte is rejected, not interpreted as an ignored flow tuple.
    for(unsigned field = 0; field < 8; ++field) {
        auto bad = request;
        switch(field) {
        case 0:
            bad.family = 4;
            break;
        case 1:
            bad.protocol = 6;
            break;
        case 2:
            bad.flags = 1;
            break;
        case 3:
            bad.source_port = 1;
            break;
        case 4:
            bad.destination_port = 1;
            break;
        case 5:
            bad.ttl_ms = 1;
            break;
        case 6:
            bad.destination_address[15] = 1;
            break;
        case 7:
            bad.version = 0;
            break;
        }
        EXPECT_EQ(ntohs(handle_event_request(bad, events).header.status), status_bad_request);
    }
    auto reply = handle_event_request(request, events);
    reply.flags = htons(0x8000);
    EXPECT_FALSE(decode_event_response(reply, 123, decoded));
    reply = handle_event_request(request, events);
    std::memset(reply.message, 'x', sizeof(reply.message));
    EXPECT_FALSE(decode_event_response(reply, 123, decoded));
    EXPECT_EQ(decoded.record.message, "reload rejected");
}

TEST(NetworkdEvents, WorkerDebugQueueIsOptInBoundedAndIndependent) {
    event_buffer events({1});
    worker_log log(events);
    worker_log::debug("nft", "disabled");
    EXPECT_EQ(log.drain(true), "\n");

    for(unsigned i = 0; i < 80; ++i) {
        worker_log::debug("nft", "transaction %u\n", i);
        worker_log::warn("routing", "collision");
    }
    const auto batch = log.drain(true);
    EXPECT_NE(batch.find("dropped 16"), std::string::npos);
    EXPECT_NE(batch.find("nft\ttransaction 79?\n"), std::string::npos);
    EXPECT_EQ(log.drain(true), "\n");
    const auto first = events.read({});
    EXPECT_EQ(first.record.level, event_level::warning);
    EXPECT_FALSE(events.read(first.cursor).present);

    worker_log::debug("nft", "discard");
    EXPECT_EQ(log.drain(false), "\n");
    EXPECT_EQ(log.drain(true), "\n");
}
