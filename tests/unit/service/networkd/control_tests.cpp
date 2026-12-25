#include <gtest/gtest.h>
#include <service/networkd/control.hpp>
#include <arpa/inet.h>
#include <future>
#include <chrono>

using namespace sx::networkd;

namespace {
// A concrete bidirectional request for two nonlocal hosts.
wire_request blackhole_request() {
    wire_request request{};
    request.magic = htonl(protocol_magic);
    request.version = htons(protocol_version);
    request.operation = htons(operation_blackhole_add);
    request.request_id = htonl(123);
    request.family = 4;
    request.protocol = 6;
    request.flags = htons(request_flag_reverse);
    request.source_port = htons(12345);
    request.destination_port = htons(443);
    request.ttl_ms = htonl(1000);
    inet_pton(AF_INET, "192.0.2.1", request.source_address);
    inet_pton(AF_INET, "198.51.100.2", request.destination_address);
    return request;
}
} // namespace

// The caller cannot observe any reply while kernel application is still pending.
TEST(NetworkdControl, SuccessWaitsForCompletedApplication) {
    std::promise<void> entered, commit;
    auto committed = commit.get_future();
    control_actions actions{[] {},
                            [&](const tuple&, unsigned) {
                                entered.set_value();
                                committed.wait();
                            }};
    auto reply = std::async(std::launch::async,
                            [&] { return handle_request(blackhole_request(), actions); });
    entered.get_future().wait();
    EXPECT_EQ(reply.wait_for(std::chrono::milliseconds(20)), std::future_status::timeout);
    commit.set_value();
    const auto response = reply.get();
    EXPECT_EQ(ntohs(response.status), status_ok);
    EXPECT_EQ(ntohl(response.request_id), 123U);
}

TEST(NetworkdControl, FailedApplicationNeverAcknowledgesSuccess) {
    control_actions actions{
        [] {}, [](const tuple&, unsigned) { throw std::runtime_error("commit failed"); }};
    EXPECT_EQ(ntohs(handle_request(blackhole_request(), actions).status), status_backend_error);
}

// Reject zeroed records, old opcodes, missing directions and invalid payloads before dispatch.
TEST(NetworkdControl, MalformedCommandsNeverReachBackend) {
    unsigned calls = 0;
    control_actions actions{[&] { ++calls; }, [&](const tuple&, unsigned) { ++calls; }};
    EXPECT_EQ(ntohs(handle_request({}, actions).status), status_bad_request);
    for(int field = 0; field < 8; ++field) {
        auto request = blackhole_request();
        switch(field) {
        case 0:
            request.operation = htons(1);
            break;
        case 1:
            request.flags = 0;
            break;
        case 2:
            request.source_port = 0;
            break;
        case 3:
            request.ttl_ms = 0;
            break;
        case 4:
            std::fill(std::begin(request.source_address), std::end(request.source_address), 0);
            break;
        case 5:
            request.destination_address[15] = 1;
            break;
        case 6:
            request.family = 0;
            break;
        case 7:
            request.operation = htons(operation_ping);
            break;
        }
        EXPECT_EQ(ntohs(handle_request(request, actions).status), status_bad_request);
    }
    EXPECT_EQ(calls, 0U);
}

// New daemon operations use the same strict empty-payload and ACK contract.
TEST(NetworkdControl, HealthAndPauseDispatchSynchronously) {
    bool paused = false;
    unsigned checks = 0;
    control_actions actions;
    actions.check = [&] { ++checks; };
    actions.pause = [&](bool value) { paused = value; };
    wire_request request{};
    request.magic = htonl(protocol_magic);
    request.version = htons(protocol_version);
    request.operation = htons(operation_pause);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_ok);
    EXPECT_TRUE(paused);
    request.operation = htons(operation_resume);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_ok);
    EXPECT_FALSE(paused);
    request.operation = htons(operation_check);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_ok);
    EXPECT_EQ(checks, 1U);
    request.ttl_ms = htonl(1);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_bad_request);
    EXPECT_EQ(checks, 1U);
}

TEST(NetworkdControl, DiagnosticCommandsRejectTupleDataAndUnknownOperations) {
    control_actions actions;
    unsigned calls = 0;
    actions.diagnose = [&](operation op) {
        EXPECT_TRUE(op == operation_rules_diff || op == operation_rules_counters);
        ++calls;
    };
    wire_request request{};
    request.magic = htonl(protocol_magic);
    request.version = htons(protocol_version);
    request.operation = htons(operation_rules_diff);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_ok);
    request.destination_port = htons(443);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_bad_request);
    request.destination_port = 0;
    request.operation = htons(operation_rules_counters);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_ok);
    request.operation = htons(operation_rules_counters + 1);
    EXPECT_EQ(ntohs(handle_request(request, actions).status), status_bad_request);
    EXPECT_EQ(calls, 2u);
}
