#include <gtest/gtest.h>
#include <service/networkd/client.hpp>
#include <service/networkd/interfaces.hpp>
#include <service/networkd/rules.hpp>

using namespace sx::networkd;

// An empty or partially initialized request must never produce a firewall update.
TEST(NetworkdBlackhole, RejectsZeroedAndIncompleteTuples) {
    const configuration config;
    const tuple valid{4, 6, "192.0.2.1", "198.51.100.2", 12345, 443};
    EXPECT_THROW(blackhole_update(config, {tuple{}}, 1000), std::runtime_error);
    for(bool source : {false, true}) {
        for(const std::string address : {"", "0.0.0.0", "0.0.0.0/0", "*"}) {
            auto bad = valid;
            (source ? bad.source : bad.destination) = address;
            for(unsigned ttl : {0U, 1000U}) {
                EXPECT_THROW(blackhole_update(config, {bad}, ttl), std::runtime_error);
                EXPECT_THROW(blackhole_update(config, {valid, bad}, ttl), std::runtime_error);
            }
        }
        auto bad = valid;
        (source ? bad.source_port : bad.destination_port) = 0;
        EXPECT_THROW(blackhole_update(config, {bad}, 1000), std::runtime_error);
        EXPECT_THROW(blackhole_update(config, {valid, bad}, 0), std::runtime_error);
    }
}

// IPv6 and mapped representations must not bypass the unspecified-address check.
TEST(NetworkdBlackhole, RejectsUnspecifiedIpv6OnEitherEndpoint) {
    for(const std::string address : {"::", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", "::ffff:0:0"}) {
        for(bool source : {false, true}) {
            tuple bad{6, 17, "2001:db8::1", "2001:db8::2", 12345, 53};
            (source ? bad.source : bad.destination) = address;
            EXPECT_THROW(blackhole_update(configuration{}, {bad}, 1000), std::runtime_error);
        }
    }
}

// Client validation must reject before even attempting to open the control socket.
TEST(NetworkdBlackhole, ClientRejectsInvalidEndpointsBeforeConnecting) {
    client control("/invalid/networkd-test.sock");
    for(const std::string address : {"0.0.0.0", "::", "::ffff:0.0.0.0"}) {
        for(bool source : {false, true}) {
            flow_tuple bad{"192.0.2.1", 12345, "198.51.100.2", 443, 6};
            (source ? bad.source_address : bad.destination_address) = address;
            EXPECT_FALSE(control.blackhole_add(bad, 1000));
            EXPECT_NE(control.last_error().find("unspecified"), std::string::npos);
            EXPECT_FALSE(control.blackhole_remove(bad));
            EXPECT_NE(control.last_error().find("unspecified"), std::string::npos);
        }
    }
    for(bool source : {false, true}) {
        flow_tuple bad{"192.0.2.1", 12345, "198.51.100.2", 443, 6};
        (source ? bad.source_port : bad.destination_port) = 0;
        EXPECT_FALSE(control.blackhole_add(bad, 1000));
        EXPECT_NE(control.last_error().find("non-zero"), std::string::npos);
    }
    EXPECT_FALSE(control.is_connected());
}

// Zero octets within a concrete address are legitimate, as are ordinary IPv6 hosts.
TEST(NetworkdBlackhole, AcceptsConcreteEndpointsWithZeroOctets) {
    for(const tuple& valid : {tuple{4, 6, "10.0.0.1", "192.0.2.10", 1, 65535},
                              tuple{6, 17, "2001:db8::1", "2001:db8::2", 12345, 53}}) {
        EXPECT_FALSE(blackhole_update(configuration{}, {valid}, 1000).empty());
        EXPECT_FALSE(blackhole_update(configuration{}, {valid}, 0).empty());
    }
}

// Protect assigned addresses on either end, irrespective of interception selectors.
TEST(NetworkdBlackhole, RejectsLocalAddressesOnEitherEndpoint) {
    auto addresses = local_interface_addresses();
    ASSERT_FALSE(addresses.empty());
    addresses.insert(addresses.end(), {"127.0.0.1", "127.42.0.9", "::1", "::ffff:127.0.0.1"});
    for(const auto& local : addresses) {
        const int family = local.find(':') == std::string::npos ? 4 : 6;
        for(bool source : {false, true}) {
            tuple bad{family,
                      6,
                      family == 4 ? "192.0.2.1" : "2001:db8::1",
                      family == 4 ? "198.51.100.2" : "2001:db8::2",
                      12345,
                      22};
            (source ? bad.source : bad.destination) = local;
            EXPECT_THROW(blackhole_update(configuration{}, {bad}, 1000), std::runtime_error);
        }
    }
}

// An address becoming local must be protected, including alternative spellings.
TEST(NetworkdBlackhole, LocalSnapshotNormalizesMappedAndIpv6Addresses) {
    EXPECT_FALSE(local_address("192.0.2.10", {}));
    EXPECT_TRUE(local_address("192.0.2.10", {"192.0.2.10"}));
    EXPECT_TRUE(local_address("::ffff:192.0.2.10", {"192.0.2.10"}));
    EXPECT_TRUE(local_address("192.0.2.10", {"::ffff:192.0.2.10"}));
    EXPECT_TRUE(local_address("2001:db8::1", {"2001:0db8:0:0:0:0:0:1"}));
    EXPECT_FALSE(local_address("192.0.2.11", {"192.0.2.10"}));
}
