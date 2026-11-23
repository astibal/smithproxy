#include <gtest/gtest.h>
#include <service/networkd/tenant.hpp>
#include <service/networkd/client.hpp>
#include <service/networkd/rules.hpp>
#include <fstream>
#include <unistd.h>

using namespace sx::networkd;

namespace {
// Keep each registry fixture isolated, including concurrently running test suites.
struct registry_file {
    std::string path;

    explicit registry_file(const std::string& text) {
        char name[] = "/tmp/networkd-tenants-XXXXXX";
        const int fd = mkstemp(name);
        if(fd < 0) {
            throw std::runtime_error("mkstemp failed");
        }
        close(fd);
        path = name;
        std::ofstream(path) << text;
    }

    ~registry_file() {
        unlink(path.c_str());
    }
};
} // namespace

TEST(NetworkdTenants, RegistrySelectsIdentityAndDefaultExclusions) {
    registry_file registry(
        "# configured tenants\n3;blue;192.0.2.0/24;2001:db8:1::/64\n7;green;198.51.100.0/24;\n");
    const auto blue = select_tenant(registry.path, "blue");
    EXPECT_EQ(blue.index, 3);
    ASSERT_EQ(blue.ranges.size(), 2U);
    EXPECT_EQ(select_tenant(registry.path, "default").excluded_ranges.size(), 3U);
    EXPECT_THROW(select_tenant(registry.path, "unknown"), std::runtime_error);
    const auto config = parse_config("settings={quic_workers=1;};networking={};", &blue);
    EXPECT_EQ(config.quic_port, 443);
    EXPECT_EQ(config.quic_target_port, 446);
    EXPECT_EQ(config.tcp_port, 50083);
    EXPECT_EQ(config.redirect_tcp_port, 51083);
    EXPECT_EQ(config.redirect_dns_port, 51056);
    EXPECT_THROW(parse_config("settings={};networking={tenant_index=7;};", &blue),
                 std::runtime_error);
}

TEST(NetworkdTenants, RejectAmbiguousAndMalformedRegistries) {
    for(const auto* text :
        {"3;blue;192.0.2.0/24\n3;green;198.51.100.0/24\n",
         "3;blue;192.0.2.0/24\n4;blue;198.51.100.0/24\n",
         "3;blue;192.0.2.0/24\n4;green;192.0.2.128/25\n", "0;blue;192.0.2.0/24\n",
         "3;blue;not-an-address\n", "3;../blue;192.0.2.0/24\n"}) {
        registry_file registry(text);
        EXPECT_THROW(select_tenant(registry.path, "default"), std::runtime_error);
    }
    EXPECT_THROW(tenant_control_socket("../blue"), std::invalid_argument);
    EXPECT_EQ(tenant_control_socket(""), default_control_socket);
    EXPECT_EQ(tenant_control_socket("blue"), "/run/smithproxy-networkd/blue/control.sock");
}

TEST(NetworkdTenants, DefaultAndRedirectRespectRegisteredScopes) {
    tenant_selection selected;
    selected.excluded_ranges = {"192.0.2.0/24"};
    auto config = parse_config("settings={};networking={};", &selected);
    const auto rules =
        interception_rules(config, choose_priorities(config, R"({"nftables":[]})"), false);
    EXPECT_NE(rules.find("prerouting ip saddr 192.0.2.0/24 return"), std::string::npos);
    EXPECT_NE(rules.find("output ip saddr 192.0.2.0/24 return"), std::string::npos);
}

TEST(NetworkdTenants, SiblingPrioritiesDoNotDriftAcrossReloads) {
    const auto initial = choose_priorities(configuration{}, R"({"nftables":[]})");
    const auto sibling = choose_priorities(configuration{}, R"({"nftables":[
      {"table":{"family":"inet","name":"tenant_blue","comment":"smithproxy-networkd interception"}},
      {"chain":{"family":"inet","table":"tenant_blue","hook":"prerouting","prio":-151}}
    ]})");
    EXPECT_EQ(initial, sibling);
    const auto external = choose_priorities(configuration{}, R"({"nftables":[
      {"chain":{"family":"inet","table":"foreign","hook":"prerouting","prio":-160}}
    ]})");
    EXPECT_EQ(external.at("prerouting"), -161);
}

TEST(NetworkdTenants, BlackholeAdmissionAndChainsRespectTenantScope) {
    configuration config;
    config.tenant_ranges = {"192.0.2.0/24", "2001:db8:1::/64"};
    tuple flow{4, 6, "192.0.2.10", "198.51.100.10", 12345, 443};
    EXPECT_NO_THROW(blackhole_update(config, {flow}, 1000));
    flow.source = "203.0.113.10";
    EXPECT_THROW(blackhole_update(config, {flow}, 1000), std::runtime_error);
    EXPECT_NO_THROW(blackhole_update(config, {flow}, 0));
    config.excluded_ranges = {"192.0.2.0/24"};
    flow.source = "192.0.2.10";
    EXPECT_THROW(blackhole_update(config, {flow}, 1000), std::runtime_error);
    const auto rules = blackhole_rules(config, choose_priorities(config, R"({"nftables":[]})"));
    EXPECT_NE(rules.find("output ip saddr 192.0.2.0/24 return"), std::string::npos);
}
