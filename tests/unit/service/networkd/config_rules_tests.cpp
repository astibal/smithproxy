#include <gtest/gtest.h>
#include <service/networkd/config.hpp>
#include <service/networkd/rules.hpp>

using namespace sx::networkd;

namespace {
// Render against an otherwise empty host firewall.
std::string render(const configuration& config) {
    return interception_rules(config, choose_priorities(config, R"({"nftables":[]})"), false);
}
} // namespace

TEST(NetworkdConfiguration, RedirectDnsFollowsActualProxyOffset) {
    const auto config = parse_config("settings={udp_port=18053;};networking={};");
    EXPECT_EQ(config.redirect_dns_port, 19026);
    EXPECT_NE(render(config).find("udp dport 53 redirect to :19026"), std::string::npos);
    EXPECT_EQ(configuration{}.redirect_dns_port, 51053);
}

TEST(NetworkdConfiguration, TenantScopeAndOffsetsAreExplicit) {
    const auto config =
        parse_config("settings={};networking={tenant_index=3;tenant_ranges=[\"192.0.2.0/24\"];};");
    EXPECT_EQ(config.tcp_port, 50083);
    EXPECT_EQ(config.tls_port, 50446);
    EXPECT_EQ(config.redirect_tcp_port, 51083);
    const auto rules = render(config);
    EXPECT_NE(rules.find("ip saddr != { 192.0.2.0/24 } ip daddr != { 192.0.2.0/24 } return"),
              std::string::npos);
    EXPECT_NE(rules.find("meta nfproto ipv6 return"), std::string::npos);
    EXPECT_ANY_THROW(parse_config("settings={};networking={tenant_index=3;};"));
    EXPECT_ANY_THROW(parse_config("settings={};networking={routing_table=254;};"));
    EXPECT_ANY_THROW(parse_config("settings={};networking={routing_priority=0;};"));
}

TEST(NetworkdRules, DisabledIpv6UdpCannotBypassQuicPolicy) {
    configuration config;
    config.interfaces = {"eth0"};
    config.ipv6_udp = false;
    config.quic = true;
    const auto rules = render(config);
    const auto drop = rules.find("meta nfproto ipv6 udp dport 443 drop");
    const auto bypass = rules.find("meta nfproto ipv6 meta l4proto udp return");
    ASSERT_NE(drop, std::string::npos);
    ASSERT_NE(bypass, std::string::npos);
    EXPECT_LT(drop, bypass);
}

TEST(NetworkdRules, PauseRetainsEstablishedSocketsAndRedirect) {
    configuration config;
    config.paused = true;
    const auto rules = render(config);
    EXPECT_NE(rules.find("socket transparent 1"), std::string::npos);
    EXPECT_EQ(rules.find("tproxy to"), std::string::npos);
    EXPECT_NE(rules.find("redirect to :51053"), std::string::npos);
    EXPECT_NE(rules.find("meta skuid 0 return"), std::string::npos);
}
