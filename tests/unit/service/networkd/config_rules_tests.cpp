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

TEST(NetworkdRules, NativeTableMetadataPreservesOwnershipAndIgnoresNestedFields) {
    const auto metadata = table_metadata(
        "table inet example {\n\tflags owner, persist;\n"
        "\tcomment \"smithproxy-networkd blackhole v1\"\n"
        "\tchain output {\n\t\tcomment \"unrelated\"\n\t}\n}\n"
        "table ip \"name with spaces\" {\n\tchain input {\n\t\tflags offload;\n\t}\n}\n");
    EXPECT_NE(metadata.find("\"flags\":[\"owner\",\"persist\"]"), std::string::npos);
    EXPECT_NE(metadata.find("smithproxy-networkd blackhole v1"), std::string::npos);
    EXPECT_NE(metadata.find("name with spaces"), std::string::npos);
    EXPECT_EQ(metadata.find("unrelated"), std::string::npos);
    EXPECT_EQ(metadata.find("offload"), std::string::npos);
    EXPECT_EQ(table_metadata("\n"), "{\"nftables\":[]}");
    EXPECT_THROW(table_metadata("table inet "), std::runtime_error);
}

TEST(NetworkdConfiguration, RedirectDnsFollowsActualProxyOffset) {
    const auto config = parse_config("settings={udp_port=18053;};network={};");
    EXPECT_EQ(config.redirect_dns_port, 19026);
    EXPECT_NE(render(config).find("udp dport 53 counter redirect to :19026"), std::string::npos);
    EXPECT_EQ(configuration{}.redirect_dns_port, 51053);
}

TEST(NetworkdConfiguration, RequiresOptInAndInterceptionListeners) {
    EXPECT_FALSE(parse_config("settings={};network={};").active());
    EXPECT_TRUE(parse_config("settings={};network={enabled=true;};").active());
    EXPECT_FALSE(parse_config("settings={accept_tproxy=false;accept_redirect=false;};"
                              "network={enabled=true;};").active());
    EXPECT_ANY_THROW(parse_config("settings={};network={tenant_ranges=[];};"));
    EXPECT_ANY_THROW(parse_config("settings={};network={tenant_index=3;};"));
    EXPECT_ANY_THROW(parse_config("settings={};network={routing_table=254;};"));
    EXPECT_ANY_THROW(parse_config("settings={};network={routing_priority=0;};"));
}

TEST(NetworkdRules, DisabledIpv6UdpCannotBypassQuicPolicy) {
    configuration config;
    config.interfaces = {"eth0"};
    config.ipv6_udp = false;
    config.quic = true;
    const auto rules = render(config);
    const auto drop = rules.find("meta nfproto ipv6 udp dport 443 counter drop");
    const auto bypass = rules.find("meta nfproto ipv6 meta l4proto udp counter return");
    ASSERT_NE(drop, std::string::npos);
    ASSERT_NE(bypass, std::string::npos);
    EXPECT_LT(drop, bypass);
}

TEST(NetworkdRules, PauseRetainsEstablishedSocketsButStopsNewInterception) {
    configuration config;
    config.paused = true;
    const auto rules = render(config);
    EXPECT_NE(rules.find("socket transparent 1"), std::string::npos);
    EXPECT_EQ(rules.find("tproxy to"), std::string::npos);
    EXPECT_EQ(rules.find("redirect to"), std::string::npos);
    EXPECT_EQ(rules.find("hook output"), std::string::npos);
}

TEST(NetworkdConfiguration, SeparateDocumentsKeepListenerOwnership) {
    const auto config =
        parse_config_files({"settings={plaintext_port=18080;};",
                            "network={interfaces=[\"eth0\"];tcp_ports=[8080];};"});
    EXPECT_EQ(config.tcp_port, 18080);
    EXPECT_EQ(config.tcp_ports, (std::vector<int>{8080}));
    EXPECT_THROW(parse_config_files({"settings={};network={};", "network={};"}),
                 std::exception);
    EXPECT_THROW(
        parse_config_files({"settings={};", "settings={plaintext_port=1;};network={};"}),
        std::exception);
    EXPECT_THROW(parse_config_files({"settings={};", ""}), std::exception);
    EXPECT_THROW(parse_config_files({"settings={};", "network=1;"}), std::exception);
    EXPECT_THROW(parse_config_files({"settings={};", "network={tcp_ports=[0];};"}),
                 std::exception);
}

TEST(NetworkdConfiguration, ReloadComparesEffectiveSettings) {
    const auto original = parse_config("settings={};network={interfaces=[\"*\"];};");
    const auto reformatted = parse_config("// same configuration\nsettings = {}; network = { interfaces = [\"*\"]; };\n");
    EXPECT_TRUE(same_configuration(original, reformatted));

    auto changed = original;
    changed.tcp_ports.push_back(7401);
    EXPECT_FALSE(same_configuration(original, changed));
    changed = original;
    changed.enabled = true;
    EXPECT_FALSE(same_configuration(original, changed));
    changed = original;
    changed.routing_table++;
    EXPECT_FALSE(same_configuration(original, changed));
    changed = original;
    changed.maximum_ttl_ms++;
    EXPECT_FALSE(same_configuration(original, changed));
    changed = original;
    changed.paused = true;
    EXPECT_FALSE(same_configuration(original, changed));

    changed = original;
    changed.bypasses.push_back({"192.0.2.0/24", "198.51.100.0/24", 4, 443});
    EXPECT_FALSE(same_configuration(original, changed));
    auto another = changed;
    EXPECT_TRUE(same_configuration(changed, another));
    another.bypasses[0].port = 8443;
    EXPECT_FALSE(same_configuration(changed, another));
}

TEST(NetworkdRules, TunnelPrefixCanCoexistWithExplicitInterfaces) {
    const auto config = parse_config(R"(settings={};network={interfaces=["enp1s0","ut+"];};)");
    const auto rules = render(config);
    EXPECT_NE(rules.find(R"(iifname "ut*")"), std::string::npos);
    EXPECT_NE(rules.find(R"(iifname "enp1s0")"), std::string::npos);
    EXPECT_ANY_THROW(parse_config(R"(settings={};network={interfaces=["ut++"];};)"));
    EXPECT_ANY_THROW(parse_config(R"(settings={};network={interfaces=["ut+1"];};)"));
    EXPECT_ANY_THROW(parse_config(R"(settings={};network={interfaces=["eth0","+"];};)"));
}

TEST(NetworkdDiagnostics, IgnoreHandlesAndCountersButPreserveActions) {
    const auto a = rule_lines(R"({"nftables":[{"metainfo":{}},{"rule":{"handle":9,"expr":[{"counter":{"packets":1,"bytes":42}},{"accept":null}]}}]})");
    const auto b = rule_lines(R"({"nftables":[{"rule":{"handle":3,"expr":[{"counter":{"packets":3,"bytes":99}},{"accept":null}]}}]})");
    EXPECT_EQ(a, b);
    ASSERT_EQ(a.size(), 1u);
    EXPECT_NE(a.front().find("accept"), std::string::npos);
}

TEST(NetworkdDiagnostics, ShowMissingExtraAndReorderedRules) {
    const auto diff = rule_diff({"first", "missing", "last"}, {"first", "last", "extra"});
    EXPECT_NE(diff.find("- missing"), std::string::npos);
    EXPECT_NE(diff.find("+ extra"), std::string::npos);
    EXPECT_EQ(diff.find("- last"), std::string::npos);
    EXPECT_NE(rule_diff({"one", "two"}, {"two", "one"}).find("+ two"), std::string::npos);
}
