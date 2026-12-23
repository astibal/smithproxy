#include <gtest/gtest.h>
#include <service/networkd/editor.hpp>
#include <service/networkd/config.hpp>
#include <libconfig.h++>

using namespace sx::networkd;

TEST(NetworkdEditor, PreservesOpaqueFieldsAndReplacesOneValue) {
    const std::string source = "network={future={nested=(1, true, [2,3]);};tcp_all=true;};";
    libconfig::Config tree;
    mount_network(tree, source);
    tree.lookup("network.tcp_all") = false;
    const auto edited = network_document(tree, source);
    libconfig::Config parsed;
    parsed.readString(edited.c_str());
    EXPECT_FALSE(static_cast<bool>(parsed.lookup("network.tcp_all")));
    EXPECT_EQ(static_cast<int>(parsed.lookup("network.future.nested")[2][1]), 3);
    EXPECT_NE(source.find("tcp_all=true"), std::string::npos);
}

TEST(NetworkdEditor, ListsAndStructuredBypassesUseTheDaemonValidator) {
    const std::string source = R"(network={interfaces=["*"];tcp_ports=[80,443,12345];
        bypass=({source="192.0.2.1";destination="198.51.100.1";port=443;});};)";
    libconfig::Config tree;
    mount_network(tree, source);
    tree.lookup("network.tcp_ports")[0] = 81;
    const auto parsed = parse_config_files({"settings={};", network_document(tree, source)});
    EXPECT_EQ(parsed.tcp_ports.front(), 81);
    EXPECT_EQ(parsed.bypasses.size(), 1U);

    tree.lookup("network.tcp_ports")[0] = 0;
    EXPECT_THROW(parse_config_files({"settings={};", network_document(tree, source)}), std::exception);
}

TEST(NetworkdEditor, RejectsUnknownAndRestartOnlyFields) {
    for(const auto* key : {"typo", "control_socket", "tenant_index", "tenant_ranges", "table"}) {
        EXPECT_FALSE(network_editable(key));
    }
}

TEST(NetworkdEditor, MountedSectionRoundTripsWithoutRewritingOriginal) {
    const std::string original = "// keep formatting\nnetwork={tcp_all=true;}; future=42;";
    libconfig::Config tree;
    tree.readString("settings={port=50080;};");
    mount_network(tree, original);
    EXPECT_EQ(network_document(tree, original), original);
    tree.lookup("network.tcp_all") = false;
    libconfig::Config saved;
    saved.readString(network_document(tree, original));
    EXPECT_FALSE(static_cast<bool>(saved.lookup("network.tcp_all")));
    EXPECT_EQ(static_cast<int>(saved.lookup("future")), 42);
    EXPECT_FALSE(saved.exists("settings"));
    EXPECT_TRUE(tree.exists("settings"));
    EXPECT_THROW(mount_network(tree, original), std::invalid_argument);
}

TEST(NetworkdEditor, VirtualBypassCollectionPreservesAbsentDocumentUntilEdited) {
    const std::string original = "// unchanged\nnetwork={interfaces=[\"*\"];};";
    libconfig::Config tree;
    mount_network(tree, original);
    ASSERT_TRUE(tree.lookup("network.bypass").isList());
    EXPECT_EQ(network_document(tree, original), original);

    auto& list = tree.lookup("network.bypass");
    auto& entry = list.add(libconfig::Setting::TypeGroup);
    entry.add("source", libconfig::Setting::TypeString) = "192.0.2.0/24";
    entry.add("destination", libconfig::Setting::TypeString) = "198.51.100.0/24";
    entry.add("port", libconfig::Setting::TypeInt) = 443;
    const auto saved = network_document(tree, original);
    EXPECT_EQ(parse_config_files({"settings={};", saved}).bypasses.size(), 1U);

    list.remove(0U);
    EXPECT_EQ(network_document(tree, original), original);
    EXPECT_TRUE(parse_config_files({"settings={};", network_document(tree, saved)}).bypasses.empty());
}
