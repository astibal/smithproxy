#include <gtest/gtest.h>
#include <service/cfgapi/cfg_archive.hpp>
#include <service/cfgapi/cfg_archive_session.hpp>
#include <filesystem>
#include <fstream>
#include <cerrno>
#include <cstdlib>
#include <service/networkd/config.hpp>
#include <service/networkd/migration.hpp>

using namespace sx::networkd;

TEST(NetworkdMigration, MigrationPreservesTargetsWithoutActivating) {
    const std::string main = "// keep comments\nsettings={}; custom={value=42;};\n";
    const auto text = migration_preview(main, "# no overrides\n");
    EXPECT_EQ(text.find("custom="), std::string::npos);
    const auto config = parse_config_files({main, text});
    EXPECT_FALSE(config.active());
    EXPECT_EQ(config.routing_priority, 29100);
    EXPECT_EQ(config.tcp_port, 50080);
    EXPECT_EQ(config.redirect_tcp_port, 51080);
    EXPECT_EQ(config.redirect_tls_port, 51443);
    EXPECT_EQ(config.redirect_dns_port, 51053);
    EXPECT_THROW(migration_preview(main + text, ""), std::exception);
}

TEST(NetworkdMigration, LiteralOverridesAndLastAssignmentWin) {
    const auto text = migration_preview("settings={};", R"(
SMITH_INTERFACE='eth0 eth1'
SMITH_TCP_PORTS='80 8080'
SMITH_TCP_PORTS='8080' # last assignment wins
SMITH_DTLS_PORTS=''
SMITH_TCP_PORTS_ALL=0
SMITH_UDP_PORTS_ALL=1
SMITH_IPV6_UDP_BYPASS=1
TEMP_DTLS_DROP='443 8443'
DIVERT_FWMARK=2
DIVERT_FWMASK=3
DIVERT_IP_RULE=101
DIVERT_RULE_PRIORITY=29017
REDIRECT_EXEMPT_USERS='0 1000'
REDIRECT_EXEMPT_LAN=1
BYPASS_CONNECTIONS='192.0.2.1;198.51.100.0/24;22 2001:db8::1;2001:db8:1::/64;443'
)");
    const auto config = parse_config_files({"settings={};", text});
    EXPECT_EQ(config.interfaces, (std::vector<std::string>{"eth0", "eth1"}));
    EXPECT_EQ(config.tcp_ports, (std::vector<int>{8080}));
    EXPECT_TRUE(config.dtls_ports.empty());
    EXPECT_FALSE(config.tcp_all);
    EXPECT_TRUE(config.udp_all);
    EXPECT_FALSE(config.ipv6_udp);
    EXPECT_EQ(config.drop_udp_ports, (std::vector<int>{443, 8443}));
    EXPECT_EQ(config.mark, 2);
    EXPECT_EQ(config.mask, 3);
    EXPECT_EQ(config.routing_table, 101);
    EXPECT_EQ(config.routing_priority, 29017);
    EXPECT_TRUE(config.redirect_exempt_lan);
    EXPECT_EQ(config.exempt_uids, (std::vector<int>{0, 1000}));
    ASSERT_EQ(config.bypasses.size(), 2u);
    EXPECT_EQ(config.bypasses[1].family, 6);
}

TEST(NetworkdMigration, RejectsShellAndInvalidDataBeforeProducingOutput) {
    for(const auto* startup : {"SMITH_INTERFACE=eth0#suffix",
                               "SMITH_INTERFACE='eth0'#suffix",
                               "echo unsafe",
                               "SMITH_INTERFACE=$(id)",
                               "SMITH_INTERFACE=\"$HOME\"",
                               "SMITH_INTERFACE=`id`",
                               "SMITH_INTERFACE='eth0'; true",
                               "source other.cfg",
                               "if true; then",
                               "UNKNOWN=1",
                               "SMITH_TCP_PORTS='0'",
                               "SMITH_TCP_PORTS='65536'",
                               "SMITH_TCP_PORTS='080'",
                               "SMITH_TCP_PORTS_ALL=2",
                               "DIVERT_FWMARK=2",
                               "SMITH_INTERFACE='eth0 *'",
                               "REDIRECT_EXEMPT_USERS='nobody'",
                               "BYPASS_CONNECTIONS='192.0.2.1;::1;22'",
                               "SMITH_QUIC_PORTS='443 8443'",
                               "SMITH_RUN_TRANSPARENT=0",
                               "SMITH_TCP_TPROXY=12345"}) {
        EXPECT_THROW(migration_preview("settings={};", startup), std::exception) << startup;
    }
    EXPECT_THROW(migration_preview("settings={};", std::string(5000, 'x')), std::exception);
    EXPECT_THROW(migration_preview("settings={};", std::string("# comment\0hidden", 16)),
                 std::exception);
}

TEST(NetworkdMigration, MatchingListenerOverridesAndDisabledModes) {
    const auto text = migration_preview("settings={plaintext_port=18080;accept_tproxy=false;accept_"
                                        "redirect=false;quic_workers=0;};",
                                        "SMITH_TCP_TPROXY=18080\nSMITH_RUN_TRANSPARENT=0\nSMITH_"
                                        "RUN_REDIRECT=0\nSMITH_QUIC_ENABLED=1\n");
    const auto config = parse_config_files({"settings={plaintext_port=18080;accept_tproxy=false;"
                                            "accept_redirect=false;quic_workers=0;};",
                                            text});
    EXPECT_EQ(config.tcp_port, 18080);
    EXPECT_FALSE(config.tproxy);
    EXPECT_FALSE(config.redirect);
    EXPECT_TRUE(config.quic);
    EXPECT_THROW(migration_preview("settings={plaintext_port=18080;};", ""), std::exception);
}

namespace {
// Faults occur in the real archive save path, never in a mock migration writer.
class MigrationIo : public sx::cfg::CfgIo {
  public:
    enum class failure { recovery_rename, active_rename, write, sync };

    explicit MigrationIo(failure selected) : selected_(selected) {}

    int replace(const std::string& from, const std::string& to) const override {
        const bool recovery = to.find(".previous.bak.cftar") != std::string::npos;
        const bool fail_recovery = selected_ == failure::recovery_rename && recovery;
        const bool fail_active = selected_ == failure::active_rename && !recovery;
        if(fail_recovery || fail_active) {
            errno = EIO;
            return -1;
        }
        return CfgIo::replace(from, to);
    }

    ssize_t write(int fd, const void* data, std::size_t length) const override {
        if(selected_ == failure::write) {
            errno = ENOSPC;
            return -1;
        }
        return CfgIo::write(fd, data, length);
    }

    int sync(int fd) const override {
        if(selected_ == failure::sync) {
            errno = EIO;
            return -1;
        }
        return CfgIo::sync(fd);
    }

  private:
    failure selected_;
};

class NetworkdMigrationSave : public ::testing::Test {
  protected:
    void SetUp() override {
        std::string pattern = "/tmp/networkd-migrate-test-XXXXXX";
        const auto created = ::mkdtemp(pattern.data());
        ASSERT_NE(created, nullptr);
        directory = created;
        path = directory + "/smithproxy.cftar";
        original.add("manifest.json", sx::cfg::CfgManifest::canonical(sx::cfg::smithproxy_schema()));
        original.add("smithproxy.cfg", "settings={};");
        original.add("smithproxy.startup.cfg", "SMITH_INTERFACE='eth0'\n");
        original.add("custom.cfg", "user data\n");
        original.write_file(path);
    }

    void TearDown() override {
        std::filesystem::remove_all(directory);
    }

    std::string bytes(const std::string& name) const {
        std::ifstream input(name, std::ios::binary);
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }

    std::string directory, path;
    sx::cfg::CfgTar original;
};
} // namespace

TEST_F(NetworkdMigrationSave, PublishesOnlyNetworkingAndPreservesRecoveryOnRetry) {
    const auto before = bytes(path);
    ASSERT_TRUE(migrate_config_archive(path));
    EXPECT_EQ(bytes(path + ".previous.bak.cftar"), before);
    const auto saved = sx::cfg::CfgTar::read_file(path);
    for(const auto& [name, entry] : original.entries()) {
        EXPECT_EQ(saved.at(name).data, entry.data);
    }
    EXPECT_EQ(saved.entries().size(), original.entries().size() + 1);
    const auto after = bytes(path);
    EXPECT_FALSE(migrate_config_archive(path));
    EXPECT_EQ(bytes(path), after);
    EXPECT_EQ(bytes(path + ".previous.bak.cftar"), before);
}

TEST_F(NetworkdMigrationSave, ConcurrentWriterIsNotOverwritten) {
    auto session = sx::cfg::CfgArchiveSession::open(sx::cfg::smithproxy_schema(), path);
    original.replace("custom.cfg", "concurrent writer\n");
    original.write_file(path + ".other");
    std::filesystem::rename(path + ".other", path);
    const auto other = bytes(path);
    EXPECT_THROW(migrate_config_session(session), sx::cfg::CfgTarError);
    EXPECT_EQ(bytes(path), other);
    EXPECT_FALSE(std::filesystem::exists(path + ".previous.bak.cftar"));
}

TEST_F(NetworkdMigrationSave, PublicationFailuresKeepActiveArchiveAndAllowRetry) {
    const auto before = bytes(path);
    for(const auto fault :
        {MigrationIo::failure::recovery_rename, MigrationIo::failure::active_rename,
         MigrationIo::failure::write, MigrationIo::failure::sync}) {
        auto session = sx::cfg::CfgArchiveSession::open(sx::cfg::smithproxy_schema(), path, std::make_shared<MigrationIo>(fault));
        EXPECT_THROW(migrate_config_session(session), sx::cfg::CfgTarError);
        EXPECT_EQ(bytes(path), before);
    }
    EXPECT_TRUE(migrate_config_archive(path));
    EXPECT_EQ(bytes(path + ".previous.bak.cftar"), before);
}

TEST_F(NetworkdMigrationSave, DirtySessionAndInvalidExistingFileAreRejected) {
    auto session = sx::cfg::CfgArchiveSession::open(sx::cfg::smithproxy_schema(), path);
    session.put("custom.cfg", "unsaved edit");
    EXPECT_THROW(migrate_config_session(session), std::runtime_error);
    EXPECT_EQ(bytes(path), original.write());
    original.add("network.cfg", "network={tcp_ports=[0];};");
    original.write_file(path + ".other");
    std::filesystem::rename(path + ".other", path);
    const auto before = bytes(path);
    EXPECT_THROW(migrate_config_archive(path), std::runtime_error);
    EXPECT_EQ(bytes(path), before);
}
