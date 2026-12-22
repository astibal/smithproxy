#include <gtest/gtest.h>

#include <service/admin/admin_config.hpp>
#include <service/admin/admin_recovery_archive.hpp>
#include <service/cfgapi/cfg_archive.hpp>
#include <service/cfgapi/cfg_tar.hpp>
#include <utils/crypto.hpp>

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <unistd.h>

namespace {

std::string verifier(const std::string_view password) {
    auto result = sx::crypto::password_verifier(password);
    if(!result) throw std::runtime_error("cannot create test password verifier");
    return std::move(*result);
}

class AdminRecoveryArchiveTest : public ::testing::Test {
protected:
    void SetUp() override {
        std::string pattern = "/tmp/smithproxy-admin-recovery-test-XXXXXX";
        const auto* created = ::mkdtemp(pattern.data());
        ASSERT_NE(created, nullptr);
        directory_ = created;
        archive_path_ = directory_ + "/smithproxy.cftar";
    }

    void TearDown() override {
        std::filesystem::remove_all(directory_);
    }

    void write_archive(const std::optional<std::string>& admin_config) const {
        sx::cfg::CfgTar archive;
        archive.add(
            std::string(sx::cfg::CfgManifest::path),
            sx::cfg::CfgManifest::canonical(sx::cfg::smithproxy_schema()));
        archive.add("smithproxy.cfg", "settings : {};\n");
        archive.add("smithproxy.startup.cfg", "START=1\n");
        if(admin_config) archive.add("admin.cfg", *admin_config);
        archive.write_file(archive_path_);
    }

    sx::admin::Admins saved_admins() const {
        const auto archive = sx::cfg::CfgTar::read_file(archive_path_);
        return sx::admin::Admins::parse(archive.at("admin.cfg").data);
    }

    std::string directory_;
    std::string archive_path_;
};

} // namespace

TEST_F(AdminRecoveryArchiveTest, PreservesValidAccountsAndPublishesRecoveryCopy) {
    sx::admin::Admins current;
    current.upsert({"admin", false, verifier("old admin password")});
    current.upsert({"alice", true, verifier("old alice password")});
    write_archive(current.serialize());

    const auto result = sx::admin::recover_admin_archive(
        archive_path_, "new admin password");

    EXPECT_EQ(result.source, sx::admin::AdminRecoverySource::preserved);
    EXPECT_EQ(result.account_count, 2U);
    const auto recovered = saved_admins();
    ASSERT_NE(recovered.find("admin"), nullptr);
    ASSERT_NE(recovered.find("alice"), nullptr);
    EXPECT_TRUE(recovered.find("admin")->enabled);
    EXPECT_TRUE(recovered.find("alice")->enabled);
    EXPECT_EQ(
        recovered.authenticate_password("admin", "new admin password"),
        sx::admin::AuthenticationStatus::authenticated);
    EXPECT_EQ(
        recovered.authenticate_password("alice", "old alice password"),
        sx::admin::AuthenticationStatus::denied);

    const auto backup = sx::cfg::CfgTar::read_file(
        archive_path_ + ".previous.bak.cftar");
    const auto previous = sx::admin::Admins::parse(backup.at("admin.cfg").data);
    EXPECT_EQ(
        previous.authenticate_password("alice", "old alice password"),
        sx::admin::AuthenticationStatus::authenticated);
}

TEST_F(AdminRecoveryArchiveTest, CreatesUnsetAdminWhenConfigIsMissing) {
    write_archive(std::nullopt);

    const auto result = sx::admin::recover_admin_archive(archive_path_, "");

    EXPECT_EQ(result.source, sx::admin::AdminRecoverySource::missing);
    EXPECT_EQ(result.account_count, 1U);
    const auto recovered = saved_admins();
    ASSERT_NE(recovered.find("admin"), nullptr);
    EXPECT_EQ(
        recovered.authenticate_password("admin", ""),
        sx::admin::AuthenticationStatus::password_change_required);
}

TEST_F(AdminRecoveryArchiveTest, RebuildsInvalidConfigWithOnlyAdmin) {
    write_archive("admin : { broken = true; };\n");

    const auto result = sx::admin::recover_admin_archive(
        archive_path_, "replacement password");

    EXPECT_EQ(result.source, sx::admin::AdminRecoverySource::invalid);
    EXPECT_EQ(result.account_count, 1U);
    const auto recovered = saved_admins();
    ASSERT_EQ(recovered.administrators().size(), 1U);
    EXPECT_EQ(
        recovered.authenticate_password("admin", "replacement password"),
        sx::admin::AuthenticationStatus::authenticated);
}
