#include <gtest/gtest.h>

#include <service/admin/admin_config_store.hpp>
#include <service/admin/admin_config.hpp>
#include <utils/crypto.hpp>

namespace {

constexpr std::string_view test_public_key =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";
constexpr std::string_view test_public_key_with_comment =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/ astib@razer";

class TestAdminArchive final : public sx::cfg::CfgArchiveStorage {
public:
    [[nodiscard]] bool available() const override { return source.has_value(); }
    [[nodiscard]] std::string current() const override { return source->archive_payload(); }
    [[nodiscard]] sx::cfg::CfgSaveData prepare_main(std::string) const override {
        throw std::logic_error("unused");
    }
    [[nodiscard]] sx::cfg::CfgSaveData prepare_resource(
        std::string path,
        std::optional<std::string> content,
        bool executable) const override {
        return source->prepare_resource(std::move(path), std::move(content), executable);
    }
    [[nodiscard]] bool publish(const sx::cfg::CfgSaveData& prepared) const override {
        ++writes;
        source->accept_saved_archive(prepared.replacement);
        return true;
    }
    [[nodiscard]] bool restart_required() const override { return restart_needed; }
    void require_restart() override { restart_needed = true; }

    mutable std::optional<sx::cfg::CfgArchive> source;
    mutable int writes = 0;
    bool restart_needed = false;
};

class AdminConfigStoreTest : public ::testing::Test {
protected:
    void SetUp() override {
        board.init_revision("running", "startup");
        sx::cfg::CfgTar tar;
        tar.add(std::string(sx::cfg::CfgManifest::path),
                sx::cfg::CfgManifest::canonical(sx::cfg::smithproxy_schema()));
        tar.add("smithproxy.cfg", "settings : {};\n");
        tar.add("smithproxy.startup.cfg", "START=1\n");
        archive.source = sx::cfg::CfgArchive::read_archive(
            sx::cfg::smithproxy_schema(), "smithproxy.cftar", tar.write());
    }

    std::string hash() const {
        return "sha256:" + *sx::crypto::sha256(archive.source->archive_payload());
    }

    sx::admin::ConfigStore store() {
        return sx::admin::ConfigStore({board, gate, mutex, archive});
    }

    void install_admin_config(const sx::admin::Admins& admins) {
        const auto prepared = archive.source->prepare_resource(
            "admin.cfg", admins.serialize(), false);
        archive.source->accept_saved_archive(prepared.replacement);
    }

    UpdateBoard board;
    sx::cfg::CfgWriteGate gate;
    std::recursive_mutex mutex;
    TestAdminArchive archive;
};

}  // namespace

TEST_F(AdminConfigStoreTest, CreatesFirstAdministratorWithoutPersistingPlaintext) {
    const auto result = store().create(
        board.revision_current(), hash(), "alice", "correct horse battery staple");

    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.changed);
    EXPECT_FALSE(archive.restart_needed);
    EXPECT_EQ(archive.writes, 1);
    const auto config = store().read();
    ASSERT_NE(config.find("alice"), nullptr);
    EXPECT_TRUE(config.find("alice")->enabled);
    ASSERT_TRUE(config.find("alice")->password_verifier.has_value());
    EXPECT_TRUE(sx::crypto::password_matches(
        "correct horse battery staple", *config.find("alice")->password_verifier));
    EXPECT_EQ(archive.source->archive().at("admin.cfg").data.find(
                  "correct horse battery staple"), std::string::npos);
}

TEST_F(AdminConfigStoreTest, MissingAdminConfigWaitsForStartupBootstrap) {
    // ConfigStore is deliberately side-effect free. Production startup calls
    // ensure_admin_config() before exposing authentication or CLI transports.
    const auto config = store().read();

    EXPECT_TRUE(config.administrators().empty());
    EXPECT_EQ(store().authenticate_password("legacy-admin", "password"),
              sx::admin::AuthenticationStatus::pam_candidate);
    EXPECT_EQ(archive.writes, 0);
    EXPECT_FALSE(archive.restart_needed);
    EXPECT_FALSE(archive.source->archive().contains("admin.cfg"));
}

TEST_F(AdminConfigStoreTest, RejectsDuplicateAdministratorWithoutPublishing) {
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "alice", "first password").ok());

    const auto result = store().create(
        board.revision_current(), hash(), "alice", "second password");

    EXPECT_EQ(result.status, sx::admin::ChangeStatus::already_exists);
    EXPECT_EQ(archive.writes, 1);
    const auto config = store().read();
    const auto* administrator = config.find("alice");
    ASSERT_NE(administrator, nullptr);
    ASSERT_TRUE(administrator->password_verifier.has_value());
    EXPECT_TRUE(sx::crypto::password_matches(
        "first password", *administrator->password_verifier));
}

TEST_F(AdminConfigStoreTest, ChangesPasswordThroughTypedResourceUpdate) {
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "alice", "first password").ok());

    const auto result = store().change_password(
        board.revision_current(), hash(), "alice", "second password");

    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.changed);
    const auto config = store().read();
    const auto* administrator = config.find("alice");
    ASSERT_NE(administrator, nullptr);
    ASSERT_TRUE(administrator->password_verifier.has_value());
    EXPECT_FALSE(sx::crypto::password_matches(
        "first password", *administrator->password_verifier));
    EXPECT_TRUE(sx::crypto::password_matches(
        "second password", *administrator->password_verifier));
}

TEST_F(AdminConfigStoreTest, ImportsOnlySupportedPasswordVerifier) {
    ASSERT_TRUE(store().create(
        board.revision_current(), hash(), "alice", "first password").ok());
    const auto imported = sx::crypto::password_verifier("imported password");
    ASSERT_TRUE(imported.has_value());

    const auto accepted = store().change_password_verifier(
        board.revision_current(), hash(), "alice", *imported);

    ASSERT_TRUE(accepted.ok());
    EXPECT_TRUE(accepted.changed);
    EXPECT_EQ(
        store().authenticate_password("alice", "imported password"),
        sx::admin::AuthenticationStatus::authenticated);

    const auto writes_before_rejection = archive.writes;
    const auto rejected = store().change_password_verifier(
        board.revision_current(), hash(), "alice", "$unsupported$verifier");

    EXPECT_EQ(rejected.status, sx::admin::ChangeStatus::invalid_password);
    EXPECT_EQ(archive.writes, writes_before_rejection);
    EXPECT_EQ(
        store().authenticate_password("alice", "imported password"),
        sx::admin::AuthenticationStatus::authenticated);
}

TEST_F(AdminConfigStoreTest, InitializesOnlyAnUnsetAdminPassword) {
    sx::admin::Admins admins;
    admins.upsert({"admin", true, std::nullopt});
    install_admin_config(admins);

    const auto first = store().initialize_password(
        board.revision_current(), hash(), "admin", "first password");

    ASSERT_TRUE(first.ok());
    EXPECT_TRUE(first.changed);
    EXPECT_EQ(archive.writes, 1);
    EXPECT_EQ(
        store().authenticate_password("admin", "first password"),
        sx::admin::AuthenticationStatus::authenticated);

    const auto second = store().initialize_password(
        board.revision_current(), hash(), "admin", "attacker password");

    EXPECT_EQ(second.status, sx::admin::ChangeStatus::already_exists);
    EXPECT_EQ(second.detail, "admin password is already initialized");
    EXPECT_EQ(archive.writes, 1);
    EXPECT_EQ(
        store().authenticate_password("admin", "first password"),
        sx::admin::AuthenticationStatus::authenticated);
    EXPECT_EQ(
        store().authenticate_password("admin", "attacker password"),
        sx::admin::AuthenticationStatus::denied);
}

TEST_F(AdminConfigStoreTest, RejectsUnavailableInitialPasswordTargets) {
    sx::admin::Admins admins;
    admins.upsert({"disabled", false, std::nullopt});
    install_admin_config(admins);

    const auto disabled = store().initialize_password(
        board.revision_current(), hash(), "disabled", "password");
    const auto missing = store().initialize_password(
        board.revision_current(), hash(), "missing", "password");
    const auto empty = store().initialize_password(
        board.revision_current(), hash(), "disabled", "");

    EXPECT_EQ(disabled.status, sx::admin::ChangeStatus::not_found);
    EXPECT_EQ(missing.status, sx::admin::ChangeStatus::not_found);
    EXPECT_EQ(empty.status, sx::admin::ChangeStatus::invalid_password);
    EXPECT_EQ(archive.writes, 0);
}

TEST_F(AdminConfigStoreTest, IdenticalStateChangeDoesNotPublishOrRequireRestart) {
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "alice", "password").ok());

    const auto result = store().set_enabled(
        board.revision_current(), hash(), "alice", true);

    EXPECT_TRUE(result.ok());
    EXPECT_FALSE(result.changed);
    EXPECT_EQ(archive.writes, 1);
    EXPECT_FALSE(archive.restart_needed);
}

TEST_F(AdminConfigStoreTest, ReplacesAuthorizedKeysWithoutChangingPassword) {
    ASSERT_TRUE(store().create(
        board.revision_current(), hash(), "alice", "alice password").ok());

    const auto result = store().set_authorized_keys(
        board.revision_current(), hash(), "alice",
        {std::string(test_public_key_with_comment)});

    ASSERT_TRUE(result.ok());
    EXPECT_TRUE(result.changed);
    EXPECT_FALSE(result.key_removed);
    const auto relabel = store().set_authorized_keys(
        board.revision_current(), hash(), "alice", {std::string(test_public_key)});
    ASSERT_TRUE(relabel.ok());
    EXPECT_FALSE(relabel.key_removed);
    const auto config = store().read();
    const auto removal = store().set_authorized_keys(
        board.revision_current(), hash(), "alice", {});
    ASSERT_TRUE(removal.ok());
    EXPECT_TRUE(removal.key_removed);
    EXPECT_TRUE(config.authorize_public_key("alice", test_public_key));
    EXPECT_EQ(
        config.authenticate_password("alice", "alice password"),
        sx::admin::AuthenticationStatus::authenticated);
}

TEST_F(AdminConfigStoreTest, RejectsInvalidOrDuplicateAuthorizedKeys) {
    ASSERT_TRUE(store().create(
        board.revision_current(), hash(), "alice", "alice password").ok());

    const auto invalid = store().set_authorized_keys(
        board.revision_current(), hash(), "alice", {"not-a-key"});
    const auto duplicate = store().set_authorized_keys(
        board.revision_current(), hash(), "alice",
        {std::string(test_public_key), std::string(test_public_key_with_comment)});

    EXPECT_EQ(invalid.status, sx::admin::ChangeStatus::invalid_public_key);
    EXPECT_EQ(duplicate.status, sx::admin::ChangeStatus::invalid_public_key);
}

TEST_F(AdminConfigStoreTest, EnforcesKeyOnlyAdministratorInvariant) {
    ASSERT_TRUE(store().create(
        board.revision_current(), hash(), "alice", "alice password").ok());

    const auto missing_key = store().set_password_authentication(
        board.revision_current(), hash(), "alice", false);
    EXPECT_EQ(missing_key.status, sx::admin::ChangeStatus::public_key_required);

    ASSERT_TRUE(store().set_authorized_keys(
        board.revision_current(), hash(), "alice",
        {std::string(test_public_key)}).ok());
    const auto disabled = store().set_password_authentication(
        board.revision_current(), hash(), "alice", false);
    ASSERT_TRUE(disabled.ok());
    EXPECT_TRUE(disabled.changed);
    EXPECT_EQ(
        store().authenticate_password("alice", "alice password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_TRUE(store().authorize_public_key("alice", test_public_key));

    const auto remove_last_key = store().set_authorized_keys(
        board.revision_current(), hash(), "alice", {});
    EXPECT_EQ(
        remove_last_key.status,
        sx::admin::ChangeStatus::public_key_required);

    ASSERT_TRUE(store().change_password(
        board.revision_current(), hash(), "alice", "replacement password").ok());
    EXPECT_EQ(
        store().authenticate_password("alice", "replacement password"),
        sx::admin::AuthenticationStatus::denied);
    ASSERT_NE(store().read().find("alice"), nullptr);
    EXPECT_FALSE(store().read().find("alice")->password_authentication);

    ASSERT_TRUE(store().set_password_authentication(
        board.revision_current(), hash(), "alice", true).ok());
    EXPECT_EQ(
        store().authenticate_password("alice", "replacement password"),
        sx::admin::AuthenticationStatus::authenticated);
}

TEST_F(AdminConfigStoreTest, PreservesAtLeastOneEnabledAdministrator) {
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "alice", "alice password").ok());
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "bob", "bob password").ok());

    EXPECT_TRUE(store().set_enabled(board.revision_current(), hash(), "alice", false).ok());
    const auto disable_last = store().set_enabled(
        board.revision_current(), hash(), "bob", false);
    const auto remove_last = store().remove(board.revision_current(), hash(), "bob");

    EXPECT_EQ(disable_last.status, sx::admin::ChangeStatus::last_enabled_administrator);
    EXPECT_EQ(remove_last.status, sx::admin::ChangeStatus::last_enabled_administrator);
    EXPECT_EQ(archive.writes, 3);
    const auto config = store().read();
    ASSERT_NE(config.find("bob"), nullptr);
    EXPECT_TRUE(config.find("bob")->enabled);
}

TEST_F(AdminConfigStoreTest, RemovesDisabledAndNonFinalAdministrators) {
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "alice", "alice password").ok());
    ASSERT_TRUE(store().create(board.revision_current(), hash(), "bob", "bob password").ok());
    ASSERT_TRUE(store().set_enabled(board.revision_current(), hash(), "bob", false).ok());

    const auto result = store().remove(board.revision_current(), hash(), "bob");

    EXPECT_TRUE(result.ok());
    const auto config = store().read();
    EXPECT_EQ(config.find("bob"), nullptr);
    EXPECT_NE(config.find("alice"), nullptr);
}

TEST_F(AdminConfigStoreTest, RejectsInvalidInputsAndStaleArchiveGeneration) {
    EXPECT_EQ(store().create(board.revision_current(), hash(), "bad name", "password").status,
              sx::admin::ChangeStatus::invalid_name);
    EXPECT_EQ(store().create(board.revision_current(), hash(), "alice", "").status,
              sx::admin::ChangeStatus::invalid_password);
    EXPECT_EQ(store().create(
                  board.revision_current(), hash(), "alice",
                  std::string(sx::admin::new_password_input.maximum_bytes + 1U, 'p')).status,
              sx::admin::ChangeStatus::invalid_password);
    EXPECT_EQ(store().create(
                  board.revision_current(), hash(), "alice", "line\nbreak").status,
              sx::admin::ChangeStatus::invalid_password);

    const auto stale = store().create(
        board.revision_current(), "sha256:stale", "alice", "password");
    EXPECT_EQ(stale.status, sx::admin::ChangeStatus::persistence_error);
    EXPECT_EQ(stale.persistence.status, sx::cfg::ResourceWriteStatus::hash_mismatch);
    EXPECT_EQ(archive.writes, 0);
}

TEST_F(AdminConfigStoreTest, RejectsChangesToUnknownAdministrator) {
    const auto password = store().change_password(
        board.revision_current(), hash(), "missing", "password");
    const auto enabled = store().set_enabled(
        board.revision_current(), hash(), "missing", false);
    const auto removed = store().remove(
        board.revision_current(), hash(), "missing");

    EXPECT_EQ(password.status, sx::admin::ChangeStatus::not_found);
    EXPECT_EQ(enabled.status, sx::admin::ChangeStatus::not_found);
    EXPECT_EQ(removed.status, sx::admin::ChangeStatus::not_found);
    EXPECT_EQ(archive.writes, 0);
}

TEST_F(AdminConfigStoreTest, MalformedExistingAdminConfigFailsClosed) {
    const auto malformed = archive.source->prepare_resource(
        "admin.cfg", "admin = { schema_version = 99; administrators = (); };\n", false);
    archive.source->accept_saved_archive(malformed.replacement);

    const auto result = store().create(
        board.revision_current(), hash(), "alice", "password");

    EXPECT_EQ(result.status, sx::admin::ChangeStatus::persistence_error);
    EXPECT_EQ(result.persistence.status, sx::cfg::ResourceWriteStatus::invalid_resource);
    EXPECT_EQ(archive.writes, 0);
    EXPECT_THROW({
        const auto ignored = store().read();
        (void)ignored;
    }, std::invalid_argument);
}
