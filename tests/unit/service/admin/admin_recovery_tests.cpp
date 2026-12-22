#include <gtest/gtest.h>

#include <service/admin/admin_recovery.hpp>
#include <service/admin/admin_config.hpp>
#include <utils/crypto.hpp>

#include <stdexcept>
#include <utility>

namespace {

constexpr std::string_view test_public_key =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/";

std::string verifier(const std::string_view password) {
    auto result = sx::crypto::password_verifier(password);
    if(!result) throw std::runtime_error("cannot create test password verifier");
    return std::move(*result);
}

} // namespace

TEST(AdminRecovery, PreservesAccountsButInvalidatesEveryPreviousPassword) {
    sx::admin::Admins current;
    current.upsert({
        "admin", false, verifier("old admin password"),
        {std::string(test_public_key)}, false,
    });
    current.upsert({
        "alice", true, verifier("old alice password"),
        {std::string(test_public_key)}, false,
    });
    current.upsert({"disabled", false, verifier("old disabled password")});

    const auto recovered = sx::admin::recover_admins(
        current, "new admin password");

    ASSERT_EQ(recovered.administrators().size(), 3U);
    ASSERT_NE(recovered.find("admin"), nullptr);
    ASSERT_NE(recovered.find("alice"), nullptr);
    ASSERT_NE(recovered.find("disabled"), nullptr);
    EXPECT_TRUE(recovered.find("admin")->enabled);
    EXPECT_TRUE(recovered.find("alice")->enabled);
    EXPECT_FALSE(recovered.find("disabled")->enabled);
    EXPECT_TRUE(recovered.find("admin")->password_authentication);
    EXPECT_TRUE(recovered.find("alice")->password_authentication);
    EXPECT_EQ(
        recovered.authenticate_password("admin", "new admin password"),
        sx::admin::AuthenticationStatus::authenticated);
    EXPECT_EQ(
        recovered.authenticate_password("admin", "old admin password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(
        recovered.authenticate_password("alice", "old alice password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(
        recovered.authenticate_password("disabled", "old disabled password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_FALSE(recovered.authorize_public_key("admin", test_public_key));
    EXPECT_FALSE(recovered.authorize_public_key("alice", test_public_key));
}

TEST(AdminRecovery, EmptyPasswordRestoresUnsetAdminAndKeepsOtherNames) {
    sx::admin::Admins current;
    current.upsert({"alice", true, verifier("old alice password")});

    const auto recovered = sx::admin::recover_admins(current, "");

    ASSERT_EQ(recovered.administrators().size(), 2U);
    ASSERT_NE(recovered.find("admin"), nullptr);
    ASSERT_NE(recovered.find("alice"), nullptr);
    EXPECT_TRUE(recovered.find("admin")->enabled);
    EXPECT_FALSE(recovered.find("admin")->password_verifier.has_value());
    EXPECT_TRUE(recovered.find("alice")->password_verifier.has_value());
    EXPECT_EQ(
        recovered.authenticate_password("admin", ""),
        sx::admin::AuthenticationStatus::password_change_required);
    EXPECT_EQ(
        recovered.authenticate_password("alice", "old alice password"),
        sx::admin::AuthenticationStatus::denied);
}

TEST(AdminRecovery, RejectsPasswordThatCannotBePersisted) {
    const auto current = sx::admin::Admins::initial();
    EXPECT_THROW({
        const auto recovered = sx::admin::recover_admins(
            current,
            std::string(sx::admin::new_password_input.maximum_bytes + 1U, 'x'));
        static_cast<void>(recovered);
    }, std::invalid_argument);
}

TEST(AdminRecovery, RejectsControlDataBeforePasswordPolicy) {
    const auto current = sx::admin::Admins::initial();
    EXPECT_THROW({
        const auto recovered = sx::admin::recover_admins(
            current, "line\nbreak");
        static_cast<void>(recovered);
    }, std::invalid_argument);
}
