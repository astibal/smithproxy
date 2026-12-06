#include <gtest/gtest.h>

#include <service/admin/admin_recovery.hpp>
#include <service/admin/admin_config.hpp>
#include <utils/crypto.hpp>

#include <stdexcept>
#include <utility>

namespace {

std::string verifier(const std::string_view password) {
    auto result = sx::crypto::password_verifier(password);
    if(!result) throw std::runtime_error("cannot create test password verifier");
    return std::move(*result);
}

} // namespace

TEST(AdminRecovery, PreservesAccountsButInvalidatesEveryPreviousPassword) {
    sx::admin::Admins current;
    current.upsert({"admin", false, verifier("old admin password")});
    current.upsert({"alice", true, verifier("old alice password")});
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
    EXPECT_EQ(
        recovered.authenticate("admin", "new admin password"),
        sx::admin::AuthenticationStatus::authenticated);
    EXPECT_EQ(
        recovered.authenticate("admin", "old admin password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(
        recovered.authenticate("alice", "old alice password"),
        sx::admin::AuthenticationStatus::denied);
    EXPECT_EQ(
        recovered.authenticate("disabled", "old disabled password"),
        sx::admin::AuthenticationStatus::denied);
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
        recovered.authenticate("admin", ""),
        sx::admin::AuthenticationStatus::password_change_required);
    EXPECT_EQ(
        recovered.authenticate("alice", "old alice password"),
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
