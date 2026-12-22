#include <service/admin/password_policy.hpp>

#include <gtest/gtest.h>

namespace {

TEST(PasswordPolicyTest, MissingPasswordRequiresChange) {
    const sx::admin::PasswordPolicy policy;
    EXPECT_EQ(
        policy.evaluate_candidate(std::nullopt),
        sx::admin::PasswordPolicyStatus::change_required);
}

TEST(PasswordPolicyTest, EmptyPasswordRequiresChange) {
    const sx::admin::PasswordPolicy policy;
    EXPECT_EQ(
        policy.evaluate_candidate(std::string_view{}),
        sx::admin::PasswordPolicyStatus::change_required);
}

TEST(PasswordPolicyTest, NonEmptyPasswordIsInitiallyCompliant) {
    const sx::admin::PasswordPolicy policy;
    EXPECT_EQ(
        policy.evaluate_candidate("correct horse battery staple"),
        sx::admin::PasswordPolicyStatus::compliant);
}

} // namespace
