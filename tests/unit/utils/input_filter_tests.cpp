#include <utils/input_filter.hpp>

#include <gtest/gtest.h>

#include <string>

TEST(InputFilterTest, AppliesByteBoundsToUtf8Text) {
    const sx::validate::TextInputRules rules {1U, 8U, false};

    EXPECT_TRUE(sx::validate::text_input("alice", rules));
    EXPECT_TRUE(sx::validate::text_input("žluť", rules));
    EXPECT_FALSE(sx::validate::text_input({}, rules));
    EXPECT_FALSE(sx::validate::text_input(std::string(9U, 'x'), rules));
}

TEST(InputFilterTest, RejectsMalformedUtf8AndControlsByDefault) {
    const sx::validate::TextInputRules rules {0U, 32U, false};

    EXPECT_FALSE(sx::validate::text_input("line\nbreak", rules));
    EXPECT_FALSE(sx::validate::text_input("secret\rvalue", rules));
    EXPECT_FALSE(sx::validate::text_input(
        std::string("invalid\xc0\xaf", 9U), rules));
}

TEST(InputFilterTest, CanExplicitlyPermitUnicodeControls) {
    const sx::validate::TextInputRules rules {0U, 32U, true};

    EXPECT_TRUE(sx::validate::text_input("line\nbreak", rules));
    EXPECT_TRUE(sx::validate::text_input(std::string("value\x7f", 6U), rules));
}
