#include <gtest/gtest.h>

#include <service/httpd/login_request.hpp>

TEST(LoginRequestTest, DecodesEscapedCredentialsAndEmbeddedEquals) {
    const auto result = sx::webserver::parse_login_request(
        "username=alice%40example.test&password=a%2Bb%3Dc%26d");

    ASSERT_TRUE(result.request);
    EXPECT_EQ(result.request->username, "alice@example.test");
    EXPECT_EQ(result.request->password, "a+b=c&d");
}

TEST(LoginRequestTest, ConvertsFormPlusToSpace) {
    const auto result = sx::webserver::parse_login_request(
        "username=alice&password=correct+horse");

    ASSERT_TRUE(result.request);
    EXPECT_EQ(result.request->password, "correct horse");
}

TEST(LoginRequestTest, AcceptsEmptyCurrentPasswordForPolicyEvaluation) {
    const auto result = sx::webserver::parse_login_request(
        "username=admin&password=");

    ASSERT_TRUE(result.request);
    EXPECT_TRUE(result.request->password.empty());
    EXPECT_FALSE(result.request->new_password.has_value());
}

TEST(LoginRequestTest, DecodesConfirmedInitialPassword) {
    const auto result = sx::webserver::parse_login_request(
        "username=admin&password=&new_password=first%2Bpassword"
        "&confirm_password=first%2Bpassword");

    ASSERT_TRUE(result.request);
    ASSERT_TRUE(result.request->new_password);
    EXPECT_EQ(*result.request->new_password, "first+password");
}

TEST(LoginRequestTest, RejectsMalformedDuplicateAndUnknownFields) {
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=%Q0").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&username=bob&password=secret").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=secret&redirect=%2F").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=&new_password=first").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=&new_password=first"
        "&confirm_password=second").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=%00secret").request);
}

TEST(LoginRequestTest, RejectsUnsafeOrUnboundedCredentials) {
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=&password=secret").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice%0Aforged&password=secret").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice%1B%5B31m&password=secret").request);
    EXPECT_FALSE(sx::webserver::parse_login_request(
        "username=alice&password=line%0Abreak").request);

    const auto maximum_password = std::string(256U, 'p');
    EXPECT_TRUE(sx::webserver::parse_login_request(
        "username=alice&password=" + maximum_password).request);

    const auto long_username = std::string(257U, 'a');
    const auto oversized_username = sx::webserver::parse_login_request(
        "username=" + long_username + "&password=secret");
    EXPECT_FALSE(oversized_username.request);
    EXPECT_EQ(oversized_username.error, "login form value is too long");

    const auto long_password = std::string(257U, 'p');
    const auto oversized_password = sx::webserver::parse_login_request(
        "username=alice&password=" + long_password);
    EXPECT_FALSE(oversized_password.request);
    EXPECT_EQ(oversized_password.error, "login form value is too long");
}
