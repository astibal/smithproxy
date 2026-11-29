#include <gtest/gtest.h>

#include <service/cfgapi/cfg_serialization.hpp>

#include <string>

TEST(CfgSerialization, ProducesStableSnapshotText) {
    libconfig::Config config;
    auto& root = config.getRoot();
    root.add("enabled", libconfig::Setting::TypeBoolean) = true;
    root.add("name", libconfig::Setting::TypeString) = "office";

    auto const first = cfgapi_detail::serialize_config(config);
    auto const second = cfgapi_detail::serialize_config(config);

    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    EXPECT_EQ(*first, *second);
    EXPECT_NE(first->find("enabled = true"), std::string::npos);
    EXPECT_NE(first->find("name = \"office\""), std::string::npos);
}

TEST(CfgSerialization, SnapshotChangesWithConfiguration) {
    libconfig::Config config;
    auto& value = config.getRoot().add("value", libconfig::Setting::TypeInt);
    value = 1;
    auto const before = cfgapi_detail::serialize_config(config);

    value = 2;
    auto const after = cfgapi_detail::serialize_config(config);

    ASSERT_TRUE(before);
    ASSERT_TRUE(after);
    EXPECT_NE(*before, *after);
}

TEST(CfgSerialization, CopiesBooleanWithoutCoercingOtherTypes) {
    libconfig::Config source;
    source.readString(
        "settings = { enabled = true; disabled = false; ignored = 1; };");
    libconfig::Config destination;
    auto& settings = destination.getRoot().add("settings", libconfig::Setting::TypeGroup);

    EXPECT_TRUE(cfgapi_detail::copy_boolean_setting(
        source.lookup("settings"), settings, "enabled"));
    EXPECT_TRUE(cfgapi_detail::copy_boolean_setting(
        source.lookup("settings"), settings, "disabled"));
    EXPECT_FALSE(cfgapi_detail::copy_boolean_setting(
        source.lookup("settings"), settings, "missing"));
    EXPECT_FALSE(cfgapi_detail::copy_boolean_setting(
        source.lookup("settings"), settings, "ignored"));

    EXPECT_TRUE(static_cast<bool>(settings["enabled"]));
    EXPECT_FALSE(static_cast<bool>(settings["disabled"]));
    EXPECT_FALSE(settings.exists("ignored"));
}
