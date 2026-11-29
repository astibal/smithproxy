#include <gtest/gtest.h>

#include <service/cfgapi/tls_ca_config.hpp>

#include <string>

TEST(TlsCaConfig, PreservesNamedAuthorityPaths) {
    libconfig::Config source;
    source.readString(R"cfg(
        tls_ca = {
            default = { path = "/etc/smithproxy/certs/ca/default/"; };
            tenant = { path = "/srv/tenant/ca/"; };
        };
    )cfg");
    libconfig::Config destination;

    EXPECT_EQ(cfgapi_detail::serialize_tls_ca_config(source.getRoot(), destination), 2);
    ASSERT_TRUE(destination.exists("tls_ca.default.path"));
    ASSERT_TRUE(destination.exists("tls_ca.tenant.path"));
    EXPECT_EQ(static_cast<const char*>(destination.lookup("tls_ca.default.path")),
              std::string("/etc/smithproxy/certs/ca/default/"));
    EXPECT_EQ(static_cast<const char*>(destination.lookup("tls_ca.tenant.path")),
              std::string("/srv/tenant/ca/"));
}

TEST(TlsCaConfig, EmitsAnEmptyCollectionWhenNoAuthoritiesExist) {
    libconfig::Config source;
    libconfig::Config destination;

    EXPECT_EQ(cfgapi_detail::serialize_tls_ca_config(source.getRoot(), destination), 0);
    ASSERT_TRUE(destination.exists("tls_ca"));
    EXPECT_EQ(destination.lookup("tls_ca").getLength(), 0);
}

TEST(TlsCaConfig, PreservesAnAuthorityWithoutAnOptionalPath) {
    libconfig::Config source;
    source.readString("tls_ca = { placeholder = {}; };");
    libconfig::Config destination;

    EXPECT_EQ(cfgapi_detail::serialize_tls_ca_config(source.getRoot(), destination), 1);
    ASSERT_TRUE(destination.exists("tls_ca.placeholder"));
    EXPECT_FALSE(destination.exists("tls_ca.placeholder.path"));
}

TEST(TlsCaConfig, NewAuthorityPrototypeIncludesItsEditablePath) {
    libconfig::Config config;
    auto& collection = config.getRoot().add("tls_ca", libconfig::Setting::TypeGroup);
    const std::string name = "new_authority";

    const auto& prototype = cfgapi_detail::add_tls_ca_config(collection, name);

    ASSERT_TRUE(prototype.exists("path"));
    EXPECT_EQ(prototype["path"].getType(), libconfig::Setting::TypeString);
    EXPECT_EQ(static_cast<const char*>(prototype["path"]), std::string(""));
}
