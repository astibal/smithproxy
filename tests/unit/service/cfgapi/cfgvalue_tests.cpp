#include <gtest/gtest.h>

#include <service/cfgapi/cfgvalue.hpp>
#include <service/cfgapi/cfg_serialization.hpp>

#include <cstdlib>
#include <cstdio>
#include <string_view>

TEST(CfgValue, UnsignedFiltersRequireTheCompleteCanonicalNumber) {
    for (auto const* accepted : {"0", "1", "65535", "9223372036854775807"})
        EXPECT_TRUE(CfgValue::VALUE_UINT(accepted).accepted()) << accepted;

    for (auto const* rejected : {"", "-1", "+1", " 1", "1 ", "12x",
                                 "9223372036854775808"})
        EXPECT_FALSE(CfgValue::VALUE_UINT(rejected).accepted()) << rejected;

    EXPECT_FALSE(CfgValue::VALUE_UINT_NZ("0").accepted());
    EXPECT_TRUE(CfgValue::VALUE_UINT_NZ("1").accepted());
}

TEST(CfgValue, BooleanFilterNormalizesAcceptedSpellings) {
    EXPECT_EQ(CfgValue::VALUE_BOOL("YeS").get_value(), "true");
    EXPECT_EQ(CfgValue::VALUE_BOOL("f").get_value(), "false");
    EXPECT_FALSE(CfgValue::VALUE_BOOL("truthy").accepted());
}

TEST(CfgValue, SiftLoredModeOffersAndValidatesSupportedModes) {
    auto value = CfgValueHelp::get().find("settings.webhook.sift_lored_mode");
    ASSERT_TRUE(value);
    EXPECT_FALSE(value->get().may_be_empty());
    EXPECT_EQ(value->get().suggestion_generate("settings.webhook", "sift_lored_mode"),
              (std::vector<std::string>{"disabled", "optional", "required"}));

    for(auto const* mode : {"disabled", "optional", "required"}) {
        auto const [accepted, error] = CfgValueHelp::get().value_check(
            "settings.webhook.sift_lored_mode", mode);
        ASSERT_TRUE(accepted) << mode << ": " << error;
        EXPECT_EQ(*accepted, mode);
    }
    for(auto const* invalid : {"", "optionu", "require", "REQUIRED", "optional "}) {
        auto const [accepted, error] = CfgValueHelp::get().value_check(
            "settings.webhook.sift_lored_mode", invalid);
        EXPECT_FALSE(accepted) << invalid;
        EXPECT_FALSE(error.empty()) << invalid;
    }
}

TEST(CfgValue, CopyAssignmentPreservesValidationAndSuggestionPolicy) {
    CfgValue source("source");
    source.help("long").help_quick("short").may_be_empty(false)
          .live_action("listener", CfgValue::live_apply_t::tproxy)
          .value_filter(CfgValue::VALUE_UINT)
          .suggestion_generator(CfgValue::SUGGESTION_BOOL);

    CfgValue copy("copy");
    copy = source;
    EXPECT_EQ(copy.name(), "source");
    EXPECT_EQ(copy.help(), "long");
    EXPECT_EQ(copy.help_quick(), "short");
    EXPECT_FALSE(copy.may_be_empty());
    EXPECT_EQ(copy.confirm_subject(), "listener");
    EXPECT_EQ(copy.live_apply(), CfgValue::live_apply_t::tproxy);
    EXPECT_EQ(copy.suggestion_generate("", ""),
              (std::vector<std::string>{"true", "false"}));
    ASSERT_EQ(copy.value_filter().size(), 2U);
    EXPECT_FALSE(copy.value_filter().back()("12x").accepted());
}

TEST(CfgValue, LiveListenerMetadataCoversEveryRuntimeSwitch) {
    struct expected_t {
        const char* path;
        const char* subject;
        CfgValue::live_apply_t action;
    };
    for (const auto& expected : std::vector<expected_t>{
             {"settings.accept_tproxy", "tproxy", CfgValue::live_apply_t::tproxy},
             {"settings.accept_redirect", "redirect", CfgValue::live_apply_t::redirect},
             {"settings.accept_socks", "socks", CfgValue::live_apply_t::socks},
             {"settings.accept_http_connect", "http-connect", CfgValue::live_apply_t::http_connect},
         }) {
        auto value = CfgValueHelp::get().find(expected.path);
        ASSERT_TRUE(value) << expected.path;
        EXPECT_EQ(value->get().confirm_subject(), expected.subject);
        EXPECT_EQ(value->get().live_apply(), expected.action);
        EXPECT_EQ(value->get().suggestion_generate("settings", expected.path),
                  (std::vector<std::string>{"true", "false"}));
    }
}

TEST(CfgValue, LiveWorkerMetadataCoversEveryWorkerSetting) {
    for (const auto& path : {
             "settings.plaintext_workers", "settings.ssl_workers", "settings.udp_workers",
             "settings.dtls_workers", "settings.quic_workers", "settings.socks_workers",
             "settings.http_connect_workers"}) {
        auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;
        EXPECT_FALSE(value->get().confirm_subject().empty()) << path;
        EXPECT_NE(value->get().live_apply(), CfgValue::live_apply_t::none) << path;
    }
}

TEST(CfgValue, ExtendedLocalDestinationProtectionIsBoolean) {
    auto value = CfgValueHelp::get().find(
        "settings.extended_local_destination_protection");
    ASSERT_TRUE(value);
    EXPECT_EQ(value->get().suggestion_generate("settings", ""),
              (std::vector<std::string>{"true", "false"}));
    EXPECT_EQ(value->get().value_filter().back()("TRUE").get_value(), "true");
    EXPECT_FALSE(value->get().value_filter().back()("invalid").accepted());
}

TEST(CfgValue, CertificateStatusTtlsMatchTheirRuntimeIntegerRange) {
    for(const auto* path : {
            "settings.ssl_ocsp_status_ttl",
            "settings.ssl_crl_status_ttl",
        }) {
        const auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;

        const auto& validate = value->get().value_filter().back();
        EXPECT_TRUE(validate("0").accepted()) << path;
        EXPECT_TRUE(validate("2147483647").accepted()) << path;
        EXPECT_FALSE(validate("-1").accepted()) << path;
        EXPECT_FALSE(validate("2147483648").accepted()) << path;
    }
}

TEST(CfgValue, WebhookIntervalsMatchTheirRuntimeIntegerRange) {
    for(const auto* path : {
            "settings.webhook.ping_interval",
            "settings.webhook.nbr_update_interval",
            "settings.webhook.nbr_tag_refresh_age",
        }) {
        const auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;

        const auto& validate = value->get().value_filter().back();
        EXPECT_TRUE(validate("0").accepted()) << path;
        EXPECT_TRUE(validate("2147483647").accepted()) << path;
        EXPECT_FALSE(validate("-1").accepted()) << path;
        EXPECT_FALSE(validate("2147483648").accepted()) << path;
    }
}

TEST(CfgValue, HttpSessionTimeoutMatchesItsRuntimeIntegerRange) {
    const auto value = CfgValueHelp::get().find("settings.http_api.key_timeout");
    ASSERT_TRUE(value);

    const auto& validate = value->get().value_filter().back();
    EXPECT_TRUE(validate("1").accepted());
    EXPECT_TRUE(validate("4294967295").accepted());
    EXPECT_FALSE(validate("0").accepted());
    EXPECT_FALSE(validate("4294967296").accepted());
}

TEST(CfgValue, RuntimeTuningFieldsAreRegisteredWithExactBounds) {
    struct ExpectedBounds {
        const char* path;
        const char* minimum;
        const char* maximum;
        const char* below;
        const char* above;
    };

    for(const auto& expected : std::vector<ExpectedBounds>{
            {"settings.tuning.host_open_timeout", "0", "65535", "-1", "65536"},
            {"settings.tuning.host_idle_timeout", "0", "65535", "-1", "65536"},
            {"settings.tuning.nbr_cache_size", "1", "2147483647", "0", "2147483648"},
        }) {
        const auto value = CfgValueHelp::get().find(expected.path);
        ASSERT_TRUE(value) << expected.path;

        const auto& validate = value->get().value_filter().back();
        EXPECT_TRUE(validate(expected.minimum).accepted()) << expected.path;
        EXPECT_TRUE(validate(expected.maximum).accepted()) << expected.path;
        EXPECT_FALSE(validate(expected.below).accepted()) << expected.path;
        EXPECT_FALSE(validate(expected.above).accepted()) << expected.path;
    }
}

TEST(CfgFactorySerialization, LargeConfigurationCannotBlockOnPipeCapacity) {
    libconfig::Config config;
    auto& entries = config.getRoot().add("entries", libconfig::Setting::TypeList);
    std::string const value(256, 'x');
    for(int i = 0; i < 8192; ++i)
        entries.add(libconfig::Setting::TypeString) = value;

    char* output = nullptr;
    std::size_t output_size = 0;
    FILE* destination = open_memstream(&output, &output_size);
    ASSERT_NE(destination, nullptr);
    ASSERT_EQ(cfgapi_detail::write_config_crlf(config, destination), 0);
    ASSERT_EQ(fclose(destination), 0);

    ASSERT_GT(output_size, 2U * 1024U * 1024U);
    std::string_view serialized(output, output_size);
    for(std::size_t newline = serialized.find('\n'); newline != std::string_view::npos;
        newline = serialized.find('\n', newline + 1)) {
        ASSERT_GT(newline, 0U);
        EXPECT_EQ(serialized[newline - 1], '\r');
    }
    free(output);
}

// Configuration input must not wrap negative sizes or disable the hard bounds.
TEST(CfgValue, QuicInboxTuningHasBoundedSizesAndRestartHelp) {
    for (auto const* path : {"settings.tuning.quic_inbox_packets",
                             "settings.tuning.quic_inbox_bytes"}) {
        auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;
        auto const& spec = value->get();
        auto const& validate = spec.value_filter().back();
        EXPECT_FALSE(validate("-1").accepted());
        EXPECT_FALSE(validate("0").accepted());
        EXPECT_FALSE(validate("2147483647").accepted());
        EXPECT_TRUE(validate("16384").accepted());
        EXPECT_NE(spec.help_quick().find("restart"), std::string::npos);
    }
    auto bytes = CfgValueHelp::get().find("settings.tuning.quic_inbox_bytes");
    EXPECT_FALSE(bytes->get().value_filter().back()("1023").accepted());
    EXPECT_TRUE(bytes->get().value_filter().back()("1073741824").accepted());
    auto packets = CfgValueHelp::get().find("settings.tuning.quic_inbox_packets");
    EXPECT_TRUE(packets->get().value_filter().back()("1").accepted());
    EXPECT_FALSE(packets->get().value_filter().back()("1048577").accepted());
}

// Zero deliberately opts out; all positive requests remain bounded before setsockopt.
TEST(CfgValue, QuicListenerReceiveBufferAllowsSystemDefault) {
    auto value = CfgValueHelp::get().find("settings.tuning.quic_listener_rcvbuf");
    ASSERT_TRUE(value);
    auto const& validate = value->get().value_filter().back();
    for (auto input : {"0", "1", "1048576", "1073741824"})
        EXPECT_TRUE(validate(input).accepted()) << input;
    for (auto input : {"-1", "1073741825", "2147483647"})
        EXPECT_FALSE(validate(input).accepted()) << input;
    EXPECT_NE(value->get().help_quick().find("restart"), std::string::npos);
}

TEST(CfgValue, CaptureBlocksHaveIndependentBooleanOptions) {
    for(auto const* name : {"metadata", "statistics", "transport", "protocol_events"}) {
        const auto path = std::string("captures.options.") + name;
        auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;
        EXPECT_EQ(value->get().suggestion_generate("captures.options", name),
                  (std::vector<std::string>{"true", "false"}));
        for(auto const* allowed : {"true", "false"}) {
            const auto [accepted, error] = CfgValueHelp::get().value_check(path, allowed);
            EXPECT_TRUE(accepted) << path << ": " << error;
        }
        for(auto const* rejected : {"basic", "detailed", "invalid"}) {
            const auto [accepted, error] = CfgValueHelp::get().value_check(path, rejected);
            EXPECT_FALSE(accepted) << path;
        }
    }
}
