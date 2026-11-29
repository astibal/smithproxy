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

TEST(CfgValue, ActiveListenerAndCaptureFieldsAreRegistered) {
    for(const auto* path : {
            "settings.cli.address",
            "settings.cli.bind_interface",
            "settings.cli.ssh.enabled",
            "settings.cli.ssh.address",
            "settings.cli.ssh.port",
            "settings.cli.ssh.bind_interface",
            "settings.http_api.allow_api_header",
            "captures.local.file_prefix",
            "captures.local.file_suffix",
            "captures.remote.bind_interface",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto ssh_enabled = CfgValueHelp::get().find("settings.cli.ssh.enabled");
    ASSERT_TRUE(ssh_enabled);
    EXPECT_TRUE(ssh_enabled->get().value_filter().back()("true").accepted());
    EXPECT_FALSE(ssh_enabled->get().value_filter().back()("invalid").accepted());

    const auto ssh_port = CfgValueHelp::get().find("settings.cli.ssh.port");
    ASSERT_TRUE(ssh_port);
    EXPECT_TRUE(ssh_port->get().value_filter().back()("1").accepted());
    EXPECT_TRUE(ssh_port->get().value_filter().back()("65535").accepted());
    EXPECT_FALSE(ssh_port->get().value_filter().back()("0").accepted());
    EXPECT_FALSE(ssh_port->get().value_filter().back()("65536").accepted());

    const auto gre_format = CfgValueHelp::get().find("captures.remote.gre_format");
    ASSERT_TRUE(gre_format);
    for(const auto* format : {"traffic", "pcapng", "spq1"}) {
        EXPECT_TRUE(gre_format->get().value_filter().back()(format).accepted()) << format;
    }
    EXPECT_FALSE(gre_format->get().value_filter().back()("invalid").accepted());
}

TEST(CfgValue, ActiveScalarAndListSettingsAreRegisteredWithTypedValidation) {
    for(const auto* path : {
            "settings.certs_path",
            "settings.default_write_payload",
            "settings.messages_dir",
            "settings.tpool_log",
            "settings.nameservers",
            "settings.udp_quick_ports",
            "settings.socks.ipver_mixing",
            "settings.socks.prefer_ipv6",
            "settings.web_rating.wot_key",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    for(const auto* path : {
            "settings.default_write_payload",
            "settings.tpool_log",
            "settings.socks.ipver_mixing",
            "settings.socks.prefer_ipv6",
        }) {
        const auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value) << path;
        EXPECT_TRUE(value->get().value_filter().back()("true").accepted()) << path;
        EXPECT_FALSE(value->get().value_filter().back()("invalid").accepted()) << path;
    }

    const auto nameservers = CfgValueHelp::get().find("settings.nameservers");
    ASSERT_TRUE(nameservers);
    EXPECT_TRUE(nameservers->get().value_filter().back()("192.0.2.53").accepted());
    EXPECT_TRUE(nameservers->get().value_filter().back()("2001:db8::53").accepted());
    EXPECT_FALSE(nameservers->get().value_filter().back()("resolver.example").accepted());

    const auto quick_ports = CfgValueHelp::get().find("settings.udp_quick_ports");
    ASSERT_TRUE(quick_ports);
    EXPECT_TRUE(quick_ports->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(quick_ports->get().value_filter().back()("65535").accepted());
    EXPECT_FALSE(quick_ports->get().value_filter().back()("65536").accepted());
}

TEST(CfgValue, ContentProfileSchemaCoversOptionsLimitsAndReplacementRules) {
    for(const auto* path : {
            "content_profiles.[x].write_payload",
            "content_profiles.[x].write_limit_client",
            "content_profiles.[x].write_limit_server",
            "content_profiles.[x].webhook_enable",
            "content_profiles.[x].webhook_lock_traffic",
            "content_profiles.[x].ja4_tls_ch",
            "content_profiles.[x].ja4_tls_ch_ignore_sni",
            "content_profiles.[x].ja4_tls_sh",
            "content_profiles.[x].ja4_http",
            "content_profiles.[x].rules_session_filter",
            "content_profiles.[x].content_rules.[x].match",
            "content_profiles.[x].content_rules.[x].replace",
            "content_profiles.[x].content_rules.[x].fill_length",
            "content_profiles.[x].content_rules.[x].replace_each_nth",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto payload = CfgValueHelp::get().find("content_profiles.[x].write_payload");
    ASSERT_TRUE(payload);
    EXPECT_TRUE(payload->get().value_filter().back()("false").accepted());
    EXPECT_FALSE(payload->get().value_filter().back()("invalid").accepted());

    const auto limit = CfgValueHelp::get().find("content_profiles.[x].write_limit_client");
    ASSERT_TRUE(limit);
    EXPECT_TRUE(limit->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(limit->get().value_filter().back()("9007199254740991").accepted());
    EXPECT_FALSE(limit->get().value_filter().back()("9007199254740992").accepted());

    const auto nth = CfgValueHelp::get().find(
        "content_profiles.[x].content_rules.[x].replace_each_nth");
    ASSERT_TRUE(nth);
    EXPECT_TRUE(nth->get().value_filter().back()("-2147483648").accepted());
    EXPECT_TRUE(nth->get().value_filter().back()("2147483647").accepted());
    EXPECT_FALSE(nth->get().value_filter().back()("2147483648").accepted());
    EXPECT_FALSE(nth->get().value_filter().back()("1suffix").accepted());
}

TEST(CfgValue, PolicySchemaCoversIdentityStateRolesAndAllProfileReferences) {
    for(const auto* path : {
            "policy.[x].name",
            "policy.[x].disabled",
            "policy.[x].ingress_role",
            "policy.[x].egress_role",
            "policy.[x].script_profile",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto disabled = CfgValueHelp::get().find("policy.[x].disabled");
    ASSERT_TRUE(disabled);
    EXPECT_TRUE(disabled->get().value_filter().back()("true").accepted());
    EXPECT_FALSE(disabled->get().value_filter().back()("invalid").accepted());
}

TEST(CfgValue, AuxiliaryProfileSchemaCoversDnsScriptsAndLegacyAuthIdentities) {
    for(const auto* path : {
            "alg_dns_profiles.[x].match_request_id",
            "alg_dns_profiles.[x].randomize_id",
            "alg_dns_profiles.[x].cached_responses",
            "script_profiles.[x].type",
            "script_profiles.[x].script-file",
            "auth_profiles.[x].authenticate",
            "auth_profiles.[x].resolve",
            "auth_profiles.[x].identities.[x].detection_profile",
            "auth_profiles.[x].identities.[x].content_profile",
            "auth_profiles.[x].identities.[x].tls_profile",
            "auth_profiles.[x].identities.[x].alg_dns_profile",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto dns = CfgValueHelp::get().find(
        "alg_dns_profiles.[x].match_request_id");
    ASSERT_TRUE(dns);
    EXPECT_TRUE(dns->get().value_filter().back()("false").accepted());
    EXPECT_FALSE(dns->get().value_filter().back()("invalid").accepted());

    const auto script_type = CfgValueHelp::get().find("script_profiles.[x].type");
    ASSERT_TRUE(script_type);
    EXPECT_TRUE(script_type->get().value_filter().back()("-1").accepted());
    EXPECT_TRUE(script_type->get().value_filter().back()("1").accepted());
    EXPECT_FALSE(script_type->get().value_filter().back()("2").accepted());
}

TEST(CfgValue, AuthorityAndSignatureSchemasCoverEditableFieldsAndRuntimeBounds) {
    for(const auto* path : {
            "tls_ca.[x].path",
            "starttls_signatures.[x].name",
            "starttls_signatures.[x].cat",
            "starttls_signatures.[x].side",
            "starttls_signatures.[x].severity",
            "starttls_signatures.[x].group",
            "starttls_signatures.[x].enables",
            "starttls_signatures.[x].engine",
            "starttls_signatures.[x].flow.[x].side",
            "starttls_signatures.[x].flow.[x].type",
            "starttls_signatures.[x].flow.[x].signature",
            "starttls_signatures.[x].flow.[x].bytes_start",
            "starttls_signatures.[x].flow.[x].bytes_max",
            "detection_signatures.[x].name",
            "detection_signatures.[x].flow.[x].signature",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto byte_limit = CfgValueHelp::get().find(
        "detection_signatures.[x].flow.[x].bytes_max");
    ASSERT_TRUE(byte_limit);
    EXPECT_TRUE(byte_limit->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(byte_limit->get().value_filter().back()("2147483647").accepted());
    EXPECT_FALSE(byte_limit->get().value_filter().back()("2147483648").accepted());
}

TEST(CfgValue, DebugSchemaCoversGlobalFlagsAndTypedModuleOverrides) {
    for(const auto* path : {
            "debug.log_data_crc",
            "debug.log_sockets",
            "debug.log_online_cx_name",
            "debug.log_srclines",
            "debug.log_srclines_always",
            "debug.log.sslcom",
            "debug.log.sslmitmcom",
            "debug.log.sslcertstore",
            "debug.log.proxy",
            "debug.log.epoll",
            "debug.log.alg_dns",
            "debug.log.pkt_dns",
            "debug.log.mtrace",
            "debug.log.openssl_mem_dbg",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto level = CfgValueHelp::get().find("debug.log.proxy");
    ASSERT_TRUE(level);
    EXPECT_TRUE(level->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(level->get().value_filter().back()("10").accepted());
    EXPECT_FALSE(level->get().value_filter().back()("-1").accepted());
    EXPECT_FALSE(level->get().value_filter().back()("11").accepted());

    const auto flag = CfgValueHelp::get().find("debug.log.mtrace");
    ASSERT_TRUE(flag);
    EXPECT_TRUE(flag->get().value_filter().back()("true").accepted());
    EXPECT_FALSE(flag->get().value_filter().back()("trace").accepted());
}

TEST(CfgValue, TlsProfileSchemaCoversSecurityOptionsAndExactBounds) {
    for(const auto* path : {
            "tls_profiles.[x].inspect",
            "tls_profiles.[x].no_fallback_bypass",
            "tls_profiles.[x].client_hello_timeout",
            "tls_profiles.[x].handshake_timeout",
            "tls_profiles.[x].use_pfs",
            "tls_profiles.[x].left_use_pfs",
            "tls_profiles.[x].right_use_pfs",
            "tls_profiles.[x].left_disable_reuse",
            "tls_profiles.[x].right_disable_reuse",
            "tls_profiles.[x].allow_untrusted_issuers",
            "tls_profiles.[x].allow_invalid_certs",
            "tls_profiles.[x].allow_self_signed",
            "tls_profiles.[x].ocsp_mode",
            "tls_profiles.[x].ocsp_stapling",
            "tls_profiles.[x].ocsp_stapling_mode",
            "tls_profiles.[x].ct_enable",
            "tls_profiles.[x].failed_certcheck_replacement",
            "tls_profiles.[x].failed_certcheck_override",
            "tls_profiles.[x].failed_certcheck_override_timeout",
            "tls_profiles.[x].failed_certcheck_override_timeout_type",
            "tls_profiles.[x].client_cert_action",
            "tls_profiles.[x].only_custom_certs",
            "tls_profiles.[x].sni_filter_bypass",
            "tls_profiles.[x].redirect_warning_ports",
            "tls_profiles.[x].sslkeylog",
        }) {
        EXPECT_TRUE(CfgValueHelp::get().find(path)) << path;
    }

    const auto timeout = CfgValueHelp::get().find("tls_profiles.[x].handshake_timeout");
    ASSERT_TRUE(timeout);
    EXPECT_TRUE(timeout->get().value_filter().back()("1").accepted());
    EXPECT_TRUE(timeout->get().value_filter().back()("2147483647").accepted());
    EXPECT_FALSE(timeout->get().value_filter().back()("0").accepted());
    EXPECT_FALSE(timeout->get().value_filter().back()("2147483648").accepted());

    const auto ocsp_mode = CfgValueHelp::get().find("tls_profiles.[x].ocsp_mode");
    ASSERT_TRUE(ocsp_mode);
    EXPECT_TRUE(ocsp_mode->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(ocsp_mode->get().value_filter().back()("2").accepted());
    EXPECT_FALSE(ocsp_mode->get().value_filter().back()("3").accepted());

    const auto action = CfgValueHelp::get().find("tls_profiles.[x].client_cert_action");
    ASSERT_TRUE(action);
    EXPECT_TRUE(action->get().value_filter().back()("use_configured").accepted());
    EXPECT_TRUE(action->get().value_filter().back()("tls_bypass").accepted());
    EXPECT_FALSE(action->get().value_filter().back()("invalid").accepted());

    const auto warning_port = CfgValueHelp::get().find(
        "tls_profiles.[x].redirect_warning_ports");
    ASSERT_TRUE(warning_port);
    EXPECT_TRUE(warning_port->get().value_filter().back()("0").accepted());
    EXPECT_TRUE(warning_port->get().value_filter().back()("65535").accepted());
    EXPECT_FALSE(warning_port->get().value_filter().back()("65536").accepted());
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
