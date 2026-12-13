#include <gtest/gtest.h>

#include <inspect/pcre2_match.hpp>
#include <proxy/mitmhost.hpp>
#include <tcpcom.hpp>
#include <inspect/sigfactory.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/cfgapi/cfg_serialization.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <inspect/sxsignature.hpp>

// Exercise the real production writer, not a test copy of its RTTI dispatch.
int save_signatures(libconfig::Config& config, std::string const& section);

namespace {

// Keep the runtime expression separate from libconfig string escaping.
constexpr char credentials_expression[] = "(?:&?username=[^&]*[^\r\n]*&credential=[^&]*)|(?:&?credential=[^&]*[^\r\n]*&username=[^&]*)";

// Each test owns the singleton signature tree and restores an empty tree.
class SignatureRoundTrip : public testing::TestWithParam<const char*> {
protected:
    void SetUp() override {

        CfgFactory::init();
        CfgFactory::LOAD_ERRORS = false;
        SigFactory::get().signature_tree() = SignatureTree(2);
    }

    void TearDown() override {

        SigFactory::get().signature_tree() = SignatureTree(2);
        CfgFactory::LOAD_ERRORS = false;
    }

    // Build a configuration fixture with synthetic metadata and real regex syntax.
    void configure(libconfig::Config& config, std::string const& expression,
                   char const* type, char const* section) {

        using libconfig::Setting;
        auto& root = config.getRoot();
        auto& settings = root.add("settings", Setting::TypeGroup);
        auto& tuning = settings.add("tuning", Setting::TypeGroup);
        tuning.add("signature_regex_engine", Setting::TypeString) = GetParam();
        auto& signatures = root.add(section, Setting::TypeList);
        auto& signature = signatures.add(Setting::TypeGroup);
        signature.add("name", Setting::TypeString) = "synthetic-credentials";
        signature.add("group", Setting::TypeString) = "base";
        auto& flow = signature.add("flow", Setting::TypeList);
        auto& step = flow.add(Setting::TypeGroup);
        step.add("side", Setting::TypeString) = "r";
        step.add("type", Setting::TypeString) = type;
        step.add("signature", Setting::TypeString) = expression;
        step.add("bytes_start", Setting::TypeInt) = 2;
        step.add("bytes_max", Setting::TypeInt) = 512;
    }

    // Cross the actual libconfig text boundary twice and compare matching results
    // against explicit expectations; preserving two equally wrong results is not enough.
    void check_round_trip(std::string const& expression, char const* type,
                          std::vector<std::pair<std::string, bool>> const& samples,
                          char const* section = "detection_signatures",
                          bool whole_subject = false) {

        libconfig::Config config;
        configure(config, expression, type, section);
        const bool starttls = std::string(section) == "starttls_signatures";
        const int sensor = starttls ? 0 : 1;
        const int preferred_index = starttls ? 0 : -1;
        std::vector<range> original_matches;

        for(int generation = 0; generation < 3; ++generation) {

            SCOPED_TRACE(generation);
            auto& tree = SigFactory::get().signature_tree();
            tree = SignatureTree(2);
            ASSERT_EQ(1, CfgFactory::get()->load_signatures(
                config, section, tree, preferred_index));
            ASSERT_FALSE(CfgFactory::LOAD_ERRORS);
            ASSERT_EQ(1U, tree.sensors_[sensor]->size());
            auto& signature = tree.sensors_[sensor]->front().second;
            ASSERT_EQ(1U, signature->sig_chain().size());
            auto& matcher = signature->sig_chain().front().second;
            ASSERT_EQ(expression, matcher->expr());
            EXPECT_EQ(2U, matcher->match_limits_offset);
            EXPECT_EQ(512U, matcher->match_limits_bytes);

            const bool regex = std::string(type) == "regex";
            const bool pcre2 = regex && std::string(GetParam()) == "pcre2";
            EXPECT_EQ(pcre2, dynamic_cast<sx::inspect::Pcre2Match*>(matcher.get()) != nullptr);
            EXPECT_EQ(regex && !pcre2, dynamic_cast<regexMatch*>(matcher.get()) != nullptr);
            EXPECT_STREQ("continue", static_cast<char const*>(
                config.getRoot()[section][0]["on_match_error"]));

            for(std::size_t i = 0; i < samples.size(); ++i) {

                auto const& sample = samples[i];
                auto const result = matcher->match(sample.first.data(), sample.first.size());
                EXPECT_EQ(sample.second, result != NULLRANGE) << sample.first;

                if(whole_subject && sample.second) {
                    EXPECT_EQ(range(0, static_cast<int>(sample.first.size()) - 1), result);
                }

                // Run the same case through the production duplex flow state,
                // including the configured offset and request-side selection.
                std::string wire = "__" + sample.first;
                buffer input(wire.data(), wire.size());
                duplexFlow flow;
                flowMatchState state;
                flow.append('r', input);
                EXPECT_EQ(sample.second, state.update(&flow, signature)) << sample.first;
                EXPECT_EQ(sample.second, state.hit()) << sample.first;

                duplexFlow reverse_flow;
                flowMatchState reverse_state;
                reverse_flow.append('w', input);
                EXPECT_FALSE(reverse_state.update(&reverse_flow, signature));

                if(generation == 0) {
                    original_matches.push_back(result);
                } else {
                    EXPECT_EQ(original_matches[i], result) << sample.first;
                }
            }

            libconfig::Config saved;
            ASSERT_EQ(1, save_signatures(saved, section));
            auto const& step = saved.getRoot()[section][0]["flow"][0];
            ASSERT_STREQ(type, static_cast<const char*>(step["type"]));
            ASSERT_EQ(expression, static_cast<const char*>(step["signature"]));
            EXPECT_EQ(2, static_cast<int>(step["bytes_start"]));
            EXPECT_EQ(512, static_cast<int>(step["bytes_max"]));
            EXPECT_STREQ("r", static_cast<const char*>(step["side"]));

            // Persist the engine alongside signatures, then parse fresh text.
            using libconfig::Setting;
            auto& settings = saved.getRoot().add("settings", Setting::TypeGroup);
            auto& tuning = settings.add("tuning", Setting::TypeGroup);
            tuning.add("signature_regex_engine", Setting::TypeString) = GetParam();
            auto serialized = cfgapi_detail::serialize_config(saved);
            ASSERT_TRUE(serialized);
            config.readString(serialized->c_str());
        }
    }
};

TEST_P(SignatureRoundTrip, CredentialsKeepRegexMeaningAfterSaveAndReload) {

    check_round_trip(
        credentials_expression,
        "regex", {
            {"username=alice&credential=synthetic-secret", true},
            {"credential=synthetic-secret&username=alice", true},
            {"username=al%69ce&credential=s%26ecret", true},
            {"username=alice&credential=", true},
            {"username=alice", false},
            {"credential=synthetic-secret", false},
            {"user=alice&password=synthetic-secret", false},
            {"", false},
        }, "detection_signatures", true);
}

TEST_P(SignatureRoundTrip, EncodedCredentialsKeepRegexMeaningAfterSaveAndReload) {

    check_round_trip(R"((=[^&]*%[89A-Fa-f][0-9A-Fa-f]))", "regex", {
        {"username=%C3%A1lice", true},
        {"credential=%ff", true},
        {"credential=%7F", false},
        {"credential=%GG", false},
        {"credential=plain", false},
    });
    check_round_trip(u8"(=[^&]*[¡-￿])", "regex", {
        {u8"username=žluťoučký", true},
        {"credential=12345", false},
        {"", false},
    });
}

TEST_P(SignatureRoundTrip, LiteralMetacharactersRemainLiteral) {

    check_round_trip("username=[^&]+", "simple", {
        {"username=[^&]+", true},
        {"username=alice", false},
    });
}

TEST_P(SignatureRoundTrip, StartTlsRegexTypeAlsoSurvivesRoundTrip) {

    check_round_trip("^STARTTLS", "regex", {
        {"STARTTLS\r\n", true},
        {"xSTARTTLS\r\n", false},
    }, "starttls_signatures");
}

// The persisted policy must survive the production loader and writer unchanged.
TEST_P(SignatureRoundTrip, MatchErrorPolicySurvivesPersistence) {

    for(auto const* section : {"detection_signatures", "starttls_signatures"}) {
        const bool starttls = std::string(section) == "starttls_signatures";
        for(auto const* action : {"continue", "terminate"}) {
            libconfig::Config config;
            configure(config, "abc", "regex", section);
            config.getRoot()[section][0].add(
                "on_match_error", libconfig::Setting::TypeString) = action;

            for(int generation = 0; generation < 2; ++generation) {
                auto& tree = SigFactory::get().signature_tree();
                tree = SignatureTree(2);
                ASSERT_EQ(1, CfgFactory::get()->load_signatures(
                    config, section, tree, starttls ? 0 : -1));
                auto signature = std::dynamic_pointer_cast<MyDuplexFlowMatch>(
                    tree.sensors_[starttls ? 0 : 1]->front().second);
                ASSERT_TRUE(signature);
                EXPECT_STREQ(action, signature->match_error_action_name());

                libconfig::Config saved;
                ASSERT_EQ(1, save_signatures(saved, section));
                EXPECT_STREQ(action, static_cast<char const*>(
                    saved.getRoot()[section][0]["on_match_error"]));
                auto& tuning = saved.getRoot().add("settings", libconfig::Setting::TypeGroup)
                    .add("tuning", libconfig::Setting::TypeGroup);
                tuning.add("signature_regex_engine", libconfig::Setting::TypeString) = GetParam();
                auto serialized = cfgapi_detail::serialize_config(saved);
                ASSERT_TRUE(serialized);
                config.readString(serialized->c_str());
            }
        }
    }
}

TEST_P(SignatureRoundTrip, RejectsInvalidMatchErrorPolicy) {

    libconfig::Config config;
    configure(config, "abc", "regex", "detection_signatures");
    config.getRoot()["detection_signatures"][0].add(
        "on_match_error", libconfig::Setting::TypeString) = "typo";
    EXPECT_THROW(CfgFactory::get()->load_signatures(config, "detection_signatures",
        SigFactory::get().signature_tree(), -1), std::invalid_argument);
}

TEST_P(SignatureRoundTrip, RejectsNonStringMatchErrorPolicy) {

    libconfig::Config config;
    configure(config, "abc", "regex", "detection_signatures");
    config.getRoot()["detection_signatures"][0].add(
        "on_match_error", libconfig::Setting::TypeInt) = 1;
    EXPECT_THROW(CfgFactory::get()->load_signatures(config, "detection_signatures",
        SigFactory::get().signature_tree(), -1), libconfig::SettingTypeException);
}

INSTANTIATE_TEST_SUITE_P(Engines, SignatureRoundTrip,
    testing::Values("builtin", "pcre2"));

// Optional local corpus replay accepts hex-encoded HTTP bodies on stdin. Raw
// payloads stay in memory and failures print only ordinal numbers, never data.
TEST(SignatureCorpus, CredentialsMatchAcrossEnginesAndPersistence) {

    if(std::getenv("SX_SIGNATURE_CORPUS_STDIN") == nullptr) {
        GTEST_SKIP() << "Set SX_SIGNATURE_CORPUS_STDIN=1 and stream hex POST bodies";
    }

    CfgFactory::init();
    CfgFactory::LOAD_ERRORS = false;
    std::vector<std::shared_ptr<duplexFlowMatch>> signatures;

    for(auto const* engine : {"builtin", "pcre2"}) {

        libconfig::Config config;
        config.readString(R"cfg(
            settings = { tuning = { signature_regex_engine = "builtin"; }; };
            detection_signatures = ({ name = "corpus-credentials"; group = "base";
                flow = ({ side = "r"; type = "regex"; bytes_start = 0; bytes_max = 2000;
                    signature = "";
                });
            });
        )cfg");
        config.lookup("settings.tuning.signature_regex_engine") = engine;
        config.lookup("detection_signatures")[0]["flow"][0]["signature"] = credentials_expression;

        for(int generation = 0; generation < 3; ++generation) {

            auto& tree = SigFactory::get().signature_tree();
            tree = SignatureTree(2);
            ASSERT_EQ(1, CfgFactory::get()->load_signatures(
                config, "detection_signatures", tree));
            ASSERT_FALSE(CfgFactory::LOAD_ERRORS);
            ASSERT_EQ(1U, tree.sensors_[1]->size());
            signatures.push_back(tree.sensors_[1]->front().second);
            ASSERT_EQ(credentials_expression, signatures.back()->sig_chain().front().second->expr());
            libconfig::Config saved;
            ASSERT_EQ(1, save_signatures(saved, "detection_signatures"));
            ASSERT_STREQ("regex", static_cast<const char*>(
                saved.lookup("detection_signatures")[0]["flow"][0]["type"]));
            auto serialized = cfgapi_detail::serialize_config(saved);
            ASSERT_TRUE(serialized);
            config.readString(serialized->c_str());
            auto& tuning = config.getRoot().add("settings", libconfig::Setting::TypeGroup)
                .add("tuning", libconfig::Setting::TypeGroup);
            tuning.add("signature_regex_engine", libconfig::Setting::TypeString) = engine;
        }
    }

    std::size_t subjects = 0;
    std::size_t positives = 0;
    std::size_t truncated = 0;
    std::string hex;

    while(std::getline(std::cin, hex)) {

        ASSERT_EQ(0U, hex.size() % 2) << "Invalid corpus encoding at " << subjects;
        std::string subject;
        const std::size_t bytes = hex.size() / 2;
        truncated += bytes > 2000;

        for(std::size_t i = 0; i < bytes && i < 2000; ++i) {

            auto const decode = [](char c) -> int {
                if(c >= '0' && c <= '9') return c - '0';
                if(c >= 'a' && c <= 'f') return c - 'a' + 10;
                if(c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int high = decode(hex[2 * i]);
            const int low = decode(hex[2 * i + 1]);
            ASSERT_GE(high, 0);
            ASSERT_GE(low, 0);
            subject.push_back(static_cast<char>(high * 16 + low));
        }

        range reference = NULLRANGE;

        for(std::size_t i = 0; i < signatures.size(); ++i) {

            auto& matcher = signatures[i]->sig_chain().front().second;
            auto const start = std::chrono::steady_clock::now();
            auto result = matcher->match(subject.data(), subject.size());
            auto const elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();

            if(elapsed > 250) {
                std::cout << "SLOW subject=" << subjects << " matcher=" << i
                          << " milliseconds=" << elapsed << std::endl;
            }

            if(i == 0) {
                reference = result;
                positives += result != NULLRANGE;
            } else {
                ASSERT_EQ(reference, result) << "Subject " << subjects << " matcher " << i;
            }

            buffer input(subject.data(), subject.size());
            duplexFlow flow;
            flowMatchState state;
            flow.append('r', input);
            ASSERT_EQ(reference != NULLRANGE, state.update(&flow, signatures[i]))
                << "Subject " << subjects << " flow " << i;
        }

        ++subjects;

        if(subjects % 100 == 0) {
            std::cout << "CORPUS_PROGRESS subjects=" << subjects
                      << " positive=" << positives << std::endl;
        }
    }

    EXPECT_GT(subjects, 0U);
    EXPECT_GT(positives, 0U) << "Corpus must demonstrate positive credential matches";
    auto const* pcre2 = dynamic_cast<sx::inspect::Pcre2Match*>(
        signatures[3]->sig_chain().front().second.get());
    ASSERT_NE(nullptr, pcre2);
    EXPECT_EQ(0U, pcre2->match_errors());
    std::cout << "CORPUS subjects=" << subjects << " positive=" << positives
              << " truncated_to_2000=" << truncated
              << " pcre2_errors=" << pcre2->match_errors() << std::endl;
    SigFactory::get().signature_tree() = SignatureTree(2);
}

} // namespace

// Concurrent full hits must not be lost; a replacement generation starts empty.
TEST(SignatureStatistics, ConcurrentHitsAndFreshGeneration) {

    MyDuplexFlowMatch signature;
    const auto initial = signature.match_stats();
    EXPECT_EQ(0U, initial.matches);
    EXPECT_EQ(-1, initial.last_match_seconds_ago);
    EXPECT_EQ(0, initial.last_match);

    std::vector<std::thread> workers;

    for(int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([&signature] {
            for(int hit = 0; hit < 1000; ++hit) signature.record_match();
        });
    }

    for(auto& worker : workers) worker.join();

    const auto result = signature.match_stats();
    EXPECT_EQ(4000U, result.matches);
    EXPECT_GT(result.last_match, 0);
    EXPECT_GE(result.last_match_seconds_ago, 0);
    EXPECT_EQ(initial.loaded_at, result.loaded_at);

    MyDuplexFlowMatch replacement;
    EXPECT_EQ(0U, replacement.match_stats().matches);
    EXPECT_EQ(4000U, signature.match_stats().matches);
}

// A real bounded regex failure is distinct from NOMATCH and never counts as a hit.
TEST(SignatureErrorPolicy, ContinueAndTerminateAreSessionLocal) {

    std::string expression = "^(a+)+$";
    sx::inspect::Pcre2Limits limits;
    limits.match_limit = 10;
    auto signature = std::make_shared<MyDuplexFlowMatch>();
    signature->name() = "synthetic-limit";
    signature->add('r', new sx::inspect::Pcre2Match(expression, limits));
    EXPECT_STREQ("continue", signature->match_error_action_name());
    std::string subject(128, 'a');
    subject += '!';
    buffer input(subject.data(), subject.size());
    duplexFlow flow;
    flow.append('r', input);
    flowMatchState state;
    EXPECT_FALSE(state.update(&flow, signature));
    EXPECT_EQ(1U, signature->regex_error_stats().errors);
    EXPECT_EQ(1U, signature->regex_error_stats().limit_hits);
    EXPECT_EQ(0U, signature->regex_error_stats().allocation_failures);
    EXPECT_EQ(0U, signature->match_stats().matches);

    signature->on_match_error = MyDuplexFlowMatch::MatchErrorAction::Terminate;
    flowMatchState another_session;
    try {
        another_session.update(&flow, signature);
        FAIL() << "terminate must propagate the failed invocation";
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        EXPECT_STREQ("synthetic-limit", error.signature_name);
        EXPECT_EQ(PCRE2_ERROR_MATCHLIMIT, error.error_code());
    }

    EXPECT_FALSE(another_session.hit());
    EXPECT_EQ(2U, signature->regex_error_stats().errors);
    EXPECT_EQ(2U, signature->regex_error_stats().limit_hits);

    // A different session still matches using the same immutable regex code.
    std::string good = "aaa";
    buffer good_input(good.data(), good.size());
    duplexFlow good_flow;
    good_flow.append('r', good_input);
    flowMatchState good_state;
    EXPECT_TRUE(good_state.update(&good_flow, signature));
    EXPECT_EQ(2U, signature->regex_error_stats().errors);
}

// Observe the real host shutdown boundary without opening external connections.
class SignatureTestHost : public MitmHostCX {
public:
    SignatureTestHost() : MitmHostCX(new TCPCom(), "127.0.0.1", "0") {}
    void shutdown() override {

        shutdown_called = true;
        MitmHostCX::shutdown();
    }
    bool shutdown_called = false;
};

TEST(SignatureErrorPolicy, FlowTransactionStopsBothLegsOnlyForTerminate) {

    CfgFactory::init();
    auto& tree = SigFactory::get().signature_tree();
    tree = SignatureTree(2);
    std::string expression = "^(a+)+$";
    sx::inspect::Pcre2Limits limits;
    limits.match_limit = 10;
    auto signature = std::make_shared<MyDuplexFlowMatch>();
    signature->name() = "synthetic-limit";
    signature->add('r', new sx::inspect::Pcre2Match(expression, limits));
    tree.sensors_[1]->emplace_back(flowMatchState(), signature);
    std::string subject(128, 'a');
    subject += '!';
    buffer input(subject.data(), subject.size());

    for(auto action : {MyDuplexFlowMatch::MatchErrorAction::Continue,
                       MyDuplexFlowMatch::MatchErrorAction::Terminate}) {
        signature->on_match_error = action;
        SignatureTestHost client;
        SignatureTestHost server;
        client.peer(&server);
        server.peer(&client);
        client.mode(AppHostCX::mode_t::POST);
        FlowCtx context;
        context.attach(client, 'l');
        context.attach(server, 'r');
        const auto tx = context.begin(FlowCtx::Dir::I2R, input, input.size());
        const bool terminate = action == MyDuplexFlowMatch::MatchErrorAction::Terminate;
        EXPECT_EQ(terminate, client.signature_terminated());
        EXPECT_EQ(terminate, client.shutdown_called);
        EXPECT_EQ(terminate, server.shutdown_called);
        EXPECT_EQ(!terminate, tx.active);

        if(tx.active) context.discard(tx);
        client.peer(nullptr);
        server.peer(nullptr);
    }

    EXPECT_EQ(2U, signature->regex_error_stats().limit_hits);
    tree = SignatureTree(2);
}

TEST(SignatureErrorPolicy, InterpreterDepthAndHeapLimitsAreCounted) {

    for(int expected : {PCRE2_ERROR_DEPTHLIMIT, PCRE2_ERROR_HEAPLIMIT}) {
        std::string expression = "(*NO_JIT)^(a+)+$";
        sx::inspect::Pcre2Limits limits;
        limits.match_limit = 100000;
        limits.depth_limit = expected == PCRE2_ERROR_DEPTHLIMIT ? 1 : 100000;
        limits.heap_limit_kib = expected == PCRE2_ERROR_HEAPLIMIT ? 1 : 1024;
        sx::inspect::Pcre2Match matcher(expression, limits);
        std::string subject(128, 'a');
        subject += '!';

        try {
            matcher.search_function(expression, subject);
            FAIL() << "configured interpreter limit must fail";
        }
        catch(sx::inspect::Pcre2RuntimeError const& error) {
            EXPECT_EQ(expected, error.error_code());
        }

        const auto stats = matcher.error_stats();
        EXPECT_EQ(1U, stats.errors);
        EXPECT_EQ(1U, stats.limit_hits);
        EXPECT_EQ(expected, stats.last_code);
        EXPECT_GT(stats.last_at, 0);
    }
}
