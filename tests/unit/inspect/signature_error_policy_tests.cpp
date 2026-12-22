#include <gtest/gtest.h>
#include <inspect/pcre2_match.hpp>
#include <inspect/sigfactory.hpp>
#include <inspect/sxsignature.hpp>
#include <proxy/mitmhost.hpp>
#include <proxy/mitmproxy.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <tcpcom.hpp>
#include <sys/socket.h>
#include <unistd.h>
#include <thread>

namespace {
// Linker wrappers affect only this executable and only the calling test thread.
// Real limit tests below do not inject results. Allocation failures are injected
// at the actual PCRE2 API boundary, leaving production cleanup/policy unchanged.
thread_local int injected_result = 0;
thread_local bool arm_log_oom = false;
thread_local bool fail_allocations = false;
thread_local unsigned failed_allocations = 0;
thread_local bool fail_data = false;
thread_local bool fail_context = false;

struct FaultScope {
    ~FaultScope() {
        injected_result = 0;
        arm_log_oom = false;
        fail_allocations = false;
        fail_data = false;
        fail_context = false;
    }
};
}

// Replace the test executable's allocator so allocations inside shared C++
// library code are covered too. Disabled outside an explicitly armed scope.
void* operator new(std::size_t size) {

    if(fail_allocations) {
        ++failed_allocations;
        throw std::bad_alloc();
    }

    if(auto* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

extern "C" {
int __real_pcre2_match_8(const pcre2_code*, PCRE2_SPTR, PCRE2_SIZE, PCRE2_SIZE,
                       uint32_t, pcre2_match_data*, pcre2_match_context*);
int __wrap_pcre2_match_8(const pcre2_code* code, PCRE2_SPTR subject, PCRE2_SIZE size,
                       PCRE2_SIZE offset, uint32_t options, pcre2_match_data* data,
                       pcre2_match_context* context) {
    if(injected_result) {
        if(arm_log_oom) fail_allocations = true;
        return injected_result;
    }
    return __real_pcre2_match_8(code, subject, size, offset, options, data, context);
}
pcre2_match_data* __real_pcre2_match_data_create_from_pattern_8(
    const pcre2_code*, pcre2_general_context*);
pcre2_match_data* __wrap_pcre2_match_data_create_from_pattern_8(
    const pcre2_code* code, pcre2_general_context* context) {
    if(fail_data) return nullptr;
    return __real_pcre2_match_data_create_from_pattern_8(code, context);
}
pcre2_match_context* __real_pcre2_match_context_create_8(pcre2_general_context*);
pcre2_match_context* __wrap_pcre2_match_context_create_8(pcre2_general_context* context) {
    if(fail_context) return nullptr;
    return __real_pcre2_match_context_create_8(context);
}
}

namespace {
// Each case gets a fresh factory tree; no failed session contaminates another.
class SignaturePolicyCoverage : public testing::Test {
protected:
    void SetUp() override {
        CfgFactory::init();
        SigFactory::get().signature_tree() = SignatureTree(2);
    }
    void TearDown() override {
        SigFactory::get().signature_tree() = SignatureTree(2);
    }
    std::shared_ptr<MyDuplexFlowMatch> signature(char side, bool terminate, int sensor = 1) {
        std::string pattern = "^(a+)+$";
        sx::inspect::Pcre2Limits limits;
        limits.match_limit = 10;
        auto result = std::make_shared<MyDuplexFlowMatch>();
        result->name() = "synthetic-policy";
        if(terminate) result->on_match_error = MyDuplexFlowMatch::MatchErrorAction::Terminate;
        result->add(side, new sx::inspect::Pcre2Match(pattern, limits));
        SigFactory::get().signature_tree().sensors_[sensor]->emplace_back(flowMatchState(), result);
        return result;
    }
    const std::string bad = std::string(128, 'a') + '!';
};

TEST_F(SignaturePolicyCoverage, EveryRuntimeErrorHasExplicitPolicyAndCounters) {
    const int codes[] = {PCRE2_ERROR_MATCHLIMIT, PCRE2_ERROR_DEPTHLIMIT,
        PCRE2_ERROR_HEAPLIMIT, PCRE2_ERROR_JIT_STACKLIMIT, PCRE2_ERROR_NOMEMORY,
        PCRE2_ERROR_INTERNAL};
    for(int code : codes) {
        for(bool terminate : {false, true}) {
            SCOPED_TRACE(code);
            SCOPED_TRACE(terminate);
            FaultScope reset;
            EXPECT_STRNE("none", sx::inspect::Pcre2Match::error_name(code));
            auto sig = signature('r', terminate);
            injected_result = code;
            buffer input(bad.data(), bad.size());
            duplexFlow flow;
            flow.append('r', input);
            flowMatchState state;
            if(terminate) {
                try {
                    state.update(&flow, sig);
                    FAIL() << "error must propagate";
                } catch(sx::inspect::Pcre2RuntimeError const& error) {
                    EXPECT_EQ(code, error.error_code());
                    EXPECT_STREQ("synthetic-policy", error.signature_name);
                    EXPECT_STREQ("PCRE2 runtime failure", error.what());
                }
            } else {
                EXPECT_FALSE(state.update(&flow, sig));
            }
            const auto stats = sig->regex_error_stats();
            EXPECT_EQ(1U, stats.errors);
            EXPECT_EQ(code == PCRE2_ERROR_NOMEMORY, stats.allocation_failures == 1);
            const bool limit = code == PCRE2_ERROR_MATCHLIMIT || code == PCRE2_ERROR_DEPTHLIMIT ||
                code == PCRE2_ERROR_HEAPLIMIT || code == PCRE2_ERROR_JIT_STACKLIMIT;
            EXPECT_EQ(limit ? 1U : 0U, stats.limit_hits);
            EXPECT_EQ(code, stats.last_code);
            EXPECT_GT(stats.last_at, 0);
            EXPECT_FALSE(state.hit());
            EXPECT_EQ(0U, sig->match_stats().matches);
        }
    }
    EXPECT_STREQ("none", sx::inspect::Pcre2Match::error_name(0));
    EXPECT_STREQ("runtime_error", sx::inspect::Pcre2Match::error_name(PCRE2_ERROR_INTERNAL));
}

TEST_F(SignaturePolicyCoverage, AllocationFailureAtEitherContextCreationIsCounted) {
    for(int location : {0, 1, 2}) {
        FaultScope reset;
        std::string expression = "abc";
        sx::inspect::Pcre2Match matcher(expression);
        fail_data = location != 1;
        fail_context = location != 0;
        EXPECT_THROW(matcher.search_function(expression, expression), sx::inspect::Pcre2RuntimeError);
        const auto stats = matcher.error_stats();
        EXPECT_EQ(1U, stats.errors);
        EXPECT_EQ(1U, stats.allocation_failures);
        EXPECT_EQ(0U, stats.limit_hits);
        EXPECT_EQ(PCRE2_ERROR_NOMEMORY, stats.last_code);
        fail_data = fail_context = false;
        EXPECT_EQ(range(0, 3), matcher.search_function(expression, expression));
        EXPECT_EQ(1U, matcher.match_errors());
    }
}

TEST_F(SignaturePolicyCoverage, ConcurrentFailuresAggregateWithoutLosingCounts) {
    auto sig = signature('r', false);
    std::string literal = "literal";
    sig->add('w', new simpleMatch(literal));
    std::string other = "abc";
    sig->add('w', new sx::inspect::Pcre2Match(other));
    auto* matcher = dynamic_cast<sx::inspect::Pcre2Match*>(sig->sig_chain().front().second.get());
    std::vector<std::thread> threads;
    for(int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            std::string pattern = "unused", subject = bad;
            for(int i = 0; i < 50; ++i) {
                EXPECT_THROW(matcher->search_function(pattern, subject), sx::inspect::Pcre2RuntimeError);
            }
        });
    }
    for(auto& thread : threads) thread.join();
    EXPECT_EQ(200U, sig->regex_error_stats().errors);
    EXPECT_EQ(200U, sig->regex_error_stats().limit_hits);
    EXPECT_EQ(0U, sig->regex_error_stats().allocation_failures);
}

// Exercise real proxy callbacks and ownership plus kernel shutdown on both legs.
// Payloads are synthetic and socketpairs never send traffic outside this process.
TEST_F(SignaturePolicyCoverage, ProxyCallbacksStopForwardingInBothDirections) {
    for(bool reverse : {false, true}) {
        for(bool terminate : {false, true}) {
            SCOPED_TRACE(reverse);
            SCOPED_TRACE(terminate);
            SigFactory::get().signature_tree() = SignatureTree(2);
            auto sig = signature(reverse ? 'w' : 'r', terminate);
            int left[2], right[2];
            ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, left));
            ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, right));
            {
                MitmProxy proxy(new TCPCom());
                auto* client = new MitmHostCX(new TCPCom(), left[0]);
                auto* server = new MitmHostCX(new TCPCom(), right[0]);
                proxy.ls().push_back(client);
                proxy.rs().push_back(server);
                client->parent_proxy(&proxy, 'l');
                server->parent_proxy(&proxy, 'r');
                client->peer(server);
                server->peer(client);
                client->mode(AppHostCX::mode_t::POST);
                proxy.attach_flow(*client, 'l');
                proxy.attach_flow(*server, 'r');
                auto* source = reverse ? server : client;
                auto* destination = reverse ? client : server;
                source->readbuf()->append(bad.data(), bad.size());
                source->meter_read_bytes = bad.size();
                if(reverse) proxy.on_right_bytes(source);
                else proxy.on_left_bytes(source);
                EXPECT_EQ(terminate, proxy.state().dead());
                EXPECT_EQ(terminate, client->signature_terminated());
                EXPECT_EQ(terminate ? 0U : bad.size(), destination->writebuf()->size());
                EXPECT_EQ(1U, sig->regex_error_stats().errors);
                if(terminate) {
                    char byte;
                    EXPECT_EQ(0, recv(left[1], &byte, 1, MSG_DONTWAIT));
                    EXPECT_EQ(0, recv(right[1], &byte, 1, MSG_DONTWAIT));
                    buffer input(bad.data(), bad.size());
                    EXPECT_FALSE(client->ingest('r', input));
                    client->pre_read(); client->post_read();
                    client->pre_write(); client->post_write();
                    EXPECT_EQ(1U, sig->regex_error_stats().errors);
                } else {
                    // Continue must deliver the complete original bytes, not just
                    // leave the session marked alive with data stuck in a buffer.
                    EXPECT_EQ(static_cast<ssize_t>(bad.size()), destination->write());
                    std::string received(bad.size(), '\0');
                    const int receiver = reverse ? left[1] : right[1];
                    EXPECT_EQ(static_cast<ssize_t>(bad.size()),
                        recv(receiver, received.data(), received.size(), MSG_DONTWAIT));
                    EXPECT_EQ(bad, received);
                }
            }
            close(left[1]);
            close(right[1]);
        }
    }
}

// Legacy hooks must apply the same policy as FlowCtx, including STARTTLS PRE.
TEST_F(SignaturePolicyCoverage, LegacyHooksRespectPolicy) {
    for(int hook = 0; hook < 4; ++hook) {
        for(bool terminate : {false, true}) {
            SCOPED_TRACE(hook);
            SCOPED_TRACE(terminate);
            SigFactory::get().signature_tree() = SignatureTree(2);
            const bool reading = hook < 2;
            auto sig = signature(reading ? 'r' : 'w', terminate);
            int sockets[2];
            ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
            {
                MitmHostCX host(new TCPCom(), sockets[0]);
                host.mode(hook == 0 || hook == 2 ? AppHostCX::mode_t::PRE : AppHostCX::mode_t::POST);
                if(hook == 0) {
                    ASSERT_EQ(static_cast<ssize_t>(bad.size()), send(sockets[1], bad.data(), bad.size(), 0));
                    host.pre_read();
                } else if(hook == 1) {
                    host.readbuf()->append(bad.data(), bad.size());
                    host.post_read();
                } else {
                    host.writebuf()->append(bad.data(), bad.size());
                    if(hook == 2) host.pre_write();
                    else host.post_write();
                }
                EXPECT_EQ(terminate, host.signature_terminated());
                EXPECT_EQ(1U, sig->regex_error_stats().errors);
            }
            close(sockets[1]);
        }
    }
}
}

#include <service/cfgapi/cfgvalue.hpp>
#include <service/cmd/config_cli2_schema.hpp>
#include <service/cmd/diag/diag_cmds.hpp>

TEST_F(SignaturePolicyCoverage, CliDefaultsValidationAndDiagnosticCounts) {
    for(auto const* section : {"detection_signatures", "starttls_signatures"}) {
        libconfig::Config config;
        auto& list = config.getRoot().add(section, libconfig::Setting::TypeList);
        std::string error;
        ASSERT_TRUE(smithproxy::config_cli::add_ordered_entry(list, section, {"synthetic"}, error));
        EXPECT_STREQ("continue", static_cast<char const*>(list[0]["on_match_error"]));
        const std::string path = std::string(section) + ".[x].on_match_error";
        auto value = CfgValueHelp::get().find(path);
        ASSERT_TRUE(value);
        EXPECT_EQ((std::vector<std::string>{"continue", "terminate"}),
            value->get().suggestion_generate(section, "on_match_error"));
        for(auto const* action : {"continue", "terminate"}) {
            EXPECT_TRUE(CfgValueHelp::get().value_check(path, action).first);
        }
        for(auto const* action : {"", "Terminate", "typo", "continue "}) {
            EXPECT_FALSE(CfgValueHelp::get().value_check(path, action).first);
        }
    }

    auto sig = signature('r', true);
    libcli2::Cli cli;
    libcli2::Context context;
    context.privilege = 15;
    context.mode = "0";
    std::string output;
    context.write = [&](std::string_view text) { output.append(text); };
    register_diags(cli);
    ASSERT_TRUE(cli.execute("diag signature list", context));
    EXPECT_NE(std::string::npos, output.find("on error:   terminate"));
    EXPECT_NE(std::string::npos, output.find("last error: none"));
    EXPECT_NE(std::string::npos, output.find("errors:     0"));
    FaultScope reset;
    injected_result = PCRE2_ERROR_NOMEMORY;
    auto* matcher = dynamic_cast<sx::inspect::Pcre2Match*>(sig->sig_chain().front().second.get());
    std::string expression = "unused", subject = "unused";
    EXPECT_THROW(matcher->search_function(expression, subject), sx::inspect::Pcre2RuntimeError);
    output.clear();
    ASSERT_TRUE(cli.execute("diag signature list", context));
    EXPECT_NE(std::string::npos, output.find("errors:     1"));
    EXPECT_NE(std::string::npos, output.find("no memory:  1"));
    EXPECT_NE(std::string::npos, output.find("last error: no_memory"));
    for(auto const* command : {"diag signature stats", "diag signature list brief"}) {
        output.clear();
        ASSERT_TRUE(cli.execute(command, context));
        EXPECT_NE(std::string::npos, output.find("No memory"));
        EXPECT_NE(std::string::npos, output.find("synthetic-policy"));
        EXPECT_EQ(std::string::npos, output.find("category:"));
    }
}

// A real C++ allocation failure while formatting a regex diagnostic must not
// replace the original PCRE2 error and silently bypass the selected policy.
TEST_F(SignaturePolicyCoverage, LoggingAllocationFailurePreservesOriginalError) {

    FaultScope reset;
    Log::init();
    logan_lite logger("flow.match");
    const auto previous = *logger.level();
    logger.level(ERR);
    std::string pattern = "abc", subject = "abc";
    sx::inspect::Pcre2Match matcher(pattern);
    injected_result = PCRE2_ERROR_NOMEMORY;
    failed_allocations = 0;
    arm_log_oom = true;
    int result = 0;

    try {
        matcher.search_function(pattern, subject);
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        result = error.error_code();
    }
    catch(std::bad_alloc const&) {
        result = 1;
    }

    fail_allocations = false;
    logger.level(previous);
    EXPECT_GT(failed_allocations, 0U);
    EXPECT_EQ(PCRE2_ERROR_NOMEMORY, result);
    EXPECT_EQ(1U, matcher.error_stats().allocation_failures);
}

TEST_F(SignaturePolicyCoverage, TerminationStillCompletesWhenItsLoggerCannotAllocate) {

    FaultScope reset;
    Log::init();
    logan_lite logger("signature");
    const auto previous = *logger.level();
    logger.level(ERR);
    MitmHostCX host(new TCPCom(), "127.0.0.1", "0");
    sx::inspect::Pcre2RuntimeError error(PCRE2_ERROR_NOMEMORY);
    failed_allocations = 0;
    fail_allocations = true;
    bool escaped = false;

    try {
        host.terminate_signature_session(error);
    }
    catch(std::bad_alloc const&) {
        escaped = true;
    }

    fail_allocations = false;
    logger.level(previous);
    EXPECT_GT(failed_allocations, 0U);
    EXPECT_FALSE(escaped);
    EXPECT_TRUE(host.signature_terminated());
}

TEST_F(SignaturePolicyCoverage, RealJitStackExhaustionIsCounted) {

    std::string pattern = "^(a|b)+$";
    sx::inspect::Pcre2Match matcher(pattern);
    ASSERT_TRUE(matcher.jit_enabled());
    std::string subject(32768, 'a');
    int result = 0;

    try {
        matcher.search_function(pattern, subject);
    }
    catch(sx::inspect::Pcre2RuntimeError const& error) {
        result = error.error_code();
    }

    EXPECT_EQ(PCRE2_ERROR_JIT_STACKLIMIT, result);
    EXPECT_EQ(1U, matcher.error_stats().limit_hits);
    EXPECT_EQ(0U, matcher.error_stats().allocation_failures);
}

TEST_F(SignaturePolicyCoverage, ContinueEvaluatesFollowingSignatureAndStartTlsUsesPolicy) {

    for(bool starttls : {false, true}) {
        for(bool terminate : {false, true}) {
            SCOPED_TRACE(starttls);
            SCOPED_TRACE(terminate);
            SigFactory::get().signature_tree() = SignatureTree(2);
            auto failing = signature('r', terminate, starttls ? 0 : 1);
            auto following = std::make_shared<MyDuplexFlowMatch>();
            following->name() = "following";
            std::string pattern = "a";
            following->add('r', new simpleMatch(pattern));
            SigFactory::get().signature_tree().sensors_[1]->emplace_back(flowMatchState(), following);
            MitmHostCX host(new TCPCom(), "127.0.0.1", "0");
            host.mode(starttls ? AppHostCX::mode_t::PRE : AppHostCX::mode_t::POST);
            buffer input(bad.data(), bad.size());
            EXPECT_EQ(!terminate, host.ingest('r', input));
            EXPECT_EQ(terminate, host.signature_terminated());
            EXPECT_EQ(1U, failing->regex_error_stats().errors);
            EXPECT_EQ(0U, failing->match_stats().matches);
            EXPECT_EQ(terminate ? 0U : 1U, following->match_stats().matches);
        }
    }
}
