#include <inspect/pcre2_match.hpp>
#include <service/helper_debug.hpp>

#include <array>
#include <memory>
#include <sstream>

namespace sx::inspect {
namespace {

struct CompileContextDeleter {
    void operator()(pcre2_compile_context* context) const {

        pcre2_compile_context_free(context);
    }
};

struct MatchContextDeleter {
    void operator()(pcre2_match_context* context) const {

        pcre2_match_context_free(context);
    }
};

struct MatchDataDeleter {
    void operator()(pcre2_match_data* data) const {

        pcre2_match_data_free(data);
    }
};

using CompileContextPtr =
    std::unique_ptr<pcre2_compile_context, CompileContextDeleter>;
using MatchContextPtr =
    std::unique_ptr<pcre2_match_context, MatchContextDeleter>;
using MatchDataPtr = std::unique_ptr<pcre2_match_data, MatchDataDeleter>;

// Resolves a PCRE2 status code without exposing a fixed-size C buffer.
std::string error_message(int error_code) {

    std::array<PCRE2_UCHAR, 256> buffer {};
    auto const length = pcre2_get_error_message(
        error_code, buffer.data(), buffer.size());
    const bool message_available = length >= 0;

    if(message_available) {
        return std::string(reinterpret_cast<char const*>(buffer.data()),
                           static_cast<std::size_t>(length));
    }

    return "unknown PCRE2 error";
}

// Adds the byte offset to a PCRE2 compilation error.
std::string compile_error_message(int error_code,
                                  std::size_t error_offset) {

    std::ostringstream message;
    message << error_message(error_code) << " at offset " << error_offset;
    return message.str();
}

} // namespace

Pcre2CompileError::Pcre2CompileError(int error_code,
                                     std::size_t error_offset)
    : std::runtime_error(compile_error_message(error_code, error_offset)),
      error_code_(error_code),
      error_offset_(error_offset) {
}

int Pcre2CompileError::error_code() const noexcept {

    return error_code_;
}

std::size_t Pcre2CompileError::error_offset() const noexcept {

    return error_offset_;
}

Pcre2Match::Pcre2Match(std::string& expression, Pcre2Limits limits)
    : simpleMatch(expression), limits_(limits) {

    compile(expression);
}

Pcre2Match::Pcre2Match(std::string& expression, unsigned int offset,
                       unsigned int bytes, Pcre2Limits limits, std::string diagnostic_name)
    : simpleMatch(expression, offset, bytes), limits_(limits),
      diagnostic_name_(helper_debug::field(diagnostic_name)) {

    compile(expression);
}

Pcre2Match::~Pcre2Match() {

    pcre2_code_free(code_);
}

// Ignores Socle's expression argument because the pattern is precompiled.
range Pcre2Match::search_function(std::string& expression,
                                  std::string& subject) {

    static_cast<void>(expression);
    return run_match(subject);
}

bool Pcre2Match::jit_enabled() const noexcept {

    return jit_enabled_;
}

std::uint64_t Pcre2Match::match_errors() const {

    return error_stats().errors;
}

// Snapshot only on diagnostic reads; successful matches never take this lock.
Pcre2Match::ErrorStats Pcre2Match::error_stats() const {

    std::lock_guard<std::mutex> guard(error_mutex_);
    return error_stats_;
}

// Stable labels need no allocation, including the memory-exhaustion path.
char const* Pcre2Match::error_name(int error_code) noexcept {

    switch(error_code) {
        case 0: return "none";
        case PCRE2_ERROR_MATCHLIMIT: return "match_limit";
        case PCRE2_ERROR_DEPTHLIMIT: return "depth_limit";
        case PCRE2_ERROR_HEAPLIMIT: return "heap_limit";
        case PCRE2_ERROR_JIT_STACKLIMIT: return "jit_stack_limit";
        case PCRE2_ERROR_NOMEMORY: return "no_memory";
        default: return "runtime_error";
    }
}

// Compiles in byte mode with ECMAScript-compatible newline handling.
void Pcre2Match::compile(std::string const& expression) {

    CompileContextPtr compile_context(pcre2_compile_context_create(nullptr));

    if(!compile_context) {
        throw std::bad_alloc();
    }

    // std::regex treats CR, LF, and CRLF as line terminators in ECMAScript
    // mode. ANYCRLF preserves that behavior for dot and anchors.
    auto const newline_result =
        pcre2_set_newline(compile_context.get(), PCRE2_NEWLINE_ANYCRLF);

    if(newline_result != 0) {
        throw Pcre2CompileError(newline_result, 0);
    }

    int error_code = 0;
    PCRE2_SIZE error_offset = 0;
    // Signature payloads are byte strings and may contain invalid UTF-8. Never
    // let a pattern enable Unicode mode, which would change matching semantics
    // and make arbitrary network payloads fail subject validation.
    constexpr std::uint32_t compile_options = PCRE2_NEVER_UTF | PCRE2_NEVER_UCP;
    code_ = pcre2_compile(
        reinterpret_cast<PCRE2_SPTR>(expression.data()), expression.size(),
        compile_options, &error_code, &error_offset, compile_context.get());

    if(!code_) {
        throw Pcre2CompileError(error_code, error_offset);
    }

    auto const jit_result =
        pcre2_jit_compile(code_, PCRE2_JIT_COMPLETE);
    jit_enabled_ = jit_result == 0;

    // JIT is an optimization. The interpreter remains resource-limited and
    // preserves matching behavior on PCRE2 builds without JIT support.
    if(!jit_enabled_) {
        _war("Pcre2Match: JIT unavailable for expression: %s",
             error_message(jit_result).c_str());
    }
}

// Creates call-local match state for a bounded, concurrency-safe search.
range Pcre2Match::run_match(std::string const& subject) {

    // Compiled code is immutable and safe to share. Match data and context are
    // call-local because one matcher can be used concurrently by many flows.
    MatchDataPtr match_data(
        pcre2_match_data_create_from_pattern(code_, nullptr));
    MatchContextPtr match_context(pcre2_match_context_create(nullptr));

    if(!match_data || !match_context) {
        report_match_error(PCRE2_ERROR_NOMEMORY);
        throw Pcre2RuntimeError(PCRE2_ERROR_NOMEMORY);
    }

    // PCRE2 applies match_limit to interpreted and JIT execution. The depth
    // and heap limits additionally bound the interpreter. JIT uses its own
    // bounded stack and reports PCRE2_ERROR_JIT_STACKLIMIT when exhausted.
    pcre2_set_match_limit(match_context.get(), limits_.match_limit);
    pcre2_set_depth_limit(match_context.get(), limits_.depth_limit);
    pcre2_set_heap_limit(match_context.get(), limits_.heap_limit_kib);

    auto const result = pcre2_match(
        code_,
        reinterpret_cast<PCRE2_SPTR>(subject.data()), subject.size(), 0, 0,
        match_data.get(), match_context.get());
    const bool no_match = result == PCRE2_ERROR_NOMATCH;
    const bool match_failed = result < 0 && !no_match;

    if(no_match) {
        return NULLRANGE;
    }

    if(match_failed) {
        report_match_error(result);
        throw Pcre2RuntimeError(result);
    }

    auto const* offsets = pcre2_get_ovector_pointer(match_data.get());
    auto const start = offsets[0];
    auto const length = offsets[1] - offsets[0];
    return range(static_cast<int>(start), static_cast<int>(length));
}

// Reports the first error and subsequent powers of two to prevent log floods.
void Pcre2Match::report_match_error(int error_code) {

    const bool interpreter_limit = error_code == PCRE2_ERROR_MATCHLIMIT ||
        error_code == PCRE2_ERROR_DEPTHLIMIT || error_code == PCRE2_ERROR_HEAPLIMIT;
    const bool jit_limit = error_code == PCRE2_ERROR_JIT_STACKLIMIT;
    const bool allocation_failed = error_code == PCRE2_ERROR_NOMEMORY;
    std::uint64_t count = 0;
    {
        std::lock_guard<std::mutex> guard(error_mutex_);
        count = ++error_stats_.errors;

        if(interpreter_limit || jit_limit) ++error_stats_.limit_hits;
        if(allocation_failed) ++error_stats_.allocation_failures;

        error_stats_.last_code = error_code;
        error_stats_.last_at = std::time(nullptr);
    }
    const bool first_or_power_of_two = (count & (count - 1)) == 0;

    if(first_or_power_of_two) {
        try {
            _err("Pcre2Match: signature=%s match failed %llu times: %s (code %d), effect=no-match",
                 diagnostic_name_.empty() ? "unknown" : diagnostic_name_.c_str(),
                 static_cast<unsigned long long>(count), error_name(error_code), error_code);
        }
        catch(std::bad_alloc const&) {
            // The error is already counted. Diagnostic allocation failure must
            // not replace the original error or bypass its signature policy.
        }
    }
}

} // namespace sx::inspect
