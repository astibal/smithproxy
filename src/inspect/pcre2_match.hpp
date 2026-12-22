#pragma once

#include <inspect/pcre2_limits.hpp>
#include <signature.hpp>

#include <ctime>
#include <mutex>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

namespace sx::inspect {

// Describes a configuration-time PCRE2 compilation failure.
class Pcre2CompileError : public std::runtime_error {
public:
    Pcre2CompileError(int error_code, std::size_t error_offset);

    int error_code() const noexcept;
    std::size_t error_offset() const noexcept;

private:
    int error_code_;
    std::size_t error_offset_;
};

// Carries a failed invocation through signature evaluation without allocating.
// The signature name is borrowed only during synchronous stack unwinding.
class Pcre2RuntimeError : public std::exception {
public:
    explicit Pcre2RuntimeError(int code) noexcept : code_(code) {}
    char const* what() const noexcept override { return "PCRE2 runtime failure"; }
    int error_code() const noexcept { return code_; }
    char const* signature_name = "unknown";

private:
    int code_;
};

// Adapts the resource-limited PCRE2 matcher to Socle's match interface.
class Pcre2Match : public simpleMatch {
public:
    explicit Pcre2Match(std::string& expression,
                        Pcre2Limits limits = {});
    Pcre2Match(std::string& expression, unsigned int offset,
               unsigned int bytes, Pcre2Limits limits = {}, std::string diagnostic_name = {});
    ~Pcre2Match() override;

    Pcre2Match(Pcre2Match const&) = delete;
    Pcre2Match& operator=(Pcre2Match const&) = delete;
    Pcre2Match(Pcre2Match&&) = delete;
    Pcre2Match& operator=(Pcre2Match&&) = delete;

    range search_function(std::string& expression,
                          std::string& subject) override;

    bool jit_enabled() const noexcept;
    // Runtime failures belong to this component, including repeated attempts.
    struct ErrorStats {
        std::uint64_t errors = 0;
        std::uint64_t limit_hits = 0;
        std::uint64_t allocation_failures = 0;
        int last_code = 0;
        std::time_t last_at = 0;
    };

    std::uint64_t match_errors() const;
    ErrorStats error_stats() const;
    static char const* error_name(int error_code) noexcept;

private:
    // Compiles the byte-oriented expression and attempts JIT compilation.
    void compile(std::string const& expression);

    // Runs one bounded match and returns the complete leftmost match.
    range run_match(std::string const& subject);

    // Counts all runtime errors and rate-limits their log messages.
    void report_match_error(int error_code);

    pcre2_code* code_ = nullptr;
    Pcre2Limits limits_;
    const std::string diagnostic_name_;
    bool jit_enabled_ = false;
    mutable std::mutex error_mutex_;
    ErrorStats error_stats_;
};

} // namespace sx::inspect
