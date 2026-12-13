#pragma once

#include <cstdint>

namespace sx::inspect {

// Bounds the CPU, recursion depth, and temporary heap used by one match.
// Values map directly to the corresponding PCRE2 match-context limits.
struct Pcre2Limits {
    std::uint32_t match_limit = 100000;
    std::uint32_t depth_limit = 1000;
    std::uint32_t heap_limit_kib = 1024;
};

} // namespace sx::inspect
