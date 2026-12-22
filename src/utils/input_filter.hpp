#pragma once

#include <cstddef>
#include <string_view>

namespace sx::validate {

// Composable limits for decoded UTF-8 input. A zero minimum permits empty
// input; control characters remain forbidden unless explicitly requested.
struct TextInputRules {
    std::size_t minimum_bytes {0U};
    std::size_t maximum_bytes {0U};
    bool allow_controls {false};
};

// Applies structural text checks before domain policy consumes the value.
// This validates encoding, byte bounds and controls; it deliberately does not
// decide domain semantics such as password strength or identifier syntax.
[[nodiscard]] bool text_input(
    std::string_view value,
    const TextInputRules& rules) noexcept;

} // namespace sx::validate
