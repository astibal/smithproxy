#include "input_filter.hpp"

#include "utf8.hpp"

#include <algorithm>

namespace sx::validate {
namespace {

bool contains_plain_text_whitespace_control(
    const std::string_view value) noexcept {
    return std::any_of(value.begin(), value.end(), [](const unsigned char byte) {
        return byte == '\t' || byte == '\n' || byte == '\r';
    });
}

} // namespace

bool text_input(
    const std::string_view value,
    const TextInputRules& rules) noexcept {
    const bool valid_bounds = rules.minimum_bytes <= rules.maximum_bytes;
    const bool within_bounds = value.size() >= rules.minimum_bytes &&
        value.size() <= rules.maximum_bytes;
    if(!valid_bounds || !within_bounds) return false;

    auto utf8_policy = sx::text::utf8_policy::plain_text;
    if(rules.allow_controls) {
        utf8_policy = sx::text::utf8_policy::unicode;
    }
    if(!sx::text::valid_utf8(value, utf8_policy)) return false;

    const bool has_whitespace_control =
        contains_plain_text_whitespace_control(value);
    if(!rules.allow_controls && has_whitespace_control) return false;
    return true;
}

} // namespace sx::validate
