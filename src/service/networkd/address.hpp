#pragma once

#include <algorithm>
#include <cstdint>

namespace sx::networkd {

// Reject unspecified endpoints, including IPv4 ANY encoded as IPv4-mapped IPv6.
// The caller supplies a parsed address with at least 4 or 16 bytes respectively.
inline bool unspecified_address(const std::uint8_t* bytes, int family) {
    if(family == 4) {
        return std::all_of(bytes, bytes + 4, [](auto byte) { return byte == 0; });
    }

    const bool zero_prefix = std::all_of(bytes, bytes + 10, [](auto byte) { return byte == 0; });
    const bool mapped_ipv4 = zero_prefix && bytes[10] == 0xff && bytes[11] == 0xff;
    if(mapped_ipv4) {
        return unspecified_address(bytes + 12, 4);
    }
    return std::all_of(bytes, bytes + 16, [](auto byte) { return byte == 0; });
}

} // namespace sx::networkd
