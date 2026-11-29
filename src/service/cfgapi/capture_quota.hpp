#pragma once

#include <limits>
#include <optional>

namespace cfgapi_detail {

constexpr long long capture_quota_bytes_per_mib = 1024LL * 1024LL;
constexpr long long maximum_capture_quota_mib =
    std::numeric_limits<long long>::max() / capture_quota_bytes_per_mib;

// Convert the user-facing MiB value without overflowing the runtime byte
// counter. Zero intentionally keeps the existing "unlimited" meaning.
constexpr std::optional<long long> capture_quota_bytes(long long quota_mib) {
    if(quota_mib < 0 || quota_mib > maximum_capture_quota_mib) {
        return std::nullopt;
    }

    return quota_mib * capture_quota_bytes_per_mib;
}

constexpr long long capture_quota_mib(long long quota_bytes) {
    return quota_bytes / capture_quota_bytes_per_mib;
}

} // namespace cfgapi_detail
