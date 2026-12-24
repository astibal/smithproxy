#pragma once

#include <array>
#include <service/diag_throttle.hpp>
#include <log/logan.hpp>
#include <service/event_log.hpp>

namespace sx::proxy {

inline const logan_lite& capture_log() {

    static const logan_lite logger{"proxy.capture"};
    return logger;
}

enum class CaptureLoss { pending_records, pending_bytes, webhook_records, spq1_data, spq1_headers, count };

// Aggregate losses independently for each capture output.
inline void report_capture_loss(CaptureLoss reason) noexcept {

    constexpr std::array names{"pending-record-limit", "pending-byte-limit", "webhook-record-limit",
                               "spq1-data-export", "spq1-headers-export"};
    static std::array<sx::DiagThrottle, names.size()> losses;

    const auto index = static_cast<std::size_t>(reason);
    const auto dropped = losses[index].add();

    if (!dropped)
        return;

    try {
        sx::event_log::write(socle::log::level::WAR, "capture records dropped",
                             std::string("reason=") + names[index] +
                                 " records=" + std::to_string(*dropped));
        using socle::log::level::DEB;
        const auto& log = capture_log();
        _deb("reason=%s records=%zu", names[index], *dropped);
    } catch (...) {
        ++sx::event_log::failed_reports;
        // Capture diagnostics must never interfere with traffic.
    }
}

} // namespace sx::proxy
