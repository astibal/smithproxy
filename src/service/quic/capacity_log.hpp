#pragma once

#include <service/diag_throttle.hpp>
#include <optional>
#include <log/logan.hpp>
#include <service/event_log.hpp>

namespace sx::quic {

inline const logan_lite& capacity_log() {

    static const logan_lite logger{"com.quic.capacity"};
    return logger;
}

// Emit the captured usage after the caller releases any queue lock.
inline void report_capacity(std::size_t worker, const char* resource, std::optional<std::size_t> rejected,
                            std::size_t used, std::size_t limit) noexcept {

    if (!rejected) return;

    try {
        const auto detail = "worker=" + std::to_string(worker) + " rejected=" +
                            std::to_string(*rejected) + " usage=" + std::to_string(used) +
                            " limit=" + std::to_string(limit);
        sx::event_log::write(socle::log::level::WAR,
                             std::string("QUIC capacity reached resource=") + resource, detail);
        using socle::log::level::DEB;
        const auto& log = capacity_log();
        _deb("resource=%s %s", resource, detail.c_str());
    } catch (...) {
        ++sx::event_log::failed_reports;
        // Diagnostics must not interrupt packet processing.
    }
}

} // namespace sx::quic
