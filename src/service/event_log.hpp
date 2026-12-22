#pragma once

#include <algorithm>
#include <atomic>
#include <string>
#include <string_view>

#include <log/logger.hpp>

namespace sx::event_log {

// Count diagnostic failures separately so logging cannot change a request result.
inline std::atomic_uint64_t failed_reports{0};

inline constexpr std::size_t summary_limit = 240;
inline constexpr std::size_t detail_limit = 4096;

// Reserve space for the truncation marker inside the display budget.
inline std::string bounded(std::string_view input, std::size_t limit, bool multiline) {

    constexpr std::string_view marker = "...(trimmed)";
    const bool trimmed = input.size() > limit;
    const auto suffix = trimmed ? marker.substr(0, limit) : std::string_view{};
    std::string output(input.substr(0, limit - suffix.size()));

    for (char &c : output) {
        const auto byte = static_cast<unsigned char>(c);
        const bool separator = multiline && (c == '\n' || c == '\t');
        const bool control_character = byte < 0x20 || byte == 0x7f;

        if (control_character && !separator)
            c = ' ';
    }
    output.append(suffix);
    return output;
}

// Publish detail only while the matching summary is still in the event ring.
inline void attach(Events &events, std::uint64_t id, std::string_view detail) {

    if (detail.empty())
        return;

    auto message = bounded(detail, detail_limit, true);
    std::lock_guard lock(events.events_lock());
    const auto &entries = events.entries();
    const auto entry = std::find_if(entries.rbegin(), entries.rend(),
                                    [id](const auto &row) { return row.first == id; });

    if (entry != entries.rend())
        events.event_details().try_emplace(id, std::move(message));
}

// Publish a short summary and attach optional detail under the same ID.
inline std::uint64_t write(loglevel const &level, std::string_view summary,
                           std::string_view detail = {}) {

    if (!Log::instance())
        return 0;
    const auto logger = Log::get();

    if (!logger)
        return 0;
    auto &events = logger->events();
    const auto message = bounded(summary, summary_limit, false);
    const auto id = events.insert(level, "%s", message.c_str());
    attach(events, id, detail);
    return id;
}

} // namespace sx::event_log
