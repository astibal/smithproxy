#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <optional>

namespace sx {

// Use one long-lived DiagThrottle per failure type when repeated warnings
// could flood the event log. Workers sharing an instance share its count
// and reporting interval. The caller decides how to log the result.
//
// add() records one occurrence, add(n) records a batch. A returned count
// means "log this many occurrences now", including the triggering batch.
// std::nullopt means "skip the log". add(0) does nothing, even after the interval.
//
// The first occurrence is reported immediately. For the next minute, calls
// only accumulate counts. The next occurrence after that minute triggers
// a summary and starts a new interval. There is no timer or automatic flush.
// If the errors stop, pending counts wait until the next occurrence.
//
// Example inside a queue rejection branch:
//     static sx::DiagThrottle rejected;
//     if (const auto count = rejected.add()) {
//         _war("Queue full, rejected %zu requests", *count);
//     }
//
// One rejection at 0s returns 1. Three more at 10s return std::nullopt each.
// Nothing happens at 60s. The next rejection at 75s returns 4.
class DiagThrottle {
public:
    // Return the pending count to the elected reporter. Other callers return std::nullopt.
    std::optional<std::size_t> add(std::size_t count = 1) noexcept {
        if (!count) return std::nullopt;

        pending_.fetch_add(count, std::memory_order_relaxed);

        const auto now = Clock::now();
        auto deadline = next_report_.load(std::memory_order_relaxed);
        const bool report_due = now.time_since_epoch().count() >= deadline;

        if (!report_due)
            return std::nullopt;

        // The deadline elects the reporter independently of the count.
        const auto next = (now + std::chrono::minutes(1)).time_since_epoch().count();
        const bool elected = next_report_.compare_exchange_strong(
            deadline, next, std::memory_order_relaxed);

        if (!elected)
            return std::nullopt;

        return pending_.exchange(0, std::memory_order_relaxed);
    }

private:
    using Clock = std::chrono::steady_clock;
    std::atomic<Clock::rep> next_report_{Clock::duration::min().count()};
    std::atomic_size_t pending_{0};
};

} // namespace sx
