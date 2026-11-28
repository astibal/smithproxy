#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace sx::admin {

// Tracks boot-scoped administrator identity generations across management
// transports. Advancing a generation invalidates capabilities authenticated
// before an administrator record changed.
class AdministratorGenerations {
public:
    [[nodiscard]] static std::uint64_t current(std::string_view administrator) {
        const auto guard = std::scoped_lock(lock_);
        const auto found = generations_.find(std::string(administrator));
        return found == generations_.end() ? 0U : found->second;
    }

    [[nodiscard]] static std::uint64_t advance(std::string_view administrator) {
        const auto guard = std::scoped_lock(lock_);
        auto& generation = generations_[std::string(administrator)];
        ++generation;
        if(generation == 0U) ++generation;
        return generation;
    }

    // Test-only state reset. Production generations intentionally live for
    // the complete Core process lifetime.
    static void reset() {
        const auto guard = std::scoped_lock(lock_);
        generations_.clear();
    }

private:
    static inline std::mutex lock_;
    static inline std::unordered_map<std::string, std::uint64_t> generations_;
};

} // namespace sx::admin
