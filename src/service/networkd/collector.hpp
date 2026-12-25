#pragma once

#include "client.hpp"
#include "config.hpp"
#include <service/reload/reloadable_resource.hpp>
#include <functional>
#include <memory>
#include <optional>
#include <sys/types.h>

namespace sx::networkd {

// Startup waits for the first acknowledgement. Later changes are coalesced by
// the event worker, which is the sole owner of the running child's channel.
class netd_collector final : public sx::reload::ReloadableResourceBase {
  public:
    using tracer = std::function<void(const std::string&, const std::string&)>;
    tracer trace;
    std::function<bool()> watching;
    using sink = std::function<void(event_level, const std::string&)>;
    explicit netd_collector(sink output)
        : output_(std::move(output)) {}
    ~netd_collector() override;
    void start(config_documents documents);
    void submit(config_documents documents);
    std::string diagnose(const std::string& command);
    sx::reload::ReloadResult poll() override;
    sx::reload::ReloadResult reload_now() override { return poll(); }

  private:
    void spawn_child();
    bool stop_child() noexcept;
    void apply();
    // Only the worker and manual controls touch the child. Saving never takes this lock.
    std::mutex worker_;
    bool stopped_ = false;
    bool paused_ = false;
    std::uint64_t starts_ = 0, applied_ = 0, failures_ = 0;
    std::string last_error_;
    bool tracing_ = false;
    void collect_debug();
    std::deque<std::string> history_;
    void record(event_level level, const std::string& message);
    sink output_;
    event_cursor cursor_;
    std::mutex mutex_;
    std::optional<config_documents> pending_;
    config_documents desired_;
    bool retry_ = false;
    bool unavailable_ = false;
    std::unique_ptr<client> daemon_;
};
} // namespace sx::networkd
