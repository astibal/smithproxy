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
    using sink = std::function<void(event_level, const std::string&)>;
    explicit netd_collector(sink output)
        : output_(std::move(output)) {}
    ~netd_collector() override;
    void start(config_documents documents);
    void submit(config_documents documents);
    sx::reload::ReloadResult poll() override;
    sx::reload::ReloadResult reload_now() override { return poll(); }

  private:
    void spawn_child();
    void stop_child() noexcept;
    void apply();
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
