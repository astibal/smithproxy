#include "collector.hpp"
#include <service/priv_broker.hpp>
#include <system_error>
#include <unistd.h>

namespace sx::networkd {

// The broker owns the PID. Core receives only the private command endpoint.
void netd_collector::spawn_child() {
    const int fd = sx::priv_broker::start_networkd();
    if(fd < 0) {
        throw std::system_error(errno, std::generic_category(), "priv broker: start NetworkD");
    }

    try {
        daemon_ = std::make_unique<client>(fd, 5000);
    } catch(...) {
        ::close(fd);
        sx::priv_broker::stop_networkd();
        throw;
    }
}

// Request orderly cleanup through EOF before the broker waits for exit.
void netd_collector::stop_child() noexcept {
    if(!daemon_) return;
    daemon_.reset();
    sx::priv_broker::stop_networkd();
}

netd_collector::~netd_collector() {
    stop_child();
}

// Do not start a child for a disabled configuration. Closing an existing
// channel releases the state owned by the previous active generation.
void netd_collector::apply() {
    if(desired_.network.empty() || !parse_config_files(desired_).active()) {
        stop_child();
        return;
    }
    if(!daemon_) spawn_child();
    if(!daemon_->configure(desired_)) throw std::runtime_error(daemon_->last_error());
}

void netd_collector::start(config_documents documents) {
    desired_ = std::move(documents);
    apply();
}

void netd_collector::submit(config_documents documents) {
    std::lock_guard<std::mutex> guard(mutex_);
    pending_ = std::move(documents);
}

// Retry the latest committed document after channel loss. A rejected update
// leaves the existing child and its last known good rules in place.
sx::reload::ReloadResult netd_collector::poll() {
    using sx::reload::ReloadStatus;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if(pending_) {
            desired_ = std::move(*pending_);
            pending_.reset();
            retry_ = true;
        }
    }

    if(retry_) {
        try {
            apply();
            retry_ = false;
        } catch(const std::exception& error) {
            if(!unavailable_) output_(event_level::error, error.what());
            unavailable_ = true;
            if(daemon_ && !daemon_->is_connected()) stop_child();
            return {ReloadStatus::failed, cursor_.sequence, error.what()};
        }
    }
    if(!daemon_) return {ReloadStatus::unchanged, cursor_.sequence, {}};

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    for(unsigned count = 0; count < 32 && std::chrono::steady_clock::now() < deadline; ++count) {
        event_result next;
        if(!daemon_->read_event(cursor_, next)) {
            if(!unavailable_) {
                output_(event_level::warning, "event stream unavailable: " + daemon_->last_error());
            }
            unavailable_ = true;
            auto error = daemon_->last_error();
            stop_child();
            retry_ = true;
            return {ReloadStatus::failed, cursor_.sequence, error};
        }

        // Report transitions once, before delivering the retained events.
        if(unavailable_) {
            output_(event_level::info, "event stream recovered");
        }
        unavailable_ = false;
        if(next.restarted) {
            output_(event_level::warning, "daemon restarted; event sequence reset");
        }
        if(next.gap) {
            output_(event_level::warning, "event history lost; resuming retained history");
        }

        if(next.present) {
            output_(next.record.level, "event " + std::to_string(next.record.sequence) + " at " +
                                           std::to_string(next.record.timestamp_ms) +
                                           "ms: " + next.record.message);
        }

        // Advance only after the sink accepted all messages for this reply.
        cursor_ = next.cursor;
        if(!next.present) {
            break;
        }
    }
    return {sx::reload::ReloadStatus::unchanged, cursor_.sequence, {}};
}
} // namespace sx::networkd
