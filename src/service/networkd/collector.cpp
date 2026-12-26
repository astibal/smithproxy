#include "collector.hpp"
#include "diagnostics.hpp"
#include <sstream>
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
        tracing_ = false;
        ++starts_;
    } catch(...) {
        ::close(fd);
        sx::priv_broker::stop_networkd();
        throw;
    }
}

// Request orderly cleanup through EOF before the broker waits for exit.
bool netd_collector::stop_child() noexcept {
    if(!daemon_) return true;
    daemon_.reset();
    return sx::priv_broker::stop_networkd() == 0;
}

netd_collector::~netd_collector() {
    stop_child();
}

// Do not start a child for a disabled configuration. Closing an existing
// channel releases the state owned by the previous active generation.
void netd_collector::apply() {
    if(stopped_) return;
    if(desired_.network.empty() || !parse_config_files(desired_).active()) {
        paused_ = false;
        if(!stop_child()) throw std::runtime_error("broker failed to stop NetworkD");
        return;
    }
    if(!daemon_) {
        if(trace) trace("lifecycle", "starting child through priv broker");
        spawn_child();
    }
    collect_debug();
    if(!daemon_->configure(desired_, paused_)) throw std::runtime_error(daemon_->last_error());
    ++applied_;
    if(trace) trace("lifecycle", "configuration acknowledged");
}

void netd_collector::start(config_documents documents) {
    desired_ = std::move(documents);
    apply();
}

void netd_collector::submit(config_documents documents) {
    std::lock_guard<std::mutex> guard(mutex_);
    pending_ = std::move(documents);
}

// Pull worker traces on the existing channel. Warnings use the independent
// event stream and remain visible with all debug topics turned off.
void netd_collector::collect_debug() {
    const bool enabled = trace && watching && watching();
    if(!enabled && !tracing_) return;

    try {
        const auto batch = daemon_->inspect(enabled ? operation_debug_read : operation_debug_off);
        tracing_ = enabled;
        if(!enabled) return;

        std::istringstream lines(batch);
        std::string line;
        while(std::getline(lines, line)) {
            const auto separator = line.find('\t');
            if(separator != std::string::npos) {
                trace(line.substr(0, separator), line.substr(separator + 1));
            }
        }
    } catch(const std::exception& error) {
        if(trace) trace("ipc", error.what());
    }
}

// Retry the latest committed document after channel loss. A rejected update
// leaves the existing child and its last known good rules in place.
sx::reload::ReloadResult netd_collector::poll() {
    std::lock_guard<std::mutex> worker(worker_);
    using sx::reload::ReloadStatus;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if(pending_) {
            desired_ = std::move(*pending_);
            pending_.reset();
            retry_ = true;
        }
    }

    std::string apply_error;
    if(retry_) {
        try {
            apply();
            retry_ = false;
        } catch(const std::exception& error) {
            ++failures_;
            last_error_ = error.what();
            if(!daemon_ || !daemon_->is_connected()) {
                if(!unavailable_) record(event_level::error, error.what());
                unavailable_ = true;
                stop_child();
                return {ReloadStatus::failed, cursor_.sequence, error.what()};
            }

            // A rejected reload can leave a healthy channel. Read the worker's
            // precise warning now, even while the new configuration is pending.
            apply_error = error.what();
        }
    }
    if(!daemon_) return {ReloadStatus::unchanged, cursor_.sequence, {}};

    collect_debug();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    for(unsigned count = 0; count < 32 && std::chrono::steady_clock::now() < deadline; ++count) {
        event_result next;
        if(!daemon_->read_event(cursor_, next)) {
            if(!unavailable_) {
                record(event_level::warning, "event stream unavailable: " + daemon_->last_error());
            }
            unavailable_ = true;
            ++failures_;
            auto error = daemon_->last_error();
            last_error_ = error;
            stop_child();
            retry_ = true;
            return {ReloadStatus::failed, cursor_.sequence, error};
        }

        // Report transitions once, before delivering the retained events.
        if(unavailable_) {
            record(event_level::info, "event stream recovered");
        }
        unavailable_ = false;
        if(next.restarted) {
            record(event_level::warning, "daemon restarted; event sequence reset");
        }
        if(next.gap) {
            record(event_level::warning, "event history lost; resuming retained history");
        }

        if(next.present) {
            record(next.record.level, "event " + std::to_string(next.record.sequence) + " at " +
                                           std::to_string(next.record.timestamp_ms) +
                                           "ms: " + next.record.message);
        }

        // Advance only after the sink accepted all messages for this reply.
        cursor_ = next.cursor;
        if(!next.present) {
            break;
        }
    }
    if(!apply_error.empty()) return {ReloadStatus::failed, cursor_.sequence, apply_error};
    return {sx::reload::ReloadStatus::unchanged, cursor_.sequence, {}};
}

// Retain a small local tail so an operator can still inspect a stopped worker.
void netd_collector::record(event_level level, const std::string& message) {
    if(history_.size() == 32) history_.pop_front();
    history_.push_back(message);
    if(level == event_level::error) last_error_ = message;
    if(trace) trace("ipc", message);
    output_(level, message);
}

// Serialize administrative requests with polling, independently of config saves.
std::string netd_collector::diagnose(const std::string& command) {
    std::lock_guard<std::mutex> worker(worker_);
    std::ostringstream out;

    if(command == "events") {
        for(const auto& message : history_) out << message << '\n';
        return history_.empty() ? "No NetworkD events" : out.str();
    }

    if(command == "status" || command == "interfaces" || command == "stats") {
        bool pending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending = pending_.has_value();
        }

        if(stopped_) out << "STOPPED (manual)";
        else if(daemon_ && daemon_->is_connected()) out << (paused_ ? "PAUSED" : "RUNNING");
        else if(daemon_) out << "DISCONNECTED";
        else if(retry_) out << "RECOVERING";
        else if(desired_.network.empty()) out << "DISABLED (no network.cfg)";
        else if(!parse_config_files(desired_).enabled) out << "DISABLED (network.enabled is false)";
        else out << "DISABLED (no TPROXY or REDIRECT listener)";

        const char* state = "settled";
        if(pending) state = "queued";
        if(retry_) state = "retry pending";
        if(stopped_) state = "held";
        out << "\n\nCore supervision\n"
            << "  Configuration: " << state << '\n';
        if(command == "stats") {
            out << "  Starts: " << starts_ << "\n  Applied: " << applied_
                << "\n  Failures: " << failures_ << '\n';
        }
        out << "  Last error: " << (last_error_.empty() ? "none" : last_error_);
        if(daemon_) {
            try {
                out << "\n\n" << daemon_->inspect(command == "stats" ? operation_stats : operation_status);
            } catch(const std::exception& e) {
                out << "\nWorker unavailable: " << e.what();
            }
        }
        return out.str();
    }

    // A manual stop survives saves and worker polls but never changes the archive.
    if(trace) trace("lifecycle", command);
    if(command == "stop" || command == "restart") {
        stopped_ = true;
        retry_ = false;
        if(!stop_child()) throw std::runtime_error("worker shutdown not confirmed");
        if(command == "stop") {
            record(event_level::info, "NetworkD stopped by operator");
            return "NetworkD stopped";
        }
    }

    if(command == "start" || command == "restart" || command == "reload") {
        if(command == "reload" && stopped_) throw std::runtime_error("NetworkD manually stopped");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(pending_) {
                desired_ = std::move(*pending_);
                pending_.reset();
            }
        }
        stopped_ = false;
        retry_ = true;
        apply();
        retry_ = false;
        return daemon_ ? "NetworkD configuration applied" : "NetworkD disabled by configuration";
    }

    if(!daemon_) throw std::runtime_error("NetworkD is not running");
    for(const auto& query : queries) {
        if(command == query.name) {
            if(trace) trace("ipc", command);
            return daemon_->inspect(query.code);
        }
    }

    if(command == "check") {
        return daemon_->inspect(operation_rules_check) + "\n" +
               daemon_->inspect(operation_routing_check) + "\n" +
               daemon_->inspect(operation_sysctl_check);
    }

    collect_debug();
    if(command == "pause" || command == "resume") {
        const bool pause = command == "pause";
        const bool acknowledged = pause ? daemon_->pause() : daemon_->resume();
        if(!acknowledged) throw std::runtime_error(daemon_->last_error());
        paused_ = pause;
        return pause ? "Interception paused" : "Interception resumed";
    }

    if(command == "rebuild") {
        if(!daemon_->rebuild()) throw std::runtime_error(daemon_->last_error());
        return "Interception rules rebuilt";
    }
    throw std::invalid_argument("unknown network command");
}
} // namespace sx::networkd
