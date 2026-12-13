/*
    Smithproxy- transparent proxy with SSL inspection capabilities.
    Copyright (c) 2014, Ales Stibal <astib@mag0.net>, All rights reserved.

    Smithproxy is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Smithproxy is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Smithproxy.  If not, see <http://www.gnu.org/licenses/>.

    Linking Smithproxy statically or dynamically with other modules is
    making a combined work based on Smithproxy. Thus, the terms and
    conditions of the GNU General Public License cover the whole combination.

    In addition, as a special exception, the copyright holders of Smithproxy
    give you permission to combine Smithproxy with free software programs
    or libraries that are released under the GNU LGPL and with code
    included in the standard release of OpenSSL under the OpenSSL's license
    (or modified versions of such code, with unchanged license).
    You may copy and distribute such a system following the terms
    of the GNU GPL for Smithproxy and the licenses of the other code
    concerned, provided that you include the source code of that other code
    when and as the GNU GPL requires distribution of source code.

    Note that people who make modified versions of Smithproxy are not
    obligated to grant this special exception for their modified versions;
    it is their choice whether to do so. The GNU General Public License
    gives permission to release a modified version without this exception;
    this exception also makes it possible to release a modified version
    which carries forward this exception.
*/

#ifndef SMITHPROXY_SXSIGNATURE_HPP
#define SMITHPROXY_SXSIGNATURE_HPP

#include <signature.hpp>
#include <inspect/pcre2_match.hpp>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <mutex>

class MyDuplexFlowMatch : public duplexFlowMatch {

public:
    enum class MatchErrorAction { Continue, Terminate };
    MatchErrorAction on_match_error = MatchErrorAction::Continue;

    char const* match_error_action_name() const noexcept {

        if(on_match_error == MatchErrorAction::Terminate) return "terminate";
        return "continue";
    }

    // Only the owning signature chooses whether a failed inspection may pass.
    // Propagation aborts evaluation before the proxy forwards this input block.
    bool match(duplexFlow* flow, RangeResults& results, unsigned int& position) override {

        try {
            return duplexFlowMatch::match(flow, results, position);
        }
        catch(sx::inspect::Pcre2RuntimeError& error) {
            if(on_match_error == MatchErrorAction::Terminate) {
                error.signature_name = name().c_str();
                throw;
            }

            return false;
        }
    }

    std::string sig_side;
    std::string sig_category;
    int sig_severity {7};  // set severity to 7: log only if diagnosing
    std::string sig_group;
    std::string sig_enables;
    std::string sig_engine; // start specific engine (ie. http1)

    // A coherent snapshot of completed detections in this loaded instance.
    struct MatchStats {
        std::uint64_t matches = 0;
        std::time_t loaded_at = 0;
        std::time_t last_match = 0;
        std::int64_t age_seconds = 0;
        std::int64_t last_match_seconds_ago = -1;
    };

    // Count only completed detections; logging settings never affect statistics.
    void record_match() {

        std::lock_guard<std::mutex> guard(stats_mutex_);
        ++matches_;
        last_match_ = std::time(nullptr);
        last_match_tick_ = std::chrono::steady_clock::now();
    }

    // Read count and timestamps together; elapsed times ignore wall-clock jumps.
    MatchStats match_stats() const {

        std::lock_guard<std::mutex> guard(stats_mutex_);
        const auto now = std::chrono::steady_clock::now();
        MatchStats result;
        result.matches = matches_;
        result.loaded_at = loaded_at_;
        result.last_match = last_match_;
        result.age_seconds = std::chrono::duration_cast<std::chrono::seconds>(
            now - loaded_tick_).count();

        if(matches_ > 0) {
            result.last_match_seconds_ago =
                std::chrono::duration_cast<std::chrono::seconds>(
                    now - last_match_tick_).count();
        }

        return result;
    }

    // Aggregate component errors without copying them into another counter.
    // Components are immutable after loading. Each snapshot is coherent, but
    // concurrently failing components need not represent the same instant.
    sx::inspect::Pcre2Match::ErrorStats regex_error_stats() const {

        sx::inspect::Pcre2Match::ErrorStats result;

        for(auto const& component : sig_chain()) {
            auto const* matcher = dynamic_cast<sx::inspect::Pcre2Match const*>(
                component.second.get());
            if(!matcher) continue;

            const auto stats = matcher->error_stats();
            result.errors += stats.errors;
            result.limit_hits += stats.limit_hits;
            result.allocation_failures += stats.allocation_failures;

            if(stats.last_at > result.last_at) {
                result.last_at = stats.last_at;
                result.last_code = stats.last_code;
            }
        }

        return result;
    }

    ~MyDuplexFlowMatch() override = default;

private:
    // Reload creates a new instance. Existing flows retain their old counters.
    const std::time_t loaded_at_ = std::time(nullptr);
    const std::chrono::steady_clock::time_point loaded_tick_ =
        std::chrono::steady_clock::now();
    mutable std::mutex stats_mutex_;
    std::uint64_t matches_ = 0;
    std::time_t last_match_ = 0;
    std::chrono::steady_clock::time_point last_match_tick_ {};
};

#endif //SMITHPROXY_SXSIGNATURE_HPP
