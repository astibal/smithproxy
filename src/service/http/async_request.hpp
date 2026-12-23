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

#ifndef SX_HTTP_ASYNCREQUEST
#define SX_HTTP_ASYNCREQUEST

#include <service/helper_debug.hpp>
#include <array>
#include <iostream>
#include <string_view>
#include <string>
#include <optional>

#include <service/tpool.hpp>
#include <service/cfgapi/cfgapi.hpp>
#include <service/http/request.hpp>
#include <service/webhook/webhook_broker.hpp>
#include <log/logger.hpp>

namespace sx::http {

class AsyncRequestException : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

class AsyncRequest {
    // Read a bounded trace without copying the complete task log.
    static std::string bounded_error_trace(std::stringstream &log);

    static inline std::once_flag once_flag;
    static inline std::unique_ptr<AsyncRequest> asr;

  public:
    struct config {
        static inline long timeout = 5;
        static inline size_t max_pending = 256;
    };

    struct request_settings {
        bool enabled = false;
        bool sensitive = false;
        std::string url;
        std::string dns_servers;
        bool verify_tls = true;
        bool synchronous_mode = false;
        std::string bind_interface;
        std::string unix_socket_path;
        helper_debug::Service service = helper_debug::Service::webhook;
        std::uint64_t exchange_id = 0;
        std::string action;
        std::optional<std::chrono::steady_clock::time_point> queued_at;

        static constexpr std::size_t max_dump_size = 128;
    };

    static inline std::atomic_size_t pending_requests = 0;
    static inline std::atomic_uint64_t dropped_requests = 0;

    using expected_reply = sx::http::expected_reply;
    using reply_hook = std::function<void(expected_reply const &)>;

    class RequestTask : public sx::tp::PoolTask {
      public:
        RequestTask(request_settings settings, std::string copy_pay, reply_hook hook,
                    bool counted = false);

        ~RequestTask() override;

        void execute(std::atomic_bool const &stop_flag) override;

        std::string info_short() const override;
        std::string info_long() const override;
        std::string info_detailed() const override;

        void set_log_buffer(std::stringstream &ss) override;

        void count_pending();

      private:
        request_settings settings;
        std::string payload;
        reply_hook hook;
        std::optional<std::reference_wrapper<std::stringstream>> log_stream;
        bool counted = false;
    };

    static AsyncRequest &get();

    static request_settings settings_snapshot();

    static void invoke_hook(reply_hook const &hook, expected_reply const &reply) noexcept;

    static void emit_url_wait(std::string const &url, std::string const &pay,
                              reply_hook const &hook);

    // synchronous call, use emit_url() to use thread pool
    static void emit_url_wait_log(std::string const &url, std::string const &pay,
                                  std::stringstream &log, reply_hook const &hook);

    static void emit_url_wait_log(request_settings const &settings, std::string const &pay,
                                  std::stringstream &log, reply_hook const &hook);

    static void emit_wait(std::string const &pay, reply_hook const &hook);

    static bool enqueue(request_settings settings, std::string const &pay, reply_hook const &hook);

    static bool emit_url(std::string const &url, std::string const &pay, reply_hook const &hook);

    static bool emit(std::string const &pay, reply_hook const &hook);
};
} // namespace sx::http

#endif
