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

#include "async_request.hpp"
#include <service/event_log.hpp>
#include <service/diag_throttle.hpp>

namespace sx::http {

// Name the service explicitly so unexpected values remain visible in diagnostics.
static const char* service_label(helper_debug::Service service) noexcept {

    using helper_debug::Service;

    switch (service) {
        case Service::comm: return "comm";
        case Service::priv_broker: return "priv_broker";
        case Service::gre: return "gre";
        case Service::webhook: return "webhook";
        case Service::sift: return "sift";
        case Service::auth: return "auth";
        case Service::relay: return "relay";
        case Service::count: break;
    }

    return "unknown";
}

enum class FailureKind { queue_full, pool_rejected, local, http_3xx, http_4xx, http_5xx, count };

// Group repeated failures by service and class. Each event describes one sample.
static std::optional<std::size_t> count_failure(helper_debug::Service service, FailureKind kind) noexcept {

    constexpr auto service_count = static_cast<std::size_t>(helper_debug::Service::count);
    constexpr auto kind_count = static_cast<std::size_t>(FailureKind::count);
    static std::array<std::array<DiagThrottle, kind_count>, service_count + 1> counters;

    const auto index = std::min(static_cast<std::size_t>(service), service_count);
    return counters[index][static_cast<std::size_t>(kind)].add();
}

// Queue rejection never reaches the transport, so report it separately.
static void report_queue_failure(helper_debug::Service service, FailureKind reason,
                                 std::uint64_t exchange, std::size_t pending) noexcept {

    const auto count = count_failure(service, reason);

    if (!count)
        return;

    try {
        const auto* label = reason == FailureKind::queue_full ? "queue-full" : "pool-rejected";
        sx::event_log::write(WAR, std::string(service_label(service)) + " rejected reason=" + label,
                             "rejected=" + std::to_string(*count) +
                                 " sample_exchange=" + std::to_string(exchange) +
                                 " sample_pending=" + std::to_string(pending) +
                                 " limit=" + std::to_string(AsyncRequest::config::max_pending));
    } catch (...) {
        ++sx::event_log::failed_reports;
    }
}

std::string AsyncRequest::bounded_error_trace(std::stringstream &log) {

    // EventLog sanitizes and truncates the entire detail, including its prefix.
    std::array<char, sx::event_log::detail_limit> buffer;

    // Read through the stream buffer so the stream flags and write offset stay intact.
    auto *source = log.rdbuf();
    const auto read_position = source->pubseekoff(0, std::ios::cur, std::ios::in);
    source->pubseekpos(0, std::ios::in);
    const auto bytes_read = source->sgetn(buffer.data(), buffer.size());
    source->pubseekpos(read_position, std::ios::in);

    return {buffer.data(), static_cast<std::size_t>(bytes_read)};
}

AsyncRequest::RequestTask::RequestTask(request_settings settings, std::string copy_pay, reply_hook hook,
            bool counted)
    : sx::tp::PoolTask(), settings(std::move(settings)), payload(std::move(copy_pay)),
      hook(std::move(hook)), counted(counted) {}

AsyncRequest::RequestTask::~RequestTask() {

    if (counted)
        pending_requests.fetch_sub(1, std::memory_order_relaxed);
}

void AsyncRequest::RequestTask::execute(std::atomic_bool const &stop_flag) {

    if (stop_flag) {
        helper_debug::emit(settings.service, settings.exchange_id, "cancelled",
                           "reason=worker-stopping");
        return;
    }
    if (log_stream.has_value()) {
        std::stringstream private_log;
        emit_url_wait_log(settings, payload, private_log, hook);
        // The worker marks this task finished under the pool lock
        // immediately after execute() returns. Diagnostics read
        // the published buffer only after observing that flag.
        log_stream->get().str(private_log.str());
    } else {
        std::stringstream log;
        emit_url_wait_log(settings, payload, log, hook);
    }
}

std::string AsyncRequest::RequestTask::info_short() const {

    return string_format("web request: POST with %dB of data", payload.length());
}

std::string AsyncRequest::RequestTask::info_long() const {

    return string_format("web request: POST %s with %dB of data", settings.url.c_str(),
                         payload.length());
}

std::string AsyncRequest::RequestTask::info_detailed() const {

    std::stringstream ss;
    const auto len = payload.size();
    ss << "web request details: POST " << settings.url << " with " << len << "B of data\n";
    if (settings.sensitive)
        ss << "Payload: redacted\n";
    else if (len > settings.max_dump_size)
        ss << "Payload: too large to dump\n";
    else
        ss << "Payload:\n"
           << hex_dump(reinterpret_cast<const unsigned char *>(payload.data()), len) << "\n";
    ss << "-- \n";

    return ss.str();
}

void AsyncRequest::RequestTask::set_log_buffer(std::stringstream &ss) {

    log_stream = ss;
}

void AsyncRequest::RequestTask::count_pending() {

    counted = true;
}

AsyncRequest &AsyncRequest::get() {

    std::call_once(once_flag, []() { asr = std::make_unique<AsyncRequest>(); });

    if (not asr) {
        throw AsyncRequestException("async request was not initialized");
    }

    return *asr;
}

AsyncRequest::request_settings AsyncRequest::settings_snapshot() {

    request_settings settings;
    auto lc_ = std::scoped_lock(CfgFactory::lock());
    auto const &factory = CfgFactory::get();
    settings.enabled = factory->settings_webhook.enabled;
    settings.url = factory->settings_webhook.active_url();
    settings.verify_tls = factory->settings_webhook.active_tls_verify();
    settings.synchronous_mode =
        factory->settings_webhook.active_synchronous_mode();
    settings.bind_interface = factory->settings_webhook.bind_interface;
    settings.unix_socket_path = sx::comm::webhook::transport_path();
    std::ostringstream dns;
    for (size_t i = 0; i < factory->db_nameservers.size(); ++i) {
        dns << factory->db_nameservers[i].str_host;
        if (i + 1 < factory->db_nameservers.size())
            dns << ',';
    }
    settings.dns_servers = dns.str();
    return settings;
}

void AsyncRequest::invoke_hook(reply_hook const &hook, expected_reply const &reply) noexcept {

    try {
        hook(reply);
    } catch (std::exception const &error) {
        Log::get()->events().insert(ERR, "webhook callback failed: %s", error.what());
    } catch (...) {
        Log::get()->events().insert(ERR, "webhook callback failed: unknown exception");
    }
}

void AsyncRequest::emit_url_wait(std::string const &url, std::string const &pay,
                          reply_hook const &hook) {

    std::stringstream ss;
    auto settings = settings_snapshot();
    settings.url = url;
    emit_url_wait_log(settings, pay, ss, hook);
}

void AsyncRequest::emit_url_wait_log(std::string const &url, std::string const &pay,
                              std::stringstream &log, reply_hook const &hook) {

    auto settings = settings_snapshot();
    settings.url = url;
    emit_url_wait_log(settings, pay, log, hook);
}

void AsyncRequest::emit_url_wait_log(request_settings const &settings, std::string const &pay,
                              std::stringstream &log, reply_hook const &hook) {

    const auto started = std::chrono::steady_clock::now();
    const auto queue_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        started - settings.queued_at.value_or(started)).count();
    const char* mode = settings.queued_at ? "async" : "sync";
    const std::string_view action = settings.action.empty() ? std::string_view("unknown") : settings.action;

    helper_debug::Exchange trace(
        settings.service,
        std::string("transport=") + (settings.unix_socket_path.empty() ? "http" : "http-unix") +
            " bytes=" + std::to_string(pay.size()),
        settings.exchange_id);
    if (helper_debug::enabled(settings.service, 9)) {
        auto endpoint = settings.url.substr(0, settings.url.find_first_of("?#"));
        const auto scheme = endpoint.find("://");
        const auto authority = scheme == std::string::npos ? 0 : scheme + 3;
        const auto slash = endpoint.find('/', authority);
        const auto at = endpoint.rfind('@', slash);
        if (at != std::string::npos && at >= authority)
            endpoint.erase(authority, at - authority + 1);
        helper_debug::emit(settings.service, trace.id(), "endpoint",
                           settings.sensitive ? "redacted" : helper_debug::field(endpoint), 9);
        helper_debug::emit(
            settings.service, trace.id(), "options",
            "timeout_s=" + std::to_string(settings.sensitive ? 3 : config::timeout) +
                " verify_tls=" + std::to_string(settings.verify_tls),
            9);
    }
    if (!hook) {
        trace.finish("skipped", "reason=no-hook");
        return;
    }
    auto fail = [&hook, &settings, &trace](std::string message, const char *reason) {
        trace.finish("failed", std::string("reason=") + reason);
        expected_reply_t result;
        result.request = settings.url;
        result.response = {600, std::move(message)};
        invoke_hook(hook, expected_reply{std::move(result)});
    };

    if (settings.url.empty()) {
        fail("webhook URL is empty", "empty-url");
        return;
    }
    if (pay.empty()) {
        fail("webhook payload is empty", "empty-payload");
        return;
    }

    if (!settings.enabled) {
        fail("webhooks are disabled", "disabled");
        return;
    }

    try {
        log << make_ts() << ": init: settings: dns='" << settings.dns_servers
            << "' vrfy=" << settings.verify_tls << " bind_if='" << settings.bind_interface
            << "' unix_socket='" << settings.unix_socket_path << "'\n";

        Request request(Request::DEFAULT, settings.dns_servers);
        request.set_helper_diagnostics(settings.service, trace.id());

        // make custom setup
        request.set_timeout(settings.sensitive ? 3 : config::timeout);
        log << make_ts() << ": init: timeout='" << config::timeout << "\n";

        request.set_stale_detection();

        if (not settings.verify_tls)
            request.disable_tls_verify();
        if (not settings.unix_socket_path.empty()) {
            if (!request.set_unix_socket_path(settings.unix_socket_path))
                throw AsyncRequestException("failed to configure webhook Unix transport");
        } else if (not settings.bind_interface.empty())
            request.set_interface(settings.bind_interface);

        // set debugging explicitly
        if (Request::DEBUG && !settings.sensitive) {
            log << make_ts() << ": init: extended debug is enabled\n";
            request.setup_curl_debug(log);
        }

        log << make_ts() << ": init: init_hook to start\n";
        auto init_hook_arg = request.make_reply(settings.url, -100, "");
        invoke_hook(hook, init_hook_arg);
        log << make_ts() << ": init: init_hook finished\n";

        log << make_ts() << ": work: request emit to start\n";
        if (helper_debug::enabled(settings.service)) {
            helper_debug::emit(settings.service, trace.id(), "send",
                               "method=POST bytes=" + std::to_string(pay.size()) +
                               " action=" + helper_debug::field(action) + " mode=" + mode +
                               " queue_ms=" + std::to_string(queue_ms));
        }

        const auto sent = std::chrono::steady_clock::now();
        auto reply = request.emit(settings.url, pay);
        trace.finish("reply",
                     "status=" + std::to_string(reply ? reply->response.first : -1) +
                         " bytes=" + std::to_string(reply ? reply->response.second.size() : 0) +
                         " attempts=" + std::to_string(request.attempts));
        log << make_ts() << ": work: request emit finished\n";

        if (not reply or reply.value().response.first >= 300) {
            long code = reply.has_value() ? reply->response.first : -1;
            std::string msg = "request failed";
            if (reply.has_value() && !settings.sensitive) {
                const auto &body = reply->response.second;
                msg = body.substr(0, Request::DEBUG_DUMP_MAX_SZ);
                if (body.size() > msg.size())
                    msg += "...(trimmed)";
            }

            log << make_ts() << ": finished: result is error: (code=" << code << ", msg='"
                << msg << "')\n";

            auto kind = FailureKind::local;
            const char* failure_class = "local";

            // Keep the sample status below. Throttle by class to avoid one
            // counter for every individual HTTP status.
            switch (code / 100) {
                case 3: kind = FailureKind::http_3xx; failure_class = "http-3xx"; break;
                case 4: kind = FailureKind::http_4xx; failure_class = "http-4xx"; break;
                case 5: kind = FailureKind::http_5xx; failure_class = "http-5xx"; break;
                default: break;
            }

            if (const auto failed = count_failure(settings.service, kind)) {
                const bool http_status = code >= 100 && code <= 599;
                const auto result = std::string(http_status ? "http=" : "local_code=") + std::to_string(code);
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - sent);
                auto detail = std::string("class=") + failure_class + " failed=" +
                              std::to_string(*failed) + "\nsample action=" + helper_debug::field(action) +
                              " mode=" + mode + " queue_ms=" + std::to_string(queue_ms) + " " + result +
                              " transport_ms=" + std::to_string(elapsed.count()) +
                              " request_bytes=" + std::to_string(pay.size()) +
                              " response_bytes=" + std::to_string(reply ? reply->response.second.size() : 0) +
                              " attempts=" + std::to_string(request.attempts);
                const auto summary = std::string(service_label(settings.service)) + " request failed " +
                                     (http_status ? result : "local-error") +
                                     " sample_exchange=" + std::to_string(trace.id());
                const bool include_trace = Request::DEBUG && !settings.sensitive;

                if (include_trace) {
                    detail += "\n";
                    detail += bounded_error_trace(log);
                }
                sx::event_log::write(ERR, summary, detail);
            }
        } else if (Request::DEBUG and Request::DEBUG_DUMP_OK) {
            auto const &rp = reply.value().response;
            log << make_ts() << ": finished: result is OK (code=" << rp.first
                << ", sz=" << rp.second.size() << "B)\n";
        }
        log << make_ts() << ": finished: hook to start\n";
        invoke_hook(hook, reply);
        log << make_ts() << ": finished: hook finished\n";
    } catch (std::exception const &error) {
        Log::get()->events().insert(ERR, "webhook request failed before completion: %s",
                                    error.what());
        fail(std::string("webhook request failed: ") + error.what(), "exception");
    } catch (...) {
        Log::get()->events().insert(
            ERR, "webhook request failed before completion: unknown exception");
        fail("webhook request failed: unknown exception", "unknown-exception");
    }
}

void AsyncRequest::emit_wait(std::string const &pay, reply_hook const &hook) {

    std::stringstream log;
    emit_url_wait_log(settings_snapshot(), pay, log, hook);
}

bool AsyncRequest::enqueue(request_settings settings, std::string const &pay, reply_hook const &hook) {

    if (!settings.exchange_id)
        settings.exchange_id = helper_debug::next_id();
    const auto service = settings.service;
    const auto id = settings.exchange_id;
    if (!settings.enabled || settings.url.empty() || pay.empty() || !hook ||
        SmithProxy::instance().terminate_flag) {
        const auto reason = !settings.enabled      ? "disabled"
                            : settings.url.empty() ? "empty-url"
                            : pay.empty()          ? "empty-payload"
                            : !hook                ? "no-hook"
                                                   : "stopping";
        helper_debug::emit(service, id, "skipped", std::string("reason=") + reason);
        return false;
    }

    settings.queued_at = std::chrono::steady_clock::now();
    auto task = std::make_unique<RequestTask>(std::move(settings), pay, hook);

    size_t pending = pending_requests.load(std::memory_order_relaxed);
    do {
        if (pending >= config::max_pending) {
            if (helper_debug::enabled(service))
                helper_debug::emit(service, id, "rejected",
                                   "reason=queue-full pending=" + std::to_string(pending) +
                                       " limit=" + std::to_string(config::max_pending));
            dropped_requests.fetch_add(1, std::memory_order_relaxed);
            report_queue_failure(service, FailureKind::queue_full, id, pending);
            return false;
        }
    } while (!pending_requests.compare_exchange_weak(pending, pending + 1,
                                                     std::memory_order_relaxed));
    task->count_pending();

    auto &pool = sx::tp::ThreadPool::instance::get();
    auto ret = pool.enqueue(std::move(task));

    if (ret <= 0) {
        dropped_requests.fetch_add(1, std::memory_order_relaxed);
        report_queue_failure(service, FailureKind::pool_rejected, id, pending_requests.load());
    }

    if (helper_debug::enabled(service)) {
        if (ret <= 0)
            helper_debug::emit(service, id, "rejected", "reason=pool-rejected");
        else
            helper_debug::emit(service, id, "queued",
                               "bytes=" + std::to_string(pay.size()) +
                                   " pending=" + std::to_string(pending_requests.load()));
    }
    return ret > 0;
}

bool AsyncRequest::emit_url(std::string const &url, std::string const &pay, reply_hook const &hook) {

    auto settings = settings_snapshot();
    settings.url = url;
    return enqueue(std::move(settings), pay, hook);
}

bool AsyncRequest::emit(std::string const &pay, reply_hook const &hook) {

    return enqueue(settings_snapshot(), pay, hook);
}

} // namespace sx::http
