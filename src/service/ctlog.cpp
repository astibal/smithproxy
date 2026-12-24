#include <service/event_log.hpp>
#include <service/ctlog.hpp>

#include <service/cfgapi/cfgapi.hpp>
#include <service/privileged_file.hpp>

#include <openssl/ct.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <utility>
#include <unistd.h>

namespace {

constexpr std::size_t maximum_list_size = 2U * 1024U * 1024U;

bool valid_ctlog_file(const std::string& path) {
    auto* store = CTLOG_STORE_new();
    if(!store) return false;
    const bool valid = CTLOG_STORE_load_file(store, path.c_str()) == 1;
    CTLOG_STORE_free(store);
    return valid;
}

bool valid_ctlog_content(const std::string& content) {
    std::string pattern = "/tmp/smithproxy-ctlog-XXXXXX";
    const int fd = ::mkstemp(pattern.data());
    if(fd < 0) return false;

    std::size_t offset = 0;
    while(offset < content.size()) {
        const auto written = ::write(fd, content.data() + offset, content.size() - offset);
        if(written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if(written < 0 && errno == EINTR) continue;
        break;
    }
    const bool complete = offset == content.size();
    const bool closed = ::close(fd) == 0;
    const bool valid = complete && closed && valid_ctlog_file(pattern);
    ::unlink(pattern.c_str());
    return valid;
}

sx::ctlog::Source configured_source() {
    const auto lock = std::scoped_lock(CfgFactory::lock());
    const auto factory = CfgFactory::get();
    return {
        sx::ctlog::File(factory->configured_ctlog_file),
        sx::ctlog::Url(factory->configured_ctlog_url)
    };
}

} // namespace

namespace sx::ctlog {

class ProductionBackend final : public Backend {
public:
    Source source() const override { return configured_source(); }
    bool apply_local(const Source& source) override;
    bool install(const Source& source, const std::string& content) override;

private:
    std::string active_content_;
};

std::unique_ptr<Backend> make_backend() {
    return std::make_unique<ProductionBackend>();
}

Worker::Worker():
    Worker(sx::download::make_client(), make_backend()) {}

Worker::Worker(std::unique_ptr<sx::download::Client> client,
               std::unique_ptr<Backend> backend,
               Schedule schedule):
    client_(std::move(client)), backend_(std::move(backend)), schedule_(schedule) {
    if(!client_) throw std::invalid_argument("CT log worker requires a download client");
    if(!backend_) throw std::invalid_argument("CT log worker requires a backend");
}

Worker::~Worker() {
    stop();
}

void Worker::start() {
    auto lock = std::lock_guard(lock_);
    if(thread_.joinable()) return;
    stopping_ = false;
    running_.store(true, std::memory_order_release);
    thread_ = std::thread([this] { run(); });
    (void)::pthread_setname_np(thread_.native_handle(), "sxy_ctlog");
}

void Worker::stop() {
    {
        auto lock = std::lock_guard(lock_);
        if(!thread_.joinable()) return;
        stopping_ = true;
        wake_.notify_all();
    }
    thread_.join();
    running_.store(false, std::memory_order_release);
}

bool Worker::wait_until(clock::time_point deadline) {
    auto lock = std::unique_lock(lock_);
    return wake_.wait_until(lock, deadline, [this] { return stopping_; });
}

void Worker::run() {
    bool source_initialized = false;
    auto next_update = clock::now();

    while(true) {
        const auto configured = backend_->source();
        const auto now = clock::now();
        const bool source_changed = !source_initialized || configured != source_;
        if(source_changed) {
            source_ = configured;
            source_initialized = true;
            next_update = now;
        }

        if(now >= next_update) {
            bool successful = true;
            switch(source_.mode()) {
                case Mode::disabled:
                    next_update = now + schedule_.configuration_poll;
                    break;
                case Mode::local:
                    successful = backend_->apply_local(source_);
                    next_update = now + (successful ? schedule_.local_refresh : schedule_.retry);
                    break;
                case Mode::remote:
                    if(source_changed) (void)backend_->apply_local(source_);
                    successful = update(source_);
                    next_update = now + (successful ? schedule_.remote_refresh : schedule_.retry);
                    break;
            }
        }

        const auto configuration_check = clock::now() + schedule_.configuration_poll;
        if(wait_until(std::min(next_update, configuration_check))) break;
    }
}

bool Worker::update(const Source& source) {
    auto const& log = SSLFactory::get_log();

    try {
        sx::download::Request request;
        request.url = source.url.text();
        request.maximum_size = maximum_list_size;
        request.maximum_attempts = 3;
        request.timeout = std::chrono::seconds(30);
        request.stale_timeout = std::chrono::seconds(15);
        auto reply = client_->get(request);
        if(!reply.successful()) {
            _war("CT log-list download failed: url=%s status=%ld",
                 source.url.text().c_str(), reply.status);
            return false;
        }
        const bool source_still_current = backend_->source() == source;
        if(!source_still_current) return false;
        return backend_->install(source, reply.content);
    }
    catch(const std::exception& error) {
        _war("CT log-list download failed: url=%s reason=%s",
             source.url.text().c_str(), error.what());
        return false;
    }
}

static void report_activation_failure(const char* operation, const char* phase) {

    const bool ct_available = SSLFactory::factory().is_ct_available();
    sx::event_log::write(socle::log::level::WAR, "CT log list activation failed",
                         std::string("operation=") + operation + " phase=" + phase +
                             " active_context_ct=" + (ct_available ? "available" : "unavailable"));
}

bool ProductionBackend::install(const Source& source, const std::string& content) {
    auto const& log = SSLFactory::get_log();
    if(content.empty() || content.size() > maximum_list_size ||
       !valid_ctlog_content(content)) {
        _war("downloaded CT log list is invalid: url=%s", source.url.text().c_str());
        return false;
    }

    std::string current;
    const bool unchanged = sx::privsep::files::read_file(source.file.path(), current) == 0 &&
        current == content;
    if(unchanged && active_content_ == content &&
       SSLFactory::factory().is_ct_available()) return true;
    if(!unchanged && sx::privsep::files::write_file_atomic(source.file.path(), content) != 0) {
        _war("cannot install CT log list: file=%s reason=%s",
             source.file.path().c_str(), std::strerror(errno));
        return false;
    }

    auto& ssl_factory = SSLFactory::factory();
    auto replacement = ssl_factory.make_client_ctx(source.file.path());
    if(!replacement) {
        report_activation_failure("download", "create-context");
        _war("cannot create client TLS context from CT log list: file=%s",
             source.file.path().c_str());
        return false;
    }
    const bool source_still_current = configured_source() == source;
    if(!source_still_current) return false;
    if(!ssl_factory.replace_def_tls_client_ctx(std::move(replacement))) {
        report_activation_failure("download", "replace-context");
        _war("cannot replace default client TLS context: file=%s",
             source.file.path().c_str());
        return false;
    }
    active_content_ = content;
    _not("CT log list activated: file=%s source=%s",
         source.file.path().c_str(), source.url.text().c_str());
    return true;
}

bool ProductionBackend::apply_local(const Source& source) {
    auto const& log = SSLFactory::get_log();
    std::string content;
    const bool readable = sx::privsep::files::read_file(source.file.path(), content) == 0;
    const bool acceptable_size = !content.empty() && content.size() <= maximum_list_size;
    if(!readable || !acceptable_size || !valid_ctlog_content(content)) {
        _war("local CT log list is invalid or unavailable: file=%s",
             source.file.path().c_str());
        return false;
    }
    if(active_content_ == content && SSLFactory::factory().is_ct_available()) return true;
    auto& ssl_factory = SSLFactory::factory();
    auto replacement = ssl_factory.make_client_ctx(source.file.path());
    const bool source_still_current = configured_source() == source;
    const bool can_replace = replacement && source_still_current;

    if(!can_replace || !ssl_factory.replace_def_tls_client_ctx(std::move(replacement))) {
        if(source_still_current)
            report_activation_failure("local", can_replace ? "replace-context" : "create-context");
        _war("cannot activate local CT log list: file=%s", source.file.path().c_str());
        return false;
    }
    active_content_ = std::move(content);
    _not("local CT log list activated: file=%s", source.file.path().c_str());
    return true;
}

} // namespace sx::ctlog
