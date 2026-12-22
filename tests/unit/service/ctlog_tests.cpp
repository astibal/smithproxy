#include <service/ctlog.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include <vector>

namespace sx::download {
std::unique_ptr<Client> make_client() {
    return {};
}
} // namespace sx::download

namespace {

using namespace std::chrono_literals;

struct ClientState {
    std::mutex lock;
    std::condition_variable changed;
    std::deque<sx::download::Reply> replies;
    std::vector<sx::download::Request> requests;
    bool block = false;
    bool released = false;
    bool throw_error = false;
};

class FakeClient final : public sx::download::Client {
public:
    explicit FakeClient(std::shared_ptr<ClientState> state): state_(std::move(state)) {}

    sx::download::Reply get(const sx::download::Request& request) override {
        auto lock = std::unique_lock(state_->lock);
        state_->requests.push_back(request);
        state_->changed.notify_all();
        state_->changed.wait(lock, [this] { return !state_->block || state_->released; });
        if(state_->throw_error) throw std::runtime_error("injected download failure");
        if(state_->replies.empty()) return {503, {}};
        auto reply = std::move(state_->replies.front());
        state_->replies.pop_front();
        return reply;
    }

private:
    std::shared_ptr<ClientState> state_;
};

struct BackendState {
    mutable std::mutex lock;
    std::condition_variable changed;
    sx::ctlog::Source source{sx::ctlog::File(""), sx::ctlog::Url("")};
    int local_calls = 0;
    int install_calls = 0;
    bool local_result = true;
    bool install_result = true;
    std::string installed_content;
};

class FakeBackend final : public sx::ctlog::Backend {
public:
    explicit FakeBackend(std::shared_ptr<BackendState> state): state_(std::move(state)) {}

    sx::ctlog::Source source() const override {
        auto lock = std::lock_guard(state_->lock);
        return state_->source;
    }

    bool apply_local(const sx::ctlog::Source&) override {
        auto lock = std::lock_guard(state_->lock);
        ++state_->local_calls;
        state_->changed.notify_all();
        return state_->local_result;
    }

    bool install(const sx::ctlog::Source&, const std::string& content) override {
        auto lock = std::lock_guard(state_->lock);
        ++state_->install_calls;
        state_->installed_content = content;
        state_->changed.notify_all();
        return state_->install_result;
    }

private:
    std::shared_ptr<BackendState> state_;
};

sx::ctlog::Schedule fast_schedule() {
    return {20ms, 20ms, 10ms, 5ms};
}

template<class Predicate>
bool wait_for(BackendState& state, Predicate predicate) {
    auto lock = std::unique_lock(state.lock);
    return state.changed.wait_for(lock, 2s, predicate);
}

template<class Predicate>
bool wait_for(ClientState& state, Predicate predicate) {
    auto lock = std::unique_lock(state.lock);
    return state.changed.wait_for(lock, 2s, predicate);
}

sx::ctlog::Worker make_worker(const std::shared_ptr<ClientState>& client,
                              const std::shared_ptr<BackendState>& backend,
                              sx::ctlog::Schedule schedule = fast_schedule()) {
    return sx::ctlog::Worker(
        std::make_unique<FakeClient>(client),
        std::make_unique<FakeBackend>(backend), schedule);
}

std::string minimal_ctlog() {
    return
        "enabled_logs = test_log\n"
        "[test_log]\n"
        "description = \"Test log\"\n"
        "key = MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2FxhT6xq0iCATopC9gStS9SxHHmOKTLeaVNZ661488Aq8tARXQV+6+jB0983v5FkRm4OJxPqu29GJ1iG70Ahow==\n";
}

class TemporaryFile {
public:
    explicit TemporaryFile(const std::string& content) {
        char pattern[] = "/tmp/smithproxy-ctlog-test-XXXXXX";
        const int descriptor = ::mkstemp(pattern);
        if(descriptor < 0) throw std::runtime_error("mkstemp failed");
        path_ = pattern;
        const auto written = ::write(descriptor, content.data(), content.size());
        ::close(descriptor);
        if(written != static_cast<ssize_t>(content.size()))
            throw std::runtime_error("temporary file write failed");
    }

    ~TemporaryFile() { ::unlink(path_.c_str()); }
    const std::string& path() const { return path_; }

private:
    std::string path_;
};

} // namespace

TEST(Ctlog, EmptyFileDisablesCtEvenWithUrl) {
    const sx::ctlog::Source source{
        sx::ctlog::File(""),
        sx::ctlog::Url("https://example.test/ct_log_list.cnf")};
    EXPECT_EQ(source.mode(), sx::ctlog::Mode::disabled);
}

TEST(Ctlog, FileWithoutUrlUsesLocalMode) {
    const sx::ctlog::Source source{
        sx::ctlog::File("/tmp/ct_log_list.cnf"), sx::ctlog::Url("")};
    EXPECT_EQ(source.mode(), sx::ctlog::Mode::local);
}

TEST(Ctlog, FileAndUrlEnableRemoteUpdates) {
    const sx::ctlog::Source source{
        sx::ctlog::File("/tmp/ct_log_list.cnf"),
        sx::ctlog::Url("https://example.test/ct_log_list.cnf")};
    EXPECT_EQ(source.mode(), sx::ctlog::Mode::remote);
}

TEST(CtlogWorker, DisabledSourceDoesNoWork) {
    auto client = std::make_shared<ClientState>();
    auto backend = std::make_shared<BackendState>();
    backend->source = {sx::ctlog::File(""), sx::ctlog::Url("https://unused.test/list")};
    auto worker = make_worker(client, backend);
    worker.start();
    std::this_thread::sleep_for(30ms);
    worker.stop();
    EXPECT_TRUE(client->requests.empty());
    EXPECT_EQ(backend->local_calls, 0);
    EXPECT_EQ(backend->install_calls, 0);
}

TEST(CtlogWorker, LocalSourceNeverDownloads) {
    auto client = std::make_shared<ClientState>();
    auto backend = std::make_shared<BackendState>();
    backend->source = {sx::ctlog::File("/tmp/list"), sx::ctlog::Url("")};
    auto worker = make_worker(client, backend);
    worker.start();
    ASSERT_TRUE(wait_for(*backend, [&] { return backend->local_calls > 0; }));
    worker.stop();
    EXPECT_TRUE(client->requests.empty());
    EXPECT_EQ(backend->install_calls, 0);
}

TEST(CtlogWorker, RemoteSourceAppliesLocalBeforeInstallingDownload) {
    auto client = std::make_shared<ClientState>();
    client->replies.push_back({200, "new-list"});
    auto backend = std::make_shared<BackendState>();
    backend->source = {
        sx::ctlog::File("/tmp/list"), sx::ctlog::Url("https://example.test/list")};
    auto worker = make_worker(client, backend);
    worker.start();
    ASSERT_TRUE(wait_for(*backend, [&] { return backend->install_calls > 0; }));
    worker.stop();
    EXPECT_GE(backend->local_calls, 1);
    EXPECT_EQ(backend->installed_content, "new-list");
    ASSERT_FALSE(client->requests.empty());
    EXPECT_EQ(client->requests.front().maximum_size, 2U * 1024U * 1024U);
}

TEST(CtlogWorker, DiscardsDownloadWhenSourceChanges) {
    auto client = std::make_shared<ClientState>();
    client->block = true;
    client->replies.push_back({200, "stale-list"});
    auto backend = std::make_shared<BackendState>();
    backend->source = {
        sx::ctlog::File("/tmp/old"), sx::ctlog::Url("https://example.test/old")};
    auto worker = make_worker(client, backend);
    worker.start();
    ASSERT_TRUE(wait_for(*client, [&] { return !client->requests.empty(); }));
    {
        auto lock = std::lock_guard(backend->lock);
        backend->source = {sx::ctlog::File(""), sx::ctlog::Url("")};
    }
    {
        auto lock = std::lock_guard(client->lock);
        client->released = true;
        client->changed.notify_all();
    }
    std::this_thread::sleep_for(30ms);
    worker.stop();
    EXPECT_EQ(backend->install_calls, 0);
}

TEST(CtlogWorker, RetriesFailedDownload) {
    auto client = std::make_shared<ClientState>();
    client->replies.push_back({503, {}});
    client->replies.push_back({200, "recovered-list"});
    auto backend = std::make_shared<BackendState>();
    backend->source = {
        sx::ctlog::File("/tmp/list"), sx::ctlog::Url("https://example.test/list")};
    auto worker = make_worker(client, backend);
    worker.start();
    ASSERT_TRUE(wait_for(*backend, [&] { return backend->install_calls > 0; }));
    worker.stop();
    EXPECT_GE(client->requests.size(), 2U);
    EXPECT_EQ(backend->installed_content, "recovered-list");
}

TEST(CtlogWorker, RetriesAfterInstallFailure) {
    auto client = std::make_shared<ClientState>();
    client->replies.push_back({200, "list"});
    client->replies.push_back({200, "list"});
    auto backend = std::make_shared<BackendState>();
    backend->source = {
        sx::ctlog::File("/read-only/list"), sx::ctlog::Url("https://example.test/list")};
    backend->install_result = false;
    auto worker = make_worker(client, backend);
    worker.start();
    ASSERT_TRUE(wait_for(*backend, [&] { return backend->install_calls >= 2; }));
    worker.stop();
    EXPECT_GE(client->requests.size(), 2U);
}

TEST(CtlogWorker, StopInterruptsLongScheduledWait) {
    auto client = std::make_shared<ClientState>();
    client->replies.push_back({200, "list"});
    auto backend = std::make_shared<BackendState>();
    backend->source = {
        sx::ctlog::File("/tmp/list"), sx::ctlog::Url("https://example.test/list")};
    sx::ctlog::Schedule schedule;
    schedule.remote_refresh = std::chrono::hours(24);
    schedule.configuration_poll = std::chrono::hours(1);
    auto worker = make_worker(client, backend, schedule);
    worker.start();
    ASSERT_TRUE(wait_for(*backend, [&] { return backend->install_calls > 0; }));
    const auto started = std::chrono::steady_clock::now();
    worker.stop();
    EXPECT_LT(std::chrono::steady_clock::now() - started, 500ms);
}

TEST(CtlogBackend, RejectsInvalidDownloadedContentWithoutReplacingFile) {
    TemporaryFile destination("known-good-placeholder");
    auto backend = sx::ctlog::make_backend();
    const sx::ctlog::Source source{
        sx::ctlog::File(destination.path()), sx::ctlog::Url("https://example.test/list")};
    EXPECT_FALSE(backend->install(source, "not an OpenSSL CT log list"));

    std::ifstream input(destination.path());
    std::string content((std::istreambuf_iterator<char>(input)), {});
    EXPECT_EQ(content, "known-good-placeholder");
}

TEST(CtlogBackend, RejectsEmptyDownloadedContent) {
    TemporaryFile destination("preserved");
    auto backend = sx::ctlog::make_backend();
    const sx::ctlog::Source source{
        sx::ctlog::File(destination.path()), sx::ctlog::Url("https://example.test/list")};
    EXPECT_FALSE(backend->install(source, ""));
}

TEST(CtlogBackend, ReportsAtomicWriteFailure) {
    auto backend = sx::ctlog::make_backend();
    const sx::ctlog::Source source{
        sx::ctlog::File("/proc/smithproxy-ct-log-list.cnf"),
        sx::ctlog::Url("https://example.test/list")};
    EXPECT_FALSE(backend->install(source, minimal_ctlog()));
}

TEST(CtlogBackend, RejectsMissingLocalFile) {
    auto backend = sx::ctlog::make_backend();
    const sx::ctlog::Source source{
        sx::ctlog::File("/tmp/smithproxy-ctlog-file-that-does-not-exist"),
        sx::ctlog::Url("")};
    EXPECT_FALSE(backend->apply_local(source));
}
