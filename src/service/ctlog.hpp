#pragma once

#include <service/file_download.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

namespace sx::ctlog {

enum class Mode { disabled, local, remote };

class File {
public:
    explicit File(std::string path = {}): path_(std::move(path)) {}
    [[nodiscard]] bool empty() const { return path_.empty(); }
    [[nodiscard]] const std::string& path() const { return path_; }
    bool operator==(const File& other) const { return path_ == other.path_; }

private:
    std::string path_;
};

class Url {
public:
    explicit Url(std::string text = {}): text_(std::move(text)) {}
    [[nodiscard]] bool empty() const { return text_.empty(); }
    [[nodiscard]] const std::string& text() const { return text_; }
    bool operator==(const Url& other) const { return text_ == other.text_; }

private:
    std::string text_;
};

struct Source {
    File file;
    Url url;

    bool operator==(const Source& other) const {
        return file == other.file && url == other.url;
    }
    bool operator!=(const Source& other) const { return !(*this == other); }
    [[nodiscard]] Mode mode() const {
        if(file.empty()) return Mode::disabled;
        return url.empty() ? Mode::local : Mode::remote;
    }
};

class Backend {
public:
    virtual ~Backend() = default;
    virtual Source source() const = 0;
    virtual bool apply_local(const Source& source) = 0;
    virtual bool install(const Source& source, const std::string& content) = 0;
};

std::unique_ptr<Backend> make_backend();

struct Schedule {
    std::chrono::milliseconds remote_refresh = std::chrono::hours(24);
    std::chrono::milliseconds local_refresh = std::chrono::minutes(1);
    std::chrono::milliseconds retry = std::chrono::minutes(5);
    std::chrono::milliseconds configuration_poll = std::chrono::minutes(1);
};

class Worker {
public:
    Worker();
    Worker(std::unique_ptr<sx::download::Client> client,
           std::unique_ptr<Backend> backend,
           Schedule schedule = {});
    ~Worker();

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    void start();
    void stop();
    [[nodiscard]] bool running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

private:
    using clock = std::chrono::steady_clock;

    void run();
    bool wait_until(clock::time_point deadline);
    bool update(const Source& source);

    std::unique_ptr<sx::download::Client> client_;
    std::unique_ptr<Backend> backend_;
    Schedule schedule_;
    Source source_;
    std::mutex lock_;
    std::condition_variable wake_;
    std::thread thread_;
    std::atomic_bool running_{false};
    bool stopping_ = false;
};

} // namespace sx::ctlog
