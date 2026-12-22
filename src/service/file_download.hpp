#pragma once

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>

namespace sx::download {

struct Request {
    std::string url;
    std::size_t maximum_size = 8U * 1024U * 1024U;
    unsigned int maximum_attempts = 2;
    std::chrono::seconds timeout{30};
    std::chrono::seconds stale_timeout{15};
};

struct Reply {
    long status = 0;
    std::string content;

    [[nodiscard]] bool successful() const {
        return status >= 200 && status < 300;
    }
};

class Client {
public:
    virtual ~Client() = default;
    virtual Reply get(const Request& request) = 0;
};

std::unique_ptr<Client> make_client();

} // namespace sx::download
