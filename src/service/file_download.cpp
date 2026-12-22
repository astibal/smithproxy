#include <service/file_download.hpp>

#include <service/http/request.hpp>

#include <utility>

namespace sx::download {

namespace {

class CurlClient final : public Client {
public:
    Reply get(const Request& request) override {
        sx::http::Request transfer;
        transfer.max_attempts = request.maximum_attempts;
        transfer.set_timeout(request.timeout.count());
        transfer.set_max_response_size(request.maximum_size);
        transfer.set_stale_detection(request.stale_timeout.count());

        auto response = transfer.emit(
            request.url, {}, sx::http::Request::Method::get);
        if(!response) return {};
        return {response->response.first, std::move(response->response.second)};
    }
};

} // namespace

std::unique_ptr<Client> make_client() {
    return std::make_unique<CurlClient>();
}

} // namespace sx::download
