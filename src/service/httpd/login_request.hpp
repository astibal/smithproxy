#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace sx::webserver {

struct LoginRequest {
    LoginRequest(
        std::string username_value,
        std::string password_value,
        std::optional<std::string> new_password_value = std::nullopt);
    ~LoginRequest();
    LoginRequest(LoginRequest&&) noexcept = default;
    LoginRequest& operator=(LoginRequest&&) = delete;
    LoginRequest(const LoginRequest&) = delete;
    LoginRequest& operator=(const LoginRequest&) = delete;

    std::string username;
    std::string password;
    std::optional<std::string> new_password;
};

struct LoginRequestResult {
    std::optional<LoginRequest> request;
    std::string error;
};

// Strictly decodes one application/x-www-form-urlencoded login request.
// An optional new_password/confirm_password pair carries a confirmed
// first credential. Unknown, duplicate, incomplete or unsafe fields return an
// explanatory error; the returned request cleanses its passwords on teardown.
LoginRequestResult parse_login_request(std::string_view body);

}  // namespace sx::webserver
