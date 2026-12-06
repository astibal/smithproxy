#include "login_request.hpp"

#include <utils/crypto.hpp>

#include <algorithm>
#include <map>
#include <utility>

namespace sx::webserver {
namespace {

constexpr std::size_t maximum_form_value_bytes = 256U;

// Ensures rejected and partially decoded credential forms do not leave values
// in temporary map storage. Successfully moved values are cleansed by LoginRequest.
struct CredentialForm {
    std::map<std::string, std::string> values;

    ~CredentialForm() {
        for(auto& field : values) {
            sx::crypto::Cleanse cleanse{field.second};
        }
    }
};

std::optional<unsigned char> hex_nibble(char character) {
    if(character >= '0' && character <= '9')
        return static_cast<unsigned char>(character - '0');
    if(character >= 'a' && character <= 'f')
        return static_cast<unsigned char>(character - 'a' + 10);
    if(character >= 'A' && character <= 'F')
        return static_cast<unsigned char>(character - 'A' + 10);
    return std::nullopt;
}

std::optional<std::string> decode_component(std::string_view encoded) {
    std::string decoded;
    decoded.reserve(encoded.size());
    for(std::size_t index = 0; index < encoded.size(); ++index) {
        const auto character = encoded[index];
        if(character == '+') {
            decoded.push_back(' ');
            continue;
        }
        if(character != '%') {
            if(character == '\0') return std::nullopt;
            decoded.push_back(character);
            continue;
        }
        if(index + 2U >= encoded.size()) return std::nullopt;
        const auto high = hex_nibble(encoded[index + 1U]);
        const auto low = hex_nibble(encoded[index + 2U]);
        if(!high || !low) return std::nullopt;
        const auto byte = static_cast<unsigned char>((*high << 4U) | *low);
        if(byte == 0U) return std::nullopt;
        decoded.push_back(static_cast<char>(byte));
        index += 2U;
    }
    return decoded;
}

bool safe_username(std::string_view username) {
    const bool printable = !username.empty() &&
        std::all_of(username.begin(), username.end(), [](const unsigned char byte) {
            return byte >= 0x20U && byte != 0x7fU;
        });
    return printable;
}

bool safe_new_password(std::string_view password) {
    return !password.empty();
}

}  // namespace

LoginRequest::LoginRequest(
    std::string username_value,
    std::string password_value,
    std::optional<std::string> new_password_value)
    : username(std::move(username_value)),
      password(std::move(password_value)),
      new_password(std::move(new_password_value)) {}

LoginRequest::~LoginRequest() {
    sx::crypto::Cleanse password_cleanse{password};
    if(new_password) {
        sx::crypto::Cleanse new_password_cleanse{*new_password};
    }
}

LoginRequestResult parse_login_request(std::string_view body) {
    CredentialForm fields;
    std::size_t start = 0;
    while(start <= body.size()) {
        const auto end = body.find('&', start);
        const auto field = body.substr(
            start, end == std::string_view::npos ? body.size() - start : end - start);
        const auto separator = field.find('=');
        if(separator == std::string_view::npos)
            return {std::nullopt, "login fields must use name=value form"};

        auto name = decode_component(field.substr(0, separator));
        if(!name)
            return {std::nullopt, "login form contains invalid percent encoding"};
        const bool recognized = *name == "username" || *name == "password" ||
            *name == "new_password" || *name == "confirm_password";
        if(!recognized)
            return {std::nullopt, "login form contains an unsupported field"};

        auto value = decode_component(field.substr(separator + 1U));
        if(!value)
            return {std::nullopt, "login form contains invalid percent encoding"};
        // Guard the decoded copy until ownership moves into CredentialForm.
        sx::crypto::Cleanse value_cleanse{*value};
        if(value->size() > maximum_form_value_bytes)
            return {std::nullopt, "login form value is too long"};
        if(!fields.values.emplace(std::move(*name), std::move(*value)).second)
            return {std::nullopt, "login form contains a duplicate field"};

        if(end == std::string_view::npos) break;
        start = end + 1U;
    }

    const auto username = fields.values.find("username");
    const auto password = fields.values.find("password");
    const bool complete = username != fields.values.end() &&
        password != fields.values.end();
    if(!complete) return {std::nullopt, "login requires username and password"};
    if(!safe_username(username->second))
        return {std::nullopt, "login username is invalid"};

    const auto new_password = fields.values.find("new_password");
    const auto confirmation = fields.values.find("confirm_password");
    const bool has_new_password = new_password != fields.values.end();
    const bool has_confirmation = confirmation != fields.values.end();
    if(has_new_password != has_confirmation) {
        return {std::nullopt, "initial password requires confirmation"};
    }

    std::optional<std::string> confirmed_password;
    if(has_new_password) {
        const bool valid_new_password = safe_new_password(new_password->second);
        const bool valid_confirmation = safe_new_password(confirmation->second);
        if(!valid_new_password || !valid_confirmation) {
            return {std::nullopt, "new password is invalid"};
        }
        if(new_password->second != confirmation->second) {
            return {std::nullopt, "new password confirmation does not match"};
        }
        confirmed_password = std::move(new_password->second);
    }
    return {LoginRequest{
        std::move(username->second),
        std::move(password->second),
        std::move(confirmed_password)}, {}};
}

}  // namespace sx::webserver
