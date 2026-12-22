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

#ifndef HTTPD_HPP_
#define HTTPD_HPP_

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <ext/lmhpp/include/lmhttpd.hpp>
#include <nlohmann/json.hpp>
#include <main.hpp>
#include <status_build_info.hpp>
#include <common/display.hpp>
#include <utils/crypto.hpp>

#include <openssl/rand.h>
#include <openssl/crypto.h>

namespace sx::webserver {


    template <typename T>
    struct TimedOptional {
        TimedOptional(T v, unsigned int in_seconds): value_(v), expired_at_(::time(nullptr) + in_seconds) {}
        explicit TimedOptional() : TimedOptional(T(), 3600) {};
        virtual ~TimedOptional() = default;

        void extend(uint32_t add) { expired_at_ = ::time(nullptr) + add; }
        bool expired() const { return (this->expired_at_ <= ::time(nullptr)); }
        std::optional<T> optional() {
            if(expired()) {
                return std::nullopt;
            }
            return value_;
        };
        std::optional<T> stored_optional() const {
            return value_;
        };

        time_t expired_at() const { return expired_at_; };

        bool operator==(TimedOptional<T> const &ref) const {
            return value_ == ref.value_;
        }
        static T default_value() { return {}; }


    private:
        std::optional<T> value_ = std::nullopt;
        time_t expired_at_{0};
    };

    template<typename T>
    struct hash {
        std::size_t operator()(TimedOptional<T>& v) const {
            return std::hash<const char*>()(v.stored_optional().value_or(TimedOptional<T>::default_value() ).c_str());
        }
    };


    using named_var_t = std::unordered_map<std::string, TimedOptional<std::string>>;
    using sessions_t = std::unordered_map<std::string, named_var_t>;


struct HttpSessions {

    struct AdministratorSessionSnapshot {
        std::string administrator;
        std::string principal;
        std::string authentication_method;
        std::int64_t expires_at_unix_seconds {0};
        bool managed {false};
    };

    // Keeps generation roles and the previous generation's overlap deadline.
    // Gateway authorization checks the deadline for every request, independently
    // of the runtime credential worker's reconciliation interval.
    struct GatewayCredentialGeneration {
        std::optional<std::string> current;
        std::optional<std::string> previous;
        std::optional<std::chrono::system_clock::time_point> previous_valid_until;
    };

    static inline std::mutex lock;
    static inline std::set<std::string> api_keys;
    // Boot-scoped GUI service identities are never serialized into the
    // persistent API-key configuration. They identify the local GUI transport,
    // not an administrator.
    static inline std::set<std::string> gui_runtime_keys;
    // Browser gateway credentials are an independent proof of an already
    // authenticated gateway request. They never replace the GUI service key.
    static inline GatewayCredentialGeneration gateway_credentials;
    // Archive keys are deliberately separate from ordinary configuration
    // keys: a complete backup contains private keys and startup shell input.
    static inline std::set<std::string> archive_keys;
    static inline sessions_t access_keys;
    static inline uint32_t session_ttl = 3600;
    static inline bool extend_on_access = true;
    static inline bool loopback_only = true;
    static inline bool allow_api_header = true;
    static inline std::string bind_address;
    static inline std::string bind_interface;
    static inline std::vector<std::string> allowed_ips;
    static inline int api_port = 55555;
#ifdef USE_PAM
    static inline bool pam_login = true;
#else
        static inline bool pam_login = false;
#endif

    enum class cookie_samesite { None, Lax, Strict };

    constexpr static const char* COOKIE_AUTH_TOKEN="__sx_api";
    static inline cookie_samesite COOKIE_SAMESITE = cookie_samesite::Strict;

    constexpr static const char* HEADER_CSRF_TOKEN="csrf_token";

    constexpr static const char* ATT_AUTH_TOKEN = "auth_token";
    constexpr static const char* ATT_CSRF_TOKEN = "csrf_token";
    constexpr static const char* ATT_PRINCIPAL = "principal";
    constexpr static const char* ATT_AUTHENTICATION_METHOD = "authentication_method";
    constexpr static const char* ATT_STANDARD_ACCESS = "standard_access";
    constexpr static const char* ATT_ADMINISTRATOR_ACCESS = "administrator_access";
    constexpr static const char* ATT_ARCHIVE_ACCESS = "archive_access";
    constexpr static const char* ATT_ADMINISTRATOR_NAME = "administrator_name";
    constexpr static const char* ATT_GUI_SERVICE_BOUND = "gui_service_bound";

    struct AccessCapabilities {
        bool standard {false};
        bool administrator {false};
        bool archive {false};

        [[nodiscard]] bool any() const noexcept {
            return standard || administrator || archive;
        }
    };

    static std::string table_value(std::string const& key, std::string const& varname, bool create=false) {
        auto lc_ = std::scoped_lock(lock);

        auto key_it = access_keys.find(key);
        if(create and key_it == access_keys.end()) {
            access_keys[key] = named_var_t(); key_it = access_keys.find(key);
        }

        if(key_it != access_keys.end()) {
            if(auto var_it = key_it->second.find(varname); var_it != key_it->second.end()) {

                auto& val = var_it->second;

                auto current = val.optional();
                if(current.has_value()) {

                    if (extend_on_access) {
                        // access element by reference
                        val.extend(session_ttl);
                    }

                    return current.value();
                }
                else {
                    // erase empty var (invalidates iterator!)
                    key_it->second.erase(varname);
                    return {};
                }
            }
            else if(create) {
                return key_it->second[varname].optional().value_or("");
            }
        }

        return {};
    }

    static std::string generate_auth_token() {
        unsigned char rand_pool[16];
        if(RAND_priv_bytes(rand_pool, sizeof(rand_pool)) != 1) return {};
        return hex_print(rand_pool, 16);
    }

    static std::string generate_csrf_token() {
        unsigned char rand_pool[16];
        if(RAND_priv_bytes(rand_pool, sizeof(rand_pool)) != 1) return {};
        return hex_print(rand_pool, 16);
    }

private:
    static std::size_t revoke_administrator_sessions_locked(
        std::string_view administrator) {
        std::size_t revoked = 0;
        for(auto session = access_keys.begin(); session != access_keys.end();) {
            const auto identity = session->second.find(ATT_ADMINISTRATOR_NAME);
            const auto stored_identity = identity == session->second.end()
                ? std::optional<std::string>{}
                : identity->second.stored_optional();
            const bool belongs_to_administrator =
                stored_identity && *stored_identity == administrator;
            if(belongs_to_administrator) {
                session = access_keys.erase(session);
                ++revoked;
            }
            else {
                ++session;
            }
        }
        return revoked;
    }

public:
    static bool validate_tokens(std::string const& auth_token, std::string const& csrf_token) {

        // don't report valid access if tokens are empty and there are none also in the database
        if(auth_token.empty() or csrf_token.empty()) return false;

        auto db_csrf_token = table_value(auth_token, "csrf_token");
        if(db_csrf_token.empty() or db_csrf_token.size() != csrf_token.size()) return false;
        const bool csrf_matches =
            CRYPTO_memcmp(csrf_token.data(), db_csrf_token.data(), csrf_token.size()) == 0;
        if(csrf_matches) {
            // Keep identity metadata aligned with an actively extended session
            // even while it only uses standard API endpoints.
            table_value(auth_token, ATT_PRINCIPAL);
            table_value(auth_token, ATT_AUTHENTICATION_METHOD);
            table_value(auth_token, ATT_ADMINISTRATOR_NAME);
        }
        return csrf_matches;
    }

    // Validate the session pair before consulting its independent archive
    // capability. Invalid CSRF must not refresh archive authorization.
    static bool validate_archive_tokens(
        std::string const& auth_token, std::string const& csrf_token) {
        return validate_tokens(auth_token, csrf_token) &&
               table_value(auth_token, ATT_ARCHIVE_ACCESS) == "1";
    }

    static bool validate_admin_tokens(
        std::string const& auth_token, std::string const& csrf_token) {
        return validate_tokens(auth_token, csrf_token) &&
               table_value(auth_token, ATT_ADMINISTRATOR_ACCESS) == "1";
    }

    static bool validate_standard_tokens(
        std::string const& auth_token, std::string const& csrf_token) {
        return validate_tokens(auth_token, csrf_token) &&
               table_value(auth_token, ATT_STANDARD_ACCESS) == "1";
    }

    // Validates a delegated administrator bearer issued after GUI-mediated
    // authentication. The caller must independently prove the GUI service
    // identity with a currently accepted runtime credential.
    static bool validate_gui_bearer(
        const std::string& auth_token, const AccessCapabilities required) {
        if(auth_token.empty()) return false;
        const bool service_bound =
            table_value(auth_token, ATT_GUI_SERVICE_BOUND) == "1";
        if(!service_bound) return false;

        const bool standard_allowed = !required.standard ||
            table_value(auth_token, ATT_STANDARD_ACCESS) == "1";
        const bool administrator_allowed = !required.administrator ||
            table_value(auth_token, ATT_ADMINISTRATOR_ACCESS) == "1";
        const bool archive_allowed = !required.archive ||
            table_value(auth_token, ATT_ARCHIVE_ACCESS) == "1";
        return standard_allowed && administrator_allowed && archive_allowed;
    }

    // Persistent administrator sessions carry their identity so a password
    // change, disable, or removal can revoke exactly that principal. PAM and
    // boot-key sessions intentionally have no managed administrator identity.
    static std::size_t revoke_administrator_sessions(std::string_view administrator) {
        auto guard = std::scoped_lock(lock);
        return revoke_administrator_sessions_locked(administrator);
    }

    // Copy live managed and PAM administrator session metadata without
    // exposing session or CSRF tokens.
    static std::vector<AdministratorSessionSnapshot> administrator_sessions() {
        auto guard = std::scoped_lock(lock);
        std::vector<AdministratorSessionSnapshot> result;
        for(const auto& [auth_token, attributes] : access_keys) {
            static_cast<void>(auth_token);
            const auto stored = [&attributes](std::string_view name) {
                const auto found = attributes.find(std::string(name));
                return found == attributes.end()
                    ? std::optional<std::string>{}
                    : found->second.stored_optional();
            };
            const bool administrator_access =
                stored(ATT_ADMINISTRATOR_ACCESS).value_or("") == "1";
            if(!administrator_access) continue;

            const auto csrf = attributes.find(ATT_CSRF_TOKEN);
            const bool session_live = csrf != attributes.end() && !csrf->second.expired();
            if(!session_live) continue;

            const auto managed_administrator = stored(ATT_ADMINISTRATOR_NAME);
            const auto principal = stored(ATT_PRINCIPAL).value_or("<service>");
            const auto administrator = managed_administrator.value_or(principal);

            result.push_back({
                administrator,
                principal,
                stored(ATT_AUTHENTICATION_METHOD).value_or("unknown"),
                static_cast<std::int64_t>(csrf->second.expired_at()),
                managed_administrator.has_value(),
            });
        }
        return result;
    }

    // Revoke every administrator session matching either its managed account
    // name or authenticated principal. This also covers PAM administrators.
    static std::size_t revoke_administrator_identity_sessions(
        std::string_view administrator) {
        auto guard = std::scoped_lock(lock);
        std::size_t revoked = 0;
        for(auto session = access_keys.begin(); session != access_keys.end();) {
            const auto stored = [&session](std::string_view name) {
                const auto found = session->second.find(std::string(name));
                return found == session->second.end()
                    ? std::optional<std::string>{}
                    : found->second.stored_optional();
            };
            const bool administrator_access =
                stored(ATT_ADMINISTRATOR_ACCESS).value_or("") == "1";
            const bool matches_identity =
                stored(ATT_ADMINISTRATOR_NAME).value_or("") == administrator ||
                stored(ATT_PRINCIPAL).value_or("") == administrator;
            if(administrator_access && matches_identity) {
                session = access_keys.erase(session);
                ++revoked;
            }
            else {
                ++session;
            }
        }
        return revoked;
    }

    static bool revoke_session(std::string_view auth_token) {
        if(auth_token.empty()) return false;
        auto guard = std::scoped_lock(lock);
        return access_keys.erase(std::string(auth_token)) != 0;
    }

    static bool has_api_key(std::string const& key) {
        auto lc_ = std::scoped_lock(lock);
        return api_keys.find(key) != api_keys.end();
    }

    static bool has_archive_key(std::string const& key) {
        return key_capabilities(key).archive;
    }

    static bool has_gui_runtime_key(std::string const& key) {
        auto guard = std::scoped_lock(lock);
        return gui_runtime_keys.find(key) != gui_runtime_keys.end();
    }

    static bool has_gateway_key(
        const std::string_view supplied,
        const std::chrono::system_clock::time_point now =
            std::chrono::system_clock::now()) {

        auto guard = std::scoped_lock(lock);
        const auto matches = [supplied](const std::optional<std::string>& key) {

            if(!key) return false;
            const bool same_size = key->size() == supplied.size();
            const bool same_value = same_size &&
                CRYPTO_memcmp(key->data(), supplied.data(), key->size()) == 0;
            return same_value;
        };

        const bool current_matches = matches(gateway_credentials.current);
        const bool previous_is_valid = gateway_credentials.previous &&
            gateway_credentials.previous_valid_until &&
            now <= *gateway_credentials.previous_valid_until;
        const bool previous_matches = previous_is_valid &&
            matches(gateway_credentials.previous);
        return current_matches || previous_matches;
    }

    static bool has_gui_runtime_proof(const std::string_view proof) {
        if(proof.size() != 64U) return false;
        auto guard = std::scoped_lock(lock);
        for(const auto& key : gui_runtime_keys) {
            const auto digest = sx::crypto::sha256(key);
            if(digest && digest->size() == proof.size() &&
               CRYPTO_memcmp(digest->data(), proof.data(), proof.size()) == 0) {
                return true;
            }
        }
        return false;
    }

    static bool has_standard_key(std::string const& key) {
        return key_capabilities(key).standard;
    }

    static AccessCapabilities key_capabilities(std::string const& key) {
        // Capability sets deliberately do not form one implicit super-key:
        // ordinary, administrator and archive access remain independently held.
        auto guard = std::scoped_lock(lock);
        const bool ordinary_key = api_keys.find(key) != api_keys.end();
        const bool gui_runtime_key =
            gui_runtime_keys.find(key) != gui_runtime_keys.end();
        const bool archive_key = archive_keys.find(key) != archive_keys.end();
        return {ordinary_key || gui_runtime_key, gui_runtime_key, archive_key};
    }

    static bool has_any_key(std::string const& key) {
        return key_capabilities(key).any();
    }

    static bool has_api_keys() {
        auto guard = std::scoped_lock(lock);
        return !api_keys.empty();
    }

    static bool api_header_allowed() {
        auto lc_ = std::scoped_lock(lock);
        return allow_api_header;
    }

    static bool pam_login_enabled() {
        auto lc_ = std::scoped_lock(lock);
        return pam_login;
    }

    static std::set<std::string> api_keys_snapshot() {
        auto lc_ = std::scoped_lock(lock);
        return api_keys;
    }

    static std::set<std::string> archive_keys_snapshot() {
        auto lc_ = std::scoped_lock(lock);
        return archive_keys;
    }

    static void replace_api_keys(std::set<std::string> keys) {
        auto lc_ = std::scoped_lock(lock);
        api_keys = std::move(keys);
    }

    static void replace_archive_keys(std::set<std::string> keys) {
        auto lc_ = std::scoped_lock(lock);
        archive_keys = std::move(keys);
    }

    // Adds one process-lifetime archive capability without persisting it.
    static void add_archive_key(std::string key) {
        auto lc_ = std::scoped_lock(lock);
        archive_keys.emplace(std::move(key));
    }

    // Adds one process-lifetime GUI service identity without persisting it.
    static void add_gui_runtime_key(std::string key) {
        auto lc_ = std::scoped_lock(lock);
        gui_runtime_keys.emplace(std::move(key));
    }

    // Replaces the complete Core-owned GUI credential generation. Existing
    // authenticated sessions remain bounded by their normal session lifetime.
    static void replace_gui_runtime_keys(std::set<std::string> keys) {
        auto lc_ = std::scoped_lock(lock);
        gui_runtime_keys = std::move(keys);
    }

    static void replace_gateway_credentials(GatewayCredentialGeneration credentials) {

        auto lc_ = std::scoped_lock(lock);
        gateway_credentials = std::move(credentials);
    }

    // Load the high-impact backup capability outside the archive it protects.
    // Removing the environment value avoids passing it to tools or child
    // processes started later in the daemon lifetime.
    static bool load_archive_key_from_environment() {
        const char* value = std::getenv("SMITHPROXY_ARCHIVE_API_KEY");
        if(!value || !*value) return false;
        const std::string key(value);
        ::unsetenv("SMITHPROXY_ARCHIVE_API_KEY");
        // Match the entropy of generated API credentials and reject accidental
        // short deployment values before they become a root-adjacent secret.
        if(key.size() < 32 || key.size() > 256) return false;
        add_archive_key(key);
        return true;
    }

    static void cleanup() {

        auto lc_ = std::scoped_lock(lock);

        std::vector<std::string> expired_ak;
        for (auto& [ apikey, csrf_cache]: access_keys) {

            std::vector<std::string> expired_to;
            for(auto const& [ key, timing_csrf] : csrf_cache) {
                if(timing_csrf.expired()) {
                    expired_to.emplace_back(key);
                }
            }
            for(auto const& xto: expired_to) {
                csrf_cache.erase(xto);
            }
            if(csrf_cache.empty()) {
                expired_ak.emplace_back(apikey);
            }
        }
        for(auto const& apikey: expired_ak) {
            access_keys.erase(apikey);
        }
    }
};

std::thread* create_httpd_thread(
    unsigned short port,
    int listener_fd = -1,
    bool gui_enabled = true);

// One HTTP response may carry either structured JSON or exact binary bytes.
// Keeping both forms in the common envelope lets authentication and routing
// stay identical for API metadata and native archive downloads.
struct Http_JsonResponseParams : public lmh::ResponseParams {
    nlohmann::json response;
    std::optional<std::string> binary;
    std::optional<std::string> content_type;
};

template <typename Callable>
class Http_Responder : public lmh::DynamicController {
    std::string meth;
    std::string path;

    Callable responder;
    static inline const std::vector<std::pair<std::string, std::string>> Http_Response_Headers  = {
            { "X-Vendor", std::string("smithproxy ") + sx::status_build::smithproxy_version },
            { "Access-Control-Allow-Origin", "*" }
            };

public:

    std::string Content_Type = "application/text";
    std::size_t Max_Request_Body_Size = 8U * 1024U * 1024U;
    Http_Responder(std::string m, std::string p, Callable r)
            : meth(std::move(m)), path(std::move(p)), responder(r) {};

    bool validPath(const char* arg_path, const char* arg_method) override {
        if(arg_path == path and arg_method == meth) return true;

        if(arg_method == meth) {
            std::string argp = arg_path;
            if(argp.find(path + "?") == 0) {
                return true;
            }
        }
        return false;
    }

    lmh::ResponseParams createResponse(struct MHD_Connection * connection,
            const char * url, const char * method, const char * upload_data,
            size_t * upload_data_size, void** ptr, std::stringstream& response) override {

        auto meth_str = std::string(meth);
        std::string request_data;

        auto* body = static_cast<lmh::ConnectionState*>(*ptr);

        if(not body) {
            const bool accepts_request_body = lmh::request_method_accepts_body(meth_str);
            if(accepts_request_body) {
                lmh::ResponseParams ret;
                ret.response_code = MHD_YES;
                if(not *ptr) *ptr = new lmh::ConnectionState(*this);

                return ret;
            }
        }
        else if(*upload_data_size > 0) {
            if(*upload_data_size > Max_Request_Body_Size ||
               body->request_data.size() > Max_Request_Body_Size - *upload_data_size) {
                // Keep a bounded marker until libmicrohttpd's final callback.
                body->request_data.clear();
                body->request_data.resize(Max_Request_Body_Size + 1);
            } else {
                body->request_data.append(upload_data, *upload_data_size);
            }
            *upload_data_size = 0;
            return {};
        }

        Http_JsonResponseParams ret;
        if(body && body->request_data.size() > Max_Request_Body_Size) {
            ret.response_code = 413;
            ret.response = {{"error", "request body too large"}};
        } else {
            if(body) request_data = body->request_data;
            ret = responder(connection, meth, request_data);
        }

        // MHD_YES is used above to request another upload callback.  Every
        // real HTTP response, including an error, must carry the responder's
        // body and headers.
        if(ret.response_code >= 100) {

            auto ct = std::make_pair("Content-Type", ret.content_type.value_or(Content_Type));
            ret.headers.emplace_back(std::move(ct));
            std::copy(Http_Response_Headers.begin(), Http_Response_Headers.end(), std::back_inserter(ret.headers));

            if(ret.binary) {
                response.write(ret.binary->data(), static_cast<std::streamsize>(ret.binary->size()));
            }
            else if(ret.response.is_string()) {
                response << ret.response.template get<std::string>();
            }
            else {
                response << ret.response;
            }
        }
        return ret;
    }

};

}
#endif //HTTPD_HPP_
