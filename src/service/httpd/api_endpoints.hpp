#pragma once

#include <cstddef>
#include <string_view>

namespace sx::webserver {

enum class ApiAccess {
    public_pre_auth,
    runtime_credential,
    runtime_and_session,
    build_dependent,
};

enum class ApiCapability {
    none,
    credential_exchange,
    administrator_authentication,
    enrollment,
    health,
    authenticated,
    standard,
    administrator,
    archive,
};

enum class ApiSurface {
    always,
    gui,
};

enum class ApiEndpointId {
#define CORE_API(id, method, path, access, capability, surface) id,
#include <service/httpd/api_endpoints.def>
#undef CORE_API
    count,
};

struct ApiEndpoint {
    ApiEndpointId id;
    std::string_view method;
    std::string_view path;
    ApiAccess access;
    ApiCapability capability;
    ApiSurface surface;
};

inline constexpr ApiEndpoint api_endpoints[] = {
#define CORE_API(id, method, path, access, capability, surface) \
    {ApiEndpointId::id, method, path, ApiAccess::access, ApiCapability::capability, ApiSurface::surface},
#include <service/httpd/api_endpoints.def>
#undef CORE_API
};

static_assert(
    sizeof(api_endpoints) / sizeof(api_endpoints[0]) ==
    static_cast<std::size_t>(ApiEndpointId::count));

[[nodiscard]] inline constexpr const ApiEndpoint& api_endpoint(
    const ApiEndpointId id) noexcept {
    return api_endpoints[static_cast<std::size_t>(id)];
}

} // namespace sx::webserver
