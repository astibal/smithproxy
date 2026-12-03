#pragma once

#include <string_view>

namespace sx::admin {

// Revoke every Core-owned access path for one managed administrator. Call this
// only after a credential or enabled-state mutation has been durably published.
void revoke_administrator_access(std::string_view administrator);

} // namespace sx::admin
