#pragma once

#include "admin_config.hpp"

#include <string_view>

namespace sx::admin {

// Builds the complete post-recovery administrator state for the offline
// recovery command without publishing it. `current` is the strictly parsed
// admin.cfg generation. `admin_password` is the operator-entered plaintext;
// an empty value deliberately restores admin's explicit unset state. Names and
// enabled flags survive, while every old password and public key is invalidated.
[[nodiscard]] Admins recover_admins(
    const Admins& current,
    std::string_view admin_password);

} // namespace sx::admin
