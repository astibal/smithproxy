#pragma once

#include <optional>
#include <string>

namespace sx::comm::cli {

// Generate an unencrypted OpenSSH Ed25519 private key suitable for the
// administrative SSH listener. The caller owns the returned sensitive bytes.
[[nodiscard]] std::optional<std::string> generate_admin_host_key();

// Accept only an unencrypted Ed25519 private key. Validation happens before
// the SSH worker is forked so a damaged optional identity cannot stop Core.
[[nodiscard]] bool valid_admin_host_key(const std::string& content);

} // namespace sx::comm::cli
