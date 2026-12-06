#pragma once

#include <string>

namespace sx::admin {

// Runs the root-only interactive recovery command against one native archive.
// The caller resolves the normal -c path to its CFtar counterpart before this
// function opens the controlling terminal or changes persistent state.
int run_admin_recovery_command(const std::string& archive_path);

} // namespace sx::admin
