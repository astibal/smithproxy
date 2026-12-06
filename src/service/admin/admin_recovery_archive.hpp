#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace sx::admin {

enum class AdminRecoverySource {
    preserved,
    missing,
    invalid,
};

struct AdminRecoveryArchiveResult {
    AdminRecoverySource source {AdminRecoverySource::missing};
    std::size_t account_count {0};
};

// Applies the offline recovery transform to one native Smithproxy archive.
// The later --admin-recovery command supplies `archive_path` and the confirmed
// operator password. Missing or invalid admin.cfg content is rebuilt with only
// the required admin account; valid account names and enabled flags survive.
// CfgArchiveSession owns the stale-generation check, recovery copy and atomic
// publication, so this function never edits the live archive in place.
[[nodiscard]] AdminRecoveryArchiveResult recover_admin_archive(
    const std::string& archive_path,
    std::string_view admin_password);

} // namespace sx::admin
