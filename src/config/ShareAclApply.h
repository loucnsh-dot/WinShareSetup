#pragma once

#include <string>

namespace winsharesetup {

// Applies additive SMB share and NTFS permissions after creating a new backup.
// The caller must pass confirmed=true only after explicit user consent.
std::string ApplyShareAcl(const std::string& shareName,
                          const std::string& account,
                          const std::string& access,
                          const std::wstring& backupPath,
                          bool confirmed);

} // namespace winsharesetup
