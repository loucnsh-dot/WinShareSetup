#pragma once

#include <string>

namespace winsharesetup {

// Captures the current SMB share and directory security descriptors.
// This operation is read-only and returns a UTF-8 JSON backup document.
std::string BuildShareBackup(const std::string& shareName);

} // namespace winsharesetup
