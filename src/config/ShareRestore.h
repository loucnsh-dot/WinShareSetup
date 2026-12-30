#pragma once

#include <string>

namespace winsharesetup {
std::string RestoreCreatedShare(const std::string& shareName,
                                const std::string& account,
                                const std::wstring& backupPath,
                                bool confirmed);
}
