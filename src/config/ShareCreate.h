#pragma once

#include <string>

namespace winsharesetup {
std::string CreateFolderShare(const std::string& path,
                              const std::string& shareName,
                              const std::string& account,
                              const std::string& access,
                              const std::wstring& backupPath,
                              bool confirmed);
}
