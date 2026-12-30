#pragma once

#include <string>

namespace winsharesetup {

// Builds in-memory ACL previews for an existing SMB share and its directory.
// No Windows security settings are changed.
std::string BuildShareAclPreview(const std::string& shareName,
                                 const std::string& account,
                                 const std::string& access);

} // namespace winsharesetup
