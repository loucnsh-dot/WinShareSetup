#pragma once

#include <string>

namespace winsharesetup {

// Builds a validated, read-only plan for creating a secured SMB folder share.
// This function never changes Windows configuration.
std::string BuildSharePlan(const std::string& path,
                           const std::string& shareName,
                           const std::string& account,
                           const std::string& access);

} // namespace winsharesetup
