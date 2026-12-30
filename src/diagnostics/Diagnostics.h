#pragma once

#include <string>

namespace winsharesetup {
std::string BuildDiagnosticReport();
std::string BuildServerDiagnosticReport();
std::string BuildClientDiagnosticReport(const std::string& server = {});
}
