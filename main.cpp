#include "diagnostics/Diagnostics.h"
#include "config/SharePlan.h"

#include <windows.h>

#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    // Emit UTF-8 directly so callers do not need to run "chcp 65001".
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::string outputPath;
    std::string plan;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            std::cout << "WinShareSetup - read-only Windows sharing diagnostics\n"
                         "Usage:\n"
                         "  WinShareSetup [--output <report.json>]\n"
                         "  WinShareSetup --plan-share <folder> <share-name> <account> <read|change>\n";
            return 0;
        }
        if (arg == "--plan-share" && i + 4 < argc) {
            plan = winsharesetup::BuildSharePlan(argv[i + 1], argv[i + 2],
                                                argv[i + 3], argv[i + 4]);
            std::cout << plan;
            return plan.find("\"ok\": true") != std::string::npos ? 0 : 1;
        }
        if (arg == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
            continue;
        }
        std::cerr << "Unknown or incomplete argument: " << arg << '\n';
        return 2;
    }

    const std::string report = winsharesetup::BuildDiagnosticReport();
    if (outputPath.empty()) {
        std::cout << report;
        return 0;
    }

    std::ofstream file(outputPath, std::ios::binary);
    if (!file) {
        std::cerr << "Unable to open report file: " << outputPath << '\n';
        return 1;
    }
    file.write(report.data(), static_cast<std::streamsize>(report.size()));
    if (!file) {
        std::cerr << "Failed while writing report file: " << outputPath << '\n';
        return 1;
    }
    std::cout << "Diagnostic report written to: " << outputPath << '\n';
    return 0;
}
