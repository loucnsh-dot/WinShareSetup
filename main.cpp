#include "diagnostics/Diagnostics.h"

#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    std::string outputPath;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            std::cout << "WinShareSetup - read-only Windows sharing diagnostics\n"
                         "Usage: WinShareSetup [--output <report.json>]\n";
            return 0;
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
