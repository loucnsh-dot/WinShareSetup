#include "diagnostics/Diagnostics.h"
#include "config/SharePlan.h"
#include "config/ShareBackup.h"
#include "config/ShareAclPreview.h"
#include "config/ShareAclApply.h"
#include "config/ShareCreate.h"
#include "config/ShareRestore.h"
#include "config/PrinterShare.h"
#include "ui/Wizard.h"
#include "build_info.h"

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

std::string ToUtf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(bytes), '\0');
    if (bytes > 0) {
        WideCharToMultiByte(CP_UTF8, 0, value.data(),
            static_cast<int>(value.size()), result.data(), bytes, nullptr, nullptr);
    }
    return result;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    // The process owns its console encoding; no manual "chcp 65001" is needed.
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    // No arguments: launch the interactive console wizard.
    if (argc == 1) {
        return winsharesetup::RunWizard();
    }

    std::filesystem::path outputPath;

    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--version" || arg == L"-v" || arg == L"ver") {
            std::cout << "WinShareSetup " << WINSHARESETUP_VERSION
                      << " (commit " << WINSHARESETUP_GIT_COMMIT << ")\n";
            return 0;
        }
        if (arg == L"--help" || arg == L"-h") {
            std::cout << "WinShareSetup - read-only Windows sharing diagnostics\n"
                         "  WinShareSetup --version | -v | ver\n"
                         "Usage:\n"
                         "  WinShareSetup [--output <report.json>]\n"
                         "  WinShareSetup --diagnose-server\n"
                         "  WinShareSetup --diagnose-client <server-name-or-ip>\n"
                         "  WinShareSetup --plan-share <folder> <share-name> <account> <read|change>\n"
                         "  WinShareSetup --backup-share <share-name> <backup.json>\n"
                         "  WinShareSetup --preview-acl <share-name> <account> <read|change>\n"
                         "  WinShareSetup --apply-acl <share-name> <account> <read|change> <backup.json> --confirm\n"
                         "  WinShareSetup --create-share <folder> <share-name> <account> <read|change> <backup.json> --confirm\n"
                         "  WinShareSetup --restore-share <share-name> <account> <backup.json> --confirm\n"
                         "  WinShareSetup --plan-printer-share <printer> <share-name> <account>\n"
                         "  WinShareSetup --create-printer-share <printer> <share-name> <account> <backup.json> --confirm\n"
                         "  WinShareSetup --restore-printer-share <printer> <backup.json> --confirm\n";
            return 0;
        }
        if (arg == L"--diagnose-server") {
            std::cout << winsharesetup::BuildServerDiagnosticReport();
            return 0;
        }
        if (arg == L"--diagnose-client" && i + 1 < argc) {
            std::cout << winsharesetup::BuildClientDiagnosticReport(ToUtf8(argv[++i]));
            return 0;
        }
        if (arg == L"--backup-share" && i + 2 < argc) {
            const std::string backup = winsharesetup::BuildShareBackup(ToUtf8(argv[i + 1]));
            if (backup.find("\"ok\": true") == std::string::npos) {
                std::cout << backup;
                return 1;
            }
            const std::filesystem::path backupPath(argv[i + 2]);
            HANDLE output = CreateFileW(backupPath.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (output == INVALID_HANDLE_VALUE) {
                std::cerr << "Unable to create backup file (existing files are never overwritten): "
                          << ToUtf8(backupPath.wstring()) << " - " << GetLastError() << '\n';
                return 1;
            }
            DWORD written = 0;
            const BOOL writeOk = WriteFile(output, backup.data(),
                static_cast<DWORD>(backup.size()), &written, nullptr);
            const DWORD writeError = writeOk ? ERROR_SUCCESS : GetLastError();
            CloseHandle(output);
            if (!writeOk || written != backup.size()) {
                DeleteFileW(backupPath.c_str());
                std::cerr << "Failed while writing backup file: " << writeError << '\n';
                return 1;
            }
            std::cout << "Share backup written to: " << ToUtf8(backupPath.wstring()) << '\n';
            return 0;
        }
        if (arg == L"--preview-acl" && i + 3 < argc) {
            const std::string preview = winsharesetup::BuildShareAclPreview(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]), ToUtf8(argv[i + 3]));
            std::cout << preview;
            return preview.find("\"ok\": true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--apply-acl" && i + 5 < argc) {
            const bool confirmed = std::wstring(argv[i + 5]) == L"--confirm";
            const std::string result = winsharesetup::ApplyShareAcl(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]), ToUtf8(argv[i + 3]),
                std::filesystem::path(argv[i + 4]).wstring(), confirmed);
            std::cout << result;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--create-share" && i + 6 < argc) {
            const bool confirmed = std::wstring(argv[i + 6]) == L"--confirm";
            const std::string result = winsharesetup::CreateFolderShare(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]), ToUtf8(argv[i + 3]),
                ToUtf8(argv[i + 4]), std::filesystem::path(argv[i + 5]).wstring(), confirmed);
            std::cout << result << std::endl;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--restore-share" && i + 4 < argc) {
            const bool confirmed = std::wstring(argv[i + 4]) == L"--confirm";
            const std::string result = winsharesetup::RestoreCreatedShare(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]),
                std::filesystem::path(argv[i + 3]).wstring(), confirmed);
            std::cout << result << std::endl;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--plan-printer-share" && i + 3 < argc) {
            const std::string result = winsharesetup::BuildPrinterSharePlan(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]), ToUtf8(argv[i + 3]));
            std::cout << result;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--create-printer-share" && i + 5 < argc) {
            const bool confirmed = std::wstring(argv[i + 5]) == L"--confirm";
            const std::string result = winsharesetup::CreatePrinterShare(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]), ToUtf8(argv[i + 3]),
                std::filesystem::path(argv[i + 4]).wstring(), confirmed);
            std::cout << result;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--restore-printer-share" && i + 3 < argc) {
            const bool confirmed = std::wstring(argv[i + 3]) == L"--confirm";
            const std::string result = winsharesetup::RestorePrinterShare(
                ToUtf8(argv[i + 1]), std::filesystem::path(argv[i + 2]).wstring(), confirmed);
            std::cout << result;
            return result.find("\"ok\":true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--plan-share" && i + 4 < argc) {
            const std::string plan = winsharesetup::BuildSharePlan(
                ToUtf8(argv[i + 1]), ToUtf8(argv[i + 2]),
                ToUtf8(argv[i + 3]), ToUtf8(argv[i + 4]));
            std::cout << plan;
            return plan.find("\"ok\": true") != std::string::npos ? 0 : 1;
        }
        if (arg == L"--output" && i + 1 < argc) {
            outputPath = std::filesystem::path(argv[++i]);
            continue;
        }
        std::cerr << "Unknown or incomplete argument: " << ToUtf8(arg) << '\n';
        return 2;
    }

    const std::string report = winsharesetup::BuildDiagnosticReport();
    if (outputPath.empty()) {
        std::cout << report;
        return 0;
    }

    std::ofstream file(outputPath, std::ios::binary);
    if (!file) {
        std::cerr << "Unable to open report file: " << ToUtf8(outputPath.wstring()) << '\n';
        return 1;
    }
    file.write(report.data(), static_cast<std::streamsize>(report.size()));
    if (!file) {
        std::cerr << "Failed while writing report file: " << ToUtf8(outputPath.wstring()) << '\n';
        return 1;
    }
    std::cout << "Diagnostic report written to: " << ToUtf8(outputPath.wstring()) << '\n';
    return 0;
}
