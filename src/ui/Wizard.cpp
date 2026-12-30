#include "Wizard.h"
#include "diagnostics/Diagnostics.h"
#include "diagnostics/SystemSecurityDiagnostics.h"
#include "config/SharePlan.h"
#include "config/ShareCreate.h"
#include "config/PrinterShare.h"

#include <windows.h>
#include <conio.h>
#include <cstdlib>
#include <iostream>
#include <string>

namespace winsharesetup {
namespace {

enum class Color { Default, Green, Red, Yellow, Cyan, Gray, White };

class Console {
public:
    Console() {
        handle_ = GetStdHandle(STD_OUTPUT_HANDLE);
        CONSOLE_SCREEN_BUFFER_INFO info{};
        if (handle_ != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(handle_, &info))
            original_ = info.wAttributes;
        DWORD mode = 0;
        if (handle_ != INVALID_HANDLE_VALUE && GetConsoleMode(handle_, &mode)) {
            isConsole_ = SetConsoleMode(handle_, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != FALSE;
        }
    }

    void Set(Color color) const {
        if (!isConsole_ || handle_ == INVALID_HANDLE_VALUE) return;
        WORD attr = original_;
        switch (color) {
        case Color::Green: attr = FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
        case Color::Red: attr = FOREGROUND_RED | FOREGROUND_INTENSITY; break;
        case Color::Yellow: attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY; break;
        case Color::Cyan: attr = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; break;
        case Color::Gray: attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE; break;
        case Color::White: attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; break;
        default: break;
        }
        SetConsoleTextAttribute(handle_, attr);
    }

    void Reset() const {
        if (isConsole_ && handle_ != INVALID_HANDLE_VALUE)
            SetConsoleTextAttribute(handle_, original_);
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    WORD original_ = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
    bool isConsole_ = false;
};

void Line(const Console& console, Color color, const std::string& value) {
    console.Set(color);
    std::cout << value;
    console.Reset();
}

void Pause() {
    std::cout << "\n按任意键返回主菜单...";
    _getch();
}

std::string JsonValue(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return {};
    size_t begin = pos + needle.size();
    size_t end = json.find_first_of(",}]", begin);
    return json.substr(begin, end == std::string::npos ? end : end - begin);
}

size_t Count(const std::string& text, const std::string& token) {
    size_t result = 0;
    size_t pos = 0;
    while ((pos = text.find(token, pos)) != std::string::npos) {
        ++result;
        pos += token.size();
    }
    return result;
}

size_t CountSharedPrinters(const std::string& report) {
    const size_t section = report.find("\"printers\":");
    if (section == std::string::npos) return 0;
    const size_t end = report.find(",\n  \"shareSecurity\":", section);
    const std::string printers = report.substr(section,
        end == std::string::npos ? std::string::npos : end - section);
    const std::string key = "\"shareName\":\"";
    size_t count = 0;
    size_t pos = 0;
    while ((pos = printers.find(key, pos)) != std::string::npos) {
        pos += key.size();
        if (pos < printers.size() && printers[pos] != '"') ++count;
    }
    return count;
}

bool HasRunningService(const std::string& report, const std::string& name) {
    const std::string key = "\"name\":\"" + name + "\",\"installed\":true,\"state\":\"Running\"";
    return report.find(key) != std::string::npos;
}

bool HasInstalledService(const std::string& report, const std::string& name) {
    return report.find("\"name\":\"" + name + "\",\"installed\":true") != std::string::npos;
}

void StatusLine(const Console& console, Color color,
                const std::string& status, const std::string& label,
                const std::string& detail) {
    Line(console, color, "  " + status + "  " + label);
    std::cout << "：" << detail << "\n";
}

void ShowCheck(const Console& console) {
    std::cout << "\n正在检查 Windows 共享环境，请稍候...\n";
    const std::string report = BuildDiagnosticReport();

    const size_t folderShares = Count(report, "\"path\":");
    const size_t sharedPrinters = CountSharedPrinters(report);
    const bool serverInstalled = HasInstalledService(report, "LanmanServer");
    const bool serverRunning = HasRunningService(report, "LanmanServer");
    const bool workstationInstalled = HasInstalledService(report, "LanmanWorkstation");
    const bool workstationRunning = HasRunningService(report, "LanmanWorkstation");
    const bool spoolerInstalled = HasInstalledService(report, "Spooler");
    const bool spoolerRunning = HasRunningService(report, "Spooler");
    const bool rpcRunning = HasRunningService(report, "RpcSs");
    const bool networkReadError = report.find("\"networks\":{\"ok\":false") != std::string::npos;
    const bool shareReadError = report.find("\"shares\":{\"ok\":false") != std::string::npos;
    const bool printerReadError = report.find("\"printers\":{\"ok\":false") != std::string::npos;
    const bool securityReadError = report.find("\"shareSecurity\":{\"ok\":false") != std::string::npos ||
        report.find("\"printerSecurity\":{\"ok\":false") != std::string::npos ||
        report.find("\"shareAcl\":{\"ok\":false") != std::string::npos ||
        report.find("\"ntfsAcl\":{\"ok\":false") != std::string::npos ||
        report.find("\"acl\":{\"ok\":false") != std::string::npos;

    std::cout << "\n";
    Line(console, Color::Cyan, "==================== 检测结果 ====================\n");
    StatusLine(console, Color::Green, "[正常]", "系统信息", "已读取 Windows 版本和计算机信息");

    if (!networkReadError) {
        const bool publicNetwork = report.find("\"category\":\"Public\"") != std::string::npos;
        StatusLine(console, publicNetwork ? Color::Yellow : Color::Green,
            publicNetwork ? "[警告]" : "[正常]", "网络环境",
            publicNetwork ? "当前网络为公用网络，局域网共享可能受限" : "网络信息读取成功");
    } else {
        StatusLine(console, Color::Yellow, "[待确认]", "网络环境", "无法读取网络类别");
    }

    if (!serverInstalled) {
        StatusLine(console, Color::Red, "[异常]", "文件共享服务", "LanmanServer 未安装或无法查询");
    } else {
        StatusLine(console, serverRunning ? Color::Green : Color::Red,
            serverRunning ? "[正常]" : "[异常]", "文件共享服务",
            serverRunning ? "服务正在运行" : "服务未运行");
    }

    if (!workstationInstalled) {
        StatusLine(console, Color::Yellow, "[待确认]", "客户端服务", "LanmanWorkstation 无法查询");
    } else {
        StatusLine(console, workstationRunning ? Color::Green : Color::Yellow,
            workstationRunning ? "[正常]" : "[警告]", "客户端服务",
            workstationRunning ? "服务正在运行" : "服务未运行");
    }

    if (!spoolerInstalled) {
        StatusLine(console, Color::Yellow, "[待确认]", "打印服务", "Spooler 无法查询");
    } else {
        StatusLine(console, spoolerRunning ? Color::Green : Color::Yellow,
            spoolerRunning ? "[正常]" : "[警告]", "打印服务",
            spoolerRunning ? "服务正在运行" : "服务未运行");
    }

    StatusLine(console, rpcRunning ? Color::Green : Color::Red,
        rpcRunning ? "[正常]" : "[异常]", "RPC 服务",
        rpcRunning ? "服务正在运行" : "服务未运行或无法查询");

    if (shareReadError) {
        StatusLine(console, Color::Yellow, "[待确认]", "文件夹共享", "无法枚举当前共享");
    } else {
        StatusLine(console, folderShares ? Color::Green : Color::Gray,
            folderShares ? "[已配置]" : "[未配置]", "文件夹共享",
            std::to_string(folderShares) + " 个共享文件夹");
    }

    if (printerReadError) {
        StatusLine(console, Color::Yellow, "[待确认]", "打印机", "无法枚举打印机");
    } else {
        StatusLine(console, sharedPrinters ? Color::Green : Color::Gray,
            sharedPrinters ? "[已配置]" : "[未配置]", "打印机共享",
            std::to_string(sharedPrinters) + " 台已共享打印机");
    }

    if (securityReadError) {
        StatusLine(console, Color::Yellow, "[待确认]", "权限检查", "部分共享或打印机权限无法读取，请查看详细报告");
    } else {
        StatusLine(console, Color::Green, "[已读取]", "权限检查", "权限信息已收集；是否符合预期仍需结合账户需求判断");
    }

    Line(console, Color::Cyan, "==================== 安全检查 ====================\n");
    const std::string findings = BuildSecurityFindingsText();
    size_t start = 0;
    while (start < findings.size()) {
        const size_t end = findings.find('\n', start);
        const std::string item = findings.substr(start, end == std::string::npos ? std::string::npos : end - start);
        const size_t first = item.find('|');
        const size_t second = first == std::string::npos ? std::string::npos : item.find('|', first + 1);
        if (first != std::string::npos && second != std::string::npos) {
            const std::string level = item.substr(0, first);
            const std::string title = item.substr(first + 1, second - first - 1);
            const std::string detail = item.substr(second + 1);
            Color color = level == "高危" ? Color::Red :
                (level == "待确认" || level == "建议" ? Color::Yellow :
                 (level == "正常" ? Color::Green : Color::Gray));
            StatusLine(console, color, "[" + level + "]", title, detail);
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    Line(console, Color::Cyan, "==================================================\n");
    std::cout << "\n说明：这是当前已实现的共享主机安全基线；待确认不等于异常。本次检查只读，不会修改系统。\n";
    Pause();
}


void ShowServerDiagnostic(const Console& console) {
    std::cout << "\n正在执行服务端诊断（只读）...\n";
    const std::string report = BuildServerDiagnosticReport();
    Line(console, Color::Cyan, "\n========== 服务端诊断报告 ==========\n");
    std::cout << report << "\n";
    std::cout << "说明：服务端检查本机共享服务、TCP 445、防火墙规则、共享与 NTFS ACL。\n"
              << "本机检查不能代替其他设备的远程连接测试。\n";
    Pause();
}

void ShowClientDiagnostic(const Console& console) {
    std::string server;
    std::cout << "\n========== 客户端诊断 ==========\n"
              << "输入要访问的服务端计算机名或 IP；留空则只检查本机客户端环境。\n"
              << "服务端地址：";
    std::getline(std::cin, server);
    std::cout << "\n正在执行客户端诊断（只读）...\n";
    const std::string report = BuildClientDiagnosticReport(server);
    Line(console, Color::Cyan, "\n========== 客户端诊断报告 ==========\n");
    std::cout << report << "\n";
    std::cout << "说明：指定服务端时会检查名称解析和 TCP 445 连接；"
              << "端口可达不代表 SMB 身份验证和共享权限一定成功。\n";
    Pause();
}


std::wstring ToWide(const std::string& value) {
    if (value.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (count <= 0) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), result.data(), count)) return {};
    return result;
}

bool ReadRequired(const char* prompt, std::string& value) {
    std::cout << prompt;
    return static_cast<bool>(std::getline(std::cin, value)) && !value.empty();
}

void ShowCreateFolderShare(const Console& console) {
    std::string folder, shareName, account, access, backup;
    std::cout << "\n========== 创建文件夹共享 ==========\n"
              << "此向导会先检查并预览，不会立即修改系统。\n\n";
    if (!ReadRequired("共享文件夹完整路径：", folder) ||
        !ReadRequired("共享名称（英文、数字、下划线或连字符）：", shareName) ||
        !ReadRequired("共享账户（例如 COMPUTER\\share）：", account)) {
        StatusLine(console, Color::Yellow, "[已取消]", "输入", "必要信息不能为空");
        Pause();
        return;
    }

    std::cout << "访问权限（1=只读，2=读写）：";
    std::string permissionChoice;
    if (!std::getline(std::cin, permissionChoice) ||
        (permissionChoice != "1" && permissionChoice != "2")) {
        StatusLine(console, Color::Yellow, "[已取消]", "权限", "输入无效");
        Pause();
        return;
    }
    access = permissionChoice == "1" ? "read" : "change";

    std::cout << "\n正在验证目录、共享名和账户...\n";
    const std::string plan = BuildSharePlan(folder, shareName, account, access);
    if (plan.find("\"ok\": true") == std::string::npos) {
        Line(console, Color::Red, "\n[无法创建] ");
        std::cout << plan << "\n";
        Pause();
        return;
    }

    Line(console, Color::Cyan, "\n========== 操作预览 ==========\n");
    std::cout << "目录       ：" << folder << "\n"
              << "共享名称   ：" << shareName << "\n"
              << "登录账户   ：" << account << "\n"
              << "访问权限   ：" << (access == "read" ? "只读" : "读写") << "\n"
              << "将执行     ：创建 SMB 共享、添加共享权限、添加 NTFS 权限\n"
              << "安全措施   ：保留现有目录权限；修改前备份；创建后回读验证\n";
    if (plan.find("\"accountIsLocalAdministrator\": true") != std::string::npos) {
        StatusLine(console, Color::Yellow, "[警告]", "账户", "该账户属于本机 Administrators 组，不建议用于共享登录");
    } else if (plan.find("\"accountIsLocalAdministrator\": null") != std::string::npos) {
        StatusLine(console, Color::Yellow, "[待确认]", "账户", "无法确认该账户是否属于本机管理员组，请先人工核实");
    }
    std::cout << "\n备份文件路径（必须是新文件，不能覆盖已有文件）：";
    if (!std::getline(std::cin, backup) || backup.empty()) {
        StatusLine(console, Color::Yellow, "[已取消]", "备份", "未提供备份路径");
        Pause();
        return;
    }
    const std::wstring backupWide = ToWide(backup);
    if (backupWide.empty()) {
        StatusLine(console, Color::Red, "[失败]", "备份路径", "无法解析输入路径");
        Pause();
        return;
    }

    std::cout << "\n确认执行以上操作？输入 YES 才会继续：";
    std::string confirmation;
    if (!std::getline(std::cin, confirmation) || confirmation != "YES") {
        StatusLine(console, Color::Yellow, "[已取消]", "创建共享", "未进行任何系统修改");
        Pause();
        return;
    }

    std::cout << "\n正在创建共享、写入备份并验证权限，请稍候...\n";
    const std::string result = CreateFolderShare(folder, shareName, account,
        access, backupWide, true);
    if (result.find("\"ok\":true") != std::string::npos) {
        StatusLine(console, Color::Green, "[成功]", "文件夹共享", "共享已创建，SMB 和 NTFS 权限均已回读验证");
        std::cout << "共享名称   ：" << shareName << "\n"
                  << "登录账户   ：" << account << "\n"
                  << "备份文件   ：" << backup << "\n";
    } else {
        StatusLine(console, Color::Red, "[失败]", "文件夹共享", "创建未完成；请查看下方错误信息");
        std::cout << result << "\n";
    }
    Pause();
}

void ShowCreatePrinterShare(const Console& console) {
    std::string printer, shareName, account, backup;
    std::cout << "\n========== 创建打印机共享 ==========\n"
              << "仅支持本机安装的 USB/本地打印机，不会修改网络连接打印机。\n\n";
    if (!ReadRequired("本机打印机名称：", printer) ||
        !ReadRequired("共享名称：", shareName) ||
        !ReadRequired("共享账户（例如 COMPUTER\\share）：", account)) {
        StatusLine(console, Color::Yellow, "[已取消]", "输入", "必要信息不能为空");
        Pause();
        return;
    }

    const std::string plan = BuildPrinterSharePlan(printer, shareName, account);
    if (plan.find("\"ok\":true") == std::string::npos) {
        StatusLine(console, Color::Red, "[无法创建]", "打印机共享", "预检查未通过");
        std::cout << plan << "\n";
        Pause();
        return;
    }

    Line(console, Color::Cyan, "\n========== 操作预览 ==========\n");
    std::cout << "打印机     ：" << printer << "\n"
              << "共享名称   ：" << shareName << "\n"
              << "共享账户   ：" << account << "\n"
              << "权限       ：打印 + 管理文档（不授予管理打印机）\n"
              << "安全措施   ：先备份原配置，写入权限后回读验证\n";
    std::cout << "\n备份文件路径（必须是新文件）：";
    if (!std::getline(std::cin, backup) || backup.empty()) {
        StatusLine(console, Color::Yellow, "[已取消]", "备份", "未提供备份路径");
        Pause();
        return;
    }
    const std::wstring backupWide = ToWide(backup);
    if (backupWide.empty()) {
        StatusLine(console, Color::Red, "[失败]", "备份路径", "无法解析输入路径");
        Pause();
        return;
    }

    std::cout << "\n确认执行以上操作？输入 YES 才会继续：";
    std::string confirmation;
    if (!std::getline(std::cin, confirmation) || confirmation != "YES") {
        StatusLine(console, Color::Yellow, "[已取消]", "创建打印机共享", "未进行任何系统修改");
        Pause();
        return;
    }

    const std::string result = CreatePrinterShare(printer, shareName, account, backupWide, true);
    if (result.find("\"ok\":true") != std::string::npos) {
        StatusLine(console, Color::Green, "[成功]", "打印机共享", "共享已启用，配置备份已保存");
        std::cout << "共享名称   ：" << shareName << "\n"
                  << "备份文件   ：" << backup << "\n";
    } else {
        StatusLine(console, Color::Red, "[失败]", "打印机共享", "操作未完成，请查看错误信息");
        std::cout << result << "\n";
    }
    Pause();
}

void ShowHelp(const Console& console) {
    Line(console, Color::Cyan, "\n高级命令行参数（原有功能仍然保留）：\n");
    std::cout
        << "  --help / -h                       显示帮助\n"
        << "  --version / -v                    显示版本\n"
        << "  --plan-share                      预览文件夹共享计划\n"
        << "  --create-share                    创建文件夹共享\n"
        << "  --restore-share                   恢复文件夹共享\n"
        << "  --plan-printer-share              预览打印机共享计划\n"
        << "  --create-printer-share            创建打印机共享\n"
        << "  --restore-printer-share           恢复打印机共享\n"
        << "\n详细参数请使用 WinShareSetup --help 查看。\n";
    Pause();
}

} // namespace

int RunWizard() {
    Console console;
    for (;;) {
        std::system("cls");
        Line(console, Color::Cyan, "==================================================\n");
        Line(console, Color::White, "                 WinShareSetup\n");
        Line(console, Color::Cyan, "              Windows 共享助手\n");
        Line(console, Color::Cyan, "==================================================\n");
        std::cout << "\n";
        Line(console, Color::Gray, "自动检测 · 安全基线 · 配置引导\n\n");
        std::cout << "请选择要进行的操作：\n\n";
        Line(console, Color::Green, "  1. 检查当前共享配置\n");
        std::cout << "     汇总系统服务、网络、文件夹共享和打印机状态\n\n";
        Line(console, Color::Cyan, "  2. 创建文件夹共享\n");
        std::cout << "     交互式设置目录、账户和访问权限\n\n";
        Line(console, Color::Cyan, "  3. 创建打印机共享\n");
        std::cout << "     为本机打印机配置共享和访问权限\n\n";
        Line(console, Color::Green, "  4. 服务端诊断\n");
        std::cout << "     检查本机共享服务、端口、防火墙和共享权限\n\n";
        Line(console, Color::Green, "  5. 客户端诊断\n");
        std::cout << "     检查本机 SMB 客户端，并测试目标服务端连接\n\n";
        Line(console, Color::Cyan, "  6. 查看高级命令帮助\n");
        std::cout << "     原有命令行功能仍可使用\n\n";
        Line(console, Color::Gray, "  0. 退出\n\n");
        std::cout << "请输入编号并按回车：";

        std::string choice;
        if (!std::getline(std::cin, choice)) return 0;
        if (choice == "1") {
            ShowCheck(console);
        } else if (choice == "2") {
            ShowCreateFolderShare(console);
        } else if (choice == "3") {
            ShowCreatePrinterShare(console);
        } else if (choice == "4") {
            ShowServerDiagnostic(console);
        } else if (choice == "5") {
            ShowClientDiagnostic(console);
        } else if (choice == "6") {
            ShowHelp(console);
        } else if (choice == "0") {
            return 0;
        } else {
            Line(console, Color::Yellow, "\n输入无效，请输入 1 至 6 或 0。\n");
            Sleep(900);
        }
    }
}

} // namespace winsharesetup
