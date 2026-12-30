#include "Wizard.h"
#include "diagnostics/Diagnostics.h"
#include "diagnostics/SystemSecurityDiagnostics.h"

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
        Line(console, Color::Cyan, "  2. 查看高级命令帮助\n");
        std::cout << "     原有命令行功能仍可使用\n\n";
        Line(console, Color::Gray, "  0. 退出\n\n");
        std::cout << "请输入编号并按回车：";

        std::string choice;
        if (!std::getline(std::cin, choice)) return 0;
        if (choice == "1") {
            ShowCheck(console);
        } else if (choice == "2") {
            ShowHelp(console);
        } else if (choice == "0") {
            return 0;
        } else {
            Line(console, Color::Yellow, "\n输入无效，请输入 1、2 或 0。\n");
            Sleep(900);
        }
    }
}

} // namespace winsharesetup
