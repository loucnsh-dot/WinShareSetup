#include "Wizard.h"
#include "diagnostics/Diagnostics.h"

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
            SetConsoleMode(handle_, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            isConsole_ = true;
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

void ShowCheck(const Console& console) {
    std::cout << "\n正在检查 Windows 共享环境，请稍候...\n";
    const std::string report = BuildDiagnosticReport();
    const bool collectionOk = report.find("\"ok\":false") == std::string::npos;
    std::cout << "\n";
    Line(console, collectionOk ? Color::Green : Color::Yellow,
         collectionOk ? "[完成] 检测数据已收集。\n" : "[注意] 部分检测项目无法读取，请查看详细报告。\n");
    std::cout << "\n说明：本次检测为只读操作，不会修改系统配置。\n";
    std::cout << "-------------------- 检测报告 --------------------\n";
    std::cout << report;
    std::cout << "--------------------------------------------------\n";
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
        Line(console, Color::Gray, "自动检测 · 引导配置 · 安全修复\n\n");
        std::cout << "请选择要进行的操作：\n\n";
        Line(console, Color::Green, "  1. 检查当前共享配置\n");
        std::cout << "     检查系统服务、网络、文件夹共享和打印机权限\n\n";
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
