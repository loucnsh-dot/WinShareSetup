#include "SharePlan.h"

#include <windows.h>
#include <sddl.h>

#include <cctype>
#include <sstream>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {

std::string Json(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) {
                const char* hex = "0123456789abcdef";
                out << "\\u00" << hex[c >> 4] << hex[c & 15];
            } else out << static_cast<char>(c);
        }
    }
    out << '"';
    return out.str();
}

std::wstring Widen(const std::string& value) {
    if (value.empty()) return {};
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                    value.data(), static_cast<int>(value.size()),
                                    nullptr, 0);
    UINT page = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (count <= 0) {
        page = CP_ACP;
        flags = 0;
        count = MultiByteToWideChar(page, flags, value.data(),
                                    static_cast<int>(value.size()), nullptr, 0);
    }
    if (count <= 0) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    MultiByteToWideChar(page, flags, value.data(), static_cast<int>(value.size()),
                        result.data(), count);
    return result;
}

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(bytes), '\0');
    if (bytes) WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), result.data(), bytes, nullptr, nullptr);
    return result;
}

std::string Error(DWORD code) {
    wchar_t* buffer = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
                             FORMAT_MESSAGE_FROM_SYSTEM |
                             FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0,
                             reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = n && buffer ? std::wstring(buffer, n) : L"Windows API error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' ||
           message.back() == L'\n' || message.back() == L' ')) message.pop_back();
    int bytes = WideCharToMultiByte(CP_UTF8, 0, message.data(),
                                    static_cast<int>(message.size()),
                                    nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(bytes), '\0');
    if (bytes) WideCharToMultiByte(CP_UTF8, 0, message.data(),
                                   static_cast<int>(message.size()),
                                   result.data(), bytes, nullptr, nullptr);
    return result;
}

bool ValidShareName(const std::string& name) {
    if (name.empty() || name.size() > 80 || name == "." || name == "..")
        return false;
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

std::string Failure(const std::string& message) {
    return "{\"ok\":false,\"mode\":\"plan\",\"readOnly\":true,\"error\":" +
           Json(message) + "}";
}

} // namespace

std::string BuildSharePlan(const std::string& path,
                           const std::string& shareName,
                           const std::string& account,
                           const std::string& access) {
    if (!ValidShareName(shareName))
        return Failure("共享名仅允许 1-80 位英文字母、数字、下划线和连字符。");
    if (access != "read" && access != "change")
        return Failure("权限必须是 read 或 change。");

    const std::wstring widePath = Widen(path);
    const std::wstring wideAccount = Widen(account);
    if (widePath.empty() || wideAccount.empty())
        return Failure("路径或账户名为空，或无法按 UTF-8/系统代码页解析。");

    const std::string pathUtf8 = Utf8(widePath);\n    const std::string accountUtf8 = Utf8(wideAccount);\n    const DWORD attributes = GetFileAttributesW(widePath.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES)
        return Failure("无法访问目标路径：" + Error(GetLastError()));
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        return Failure("目标路径不是文件夹。");

    DWORD sidBytes = 0, domainChars = 0;
    SID_NAME_USE use{};
    LookupAccountNameW(nullptr, wideAccount.c_str(), nullptr, &sidBytes,
                       nullptr, &domainChars, &use);
    DWORD lookupError = GetLastError();
    if (sidBytes == 0 || (lookupError != ERROR_INSUFFICIENT_BUFFER &&
                          lookupError != ERROR_NONE_MAPPED))
        return Failure("无法解析账户：" + Error(lookupError));

    std::vector<BYTE> sid(sidBytes);
    std::vector<wchar_t> domain(domainChars ? domainChars : 1);
    if (!LookupAccountNameW(nullptr, wideAccount.c_str(), sid.data(), &sidBytes,
                            domain.data(), &domainChars, &use))
        return Failure("账户查询失败：" + Error(GetLastError()));
    if (use != SidTypeUser)
        return Failure("指定对象不是普通用户账户；请指定专用的本地/域用户账户。");
    if (IsWellKnownSid(sid.data(), WinWorldSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinGuestsSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinAdministratorsSid))
        return Failure("不允许使用 Everyone、Guest 或 Administrators 作为共享登录账户。");

    const char* shareRight = access == "read" ? "Read" : "Change";
    const char* ntfsRight = access == "read" ? "ReadAndExecute" : "Modify";

    std::ostringstream out;
    out << "{\n"
        << "  \"ok\": true,\n"
        << "  \"mode\": \"plan\",\n"
        << "  \"readOnly\": true,\n"
        << "  \"target\": {\"path\": " << Json(pathUtf8)
        << ", \"shareName\": " << Json(shareName)
        << ", \"account\": " << Json(accountUtf8)
        << ", \"access\": " << Json(access) << "},\n"
        << "  \"validation\": {\"directoryExists\": true, \"accountExists\": true,"
        << " \"accountType\": \"User\", \"shareNameValid\": true},\n"
        << "  \"operations\": [\n"
        << "    {\"type\": \"createSmbShare\", \"shareName\": " << Json(shareName)
        << ", \"path\": " << Json(path) << "},\n"
        << "    {\"type\": \"setSharePermission\", \"principal\": " << Json(account)
        << ", \"permission\": " << Json(shareRight) << "},\n"
        << "    {\"type\": \"addNtfsPermission\", \"path\": " << Json(pathUtf8)
        << ", \"principal\": " << Json(accountUtf8)
        << ", \"permission\": " << Json(ntfsRight)
        << ", \"inheritance\": \"ThisFolderSubfoldersAndFiles\"}\n"
        << "  ],\n"
        << "  \"safety\": ["
        << "\"本计划不会执行任何系统修改。\","
        << "\"执行时应保留现有 ACL，并在修改前备份原始安全描述符。\","
        << "\"若现有 Everyone/Guest 等宽泛权限仍然存在，新增专用账户不会自动消除它们。\","
        << "\"共享权限与 NTFS 权限共同生效，最终有效权限取两者交集。\"]\n"
        << "}\n";
    return out.str();
}

} // namespace winsharesetup
