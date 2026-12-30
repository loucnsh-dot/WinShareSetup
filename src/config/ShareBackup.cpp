#include "ShareBackup.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>

#include <sstream>
#include <string>

namespace winsharesetup {
namespace {

std::wstring Widen(const std::string& value) {
    if (value.empty()) return {};
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (count <= 0) return {};
    std::wstring result(static_cast<size_t>(count), L'\\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count);
    return result;
}

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string result(static_cast<size_t>(count), '\\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        result.data(), count, nullptr, nullptr);
    return result;
}

std::string Json(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\\\': out << "\\\\\\\\""; break;
        case '\\n': out << "\\\\n"; break;
        case '\\r': out << "\\\\r"; break;
        case '\\t': out << "\\\\t"; break;
        default:
            if (c < 0x20) {
                const char* hex = "0123456789abcdef";
                out << "\\\\u00" << hex[c >> 4] << hex[c & 15];
            } else out << static_cast<char>(c);
        }
    }
    out << '"';
    return out.str();
}

std::string ErrorText(DWORD error) {
    wchar_t* buffer = nullptr;
    DWORD count = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, error, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = count && buffer ? std::wstring(buffer, count) : L"Windows API error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\\r' ||
        message.back() == L'\\n' || message.back() == L' ')) message.pop_back();
    return Utf8(message);
}

bool ToSddl(PSECURITY_DESCRIPTOR descriptor, std::string& result) {
    if (!descriptor || !IsValidSecurityDescriptor(descriptor)) return false;
    LPWSTR sddl = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &sddl, nullptr)) return false;
    result = Utf8(sddl);
    LocalFree(sddl);
    return !result.empty();
}

std::string Failure(const std::string& message) {
    return "{\\\"ok\\\":false,\\\"mode\\\":\\\"backup\\\",\\\"readOnly\\\":true,\\\"error\\\":" +
        Json(message) + "}";
}

} // namespace

std::string BuildShareBackup(const std::string& shareName) {
    if (shareName.empty())
        return Failure("共享名不能为空。");
    const std::wstring name = Widen(shareName);
    if (name.empty())
        return Failure("共享名不是有效的 UTF-8。");

    LPBYTE shareBuffer = nullptr;
    NET_API_STATUS shareStatus = NetShareGetInfo(nullptr,
        const_cast<LPWSTR>(name.c_str()), 502, &shareBuffer);
    if (shareStatus != NERR_Success || !shareBuffer) {
        return Failure("读取共享配置失败：" + ErrorText(shareStatus));
    }

    auto info = reinterpret_cast<SHARE_INFO_502*>(shareBuffer);
    const std::wstring path = info->shi502_path ? info->shi502_path : L"";
    std::string shareSddl;
    const bool shareSddlOk = ToSddl(
        static_cast<PSECURITY_DESCRIPTOR>(info->shi502_security_descriptor), shareSddl);
    NetApiBufferFree(shareBuffer);
    if (!shareSddlOk)
        return Failure("无法将共享安全描述符转换为 SDDL：" + ErrorText(GetLastError()));
    if (path.empty())
        return Failure("共享路径为空，无法备份对应 NTFS ACL。");

    PSECURITY_DESCRIPTOR ntfsDescriptor = nullptr;
    DWORD ntfsStatus = GetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &ntfsDescriptor);
    if (ntfsStatus != ERROR_SUCCESS)
        return Failure("读取目录 NTFS 安全描述符失败：" + ErrorText(ntfsStatus));

    std::string ntfsSddl;
    const bool ntfsSddlOk = ToSddl(ntfsDescriptor, ntfsSddl);
    LocalFree(ntfsDescriptor);
    if (!ntfsSddlOk)
        return Failure("无法将 NTFS 安全描述符转换为 SDDL：" + ErrorText(GetLastError()));

    SYSTEMTIME now{};
    GetSystemTime(&now);
    wchar_t timestamp[32]{};
    swprintf(timestamp, 32, L"%04u-%02u-%02uT%02u:%02u:%02uZ",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);

    std::ostringstream out;
    out << "{\n"
        << "  \"ok\": true,\n"
        << "  \"mode\": \"backup\",\n"
        << "  \"readOnly\": true,\n"
        << "  \"schemaVersion\": 1,\n"
        << "  \"createdAtUtc\": " << Json(Utf8(timestamp)) << ",\n"
        << "  \"share\": {\n"
        << "    \"name\": " << Json(shareName) << ",\n"
        << "    \"path\": " << Json(Utf8(path)) << ",\n"
        << "    \"securityDescriptorSddl\": " << Json(shareSddl) << "\n"
        << "  },\n"
        << "  \"ntfs\": {\n"
        << "    \"securityDescriptorSddl\": " << Json(ntfsSddl) << "\n"
        << "  },\n"
        << "  \"notes\": ["
        << "\"此文件包含账户 SID、所有者和 ACL 信息，应按敏感配置备份妥善保管。\","
        << "\"本备份仅记录共享与目录的安全描述符，不包含文件内容、共享注释或其他共享属性。\","
        << "\"当前操作只读取配置，不执行恢复或任何系统修改。\"]\n"
        << "}\n";
    return out.str();
}

} // namespace winsharesetup
