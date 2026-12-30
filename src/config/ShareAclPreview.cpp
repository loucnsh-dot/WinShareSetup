#include "ShareAclPreview.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>

#include <sstream>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {

std::wstring Widen(const std::string& value) {
    if (value.empty()) return {};
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (count <= 0) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count)) return {};
    return result;
}

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string result(static_cast<size_t>(count), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), result.data(), count, nullptr, nullptr);
    return result;
}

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

std::string ErrorText(DWORD code) {
    wchar_t* buffer = nullptr;
    DWORD count = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = count && buffer ? std::wstring(buffer, count) : L"Windows API error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' ||
        message.back() == L'\n' || message.back() == L' ')) message.pop_back();
    return Utf8(message);
}

std::string Failure(const std::string& message) {
    return "{\n  \"ok\": false,\n  \"mode\": \"acl-preview\",\n  \"readOnly\": true,\n  \"error\": " +
        Json(message) + "\n}\n";
}

bool ToSddl(PSECURITY_DESCRIPTOR descriptor, std::string& result) {
    LPWSTR text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &text, nullptr)) return false;
    result = Utf8(text);
    LocalFree(text);
    return !result.empty();
}

bool AddGrant(PSECURITY_DESCRIPTOR source, PSID sid, DWORD mask,
              DWORD inheritance, std::string& sddl, std::string& error) {
    BOOL present = FALSE, defaulted = FALSE;
    PACL oldDacl = nullptr;
    if (!GetSecurityDescriptorDacl(source, &present, &oldDacl, &defaulted)) {
        error = "读取 DACL 失败：" + ErrorText(GetLastError());
        return false;
    }
    // An absent or NULL DACL grants unrestricted access; do not silently
    // present an additive ACE as if it could make that descriptor safer.
    if (!present || oldDacl == nullptr) {
        error = "现有 DACL 缺失或为 NULL DACL（不受限制），拒绝生成误导性的增量预览。";
        return false;
    }

    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = mask;
    entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = inheritance;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
    entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);

    PACL newDacl = nullptr;
    DWORD status = SetEntriesInAclW(1, &entry, oldDacl, &newDacl);
    if (status != ERROR_SUCCESS) {
        error = "构造增量 ACL 失败：" + ErrorText(status);
        return false;
    }

    PSID owner = nullptr, group = nullptr;
    BOOL ownerDefaulted = FALSE, groupDefaulted = FALSE;
    if (!GetSecurityDescriptorOwner(source, &owner, &ownerDefaulted) ||
        !GetSecurityDescriptorGroup(source, &group, &groupDefaulted)) {
        error = "读取安全描述符所有者/组失败：" + ErrorText(GetLastError());
        LocalFree(newDacl);
        return false;
    }

    SECURITY_DESCRIPTOR absolute{};
    SECURITY_DESCRIPTOR_CONTROL sourceControl = 0;
    DWORD controlRevision = 0;
    if (!GetSecurityDescriptorControl(source, &sourceControl, &controlRevision) ||
        !InitializeSecurityDescriptor(&absolute, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&absolute, owner, ownerDefaulted) ||
        !SetSecurityDescriptorGroup(&absolute, group, groupDefaulted) ||
        !SetSecurityDescriptorDacl(&absolute, TRUE, newDacl, defaulted)) {
        error = "组装安全描述符失败：" + ErrorText(GetLastError());
        LocalFree(newDacl);
        return false;
    }

    // SetSecurityDescriptorControl only accepts the documented settable bits.
    // Preserve the source DACL protection state; auto-inheritance state is
    // computed by Windows and must not be copied blindly to a new descriptor.
    // Preserve the DACL inheritance state represented by SDDL flags P/AR/AI.
    // Do not copy unrelated bits such as DACL_PRESENT or SELF_RELATIVE.
    constexpr SECURITY_DESCRIPTOR_CONTROL daclInheritanceControlMask =
        SE_DACL_PROTECTED | SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
    const SECURITY_DESCRIPTOR_CONTROL daclInheritanceControl =
        sourceControl & daclInheritanceControlMask;
    if (!SetSecurityDescriptorControl(&absolute, daclInheritanceControlMask,
                                      daclInheritanceControl)) {
        error = "保留 DACL 继承控制标志失败：" + ErrorText(GetLastError());
        LocalFree(newDacl);
        return false;
    }

    const bool ok = ToSddl(&absolute, sddl);
    const DWORD conversionError = GetLastError();
    LocalFree(newDacl);
    if (!ok) {
        error = "转换预览安全描述符失败：" + ErrorText(conversionError);
        return false;
    }
    return true;
}

} // namespace

std::string BuildShareAclPreview(const std::string& shareName,
                                 const std::string& account,
                                 const std::string& access) {
    if (access != "read" && access != "change")
        return Failure("权限必须是 read 或 change。");
    const std::wstring wideShare = Widen(shareName);
    const std::wstring wideAccount = Widen(account);
    if (wideShare.empty() || wideAccount.empty())
        return Failure("共享名或账户不是有效的 UTF-8。");

    DWORD sidBytes = 0, domainChars = 0;
    SID_NAME_USE use{};
    LookupAccountNameW(nullptr, wideAccount.c_str(), nullptr, &sidBytes,
        nullptr, &domainChars, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0)
        return Failure("无法解析指定账户：" + ErrorText(GetLastError()));
    std::vector<BYTE> sid(sidBytes);
    std::vector<wchar_t> domain(domainChars ? domainChars : 1);
    if (!LookupAccountNameW(nullptr, wideAccount.c_str(), sid.data(), &sidBytes,
        domain.data(), &domainChars, &use))
        return Failure("账户查询失败：" + ErrorText(GetLastError()));
    if (use != SidTypeUser)
        return Failure("目标必须是普通用户账户。");
    if (IsWellKnownSid(sid.data(), WinWorldSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinGuestsSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinAdministratorsSid))
        return Failure("不允许将 Everyone、Guest 或 Administrators 作为目标账户。");

    LPBYTE shareBuffer = nullptr;
    NET_API_STATUS status = NetShareGetInfo(nullptr,
        const_cast<LPWSTR>(wideShare.c_str()), 502, &shareBuffer);
    if (status != NERR_Success || !shareBuffer)
        return Failure("读取 SMB 共享失败：" + ErrorText(status));
    auto info = reinterpret_cast<SHARE_INFO_502*>(shareBuffer);
    if (!info->shi502_security_descriptor || !info->shi502_path) {
        NetApiBufferFree(shareBuffer);
        return Failure("共享缺少安全描述符或路径。");
    }

    std::string shareSddl, ntfsSddl, error;
    const DWORD shareMask = access == "read" ? 0x001200A9u : 0x001301BFu;
    const DWORD ntfsMask = access == "read"
        ? (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
        : (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE);
    const bool shareOk = AddGrant(
        static_cast<PSECURITY_DESCRIPTOR>(info->shi502_security_descriptor),
        sid.data(), shareMask, NO_INHERITANCE, shareSddl, error);
    const std::wstring directory = info->shi502_path;
    NetApiBufferFree(shareBuffer);
    if (!shareOk) return Failure("共享 ACL：" + error);

    PSECURITY_DESCRIPTOR ntfsOriginal = nullptr;
    DWORD ntfsStatus = GetNamedSecurityInfoW(
        const_cast<LPWSTR>(directory.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &ntfsOriginal);
    if (ntfsStatus != ERROR_SUCCESS)
        return Failure("读取目录 NTFS ACL 失败：" + ErrorText(ntfsStatus));

    const bool ntfsOk = AddGrant(ntfsOriginal, sid.data(), ntfsMask,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, ntfsSddl, error);
    LocalFree(ntfsOriginal);
    if (!ntfsOk) return Failure("NTFS ACL：" + error);

    std::ostringstream out;
    out << "{\n"
        << "  \"ok\": true,\n"
        << "  \"mode\": \"acl-preview\",\n"
        << "  \"readOnly\": true,\n"
        << "  \"target\": {\"shareName\": " << Json(shareName)
        << ", \"account\": " << Json(account)
        << ", \"access\": " << Json(access) << "},\n"
        << "  \"share\": {\"permissionMask\": " << Json(access == "read" ? "0x001200A9 (Read)" : "0x001301BF (Change)")
        << ", \"securityDescriptorSddl\": " << Json(shareSddl) << "},\n"
        << "  \"ntfs\": {\"permissionMask\": " << Json(access == "read" ? "FILE_GENERIC_READ | FILE_GENERIC_EXECUTE" : "FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE")
        << ", \"inheritance\": \"ThisFolderSubfoldersAndFiles\", \"securityDescriptorSddl\": "
        << Json(ntfsSddl) << "},\n"
        << "  \"safety\": ["
        << "\"仅在内存中构造 ACL 预览，不会写入系统。\","
        << "\"现有 ACE 会保留；本预览仅追加目标账户的 GRANT_ACCESS ACE。\","
        << "\"共享权限与 NTFS 权限分别预览，最终有效权限仍取两者交集。\","
        << "\"若现有 DACL 缺失或为 NULL DACL，工具拒绝生成增量预览。\"]\n"
        << "}\n";
    return out.str();
}

} // namespace winsharesetup
