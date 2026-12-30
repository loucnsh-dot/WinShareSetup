#include "ShareAclApply.h"
#include "ShareBackup.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>

#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {

std::wstring Widen(const std::string& value) {
    if (value.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), out.data(), n)) return {};
    return out;
}
std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        out.data(), n, nullptr, nullptr);
    return out;
}
std::string Json(const std::string& value) {
    std::ostringstream out; out << '"';
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) { const char* h = "0123456789abcdef"; out << "\\u00" << h[c >> 4] << h[c & 15]; }
            else out << static_cast<char>(c);
        }
    }
    out << '"'; return out.str();
}
std::string ErrorText(DWORD code) {
    wchar_t* buffer = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0,
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = n && buffer ? std::wstring(buffer, n) : L"Windows API error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' '))
        message.pop_back();
    return Utf8(message);
}
std::string Failure(const std::string& message, const std::string& backup = {}) {
    return "{\n  \"ok\": false, \"mode\": \"acl-apply\", \"error\": " +
        Json(message) + (backup.empty() ? "" : ", \"backupPath\": " + Json(backup)) + "\n}\n";
}
bool ToSddl(PSECURITY_DESCRIPTOR sd, std::string& result) {
    LPWSTR text = nullptr;
    if (!sd || !ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &text, nullptr)) return false;
    result = Utf8(text); LocalFree(text); return !result.empty();
}
bool ResolveSid(const std::wstring& account, std::vector<BYTE>& sid, std::string& error) {
    DWORD sidBytes = 0, domainChars = 0; SID_NAME_USE use{};
    LookupAccountNameW(nullptr, account.c_str(), nullptr, &sidBytes, nullptr, &domainChars, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0) {
        error = "无法解析账户：" + ErrorText(GetLastError()); return false;
    }
    sid.resize(sidBytes); std::vector<wchar_t> domain(domainChars ? domainChars : 1);
    if (!LookupAccountNameW(nullptr, account.c_str(), sid.data(), &sidBytes,
        domain.data(), &domainChars, &use)) {
        error = "账户查询失败：" + ErrorText(GetLastError()); return false;
    }
    if (use != SidTypeUser || IsWellKnownSid(sid.data(), WinWorldSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinGuestsSid) ||
        IsWellKnownSid(sid.data(), WinBuiltinAdministratorsSid)) {
        error = "目标必须是普通用户账户，不能是 Everyone、Guest 或 Administrators。"; return false;
    }
    return true;
}
bool BuildGrantedDescriptor(PSECURITY_DESCRIPTOR source, PSID sid, DWORD mask,
    DWORD inheritance, PSECURITY_DESCRIPTOR* result, std::string& error) {
    BOOL present = FALSE, defaulted = FALSE; PACL oldDacl = nullptr;
    if (!GetSecurityDescriptorDacl(source, &present, &oldDacl, &defaulted) ||
        !present || !oldDacl) {
        error = "DACL 缺失或为 NULL DACL，拒绝执行增量授权。"; return false;
    }
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = mask; entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = inheritance;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
    entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);
    PACL newDacl = nullptr;
    DWORD status = SetEntriesInAclW(1, &entry, oldDacl, &newDacl);
    if (status != ERROR_SUCCESS) { error = "构造 ACL 失败：" + ErrorText(status); return false; }

    PSID owner = nullptr, group = nullptr; BOOL od = FALSE, gd = FALSE;
    SECURITY_DESCRIPTOR_CONTROL control = 0; DWORD revision = 0;
    SECURITY_DESCRIPTOR absolute{};
    if (!GetSecurityDescriptorOwner(source, &owner, &od) ||
        !GetSecurityDescriptorGroup(source, &group, &gd) ||
        !GetSecurityDescriptorControl(source, &control, &revision) ||
        !InitializeSecurityDescriptor(&absolute, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&absolute, owner, od) ||
        !SetSecurityDescriptorGroup(&absolute, group, gd) ||
        !SetSecurityDescriptorDacl(&absolute, TRUE, newDacl, defaulted)) {
        error = "组装安全描述符失败：" + ErrorText(GetLastError());
        LocalFree(newDacl); return false;
    }
    constexpr SECURITY_DESCRIPTOR_CONTROL maskControl =
        SE_DACL_PROTECTED | SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
    if (!SetSecurityDescriptorControl(&absolute, maskControl, control & maskControl)) {
        error = "设置 DACL 继承标志失败：" + ErrorText(GetLastError());
        LocalFree(newDacl); return false;
    }
    DWORD bytes = 0; MakeSelfRelativeSD(&absolute, nullptr, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0) {
        error = "计算安全描述符长度失败：" + ErrorText(GetLastError());
        LocalFree(newDacl); return false;
    }
    auto relative = static_cast<PSECURITY_DESCRIPTOR>(LocalAlloc(LMEM_FIXED, bytes));
    if (!relative || !MakeSelfRelativeSD(&absolute, relative, &bytes)) {
        error = "生成自相对安全描述符失败：" + ErrorText(GetLastError());
        if (relative) LocalFree(relative); LocalFree(newDacl); return false;
    }
    LocalFree(newDacl); *result = relative; return true;
}
bool ReadShare(const std::wstring& name, std::wstring& path, PSECURITY_DESCRIPTOR& sd,
    std::string& sddl, std::string& error) {
    LPBYTE buffer = nullptr;
    NET_API_STATUS status = NetShareGetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 502, &buffer);
    if (status != NERR_Success || !buffer) { error = "读取共享失败：" + ErrorText(status); return false; }
    auto info = reinterpret_cast<SHARE_INFO_502*>(buffer);
    path = info->shi502_path ? info->shi502_path : L"";
    sd = nullptr;
    if (info->shi502_security_descriptor &&
        IsValidSecurityDescriptor(info->shi502_security_descriptor)) {
        SECURITY_DESCRIPTOR_CONTROL control = 0; DWORD revision = 0;
        if (GetSecurityDescriptorControl(info->shi502_security_descriptor, &control, &revision)) {
            if (control & SE_SELF_RELATIVE) {
                const DWORD length = GetSecurityDescriptorLength(info->shi502_security_descriptor);
                sd = static_cast<PSECURITY_DESCRIPTOR>(LocalAlloc(LMEM_FIXED, length));
                if (sd) std::memcpy(sd, info->shi502_security_descriptor, length);
            } else {
                DWORD length = 0;
                MakeSelfRelativeSD(info->shi502_security_descriptor, nullptr, &length);
                if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && length) {
                    sd = static_cast<PSECURITY_DESCRIPTOR>(LocalAlloc(LMEM_FIXED, length));
                    if (sd && !MakeSelfRelativeSD(info->shi502_security_descriptor, sd, &length)) {
                        LocalFree(sd); sd = nullptr;
                    }
                }
            }
        }
    }
    const bool valid = sd && ToSddl(sd, sddl);
    NetApiBufferFree(buffer);
    if (!valid || path.empty()) {
        if (sd) LocalFree(sd);
        sd = nullptr; error = "共享安全描述符或路径无效。"; return false;
    }
    return true;
}
bool ReadNtfs(const std::wstring& path, PSECURITY_DESCRIPTOR& sd, std::string& sddl,
    std::string& error) {
    DWORD status = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &sd);
    if (status != ERROR_SUCCESS) { error = "读取 NTFS ACL 失败：" + ErrorText(status); return false; }
    if (!ToSddl(sd, sddl)) { LocalFree(sd); sd = nullptr; error = "转换 NTFS ACL 失败。"; return false; }
    return true;
}
bool HasGrant(PSECURITY_DESCRIPTOR sd, PSID sid, DWORD required) {
    BOOL present = FALSE, def = FALSE; PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &def) || !present || !dacl) return false;
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw)) continue;
        auto header = static_cast<ACE_HEADER*>(raw);
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
            PSID aceSid = &ace->SidStart;
            if (EqualSid(aceSid, sid) && (ace->Mask & required) == required) return true;
        }
    }
    return false;
}
bool WriteBackup(const std::wstring& path, const std::string& data, std::string& error) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) { error = "无法创建备份文件（不会覆盖已有文件）：" + ErrorText(GetLastError()); return false; }
    DWORD written = 0;
    BOOL ok = WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    DWORD code = ok ? ERROR_SUCCESS : GetLastError(); CloseHandle(file);
    if (!ok || written != data.size()) {
        DeleteFileW(path.c_str()); error = "写入备份失败：" + ErrorText(code); return false;
    }
    return true;
}
} // namespace

std::string ApplyShareAcl(const std::string& shareName, const std::string& account,
    const std::string& access, const std::wstring& backupPath, bool confirmed) {
    if (!confirmed) return Failure("拒绝执行：必须显式提供 --confirm。");
    if (access != "read" && access != "change") return Failure("权限必须是 read 或 change。");
    const std::wstring name = Widen(shareName), user = Widen(account);
    if (name.empty() || user.empty() || backupPath.empty()) return Failure("参数无效或备份路径为空。");

    std::string error;
    std::vector<BYTE> sid;
    if (!ResolveSid(user, sid, error)) return Failure(error);

    // Capture and persist the exact pre-change state before making any system change.
    const std::string backup = BuildShareBackup(shareName);
    if (backup.find("\\"ok\\": true") == std::string::npos)
        return Failure("创建配置备份失败：" + backup);
    if (!WriteBackup(backupPath, backup, error)) return Failure(error);

    std::wstring path;
    PSECURITY_DESCRIPTOR oldShare = nullptr, oldNtfs = nullptr;
    std::string oldShareSddl, oldNtfsSddl;
    if (!ReadShare(name, path, oldShare, oldShareSddl, error))
        return Failure(error, Utf8(backupPath));
    if (!ReadNtfs(path, oldNtfs, oldNtfsSddl, error)) {
        LocalFree(oldShare); return Failure(error, Utf8(backupPath));
    }
    // Ensure the persisted backup describes exactly the state about to be edited.
    const std::string shareBackupField = "\\"securityDescriptorSddl\\": " + Json(oldShareSddl);
    const std::string ntfsBackupField = "\\"securityDescriptorSddl\\": " + Json(oldNtfsSddl);
    const size_t shareFieldAt = backup.find(shareBackupField);
    const size_t ntfsFieldAt = backup.find(ntfsBackupField,
        shareFieldAt == std::string::npos ? 0 : shareFieldAt + shareBackupField.size());
    if (shareFieldAt == std::string::npos || ntfsFieldAt == std::string::npos) {
        LocalFree(oldShare); LocalFree(oldNtfs);
        return Failure("备份内容与当前 ACL 不一致，已中止写入；请重新检查系统状态。", Utf8(backupPath));
    }

    const DWORD shareMask = access == "read" ? 0x001200A9u : 0x001301BFu;
    const DWORD ntfsMask = access == "read"
        ? (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
        : (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE);
    PSECURITY_DESCRIPTOR newShare = nullptr, newNtfs = nullptr;
    if (!BuildGrantedDescriptor(oldShare, sid.data(), shareMask, NO_INHERITANCE, &newShare, error) ||
        !BuildGrantedDescriptor(oldNtfs, sid.data(), ntfsMask,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT, &newNtfs, error)) {
        if (newShare) LocalFree(newShare); if (newNtfs) LocalFree(newNtfs);
        LocalFree(oldShare); LocalFree(oldNtfs); return Failure(error, Utf8(backupPath));
    }

    // Optimistic concurrency check: abort if either ACL changed after backup.
    PSECURITY_DESCRIPTOR checkShare = nullptr, checkNtfs = nullptr;
    std::string checkShareSddl, checkNtfsSddl;
    std::wstring checkPath;
    bool unchanged = ReadShare(name, checkPath, checkShare, checkShareSddl, error) &&
        ReadNtfs(path, checkNtfs, checkNtfsSddl, error) &&
        checkPath == path && checkShareSddl == oldShareSddl && checkNtfsSddl == oldNtfsSddl;
    if (checkShare) LocalFree(checkShare); if (checkNtfs) LocalFree(checkNtfs);
    if (!unchanged) {
        LocalFree(newShare); LocalFree(newNtfs); LocalFree(oldShare); LocalFree(oldNtfs);
        return Failure("检测到备份后 ACL 已变化或无法重新读取，已中止写入：" + error, Utf8(backupPath));
    }

    PACL newNtfsDacl = nullptr; BOOL present = FALSE, def = FALSE;
    GetSecurityDescriptorDacl(newNtfs, &present, &newNtfsDacl, &def);
    SECURITY_DESCRIPTOR_CONTROL ntfsControl = 0; DWORD revision = 0;
    GetSecurityDescriptorControl(oldNtfs, &ntfsControl, &revision);
    SECURITY_INFORMATION ntfsInfo = DACL_SECURITY_INFORMATION |
        ((ntfsControl & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
    DWORD status = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        ntfsInfo, nullptr, nullptr, newNtfsDacl, nullptr);
    if (status != ERROR_SUCCESS) {
        LocalFree(newShare); LocalFree(newNtfs); LocalFree(oldShare); LocalFree(oldNtfs);
        return Failure("写入 NTFS ACL 失败：" + ErrorText(status), Utf8(backupPath));
    }

    SHARE_INFO_1501 shareInfo{};
    shareInfo.shi1501_security_descriptor = newShare;
    DWORD parameterError = 0;
    NET_API_STATUS shareStatus = NetShareSetInfo(nullptr, const_cast<LPWSTR>(name.c_str()),
        1501, reinterpret_cast<LPBYTE>(&shareInfo), &parameterError);
    if (shareStatus != NERR_Success) {
        // Restore NTFS only if it still matches the descriptor this operation wrote.
        PSECURITY_DESCRIPTOR current = nullptr; std::string currentSddl;
        if (ReadNtfs(path, current, currentSddl, error)) {
            std::string expected;
            ToSddl(newNtfs, expected);
            if (currentSddl == expected) {
                PACL originalDacl = nullptr; GetSecurityDescriptorDacl(oldNtfs, &present, &originalDacl, &def);
                SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                    ntfsInfo, nullptr, nullptr, originalDacl, nullptr);
            }
            LocalFree(current);
        }
        LocalFree(newShare); LocalFree(newNtfs); LocalFree(oldShare); LocalFree(oldNtfs);
        return Failure("写入 SMB 共享 ACL 失败：" + ErrorText(shareStatus) +
            "；已尝试在未发现并发变化时恢复 NTFS ACL。", Utf8(backupPath));
    }

    PSECURITY_DESCRIPTOR verifyShare = nullptr, verifyNtfs = nullptr;
    std::string verifyShareSddl, verifyNtfsSddl;
    bool shareRead = false, ntfsRead = false;
    std::wstring verifyPath;
    shareRead = ReadShare(name, verifyPath, verifyShare, verifyShareSddl, error);
    ntfsRead = ReadNtfs(path, verifyNtfs, verifyNtfsSddl, error);
    const bool verified = shareRead && ntfsRead &&
        HasGrant(verifyShare, sid.data(), shareMask) &&
        HasGrant(verifyNtfs, sid.data(), ntfsMask);
    if (verifyShare) LocalFree(verifyShare); if (verifyNtfs) LocalFree(verifyNtfs);
    LocalFree(newShare); LocalFree(newNtfs); LocalFree(oldShare); LocalFree(oldNtfs);
    if (!verified)
        return Failure("ACL 已写入，但重新读取验证未通过；未自动覆盖可能发生的外部更改，请使用备份人工检查。", Utf8(backupPath));

    return "{\\n  \\"ok\\": true, \\"mode\\": \\"acl-apply\\", \\"readOnly\\": false, \\"verified\\": true, \\"shareName\\": " +
        Json(shareName) + ", \\"account\\": " + Json(account) + ", \\"access\\": " +
        Json(access) + ", \\"backupPath\\": " + Json(Utf8(backupPath)) + "\\n}\\n";
}

} // namespace winsharesetup
