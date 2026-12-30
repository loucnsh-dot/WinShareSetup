#include <windows.h>

#include <sstream>
#include <cstring>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {

std::string Escape(const std::string& value) {
    std::string out;
    for (char c : value) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out += c; break;
        }
    }
    return out;
}

struct RegValue {
    bool readable = false;
    DWORD error = ERROR_SUCCESS;
    DWORD type = 0;
    std::string value;
};

RegValue ReadValue(HKEY root, const wchar_t* path, const wchar_t* name) {
    RegValue result;
    HKEY key = nullptr;
    result.error = RegOpenKeyExW(root, path, 0, KEY_QUERY_VALUE, &key);
    if (result.error != ERROR_SUCCESS) return result;

    DWORD size = 0;
    result.error = RegQueryValueExW(key, name, nullptr, &result.type, nullptr, &size);
    if (result.error != ERROR_SUCCESS) {
        RegCloseKey(key);
        return result;
    }

    std::vector<BYTE> data(size + sizeof(wchar_t), 0);
    result.error = RegQueryValueExW(key, name, nullptr, &result.type, data.data(), &size);
    RegCloseKey(key);
    if (result.error != ERROR_SUCCESS) return result;

    std::ostringstream out;
    if (result.type == REG_DWORD && size >= sizeof(DWORD)) {
        DWORD value = 0;
        memcpy(&value, data.data(), sizeof(value));
        out << value;
    } else if ((result.type == REG_SZ || result.type == REG_EXPAND_SZ) && size >= sizeof(wchar_t)) {
        const auto text = reinterpret_cast<const wchar_t*>(data.data());
        int bytes = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
        if (bytes > 1) {
            std::string utf8(static_cast<size_t>(bytes), '\0');
            WideCharToMultiByte(CP_UTF8, 0, text, -1, utf8.data(), bytes, nullptr, nullptr);
            if (!utf8.empty() && utf8.back() == '\0') utf8.pop_back();
            out << utf8;
        }
    } else {
        out << "unsupported-registry-type-" << result.type;
    }
    result.value = out.str();
    result.readable = true;
    return result;
}

std::string ValueJson(const char* name, const wchar_t* path, const wchar_t* valueName) {
    const RegValue value = ReadValue(HKEY_LOCAL_MACHINE, path, valueName);
    std::ostringstream out;
    out << "{\"name\":\"" << name << "\",\"path\":\"HKLM\\\\";
    // Registry path is emitted as a stable identifier; values are read-only.
    out << "\",\"value\":";
    if (value.readable) out << "\"" << Escape(value.value) << "\"";
    else out << "null";
    out << ",\"state\":\"" << (value.readable ? "Read" :
        (value.error == ERROR_FILE_NOT_FOUND || value.error == ERROR_PATH_NOT_FOUND ? "NotConfigured" : "ReadError"))
        << "\",\"registryType\":" << value.type << ",\"error\":" << value.error << "}";
    return out.str();
}

std::string BuildRegistryChecks() {
    struct Check { const char* name; const wchar_t* path; const wchar_t* value; };
    const Check checks[] = {
        {"SMB1 server setting", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"SMB1"},
        {"SMB server require signing", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"RequireSecuritySignature"},
        {"SMB server enable signing", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"EnableSecuritySignature"},
        {"SMB client require signing", L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"RequireSecuritySignature"},
        {"SMB client enable signing", L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"EnableSecuritySignature"},
        {"LAN Manager anonymous restriction", L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"restrictanonymous"},
        {"SAM anonymous restriction", L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"restrictanonymoussam"},
        {"Firewall Domain profile", L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile", L"EnableFirewall"},
        {"Firewall Private profile", L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile", L"EnableFirewall"},
        {"Firewall Public profile", L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile", L"EnableFirewall"}
    };

    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
        if (i) out << ',';
        const RegValue value = ReadValue(HKEY_LOCAL_MACHINE, checks[i].path, checks[i].value);
        out << "{\"name\":\"" << checks[i].name << "\",\"value\":";
        if (value.readable) out << "\"" << Escape(value.value) << "\"";
        else out << "null";
        out << ",\"state\":\"" << (value.readable ? "Read" :
            (value.error == ERROR_FILE_NOT_FOUND || value.error == ERROR_PATH_NOT_FOUND ? "NotConfigured" : "ReadError"))
            << "\",\"source\":\"HKLM registry\",\"valueName\":\"" << Escape(
                std::string(checks[i].name)) << "\",\"registryType\":" << value.type
            << ",\"error\":" << value.error << "}";
    }
    out << "]}";
    return out.str();
}

std::string BuildPolicyChecks() {
    struct Policy { const char* name; const wchar_t* path; const wchar_t* value; };
    const Policy policies[] = {
        {"SMB server policy: require security signature",
         L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", L"RequireSecuritySignature"},
        {"SMB client policy: require security signature",
         L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", L"RequireSecuritySignature"},
        {"SMB server policy: enable security signature",
         L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", L"EnableSecuritySignature"},
        {"SMB client policy: enable security signature",
         L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", L"EnableSecuritySignature"},
        {"Windows Firewall domain policy",
         L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", L"EnableFirewall"},
        {"Windows Firewall private policy",
         L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile", L"EnableFirewall"},
        {"Windows Firewall public policy",
         L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", L"EnableFirewall"}
    };
    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    for (size_t i = 0; i < sizeof(policies) / sizeof(policies[0]); ++i) {
        if (i) out << ',';
        const RegValue value = ReadValue(HKEY_LOCAL_MACHINE, policies[i].path, policies[i].value);
        out << "{\"name\":\"" << policies[i].name << "\",\"value\":";
        if (value.readable) out << "\"" << Escape(value.value) << "\"";
        else out << "null";
        out << ",\"state\":\"" << (value.readable ? "Configured" :
            (value.error == ERROR_FILE_NOT_FOUND || value.error == ERROR_PATH_NOT_FOUND ? "NotConfigured" : "ReadError"))
            << "\",\"source\":\"HKLM policy registry\",\"registryType\":" << value.type
            << ",\"error\":" << value.error << "}";
    }
    out << "]}";
    return out.str();
}


std::string BuildSecurityFindingsTextImpl() {
    std::ostringstream out;
    const auto emit = [&](const char* level, const char* title, const char* detail) {
        out << level << "|" << title << "|" << detail << "\n";
    };
    const RegValue smb1 = ReadValue(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"SMB1");
    if (smb1.readable && smb1.value == "1")
        emit("高危", "SMB1 协议开关为启用", "旧版协议风险较高；需确认旧设备兼容性后关闭。");
    else if (smb1.readable && smb1.value == "0")
        emit("正常", "SMB1 注册表开关为关闭", "仍需检查 Windows 可选功能是否安装。");
    else
        emit("待确认", "SMB1 状态无法由注册表确定", "缺少该值不代表组件未安装或未启用。");

    const RegValue fw[] = {
        ReadValue(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile",L"EnableFirewall"),
        ReadValue(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",L"EnableFirewall"),
        ReadValue(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",L"EnableFirewall")
    };
    const char* names[] = {"域网络防火墙","专用网络防火墙","公用网络防火墙"};
    for (int i=0;i<3;++i) {
        if (fw[i].readable && fw[i].value=="0")
            emit("高危",names[i],"防火墙配置为关闭。共享主机不应通过关闭防火墙解决连接问题，应配置受限的共享入站规则。");
        else if (fw[i].readable && fw[i].value=="1")
            emit("已配置",names[i],"注册表配置为开启；还需核对有效策略和实际规则。");
        else
            emit("待确认",names[i],"注册表没有明确值；需要读取防火墙 API 的有效状态。");
    }
    const RegValue signing=ReadValue(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",L"RequireSecuritySignature");
    if(signing.readable && signing.value=="1")
        emit("正常","SMB 服务器强制签名","安全性较好，旧客户端可能存在兼容性问题。");
    else if(signing.readable && signing.value=="0")
        emit("建议","SMB 服务器未强制签名","普通可信局域网可能可用；高安全环境建议评估强制签名。");
    else
        emit("待确认","SMB 签名未显式配置","需读取 SMB 服务有效配置，不能将缺省值直接判为不安全。");

    const RegValue guest=ReadValue(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters",L"AllowInsecureGuestAuth");
    if(guest.readable && guest.value=="1")
        emit("高危","客户端允许不安全 Guest 登录","会降低 SMB 客户端身份验证安全性；通常应关闭。");
    else if(guest.readable && guest.value=="0")
        emit("正常","客户端不允许不安全 Guest 登录","符合推荐安全方向。");
    else
        emit("待确认","Guest 登录策略未显式配置","需要结合有效策略确认默认行为。");
    return out.str();
}

} // namespace

std::string BuildSecurityFindingsText() {
    return BuildSecurityFindingsTextImpl();
}

std::string BuildSystemSecurityDiagnostics() {
    return "{\"registryChecks\":" + BuildRegistryChecks() +
           ",\"policyRegistryChecks\":" + BuildPolicyChecks() + "}";
}

} // namespace winsharesetup
