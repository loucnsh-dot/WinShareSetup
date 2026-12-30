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

} // namespace

std::string BuildSystemSecurityDiagnostics() {
    return "{\"registryChecks\":" + BuildRegistryChecks() +
           ",\"policyRegistryChecks\":" + BuildPolicyChecks() + "}";
}

} // namespace winsharesetup
