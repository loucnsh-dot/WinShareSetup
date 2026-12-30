#include <windows.h>
#include <initguid.h>
#include <netfw.h>
#include <netlistmgr.h>

#include <sstream>
#include <cstring>
#include <cctype>
#include <string>
#include <vector>
#include <algorithm>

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

    std::vector<BYTE> data(size + sizeof(wchar_t) * 2, 0);
    result.error = RegQueryValueExW(key, name, nullptr, &result.type, data.data(), &size);
    RegCloseKey(key);
    if (result.error != ERROR_SUCCESS) return result;

    std::ostringstream out;
    if (result.type == REG_DWORD && size >= sizeof(DWORD)) {
        DWORD value = 0;
        memcpy(&value, data.data(), sizeof(value));
        out << value;
    } else if ((result.type == REG_SZ || result.type == REG_EXPAND_SZ) &&
               size >= sizeof(wchar_t)) {
        const auto text = reinterpret_cast<const wchar_t*>(data.data());
        const size_t chars = size / sizeof(wchar_t);
        const size_t length = std::find(text, text + chars, L'\0') - text;
        if (length > 0) {
            const int bytes = WideCharToMultiByte(CP_UTF8, 0, text,
                static_cast<int>(length), nullptr, 0, nullptr, nullptr);
            if (bytes > 0) {
                std::string utf8(static_cast<size_t>(bytes), '\0');
                WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length),
                    utf8.data(), bytes, nullptr, nullptr);
                out << utf8;
            }
        }
    } else if (result.type == REG_MULTI_SZ) {
        if (size % sizeof(wchar_t) != 0) {
            result.error = ERROR_INVALID_DATA;
            return result;
        }
        const auto text = reinterpret_cast<const wchar_t*>(data.data());
        const size_t chars = size / sizeof(wchar_t);
        size_t pos = 0;
        bool first = true;
        while (pos < chars && text[pos] != L'\0') {
            size_t end = pos;
            while (end < chars && text[end] != L'\0') ++end;
            if (end == chars) {
                result.error = ERROR_INVALID_DATA;
                return result;
            }
            const int bytes = WideCharToMultiByte(CP_UTF8, 0, text + pos,
                static_cast<int>(end - pos), nullptr, 0, nullptr, nullptr);
            if (bytes > 0) {
                if (!first) out << "; ";
                std::string utf8(static_cast<size_t>(bytes), '\0');
                WideCharToMultiByte(CP_UTF8, 0, text + pos,
                    static_cast<int>(end - pos), utf8.data(), bytes, nullptr, nullptr);
                out << utf8;
                first = false;
            }
            pos = end + 1;
        }
        // An empty REG_MULTI_SZ is a valid, readable empty list.
    } else {
        result.error = ERROR_UNSUPPORTED_TYPE;
        return result;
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
        {"Local account sharing model (forceguest)", L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"forceguest"},
        {"Blank password network logon restriction", L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LimitBlankPasswordUse"},
        {"Everyone includes anonymous", L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"EveryoneIncludesAnonymous"},
        {"Restrict null session access", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"RestrictNullSessAccess"},
        {"Null session shares", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"NullSessionShares"},
        {"Null session pipes", L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"NullSessionPipes"},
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




struct CommandResult {
    bool ok = false;
    DWORD exitCode = STILL_ACTIVE;
    std::string output;
};

CommandResult RunPowerShell(const std::wstring& command) {
    CommandResult result;
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE readPipe = nullptr, writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) return result;
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

    std::wstring full = L"powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" +
                        command + L"\"";
    std::vector<wchar_t> mutableCommand(full.begin(), full.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = writePipe;
    si.hStdError = writePipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessW(nullptr, mutableCommand.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(writePipe);
    if (!created) {
        CloseHandle(readPipe);
        return result;
    }

    const DWORD wait = WaitForSingleObject(pi.hProcess, 15000);
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &result.exitCode);
        char buffer[1024];
        DWORD read = 0;
        while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read)
            result.output.append(buffer, buffer + read);
        result.ok = result.exitCode == 0;
    } else {
        TerminateProcess(pi.hProcess, ERROR_TIMEOUT);
    }
    CloseHandle(readPipe);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return result;
}

std::string Trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string Lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char ch) { return static_cast<char>(tolower(ch)); });
    return value;
}

struct FirewallState {
    bool ok = false;
    bool activeKnown = false;
    bool active[3] = {false, false, false};
    bool enabled[3] = {false, false, false};
    bool enabledKnown[3] = {false, false, false};
};

FirewallState ReadFirewallState() {
    FirewallState state;
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool uninit = SUCCEEDED(init);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) return state;

    // Determine active network categories from Network List Manager, rather
    // than treating the firewall API's profile bitmask as a list of adapters.
    INetworkListManager* networkManager = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
                                  IID_INetworkListManager,
                                  reinterpret_cast<void**>(&networkManager));
    if (SUCCEEDED(hr) && networkManager) {
        IEnumNetworks* networks = nullptr;
        hr = networkManager->GetNetworks(NLM_ENUM_NETWORK_CONNECTED, &networks);
        if (SUCCEEDED(hr) && networks) {
            state.activeKnown = true;
            INetwork* network = nullptr;
            ULONG fetched = 0;
            while (networks->Next(1, &network, &fetched) == S_OK) {
                NLM_NETWORK_CATEGORY category = NLM_NETWORK_CATEGORY_PUBLIC;
                if (SUCCEEDED(network->GetCategory(&category))) {
                    if (category == NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED)
                        state.active[0] = true;
                    else if (category == NLM_NETWORK_CATEGORY_PRIVATE)
                        state.active[1] = true;
                    else if (category == NLM_NETWORK_CATEGORY_PUBLIC)
                        state.active[2] = true;
                } else {
                    state.activeKnown = false;
                }
                network->Release();
            }
            networks->Release();
        }
        networkManager->Release();
    }

    INetFwPolicy2* policy = nullptr;
    hr = CoCreateInstance(CLSID_NetFwPolicy2, nullptr, CLSCTX_INPROC_SERVER,
                          IID_INetFwPolicy2, reinterpret_cast<void**>(&policy));
    if (SUCCEEDED(hr) && policy) {
        const NET_FW_PROFILE_TYPE2 profiles[] = {
            NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC
        };
        for (int i = 0; i < 3; ++i) {
            VARIANT_BOOL enabled = VARIANT_FALSE;
            if (SUCCEEDED(policy->get_FirewallEnabled(profiles[i], &enabled))) {
                state.enabledKnown[i] = true;
                state.enabled[i] = enabled == VARIANT_TRUE;
            }
        }
        state.ok = state.activeKnown && state.enabledKnown[0] &&
                   state.enabledKnown[1] && state.enabledKnown[2];
        policy->Release();
    }
    if (uninit) CoUninitialize();
    return state;
}

std::string BuildSecurityFindingsTextImpl() {
    std::ostringstream out;
    const auto emit = [&](const char* level, const char* title, const char* detail) {
        out << level << "|" << title << "|" << detail << "\n";
    };
    // Query the effective SMB server setting and the Windows optional feature.
    const CommandResult smbServer = RunPowerShell(
        L"(Get-SmbServerConfiguration).EnableSMB1Protocol");
    const CommandResult smbFeature = RunPowerShell(
        L"(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State");
    const std::string serverValue = Lower(Trim(smbServer.output));
    const std::string featureValue = Lower(Trim(smbFeature.output));
    const bool serverKnown = smbServer.ok &&
        (serverValue == "true" || serverValue == "false");
    const bool featureKnown = smbFeature.ok &&
        (featureValue == "enabled" || featureValue == "disabled" ||
         featureValue == "disabledwithpayloadremoved" ||
         featureValue == "enablepending" || featureValue == "disablepending");
    if (serverKnown && featureKnown) {
        const bool serverEnabled = serverValue == "true";
        const bool featureEnabled = featureValue == "enabled" ||
                                    featureValue == "enablepending";
        if (serverEnabled && featureEnabled)
            emit("高危", "SMB1 协议已启用", "SMB Server 有效配置和 Windows 可选功能均显示 SMB1 已启用；建议关闭 SMB1。");
        else if (!serverEnabled && !featureEnabled)
            emit("正常", "SMB1 协议已关闭", "SMB Server 有效配置和 Windows 可选功能均显示 SMB1 已关闭。");
        else
            emit("待确认", "SMB1 状态不一致", "SMB Server 有效配置与 Windows 可选功能状态不一致；需要检查系统组件状态并重启后复核。");
    } else {
        emit("待确认", "SMB1 实际状态读取失败",
             "未能同时读取 SMB Server 有效配置和 Windows 可选功能状态；请以管理员权限运行并确认 PowerShell SMB/DISM 命令可用。");
    }

    const RegValue smb1Policy = ReadValue(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", L"SMB1");
    if (smb1Policy.readable)
        emit("信息", "检测到 SMB1 相关策略注册表值", "发现策略注册表配置；仍需结合组策略结果集确认来源和是否生效。");
    else
        emit("信息", "未发现 SMB1 专项策略注册表值", "仅表示该策略值不存在，不代表没有其他组策略。");

    const FirewallState firewall = ReadFirewallState();
    const char* names[] = {"域网络防火墙", "专用网络防火墙", "公用网络防火墙"};
    if (!firewall.ok) {
        emit("待确认", "防火墙有效状态读取不完整",
             "Windows 防火墙 API 未能完整返回配置文件状态；不能用注册表值替代最终状态。");
    } else {
        for (int i = 0; i < 3; ++i) {
            const bool active = firewall.active[i];
            if (!firewall.enabled[i] && active)
                emit("高危", names[i], "当前活动网络配置文件的防火墙已关闭；应启用防火墙并配置受限的共享入站规则。");
            else if (!firewall.enabled[i])
                emit("建议", names[i], "该配置文件防火墙已关闭；当前网络未使用此配置文件，但切换网络后可能暴露主机。");
            else if (active)
                emit("正常", names[i], "当前活动网络配置文件的防火墙已开启。");
            else
                emit("已配置", names[i], "该配置文件防火墙已开启。");
        }
    }

    const RegValue policyPaths[] = {
        ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", L"EnableFirewall"),
        ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile", L"EnableFirewall"),
        ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile", L"EnableFirewall")
    };
    bool anyFirewallPolicy = false;
    for (const auto& p : policyPaths) anyFirewallPolicy = anyFirewallPolicy || p.readable;
    emit(anyFirewallPolicy ? "信息" : "待确认", "Windows 防火墙组策略",
         anyFirewallPolicy ? "发现防火墙策略注册表配置；有效状态已由防火墙 API 读取，策略来源仍需进一步关联。" :
                             "未发现这三项防火墙策略注册表值；不能据此断言没有域组策略或本地组策略。");

    const CommandResult smbEffective = RunPowerShell(
        L"$s=Get-SmbServerConfiguration; $c=Get-SmbClientConfiguration; "
        L"Write-Output ('SERVER_SIGNING=' + $s.RequireSecuritySignature); "
        L"Write-Output ('CLIENT_SIGNING=' + $c.RequireSecuritySignature); "
        L"Write-Output ('CLIENT_GUEST=' + $c.EnableInsecureGuestLogons)");
    std::string serverSigning, clientSigning, clientGuest;
    std::istringstream effectiveLines(smbEffective.output);
    std::string line;
    while (std::getline(effectiveLines, line)) {
        line = Trim(line);
        const auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        const std::string key = line.substr(0, pos);
        const std::string value = Lower(Trim(line.substr(pos + 1)));
        if (key == "SERVER_SIGNING") serverSigning = value;
        else if (key == "CLIENT_SIGNING") clientSigning = value;
        else if (key == "CLIENT_GUEST") clientGuest = value;
    }

    if (smbEffective.ok && (serverSigning == "true" || serverSigning == "false")) {
        if (serverSigning == "true")
            emit("正常", "SMB 服务器强制签名", "SMB Server 有效配置显示已强制签名；旧客户端可能存在兼容性问题。");
        else
            emit("建议", "SMB 服务器未强制签名", "SMB Server 有效配置显示未强制签名；高安全环境建议评估强制签名。");
    } else emit("待确认", "SMB 服务器签名状态读取失败", "无法读取 SMB Server 有效配置；注册表值不能替代最终状态。");

    if (smbEffective.ok && (clientSigning == "true" || clientSigning == "false")) {
        if (clientSigning == "true")
            emit("正常", "SMB 客户端强制签名", "SMB Client 有效配置显示已强制签名。");
        else
            emit("建议", "SMB 客户端未强制签名", "SMB Client 有效配置显示未强制签名；请结合客户端使用环境评估。");
    } else emit("待确认", "SMB 客户端签名状态读取失败", "无法读取 SMB Client 有效配置。");

    if (smbEffective.ok && (clientGuest == "true" || clientGuest == "false")) {
        if (clientGuest == "true")
            emit("高危", "客户端允许不安全 Guest 登录", "SMB Client 有效配置 EnableInsecureGuestLogons=True；会降低身份验证安全性，通常应关闭。");
        else
            emit("正常", "客户端不允许不安全 Guest 登录", "SMB Client 有效配置显示已禁止不安全 Guest 登录。");
    } else emit("待确认", "Guest 登录有效状态读取失败", "无法读取 EnableInsecureGuestLogons；不能仅凭注册表缺省值判断。");

    // Effective SMB local-account and anonymous-access security options.
    const auto readLsa = [](const wchar_t* n) { return ReadValue(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", n); };
    const auto readSrv = [](const wchar_t* n) { return ReadValue(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", n); };
    const auto dword = [](const RegValue& v, DWORD& n) {
        if (!v.readable || v.type != REG_DWORD) return false;
        try { n = static_cast<DWORD>(std::stoul(v.value)); return true; } catch (...) { return false; }
    };
    DWORD option = 0;
    const RegValue forceGuest = readLsa(L"forceguest");
    if (dword(forceGuest, option)) {
        if (option == 0) emit("正常", "本地账户共享模型：经典模式", "forceguest=0；本地账户以自身身份进行网络身份验证。");
        else if (option == 1) emit("高危", "本地账户共享模型：仅来宾", "forceguest=1；本地账户可能被映射为 Guest，专用共享账户将无法按预期认证。");
        else emit("待确认", "本地账户共享模型", "forceguest 不是有效的 0/1 值。");
    } else emit("待确认", "本地账户共享模型", "无法读取有效 forceguest 值；缺省行为不能直接推断为经典模式。");
    const RegValue blank = readLsa(L"LimitBlankPasswordUse");
    if (dword(blank, option)) {
        if (option == 1) emit("正常", "空密码账户网络登录限制", "LimitBlankPasswordUse=1；已限制空密码本地账户远程登录。");
        else if (option == 0) emit("高危", "空密码账户网络登录限制已关闭", "LimitBlankPasswordUse=0；空密码本地账户远程登录限制已关闭。");
        else emit("待确认", "空密码账户网络登录限制", "该设置不是有效的 0/1 值。");
    } else emit("正常", "空密码账户网络登录限制", "未发现显式覆盖值；Windows 默认启用此限制。");
    const RegValue everyone = readLsa(L"EveryoneIncludesAnonymous");
    if (dword(everyone, option)) {
        if (option == 0) emit("正常", "Everyone 权限不包含匿名用户", "EveryoneIncludesAnonymous=0。");
        else if (option == 1) emit("高危", "Everyone 权限包含匿名用户", "匿名用户可能继承授予 Everyone 的访问权限。");
        else emit("待确认", "Everyone 匿名访问设置", "该设置不是有效的 0/1 值。");
    } else emit("正常", "Everyone 权限不包含匿名用户", "未发现显式覆盖值；Windows 默认不将匿名用户包含在 Everyone 中。");
    const RegValue restrictNull = readSrv(L"RestrictNullSessAccess");
    if (dword(restrictNull, option)) {
        if (option == 1) emit("正常", "空会话访问限制", "RestrictNullSessAccess=1。");
        else if (option == 0) emit("高危", "空会话访问限制已关闭", "RestrictNullSessAccess=0。");
        else emit("待确认", "空会话访问限制", "该设置不是有效的 0/1 值。");
    } else emit("正常", "空会话访问限制", "未发现显式覆盖值；Windows 默认限制空会话访问。");
    const RegValue nullShares = readSrv(L"NullSessionShares");
    const RegValue nullPipes = readSrv(L"NullSessionPipes");
    const auto nullList = [&](const RegValue& v, const char* title) {
        if (!v.readable) emit("正常", title, "未配置显式允许的匿名访问列表。");
        else if (v.type == REG_MULTI_SZ && v.value.empty()) emit("正常", title, "列表为空。");
        else emit("待确认", title, "检测到显式列表或无法解析其内容；需核对是否开放匿名访问。");
    };
    nullList(nullShares, "匿名访问共享列表");
    nullList(nullPipes, "匿名访问管道列表");
    const RegValue serverPolicy = ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", L"RequireSecuritySignature");
    const RegValue clientPolicy = ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", L"RequireSecuritySignature");
    const RegValue guestPolicy = ReadValue(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", L"AllowInsecureGuestAuth");
    const bool hasSmbPolicy = serverPolicy.readable || clientPolicy.readable || guestPolicy.readable;
    emit(hasSmbPolicy ? "信息" : "待确认", "SMB 安全策略注册表线索",
        hasSmbPolicy ? "发现部分 SMB 策略注册表值；来源和最终生效关系仍需通过策略结果集确认。" :
                       "未发现所检查的 SMB 策略注册表值；这不代表没有其他组策略。");
    // Query only policy settings relevant to SMB sharing and Windows Firewall.
    // Do not enumerate unrelated computer policies.
    const CommandResult rsop = RunPowerShell(
        L"$targets = @("
        L"@{ Key='SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer'; Names=@('RequireSecuritySignature','EnableSecuritySignature','SMB1') },"
        L"@{ Key='SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation'; Names=@('RequireSecuritySignature','EnableSecuritySignature','AllowInsecureGuestAuth') },"
        L"@{ Key='SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile'; Names=@('EnableFirewall') },"
        L"@{ Key='SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile'; Names=@('EnableFirewall') },"
        L"@{ Key='SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile'; Names=@('EnableFirewall') },"
        L"@{ Key='SYSTEM\\CurrentControlSet\\Control\\Lsa'; Names=@('restrictanonymous','restrictanonymoussam','forceguest','LimitBlankPasswordUse','EveryoneIncludesAnonymous') },"
        L"@{ Key='SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters'; Names=@('RestrictNullSessAccess','NullSessionShares','NullSessionPipes') }"
        L"); "
        L"$items = Get-CimInstance -Namespace 'root/RSOP/Computer' -ClassName 'RSOP_RegistryPolicySetting' -ErrorAction Stop | "
        L"Where-Object { $key = $_.registryKey.TrimStart('\\'); "
        L"$target = $targets | Where-Object { $_.Key -ieq $key } | Select-Object -First 1; "
        L"$null -ne $target -and $target.Names -contains $_.valueName }; "
        L"foreach ($item in $items) { "
        L"$hex = [BitConverter]::ToString([byte[]]$item.value).Replace('-', ''); "
        L"Write-Output ('RSOP|' + $item.registryKey + '|' + $item.valueName + '|' + "
        L"$item.valueType + '|' + $item.precedence + '|' + $item.GPOID + '|' + "
        L"$item.deleted + '|' + $hex) }");
    if (!rsop.ok) {
        emit("待确认", "相关组策略结果集读取失败",
             "无法读取 SMB 共享和 Windows 防火墙相关的计算机策略结果；这不代表没有组策略。");
    } else {
        size_t matched = 0;
        size_t winning = 0;
        std::istringstream rsopLines(rsop.output);
        std::string rsopLine;
        while (std::getline(rsopLines, rsopLine)) {
            rsopLine = Trim(rsopLine);
            if (rsopLine.rfind("RSOP|", 0) != 0) continue;
            std::vector<std::string> fields;
            std::istringstream fieldStream(rsopLine);
            std::string field;
            while (std::getline(fieldStream, field, '|')) fields.push_back(field);
            if (fields.size() < 8) continue;
            ++matched;
            unsigned long precedence = 0;
            try { precedence = std::stoul(fields[4]); } catch (...) {}
            if (precedence == 1) ++winning;
            const std::string detail = fields[1] + "\\" + fields[2] +
                "；优先级 " + fields[4] + (fields[5].empty() ? "" : "；策略来源 " + fields[5]) +
                "；类型 " + fields[3] + "；数据 " + fields[7] +
                (fields[6] == "True" ? "；该策略项标记为删除" : "");
            emit(precedence == 1 ? "信息" : "次要", "已应用的共享安全相关策略", detail.c_str());
        }
        if (matched == 0) {
            emit("信息", "未发现相关计算机组策略项",
                 "RSoP 查询成功，但 SMB 共享、防火墙及匿名访问相关的目标策略项没有匹配记录；不影响有效配置检测结果。");
        } else {
            const std::string detail = "仅列出与共享安全相关的策略项，共 " +
                std::to_string(matched) + " 项，其中优先级为 1 的胜出项 " +
                std::to_string(winning) + " 项。";
            emit("信息", "共享安全相关组策略结果", detail.c_str());
        }
    }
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
