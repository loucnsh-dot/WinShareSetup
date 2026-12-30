#include "Diagnostics.h"
#include "SecurityDiagnostics.h"
#include "SystemSecurityDiagnostics.h"

#include <windows.h>
#include <iphlpapi.h>
#include <winsock2.h>
#include <lm.h>
#include <winsvc.h>
#include <winspool.h>
#include <netlistmgr.h>
#include <objbase.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>


namespace winsharesetup {
namespace {

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

std::string Quote(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char ch : value) {
        switch (ch) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (ch < 0x20) {
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                    << static_cast<unsigned int>(ch) << std::dec;
            } else {
                out << static_cast<char>(ch);
            }
        }
    }
    out << '"';
    return out.str();
}

std::string Win32Error(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD size = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = size && buffer ? std::wstring(buffer, size) : L"Unknown error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' ||
                                message.back() == L' ')) message.pop_back();
    return Utf8(message);
}

std::string NowUtc() {
    SYSTEMTIME t{};
    GetSystemTime(&t);
    std::ostringstream out;
    out << std::setfill('0') << std::setw(4) << t.wYear << '-'
        << std::setw(2) << t.wMonth << '-' << std::setw(2) << t.wDay << 'T'
        << std::setw(2) << t.wHour << ':' << std::setw(2) << t.wMinute << ':'
        << std::setw(2) << t.wSecond << 'Z';
    return out.str();
}

std::string Architecture(WORD arch) {
    switch (arch) {
    case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
    case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
    case PROCESSOR_ARCHITECTURE_ARM64: return "ARM64";
    case PROCESSOR_ARCHITECTURE_ARM: return "ARM";
    default: return "unknown";
    }
}

std::string NetworkCategory(NLM_NETWORK_CATEGORY category) {
    switch (category) {
    case NLM_NETWORK_CATEGORY_PUBLIC: return "Public";
    case NLM_NETWORK_CATEGORY_PRIVATE: return "Private";
    case NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED: return "DomainAuthenticated";
    default: return "Unknown";
    }
}

std::string ServiceState(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED: return "Stopped";
    case SERVICE_START_PENDING: return "StartPending";
    case SERVICE_STOP_PENDING: return "StopPending";
    case SERVICE_RUNNING: return "Running";
    case SERVICE_CONTINUE_PENDING: return "ContinuePending";
    case SERVICE_PAUSE_PENDING: return "PausePending";
    case SERVICE_PAUSED: return "Paused";
    default: return "Unknown";
    }
}

std::string StartType(DWORD type) {
    switch (type) {
    case SERVICE_BOOT_START: return "Boot";
    case SERVICE_SYSTEM_START: return "System";
    case SERVICE_AUTO_START: return "Automatic";
    case SERVICE_DEMAND_START: return "Manual";
    case SERVICE_DISABLED: return "Disabled";
    default: return "Unknown";
    }
}

std::string GetWindowsInfo() {
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    auto ntdll = GetModuleHandleW(L"ntdll.dll");
    auto rtlGetVersion = reinterpret_cast<RtlGetVersionFn>(
        ntdll ? GetProcAddress(ntdll, "RtlGetVersion") : nullptr);
    bool versionOk = rtlGetVersion && rtlGetVersion(&version) == 0;

    SYSTEM_INFO systemInfo{};
    GetNativeSystemInfo(&systemInfo);

    wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD computerNameSize = static_cast<DWORD>(std::size(computerName));
    GetComputerNameW(computerName, &computerNameSize);

    std::ostringstream out;
    out << "{\"ok\":" << (versionOk ? "true" : "false")
        << ",\"productName\":\"Windows\""
        << ",\"version\":" << Quote(versionOk
            ? std::to_string(version.dwMajorVersion) + "." +
              std::to_string(version.dwMinorVersion) : "unknown")
        << ",\"build\":" << (versionOk ? std::to_string(version.dwBuildNumber) : "null")
        << ",\"architecture\":" << Quote(Architecture(systemInfo.wProcessorArchitecture))
        << ",\"computerName\":" << Quote(Utf8(computerName)) << '}';
    return out.str();
}

std::string GetNetworkInfo() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        return "{\"ok\":false,\"error\":" + Quote("COM initialization failed") +
               ",\"items\":[]}";
    }

    INetworkListManager* manager = nullptr;
    hr = CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
                          IID_INetworkListManager,
                          reinterpret_cast<void**>(&manager));
    if (FAILED(hr) || !manager) {
        if (uninitialize) CoUninitialize();
        return "{\"ok\":false,\"error\":" + Quote("Network List Manager unavailable") +
               ",\"items\":[]}";
    }

    IEnumNetworks* networks = nullptr;
    hr = manager->GetNetworks(NLM_ENUM_NETWORK_CONNECTED, &networks);
    std::ostringstream out;
    if (FAILED(hr) || !networks) {
        out << "{\"ok\":false,\"error\":"
            << Quote("Unable to enumerate connected networks") << ",\"items\":[]}";
    } else {
        out << "{\"ok\":true,\"items\":[";
        bool first = true;
        INetwork* network = nullptr;
        ULONG fetched = 0;
        while (networks->Next(1, &network, &fetched) == S_OK) {
            BSTR name = nullptr;
            NLM_NETWORK_CATEGORY category = NLM_NETWORK_CATEGORY_PUBLIC;
            network->GetName(&name);
            HRESULT categoryResult = network->GetCategory(&category);
            if (!first) out << ',';
            first = false;
            out << "{\"name\":" << Quote(name ? Utf8(name) : "")
                << ",\"category\":" << Quote(SUCCEEDED(categoryResult)
                    ? NetworkCategory(category) : "Unknown") << '}';
            if (name) SysFreeString(name);
            network->Release();
        }
        out << "]}";
        networks->Release();
    }
    manager->Release();
    if (uninitialize) CoUninitialize();
    return out.str();
}

std::string GetShares() {
    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    bool first = true;
    DWORD resume = 0;
    do {
        LPBYTE buffer = nullptr;
        DWORD read = 0, total = 0;
        NET_API_STATUS status = NetShareEnum(nullptr, 1, &buffer, MAX_PREFERRED_LENGTH,
                                             &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            if (buffer) NetApiBufferFree(buffer);
            return "{\"ok\":false,\"error\":" + Quote(Win32Error(status)) +
                   ",\"items\":[]}";
        }
        auto entries = reinterpret_cast<SHARE_INFO_1*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            if (!first) out << ',';
            first = false;
            out << "{\"name\":" << Quote(Utf8(entries[i].shi1_netname))
                << ",\"type\":" << entries[i].shi1_type
                << ",\"remark\":" << Quote(Utf8(entries[i].shi1_remark
                    ? entries[i].shi1_remark : L"")) << '}';
        }
        if (buffer) NetApiBufferFree(buffer);
        if (status == NERR_Success) break;
    } while (true);
    out << "]}";
    return out.str();
}

std::string GetServices() {
    const wchar_t* wanted[] = {L"LanmanServer", L"LanmanWorkstation", L"Spooler", L"RpcSs", L"BFE", L"MpsSvc", L"WinDefend", L"FDResPub", L"SSDPSRV", L"upnphost", L"lmhosts", L"Dnscache"};
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return "{\"ok\":false,\"error\":" + Quote(Win32Error(GetLastError())) +
               ",\"items\":[]}";
    }

    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    for (size_t i = 0; i < std::size(wanted); ++i) {
        if (i) out << ',';
        SC_HANDLE service = OpenServiceW(
            scm, wanted[i], SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (!service) {
            const DWORD error = GetLastError();
            out << "{\"name\":" << Quote(Utf8(wanted[i]))
                << ",\"installed\":false,\"error\":"
                << Quote(Win32Error(error)) << '}';
            continue;
        }

        SERVICE_STATUS_PROCESS status{};
        DWORD bytesNeeded = 0;
        const bool statusOk = QueryServiceStatusEx(
            service, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded) != FALSE;

        DWORD configBytes = 0;
        QueryServiceConfigW(service, nullptr, 0, &configBytes);
        std::vector<BYTE> configBuffer(configBytes);
        DWORD startType = 0;
        if (!configBuffer.empty()) {
            auto config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configBuffer.data());
            if (QueryServiceConfigW(service, config, configBytes, &configBytes))
                startType = config->dwStartType;
        }

        out << "{\"name\":" << Quote(Utf8(wanted[i]))
            << ",\"installed\":true"
            << ",\"state\":" << Quote(statusOk
                ? ServiceState(status.dwCurrentState) : "Unknown")
            << ",\"startType\":" << Quote(StartType(startType));
        if (!statusOk)
            out << ",\"statusError\":" << Quote(Win32Error(GetLastError()));
        out << '}';
        CloseServiceHandle(service);
    }
    out << "]}";
    CloseServiceHandle(scm);
    return out.str();
}


bool HasTcp445Listener(bool& queryOk) {
    queryOk = false;
    DWORD size = 0;
    DWORD status = GetTcpTable(nullptr, &size, FALSE);
    if (status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR) return false;
    std::vector<BYTE> buffer(size);
    auto table = reinterpret_cast<PMIB_TCPTABLE>(buffer.data());
    status = GetTcpTable(table, &size, FALSE);
    if (status != NO_ERROR) return false;
    queryOk = true;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        if (ntohs(static_cast<u_short>(table->table[i].dwLocalPort)) == 445 &&
            table->table[i].dwState == MIB_TCP_STATE_LISTEN) return true;
    }
    return false;
}

std::string GetSmbConnectivity() {
    bool queryOk = false;
    const bool listening = HasTcp445Listener(queryOk);
    std::ostringstream out;
    out << "{\"port445QueryOk\":" << (queryOk ? "true" : "false")
        << ",\"port445Listening\":" << (listening ? "true" : "false")
        << ",\"firewallRuleQueryOk\":false,\"enabledAllowTcp445InboundRules\":null"
        << ",\"note\":\"Firewall rule enumeration is not yet implemented\"}";
    return out.str();
}

std::string GetPrinters() {
    DWORD needed = 0, returned = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 2,
                  nullptr, 0, &needed, &returned);
    if (needed == 0) {
        DWORD error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_SUCCESS) {
            return "{\"ok\":false,\"error\":" + Quote(Win32Error(error)) +
                   ",\"items\":[]}";
        }
        return "{\"ok\":true,\"items\":[]}";
    }

    std::vector<BYTE> buffer(needed);
    if (!EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 2,
                       buffer.data(), needed, &needed, &returned)) {
        return "{\"ok\":false,\"error\":" + Quote(Win32Error(GetLastError())) +
               ",\"items\":[]}";
    }

    auto printers = reinterpret_cast<PRINTER_INFO_2W*>(buffer.data());
    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    for (DWORD i = 0; i < returned; ++i) {
        if (i) out << ',';
        out << "{\"name\":" << Quote(Utf8(printers[i].pPrinterName
                ? printers[i].pPrinterName : L""))
            << ",\"shareName\":" << Quote(Utf8(printers[i].pShareName
                ? printers[i].pShareName : L""))
            << ",\"portName\":" << Quote(Utf8(printers[i].pPortName
                ? printers[i].pPortName : L""))
            << ",\"driverName\":" << Quote(Utf8(printers[i].pDriverName
                ? printers[i].pDriverName : L""))
            << ",\"attributes\":" << printers[i].Attributes
            << ",\"status\":" << printers[i].Status << '}';
    }
    out << "]}";
    return out.str();
}

} // namespace

std::string BuildDiagnosticReport() {
    std::ostringstream out;
    out << "{\n"
        << "  \"schemaVersion\": 1,\n"
        << "  \"generatedAtUtc\": " << Quote(NowUtc()) << ",\n"
        << "  \"mode\": \"check\",\n"
        << "  \"readOnly\": true,\n"
        << "  \"windows\": " << GetWindowsInfo() << ",\n"
        << "  \"networks\": " << GetNetworkInfo() << ",\n"
        << "  \"shares\": " << GetShares() << ",\n"
        << "  \"services\": " << GetServices() << ",\n"
        << "  \"smbConnectivity\": " << GetSmbConnectivity() << ",\n"
        << "  \"printers\": " << GetPrinters() << ",\n"
        << "  \"shareSecurity\": " << BuildShareSecurityReport() << ",\n"
        << "  \"printerSecurity\": " << BuildPrinterSecurityReport() << ",\n"
        << "  \"systemSecurity\": " << BuildSystemSecurityDiagnostics() << "\n"
        << "}\n";
    return out.str();
}

} // namespace winsharesetup
