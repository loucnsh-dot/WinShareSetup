#include "SecurityDiagnostics.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>
#include <winspool.h>

#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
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
            if (ch < 0x20) out << "\\u" << std::hex << std::setw(4)
                << std::setfill('0') << static_cast<unsigned int>(ch) << std::dec;
            else out << static_cast<char>(ch);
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
    std::wstring message = count && buffer ? std::wstring(buffer, count) : L"Unknown error";
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (message.back() == L'\r' ||
        message.back() == L'\n' || message.back() == L' ')) message.pop_back();
    return Utf8(message);
}

std::string SidText(PSID sid) {
    LPWSTR sidText = nullptr;
    if (!sid || !ConvertSidToStringSidW(sid, &sidText))
        return "SID:unresolved";
    std::string result = "SID:" + Utf8(sidText);
    LocalFree(sidText);
    return result;
}

std::string AccountName(PSID sid) {
    DWORD nameSize = 0, domainSize = 0;
    SID_NAME_USE use{};
    LookupAccountSidW(nullptr, sid, nullptr, &nameSize, nullptr, &domainSize, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return SidText(sid);

    std::vector<wchar_t> name(nameSize);
    std::vector<wchar_t> domain(domainSize ? domainSize : 1);
    if (!LookupAccountSidW(nullptr, sid, name.data(), &nameSize,
        domain.data(), &domainSize, &use)) {
        return SidText(sid);
    }
    std::wstring full;
    if (domainSize && domain[0]) {
        full.assign(domain.data());
        full += L"\\";
    }
    full += name.data();
    return Utf8(full);
}

std::string MaskHex(DWORD mask) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << mask;
    return out.str();
}

DWORD MappedMask(DWORD mask, const char* kind) {
    GENERIC_MAPPING mapping{};
    if (std::string(kind) == "file") {
        mapping = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    } else if (std::string(kind) == "printer") {
        mapping = {STANDARD_RIGHTS_READ | PRINTER_ACCESS_USE,
                   STANDARD_RIGHTS_WRITE | PRINTER_ACCESS_USE,
                   STANDARD_RIGHTS_EXECUTE | PRINTER_ACCESS_USE,
                   PRINTER_ALL_ACCESS};
    } else {
        return mask;
    }
    MapGenericMask(&mask, &mapping);
    return mask;
}

std::string Rights(DWORD mask, const char* kind) {
    mask = MappedMask(mask, kind);
    std::vector<std::string> values;
    if (std::string(kind) == "share") {
        if ((mask & ACCESS_ALL) == ACCESS_ALL) {
            values.emplace_back("All");
        } else {
            if (mask & ACCESS_READ) values.emplace_back("Read");
            if (mask & ACCESS_WRITE) values.emplace_back("Write");
            if (mask & ACCESS_CREATE) values.emplace_back("Create");
            if (mask & ACCESS_EXEC) values.emplace_back("Execute");
            if (mask & ACCESS_DELETE) values.emplace_back("Delete");
            if (mask & ACCESS_ATRIB) values.emplace_back("ReadAttributes");
            if (mask & ACCESS_PERM) values.emplace_back("ChangePermissions");
        }
    } else if (std::string(kind) == "printer") {
        if (mask == 0x000F0030) values.emplace_back("ManageDocuments");
        if (mask & PRINTER_ACCESS_USE) values.emplace_back("Print");
        if (mask & PRINTER_ACCESS_ADMINISTER) values.emplace_back("ManagePrinter");
        if (mask & DELETE) values.emplace_back("Delete");
        if (mask & READ_CONTROL) values.emplace_back("ReadPermissions");
        if (mask & WRITE_DAC) values.emplace_back("ChangePermissions");
        if (mask & WRITE_OWNER) values.emplace_back("TakeOwnership");
    } else {
        if (mask & FILE_READ_DATA) values.emplace_back("ReadData/ListDirectory");
        if (mask & FILE_WRITE_DATA) values.emplace_back("WriteData/CreateFile");
        if (mask & FILE_APPEND_DATA) values.emplace_back("AppendData/CreateSubdirectory");
        if (mask & FILE_EXECUTE) values.emplace_back("Execute/Traverse");
        if (mask & FILE_DELETE_CHILD) values.emplace_back("DeleteChild");
        if (mask & DELETE) values.emplace_back("Delete");
        if (mask & READ_CONTROL) values.emplace_back("ReadPermissions");
        if (mask & WRITE_DAC) values.emplace_back("ChangePermissions");
        if (mask & WRITE_OWNER) values.emplace_back("TakeOwnership");
    }
    std::ostringstream out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i) out << ',';
        out << Quote(values[i]);
    }
    return "[" + out.str() + "]";
}

std::string AceFlagNames(BYTE flags) {
    std::vector<std::string> names;
    if (flags & OBJECT_INHERIT_ACE) names.emplace_back("ObjectInherit");
    if (flags & CONTAINER_INHERIT_ACE) names.emplace_back("ContainerInherit");
    if (flags & NO_PROPAGATE_INHERIT_ACE) names.emplace_back("NoPropagateInherit");
    if (flags & INHERIT_ONLY_ACE) names.emplace_back("InheritOnly");
    if (flags & INHERITED_ACE) names.emplace_back("Inherited");
    if (flags & SUCCESSFUL_ACCESS_ACE_FLAG) names.emplace_back("SuccessfulAccess");
    if (flags & FAILED_ACCESS_ACE_FLAG) names.emplace_back("FailedAccess");
    std::ostringstream out;
    for (size_t i = 0; i < names.size(); ++i) {
        if (i) out << ',';
        out << Quote(names[i]);
    }
    return "[" + out.str() + "]";
}

std::string DescribeAcl(PSECURITY_DESCRIPTOR descriptor, const char* kind) {
    if (!descriptor || !IsValidSecurityDescriptor(descriptor))
        return "{\"ok\":false,\"error\":\"Missing or invalid security descriptor\",\"entries\":[]}";

    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted))
        return "{\"ok\":false,\"error\":\"GetSecurityDescriptorDacl failed\",\"entries\":[]}";

    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    GetSecurityDescriptorControl(descriptor, &control, &revision);

    std::ostringstream out;
    out << "{\"ok\":true,\"daclPresent\":" << (present ? "true" : "false")
        << ",\"nullDacl\":" << ((present && dacl == nullptr) ? "true" : "false")
        << ",\"protected\":" << ((control & SE_DACL_PROTECTED) ? "true" : "false")
        << ",\"entries\":[";

    if (present && dacl) {
        ACL_SIZE_INFORMATION info{};
        if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
            return "{\"ok\":false,\"error\":\"GetAclInformation failed\",\"entries\":[]}";
        for (DWORD i = 0; i < info.AceCount; ++i) {
            LPVOID rawAce = nullptr;
            if (!GetAce(dacl, i, &rawAce)) continue;
            auto header = static_cast<ACE_HEADER*>(rawAce);
            DWORD mask = 0;
            PSID sid = nullptr;
            const char* aceType = "Other";
            if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                auto ace = static_cast<ACCESS_ALLOWED_ACE*>(rawAce);
                mask = ace->Mask;
                sid = reinterpret_cast<PSID>(&ace->SidStart);
                aceType = "Allow";
            } else if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
                auto ace = static_cast<ACCESS_DENIED_ACE*>(rawAce);
                mask = ace->Mask;
                sid = reinterpret_cast<PSID>(&ace->SidStart);
                aceType = "Deny";
            } else if (header->AceType == SYSTEM_AUDIT_ACE_TYPE) {
                auto ace = static_cast<SYSTEM_AUDIT_ACE*>(rawAce);
                mask = ace->Mask;
                sid = reinterpret_cast<PSID>(&ace->SidStart);
                aceType = "Audit";
            }
            if (i) out << ',';
            out << "{\"type\":" << Quote(aceType)
                << ",\"principal\":" << Quote(sid ? AccountName(sid) : "Unsupported ACE")
                << ",\"mask\":" << Quote(MaskHex(mask))
                << ",\"rights\":" << Rights(mask, kind)
                << ",\"flags\":" << static_cast<unsigned int>(header->AceFlags)
                << ",\"flagNames\":" << AceFlagNames(header->AceFlags)
                << ",\"aceTypeCode\":" << static_cast<unsigned int>(header->AceType) << '}';
        }
    }
    out << "]}";
    return out.str();
}

std::string SharePermissions(const wchar_t* shareName, std::wstring& path) {
    LPBYTE buffer = nullptr;
    NET_API_STATUS status = NetShareGetInfo(nullptr, const_cast<LPWSTR>(shareName), 502, &buffer);
    if (status != NERR_Success || !buffer) {
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(status)) + "}";
    }
    auto info = reinterpret_cast<SHARE_INFO_502*>(buffer);
    if (info->shi502_path) path = info->shi502_path;
    std::string result = DescribeAcl(
        static_cast<PSECURITY_DESCRIPTOR>(info->shi502_security_descriptor), "share");
    NetApiBufferFree(buffer);
    return result;
}

std::string DirectoryPermissions(const std::wstring& path) {
    if (path.empty()) return "{\"ok\":false,\"error\":\"Share path unavailable\"}";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD status = GetNamedSecurityInfoW(
        const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &descriptor);
    if (status != ERROR_SUCCESS)
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(status)) + "}";
    std::string result = DescribeAcl(descriptor, "file");
    LocalFree(descriptor);
    return result;
}

std::string PrinterPermissions(const wchar_t* printerName) {
    PRINTER_DEFAULTSW defaults{};
    defaults.DesiredAccess = READ_CONTROL;
    HANDLE printer = nullptr;
    if (!OpenPrinterW(const_cast<LPWSTR>(printerName), &printer, &defaults))
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(GetLastError())) + "}";

    DWORD needed = 0;
    GetPrinterW(printer, 3, nullptr, 0, &needed);
    if (!needed) {
        DWORD error = GetLastError();
        ClosePrinter(printer);
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(error)) + "}";
    }
    std::vector<BYTE> buffer(needed);
    if (!GetPrinterW(printer, 3, buffer.data(), needed, &needed)) {
        DWORD error = GetLastError();
        ClosePrinter(printer);
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(error)) + "}";
    }
    auto info = reinterpret_cast<PRINTER_INFO_3*>(buffer.data());
    std::string result = DescribeAcl(info->pSecurityDescriptor, "printer");
    ClosePrinter(printer);
    return result;
}

} // namespace

std::string BuildShareSecurityReport() {
    std::ostringstream out;
    out << "{\"ok\":true,\"items\":[";
    bool first = true;
    DWORD resume = 0;
    do {
        LPBYTE buffer = nullptr;
        DWORD read = 0, total = 0;
        NET_API_STATUS status = NetShareEnum(nullptr, 2, &buffer,
            MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            if (buffer) NetApiBufferFree(buffer);
            return "{\"ok\":false,\"error\":" + Quote(ErrorText(status)) + ",\"items\":[]}";
        }
        auto entries = reinterpret_cast<SHARE_INFO_2*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            if (entries[i].shi2_type & STYPE_SPECIAL) continue;
            if (!first) out << ',';
            first = false;
            std::wstring path;
            std::string shareAcl = SharePermissions(entries[i].shi2_netname, path);
            std::string ntfsAcl = DirectoryPermissions(path);
            out << "{\"name\":" << Quote(Utf8(entries[i].shi2_netname))
                << ",\"path\":" << Quote(Utf8(path))
                << ",\"shareAcl\":" << shareAcl
                << ",\"ntfsAcl\":" << ntfsAcl << '}';
        }
        if (buffer) NetApiBufferFree(buffer);
        if (status == NERR_Success) break;
    } while (true);
    out << "]}";
    return out.str();
}

std::string BuildPrinterSecurityReport() {
    DWORD needed = 0, returned = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 2,
        nullptr, 0, &needed, &returned);
    if (!needed) return "{\"ok\":true,\"items\":[]}";

    std::vector<BYTE> buffer(needed);
    if (!EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 2,
        buffer.data(), needed, &needed, &returned)) {
        return "{\"ok\":false,\"error\":" + Quote(ErrorText(GetLastError())) + ",\"items\":[]}";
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
            << ",\"acl\":" << PrinterPermissions(printers[i].pPrinterName) << '}';
    }
    out << "]}";
    return out.str();
}

} // namespace winsharesetup
