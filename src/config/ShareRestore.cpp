#include "ShareRestore.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>

#include <fstream>
#include <filesystem>
#include <sstream>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {
std::string Json(const std::string& s) {
    std::ostringstream o; o << '"';
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o << '\\' << (char)c;
        else if (c == '\n') o << "\\n";
        else if (c == '\r') o << "\\r";
        else if (c == '\t') o << "\\t";
        else if (c < 0x20) { const char* h="0123456789abcdef"; o << "\\u00" << h[c>>4] << h[c&15]; }
        else o << (char)c;
    }
    return o.str() + '"';
}
std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),(int)s.size(),nullptr,0);
    if (!n) return {};
    std::wstring w((size_t)n,L'\0');
    if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),(int)s.size(),w.data(),n)) return {};
    return w;
}
std::string Utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n=WideCharToMultiByte(CP_UTF8,0,w.data(),(int)w.size(),nullptr,0,nullptr,nullptr);
    if (!n) return {};
    std::string s((size_t)n,'\0');
    WideCharToMultiByte(CP_UTF8,0,w.data(),(int)w.size(),s.data(),n,nullptr,nullptr);
    return s;
}
std::string Error(DWORD e) {
    wchar_t* b=nullptr;
    DWORD n=FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER|FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,e,0,reinterpret_cast<LPWSTR>(&b),0,nullptr);
    std::wstring w=n&&b?std::wstring(b,n):L"Windows API error";
    if(b) LocalFree(b);
    while(!w.empty()&&(w.back()==L'\r'||w.back()==L'\n'||w.back()==L' ')) w.pop_back();
    return Utf8(w);
}
bool ReadJsonString(const std::string& json,const std::string& key,std::string& value) {
    const std::string token="\""+key+"\"";
    size_t p=json.find(token);
    if(p==std::string::npos) return false;
    p=json.find(':',p+token.size());
    if(p==std::string::npos) return false;
    p=json.find('"',p+1);
    if(p==std::string::npos) return false;
    ++p; value.clear();
    while(p<json.size()) {
        char c=json[p++];
        if(c=='"') return true;
        if(c!='\\') { value.push_back(c); continue; }
        if(p>=json.size()) return false;
        char e=json[p++];
        switch(e) {
        case '"': value.push_back('"'); break;
        case '\\': value.push_back('\\'); break;
        case '/': value.push_back('/'); break;
        case 'b': value.push_back('\b'); break;
        case 'f': value.push_back('\f'); break;
        case 'n': value.push_back('\n'); break;
        case 'r': value.push_back('\r'); break;
        case 't': value.push_back('\t'); break;
        case 'u': {
            if(p+4>json.size()) return false;
            unsigned v=0;
            for(int i=0;i<4;++i) {
                char h=json[p++]; v<<=4;
                if(h>='0'&&h<='9') v|=h-'0';
                else if(h>='a'&&h<='f') v|=h-'a'+10;
                else if(h>='A'&&h<='F') v|=h-'A'+10;
                else return false;
            }
            if(v>0x7f) return false;
            value.push_back((char)v);
            break;
        }
        default: return false;
        }
    }
    return false;
}
bool CurrentSecuritySddl(const std::wstring& path,std::string& out,std::string& error) {
    PSECURITY_DESCRIPTOR sd=nullptr;
    DWORD e=GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd);
    if(e!=ERROR_SUCCESS){error="读取当前 NTFS DACL 失败："+Error(e);return false;}
    LPWSTR text=nullptr;
    BOOL ok=ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd,SDDL_REVISION_1,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&text,nullptr);
    LocalFree(sd);
    if(!ok){error="转换当前 NTFS DACL 失败："+Error(GetLastError());return false;}
    out=Utf8(text);LocalFree(text);
    return !out.empty();
}
bool ResolveSid(const std::wstring& account,std::vector<BYTE>& sid) {
    DWORD sn=0,dn=0; SID_NAME_USE use{};
    LookupAccountNameW(nullptr,account.c_str(),nullptr,&sn,nullptr,&dn,&use);
    if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!sn) return false;
    sid.resize(sn); std::vector<wchar_t> domain(dn?dn:1);
    return LookupAccountNameW(nullptr,account.c_str(),sid.data(),&sn,domain.data(),&dn,&use)&&use==SidTypeUser;
}
bool IsOnlyExpectedShareAce(PSECURITY_DESCRIPTOR sd,PSID expected) {
    BOOL present=FALSE,defaulted=FALSE; PACL dacl=nullptr;
    if(!GetSecurityDescriptorDacl(sd,&present,&dacl,&defaulted)||!present||!dacl||dacl->AceCount!=1) return false;
    void* raw=nullptr;
    if(!GetAce(dacl,0,&raw)) return false;
    auto header=static_cast<ACE_HEADER*>(raw);
    if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE||header->AceFlags!=0||
       header->AceSize<sizeof(ACCESS_ALLOWED_ACE)) return false;
    auto ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
    const DWORD mask=ace->Mask;
    return (mask==0x001200A9u||mask==0x001301BFu)&&EqualSid(&ace->SidStart,expected)!=FALSE;
}
std::string Fail(const std::string& message) {
    return "{\"ok\":false,\"mode\":\"restore-share\",\"error\":"+Json(message)+"}\n";
}
}

std::string RestoreCreatedShare(const std::string& shareName,const std::string& account,
                                const std::wstring& backupPath,bool confirmed) {
    if(!confirmed) return Fail("拒绝执行：必须显式提供 --confirm。");
    std::ifstream f(std::filesystem::path(backupPath),std::ios::binary);
    if(!f) return Fail("无法读取备份文件。");
    std::string json((std::istreambuf_iterator<char>(f)),{});
    std::string mode,path,name,sddl,expectedSecurity;
    if(!ReadJsonString(json,"mode",mode)||mode!="create-share-backup"||
       !ReadJsonString(json,"path",path)||!ReadJsonString(json,"shareName",name)||
       !ReadJsonString(json,"ntfsSecurityDescriptorSddl",sddl)||
       !ReadJsonString(json,"expectedNtfsSecurityDescriptorSddl",expectedSecurity))
        return Fail("备份文件格式不正确，或不是 create-share 备份。");
    if(name!=shareName) return Fail("命令中的共享名与备份不一致。");
    auto wpath=Widen(path),wname=Widen(shareName),waccount=Widen(account);
    if(wpath.empty()||wname.empty()||waccount.empty()) return Fail("参数不是有效 UTF-8。");

    std::vector<BYTE> sid;
    if(!ResolveSid(waccount,sid)) return Fail("无法解析指定普通用户账户 SID。");
    LPBYTE buffer=nullptr;
    NET_API_STATUS ns=NetShareGetInfo(nullptr,wname.data(),502,&buffer);
    if(ns!=NERR_Success||!buffer) return Fail("读取当前共享失败："+Error(ns));
    auto info=reinterpret_cast<SHARE_INFO_502*>(buffer);
    const std::wstring currentPath=info->shi502_path?info->shi502_path:L"";
    auto shareSd=static_cast<PSECURITY_DESCRIPTOR>(info->shi502_security_descriptor);
    const bool pathMatches=CompareStringOrdinal(currentPath.c_str(),-1,wpath.c_str(),-1,TRUE)==CSTR_EQUAL;
    const bool aclMatches=shareSd&&IsOnlyExpectedShareAce(shareSd,sid.data());
    NetApiBufferFree(buffer);
    if(!pathMatches) return Fail("当前共享路径与备份路径不一致；拒绝删除共享。");
    if(!aclMatches) return Fail("当前共享 ACL 不是仅包含指定账户的单条 Allow ACE；拒绝删除共享。");

    // A restore must never overwrite NTFS ACL edits made after share creation.
    std::string currentSecurity,error;
    if(!CurrentSecuritySddl(wpath,currentSecurity,error)) return Fail(error);
    if(currentSecurity!=expectedSecurity)
        return Fail("当前 NTFS 所有者、组或 DACL 与创建共享后记录的状态不一致；检测到后续安全描述符变更，拒绝恢复。请先人工检查权限。");

    PSECURITY_DESCRIPTOR restored=nullptr;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(Widen(sddl).c_str(),SDDL_REVISION_1,&restored,nullptr))
        return Fail("备份中的 SDDL 无法解析："+Error(GetLastError()));
    PSID owner=nullptr,group=nullptr; PACL dacl=nullptr; BOOL ownerDefaulted=FALSE,groupDefaulted=FALSE,daclPresent=FALSE,daclDefaulted=FALSE;
    SECURITY_DESCRIPTOR_CONTROL control=0; DWORD revision=0;
    bool partsOk=GetSecurityDescriptorOwner(restored,&owner,&ownerDefaulted)&&
        GetSecurityDescriptorGroup(restored,&group,&groupDefaulted)&&
        GetSecurityDescriptorDacl(restored,&daclPresent,&dacl,&daclDefaulted)&&
        GetSecurityDescriptorControl(restored,&control,&revision);
    if(!partsOk||!daclPresent||!dacl) { LocalFree(restored); return Fail("备份安全描述符不完整或 DACL 缺失；拒绝恢复。"); }
    SECURITY_INFORMATION si=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION|
        ((control&SE_DACL_PROTECTED)?PROTECTED_DACL_SECURITY_INFORMATION:UNPROTECTED_DACL_SECURITY_INFORMATION);
    DWORD e=SetNamedSecurityInfoW(const_cast<LPWSTR>(wpath.c_str()),SE_FILE_OBJECT,si,owner,group,dacl,nullptr);
    LocalFree(restored);
    if(e!=ERROR_SUCCESS) return Fail("恢复 NTFS 安全描述符失败："+Error(e));

    ns=NetShareDel(nullptr,wname.data(),0);
    if(ns!=NERR_Success) return Fail("NTFS ACL 已恢复，但删除共享失败："+Error(ns));
    return "{\n  \"ok\":true,\n  \"mode\":\"restore-share\",\n  \"shareName\":"+Json(shareName)+",\n  \"path\":"+Json(path)+",\n  \"ntfsRestored\":true,\n  \"shareDeleted\":true\n}\n";
}
} // namespace winsharesetup
