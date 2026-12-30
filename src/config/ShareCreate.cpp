#include "ShareCreate.h"

#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>

#include <sstream>
#include <cstring>
#include <string>
#include <vector>

namespace winsharesetup {
namespace {
std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (!n) return {};
    std::wstring w((size_t)n, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), w.data(), n)) return {};
    return w;
}
std::string Utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (!n) return {};
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}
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
    o << '"'; return o.str();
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
std::string Fail(const std::string& e, const std::string& backup={}) {
    return "{\"ok\":false,\"mode\":\"create-share\",\"error\":"+Json(e)+
        (backup.empty()?"":",\"backupPath\":"+Json(backup))+"}\n";
}
bool Sddl(PSECURITY_DESCRIPTOR sd,std::string& out) {
    LPWSTR p=nullptr;
    if(!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&p,nullptr)) return false;
    out=Utf8(p); LocalFree(p); return !out.empty();
}
// Compare ACE entries as an unordered multiset. Windows may canonicalize ACE order
// when applying a DACL; the actual ACE bytes (type, flags, mask and SID) must
// nevertheless remain identical, including duplicate ACEs.
bool EquivalentDacl(PSECURITY_DESCRIPTOR expectedSd,PSECURITY_DESCRIPTOR actualSd) {
    BOOL expectedPresent=FALSE,expectedDefaulted=FALSE;
    BOOL actualPresent=FALSE,actualDefaulted=FALSE;
    PACL expectedAcl=nullptr,actualAcl=nullptr;
    if(!GetSecurityDescriptorDacl(expectedSd,&expectedPresent,&expectedAcl,&expectedDefaulted) ||
       !GetSecurityDescriptorDacl(actualSd,&actualPresent,&actualAcl,&actualDefaulted))
        return false;
    if(expectedPresent!=actualPresent) return false;
    if(!expectedPresent) return true;
    if(!expectedAcl||!actualAcl||expectedAcl->AceCount!=actualAcl->AceCount) return false;

    std::vector<bool> matched(actualAcl->AceCount,false);
    for(DWORD i=0;i<expectedAcl->AceCount;++i) {
        void* expectedAce=nullptr;
        if(!GetAce(expectedAcl,i,&expectedAce)) return false;
        const auto* expectedHeader=static_cast<const ACE_HEADER*>(expectedAce);
        bool found=false;
        for(DWORD j=0;j<actualAcl->AceCount;++j) {
            if(matched[j]) continue;
            void* actualAce=nullptr;
            if(!GetAce(actualAcl,j,&actualAce)) return false;
            const auto* actualHeader=static_cast<const ACE_HEADER*>(actualAce);
            if(expectedHeader->AceSize==actualHeader->AceSize &&
               std::memcmp(expectedAce,actualAce,expectedHeader->AceSize)==0) {
                matched[j]=true;
                found=true;
                break;
            }
        }
        if(!found) return false;
    }
    return true;
}
bool Resolve(const std::wstring& account,std::vector<BYTE>& sid,std::string& error) {
    DWORD sn=0,dn=0; SID_NAME_USE use{};
    LookupAccountNameW(nullptr,account.c_str(),nullptr,&sn,nullptr,&dn,&use);
    if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!sn){error="账户解析失败。";return false;}
    sid.resize(sn); std::vector<wchar_t> domain(dn?dn:1);
    if(!LookupAccountNameW(nullptr,account.c_str(),sid.data(),&sn,domain.data(),&dn,&use)){
        error="账户解析失败："+Error(GetLastError());return false;
    }
    if(use!=SidTypeUser||IsWellKnownSid(sid.data(),WinWorldSid)||
       IsWellKnownSid(sid.data(),WinBuiltinGuestsSid)||IsWellKnownSid(sid.data(),WinBuiltinAdministratorsSid)){
        error="目标必须是普通用户账户，不能是 Everyone、Guest 或 Administrators。";return false;
    }
    return true;
}
bool WriteNew(const std::wstring& path,const std::string& data,std::string& error) {
    HANDLE h=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE){error="无法创建备份文件（不会覆盖已有文件）："+Error(GetLastError());return false;}
    DWORD n=0; BOOL ok=WriteFile(h,data.data(),(DWORD)data.size(),&n,nullptr);
    DWORD e=ok?ERROR_SUCCESS:GetLastError(); CloseHandle(h);
    if(!ok||n!=data.size()){DeleteFileW(path.c_str());error="写入备份失败："+Error(e);return false;}
    return true;
}
bool ReadNtfs(const std::wstring& path,PSECURITY_DESCRIPTOR& sd,std::string& sddl,std::string& error) {
    DWORD e=GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        nullptr,nullptr,nullptr,nullptr,&sd);
    if(e!=ERROR_SUCCESS){error="读取目录 ACL 失败："+Error(e);return false;}
    if(!Sddl(sd,sddl)){LocalFree(sd);sd=nullptr;error="转换目录 ACL 失败。";return false;}
    return true;
}
bool BuildSd(PSID sid,DWORD mask,DWORD inheritance,PSECURITY_DESCRIPTOR& sd,std::string& error) {
    EXPLICIT_ACCESSW ea{}; ea.grfAccessPermissions=mask; ea.grfAccessMode=GRANT_ACCESS;
    ea.grfInheritance=inheritance; ea.Trustee.TrusteeForm=TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType=TRUSTEE_IS_USER; ea.Trustee.ptstrName=(LPWSTR)sid;
    PACL acl=nullptr; DWORD e=SetEntriesInAclW(1,&ea,nullptr,&acl);
    if(e!=ERROR_SUCCESS){error="构造 ACL 失败："+Error(e);return false;}
    SECURITY_DESCRIPTOR abs{};
    if(!InitializeSecurityDescriptor(&abs,SECURITY_DESCRIPTOR_REVISION)||
       !SetSecurityDescriptorDacl(&abs,TRUE,acl,FALSE)){
        error="初始化安全描述符失败："+Error(GetLastError());LocalFree(acl);return false;
    }
    DWORD bytes=0; MakeSelfRelativeSD(&abs,nullptr,&bytes);
    if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes){error="计算安全描述符长度失败。";LocalFree(acl);return false;}
    sd=(PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_FIXED,bytes);
    if(!sd||!MakeSelfRelativeSD(&abs,sd,&bytes)){
        error="生成安全描述符失败："+Error(GetLastError());if(sd)LocalFree(sd);sd=nullptr;LocalFree(acl);return false;
    }
    LocalFree(acl);return true;
}
}
std::string CreateFolderShare(const std::string& path,const std::string& shareName,
 const std::string& account,const std::string& access,const std::wstring& backupPath,bool confirmed) {
    if(!confirmed)return Fail("拒绝执行：必须显式提供 --confirm。");
    if(access!="read"&&access!="change")return Fail("权限必须是 read 或 change。");
    auto p=Widen(path), name=Widen(shareName), user=Widen(account);
    if(p.empty()||name.empty()||user.empty()||backupPath.empty())return Fail("参数无效。");
    DWORD attr=GetFileAttributesW(p.c_str());
    if(attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_DIRECTORY)==0)return Fail("目标目录不存在或不是文件夹。");
    LPBYTE existingShare = nullptr;
    NET_API_STATUS existingStatus = NetShareGetInfo(nullptr, name.data(), 2, &existingShare);
    if (existingStatus == NERR_Success) {
        NetApiBufferFree(existingShare);
        return Fail("共享名已存在；不会覆盖现有共享。");
    }
    if (existingStatus != NERR_NetNameNotFound)
        return Fail("检查共享名失败：" + Error(existingStatus));
    std::vector<BYTE> sid;std::string error;
    if(!Resolve(user,sid,error))return Fail(error);
    PSECURITY_DESCRIPTOR oldSd=nullptr;std::string oldSddl;
    if(!ReadNtfs(p,oldSd,oldSddl,error))return Fail(error);
    PSECURITY_DESCRIPTOR newNtfs=nullptr,newShare=nullptr;
    const DWORD ntfsMask=access=="read"?(FILE_GENERIC_READ|FILE_GENERIC_EXECUTE):
        (FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_GENERIC_EXECUTE|DELETE);
    const DWORD shareMask=access=="read"?0x001200A9u:0x001301BFu;
    if(!BuildSd(sid.data(),ntfsMask,SUB_CONTAINERS_AND_OBJECTS_INHERIT,newNtfs,error)||
       !BuildSd(sid.data(),shareMask,NO_INHERITANCE,newShare,error)){
        if(newNtfs)LocalFree(newNtfs);if(newShare)LocalFree(newShare);LocalFree(oldSd);
        return Fail(error,Utf8(backupPath));
    }
    // Preserve the directory's existing DACL and add only the dedicated account.
    BOOL present=FALSE,def=FALSE;PACL oldDacl=nullptr;
    GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
    if(!present||!oldDacl){LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);return Fail("目录 DACL 缺失或为 NULL，拒绝修改。",Utf8(backupPath));}
    EXPLICIT_ACCESSW ea{};ea.grfAccessPermissions=ntfsMask;ea.grfAccessMode=GRANT_ACCESS;
    ea.grfInheritance=SUB_CONTAINERS_AND_OBJECTS_INHERIT;ea.Trustee.TrusteeForm=TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType=TRUSTEE_IS_USER;ea.Trustee.ptstrName=(LPWSTR)sid.data();
    PACL merged=nullptr;DWORD e=SetEntriesInAclW(1,&ea,oldDacl,&merged);
    if(e!=ERROR_SUCCESS){LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);return Fail("合并 NTFS ACL 失败："+Error(e),Utf8(backupPath));}
    SECURITY_DESCRIPTOR_CONTROL ctl=0;DWORD rev=0;GetSecurityDescriptorControl(oldSd,&ctl,&rev);
    SECURITY_DESCRIPTOR expectedDaclSd{};
    if(!InitializeSecurityDescriptor(&expectedDaclSd,SECURITY_DESCRIPTOR_REVISION)||
       !SetSecurityDescriptorDacl(&expectedDaclSd,TRUE,merged,def)) {
        LocalFree(merged);LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        return Fail("生成预期 NTFS DACL 校验值失败。");
    }
    SECURITY_INFORMATION si=DACL_SECURITY_INFORMATION|
      ((ctl&SE_DACL_PROTECTED)?PROTECTED_DACL_SECURITY_INFORMATION:UNPROTECTED_DACL_SECURITY_INFORMATION);
    e=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,merged,nullptr);
    if(e!=ERROR_SUCCESS){LocalFree(merged);LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);return Fail("写入 NTFS ACL 失败："+Error(e),Utf8(backupPath));}
    // Verify that Windows stored exactly the DACL represented in the backup.
    PSECURITY_DESCRIPTOR checkSd=nullptr;
    DWORD checkError=GetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,
        nullptr,nullptr,nullptr,nullptr,&checkSd);
    const bool daclVerified=checkError==ERROR_SUCCESS&&checkSd&&
        EquivalentDacl(&expectedDaclSd,checkSd);
    if(checkSd)LocalFree(checkSd);
    LocalFree(merged);
    if(!daclVerified) {
        GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
        DWORD rollback=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,oldDacl,nullptr);
        LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        return Fail("写入后的 NTFS DACL 与预期校验值不一致，已"+std::string(rollback==ERROR_SUCCESS?"恢复原 ACL":"尝试恢复原 ACL（回滚失败："+Error(rollback)+"）")+"；未创建共享。",Utf8(backupPath));
    }
    // Capture the descriptor Windows actually stored. This avoids predicting
    // inheritance/canonicalization details before the filesystem applies them.
    PSECURITY_DESCRIPTOR actualSd=nullptr;
    std::string actualSecuritySddl;
    DWORD actualError=GetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        nullptr,nullptr,nullptr,nullptr,&actualSd);
    bool actualCaptured=actualError==ERROR_SUCCESS&&actualSd&&Sddl(actualSd,actualSecuritySddl);
    if(actualSd)LocalFree(actualSd);
    if(!actualCaptured) {
        GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
        DWORD rollback=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,oldDacl,nullptr);
        LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        return Fail("无法读取写入后的完整 NTFS 安全描述符，已"+std::string(rollback==ERROR_SUCCESS?"恢复原 ACL":"尝试恢复原 ACL（回滚失败："+Error(rollback)+"）")+"；未创建共享。",Utf8(backupPath));
    }
    const std::string backup =
        "{\n"
        "  \"schemaVersion\":3,\n"
        "  \"mode\":\"create-share-backup\",\n"
        "  \"path\":" + Json(Utf8(p)) + ",\n"
        "  \"shareName\":" + Json(shareName) + ",\n"
        "  \"ntfsSecurityDescriptorSddl\":" + Json(oldSddl) + ",\n"
        "  \"expectedNtfsSecurityDescriptorSddl\":" + Json(actualSecuritySddl) + ",\n"
        "  \"ntfsDaclVerified\":true,\n"
        "  \"expectedSecurityDescriptorCaptured\":true,\n"
        "  \"notes\":\"Expected post-create descriptor is captured from the filesystem after ACL application.\"\n"
        "}\n";
    if(!WriteNew(backupPath,backup,error)) {
        GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
        DWORD rollback=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,oldDacl,nullptr);
        LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        return Fail(error+"；已"+std::string(rollback==ERROR_SUCCESS?"恢复原 ACL":"尝试恢复原 ACL（回滚失败："+Error(rollback)+"）")+"。");
    }
    SHARE_INFO_502 info{};info.shi502_netname=name.data();info.shi502_type=STYPE_DISKTREE;
    info.shi502_max_uses=0xFFFFFFFFu;info.shi502_path=p.data();
    info.shi502_security_descriptor=newShare;
    DWORD parm=0;NET_API_STATUS ns=NetShareAdd(nullptr,502,(LPBYTE)&info,&parm);
    if(ns!=NERR_Success){
        // Restore the original DACL; the share was not created.
        GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
        DWORD rollback=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,oldDacl,nullptr);
        DeleteFileW(backupPath.c_str());
        LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        return Fail("创建 SMB 共享失败，已"+std::string(rollback==ERROR_SUCCESS?"恢复原目录 ACL":"尝试恢复原目录 ACL（回滚失败："+Error(rollback)+"）")+"："+Error(ns));
    }
    // Read the SMB share back from Windows and verify its stored DACL.
    LPBYTE verifyBuffer=nullptr;
    NET_API_STATUS verifyStatus=NetShareGetInfo(nullptr,name.data(),502,&verifyBuffer);
    bool shareAclVerified=false;
    if(verifyStatus==NERR_Success&&verifyBuffer) {
        auto* verifyInfo=reinterpret_cast<SHARE_INFO_502*>(verifyBuffer);
        auto actualShareSd=static_cast<PSECURITY_DESCRIPTOR>(verifyInfo->shi502_security_descriptor);
        shareAclVerified=actualShareSd&&IsValidSecurityDescriptor(actualShareSd)&&
            EquivalentDacl(newShare,actualShareSd);
        NetApiBufferFree(verifyBuffer);
    }
    if(!shareAclVerified) {
        // Do not leave a partially verified share behind.
        NET_API_STATUS deleteStatus=NetShareDel(nullptr,name.data(),0);
        GetSecurityDescriptorDacl(oldSd,&present,&oldDacl,&def);
        DWORD rollback=SetNamedSecurityInfoW(p.data(),SE_FILE_OBJECT,si,nullptr,nullptr,oldDacl,nullptr);
        DeleteFileW(backupPath.c_str());
        LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
        std::string detail="共享已创建，但 SMB ACL 回读验证失败";
        if(verifyStatus!=NERR_Success) detail+="："+Error(verifyStatus);
        else detail+="：Windows 返回的共享安全描述符与预期不一致";
        detail+="；"+std::string(deleteStatus==NERR_Success?"已删除未验证的共享":"删除共享失败："+Error(deleteStatus));
        detail+="；"+std::string(rollback==ERROR_SUCCESS?"已恢复原目录 ACL":"恢复原目录 ACL 失败："+Error(rollback));
        return Fail(detail);
    }
    LocalFree(newNtfs);LocalFree(newShare);LocalFree(oldSd);
    return "{\n  \"ok\":true,\n  \"mode\":\"create-share\",\n  \"readOnly\":false,\n  \"ntfsAclVerified\":true,\n  \"shareAclVerified\":true,\n  \"expectedSecurityDescriptorCaptured\":true,\n  \"shareName\":"+Json(shareName)+",\n  \"account\":"+Json(account)+",\n  \"access\":"+Json(access)+",\n  \"backupPath\":"+Json(Utf8(backupPath))+",\n  \"note\":\"NTFS DACL 与 SMB 共享 DACL 均已从 Windows 回读并验证。\"\n}\n";
}
}
