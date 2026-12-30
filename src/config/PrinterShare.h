#pragma once
#include <string>
namespace winsharesetup {
std::string BuildPrinterSharePlan(const std::string& printerName,const std::string& shareName,const std::string& account);
std::string CreatePrinterShare(const std::string& printerName,const std::string& shareName,const std::string& account,const std::wstring& backupPath,bool confirmed);
std::string RestorePrinterShare(const std::string& printerName,const std::wstring& backupPath,bool confirmed);
}