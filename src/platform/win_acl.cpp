#include "win_acl.h"

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <string>
#include <vector>

namespace ssn {
namespace {

bool Utf8ToWide(const std::string& s, std::wstring* out) {
    out->clear();
    if (s.empty()) return false;
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return false;
    out->resize(static_cast<std::size_t>(n));
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out->data(), n);
    return true;
}

// 当前进程用户的 SID 字符串（形如 S-1-5-21-...）；失败返回空。
std::wstring CurrentUserSidString() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return std::wstring();
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::wstring out;
    if (len > 0) {
        std::vector<unsigned char> buf(len);
        if (GetTokenInformation(tok, TokenUser, buf.data(), len, &len)) {
            const TOKEN_USER* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
            LPWSTR s = nullptr;
            if (ConvertSidToStringSidW(tu->User.Sid, &s) && s) {
                out = s;
                LocalFree(s);
            }
        }
    }
    CloseHandle(tok);
    return out;
}

// 用受保护的 DACL 覆盖目标对象的安全描述符（不继承父目录 ACE）。
bool ApplyProtectedDacl(const wchar_t* path, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr) || !sd)
        return false;
    BOOL present = FALSE;
    PACL dacl = nullptr;
    BOOL defaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(path), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(sd);
    return ok;
}

}  // namespace

bool HardenFileAcl(const std::string& utf8Path) {
    std::wstring w;
    if (!Utf8ToWide(utf8Path, &w)) return false;
    // 显式授予当前用户（读取令牌 SID，而不是 OW/Owner Rights，后者在提权/组令牌下不总是生效）
    // 完全控制；再保留 SYSTEM 与 Administrators，其他普通用户不可读写。
    const std::wstring sid = CurrentUserSidString();
    std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    // 服务以 SYSTEM 运行时当前用户 SID 就是 SY，避免重复 ACE；管理员组同理。
    if (!sid.empty() && sid != L"S-1-5-18" && sid != L"S-1-5-32-544")
        sddl += L"(A;;FA;;;" + sid + L")";
    else if (sid.empty())
        sddl += L"(A;;FA;;;OW)";
    return ApplyProtectedDacl(w.c_str(), sddl.c_str());
}

bool HardenDirAcl(const std::string& utf8Path) {
    std::wstring w;
    if (!Utf8ToWide(utf8Path, &w)) return false;
    return ApplyProtectedDacl(w.c_str(), L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)");
}

}  // namespace ssn

#else

namespace ssn {
bool HardenFileAcl(const std::string&) { return true; }
bool HardenDirAcl(const std::string&) { return true; }
}  // namespace ssn

#endif
