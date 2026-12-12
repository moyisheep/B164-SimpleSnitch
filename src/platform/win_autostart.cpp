#include "win_autostart.h"

// winsock2 æ©äº windows.h ç± CMake ç /FI win_prelude.h ä¿è¯ï¼è¿éæ¾å¼åä¹æ å®³ã
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>

#include <cstdio>

#include "log.h"

namespace ssn {
namespace {

const wchar_t* const kRunKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const wchar_t* const kRunValue = L"SimpleSnitch";

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((std::size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

void SetErr(std::string* err, const char* msg) {
    if (err) *err = msg;
}

}  // namespace

std::string ExePathUtf8() {
    wchar_t buf[4096];
    const DWORD n = GetModuleFileNameW(nullptr, buf, 4096);
    if (n == 0 || n >= 4096) return std::string();
    char out[8192];
    const int m = WideCharToMultiByte(CP_UTF8, 0, buf, (int)n, out, sizeof(out) - 1, nullptr,
                                      nullptr);
    if (m <= 0) return std::string();
    out[m] = '\0';
    return std::string(out);
}

bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el;
    std::memset(&el, 0, sizeof(el));
    DWORD cb = sizeof(el);
    const BOOL ok = GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &cb);
    CloseHandle(tok);
    return ok != FALSE && el.TokenIsElevated != 0;
}

bool AutostartEnabled() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return false;
    DWORD type = 0;
    wchar_t val[512];
    DWORD cb = sizeof(val);
    const LONG r = RegQueryValueExW(key, kRunValue, nullptr, &type, (LPBYTE)val, &cb);
    RegCloseKey(key);
    return r == ERROR_SUCCESS && type == REG_SZ;
}

bool SetAutostart(bool on, std::string* err) {
    SetErr(err, "");
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        SetErr(err, "RegOpenKeyExW(HKCU Run) å¤±è´¥");
        return false;
    }
    LONG r = ERROR_SUCCESS;
    if (on) {
        const std::string exe = ExePathUtf8();
        if (exe.empty()) {
            RegCloseKey(key);
            SetErr(err, "GetModuleFileNameW å¤±è´¥");
            return false;
        }
        // å¸¦ç©ºæ ¼è·¯å¾å¿é¡»æ´ä½å å¼å·ï¼å¦å Run é¡¹è§£æä¼æ­ã
        const std::wstring cmd = L"\"" + Utf8ToWide(exe) + L"\" --minimized";
        r = RegSetValueExW(key, kRunValue, 0, REG_SZ, (const BYTE*)cmd.c_str(),
                           (DWORD)((cmd.size() + 1) * sizeof(wchar_t)));
    } else {
        r = RegDeleteValueW(key, kRunValue);
        if (r == ERROR_FILE_NOT_FOUND) r = ERROR_SUCCESS;  // æ¬æ¥å°±æ²¡æï¼è§ä¸ºæå
    }
    RegCloseKey(key);
    if (r != ERROR_SUCCESS) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "æ³¨åè¡¨åå¥å¤±è´¥ err=%lu", (unsigned long)r);
        SetErr(err, buf);
        return false;
    }
    SSN_LOGI("autostart=%d", on ? 1 : 0);
    return true;
}

bool RelaunchElevated(std::string* err) {
    SetErr(err, "");
    const std::string exe = ExePathUtf8();
    if (exe.empty()) {
        SetErr(err, "exe è·¯å¾ä¸ºç©º");
        return false;
    }
    // æå½åå½ä»¤è¡é argv[0] ä¹åçåæ°åæ ·è½¬ç»æ°å®ä¾ï¼å« --homeï¼ã
    const wchar_t* cl = GetCommandLineW();
    const wchar_t* p = cl ? cl : L"";
    while (*p == L' ') ++p;
    if (*p == L'"') {
        ++p;
        while (*p != L'\0' && *p != L'"') ++p;
        if (*p == L'"') ++p;
    } else {
        while (*p != L'\0' && *p != L' ') ++p;
    }
    while (*p == L' ') ++p;

    const std::wstring wexe = Utf8ToWide(exe);
    SHELLEXECUTEINFOW si;
    std::memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    si.hwnd = nullptr;
    si.lpVerb = L"runas";
    si.lpFile = wexe.c_str();
    si.lpParameters = p;
    si.lpDirectory = nullptr;
    si.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&si)) {
        const DWORD e = GetLastError();
        char buf[120];
        std::snprintf(buf, sizeof(buf), "ShellExecuteExW runas å¤±è´¥ err=%luï¼UAC è¢«æï¼ï¼",
                      (unsigned long)e);
        SetErr(err, buf);
        return false;
    }
    SSN_LOGI("relaunched elevated");
    return true;
}

}  // namespace ssn
