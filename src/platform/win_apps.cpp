#include "win_apps.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>

#include "win_procinfo.h"

namespace ssn {
namespace {

std::string WideToUtf8(const wchar_t* w, int n) {
    if (w == nullptr || n <= 0) return std::string();
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return std::string();
    std::string s(static_cast<std::size_t>(len), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, n, &s[0], len, nullptr, nullptr);
    return s;
}

std::string WideToUtf8(const std::wstring& w) {
    return WideToUtf8(w.c_str(), static_cast<int>(w.size()));
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::string LowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string Trim(const std::string& s) {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

bool EndsWithExe(const std::string& s) {
    if (s.size() < 4) return false;
    const std::string tail = LowerAscii(s.substr(s.size() - 4));
    return tail == ".exe";
}

std::string RegString(HKEY key, const wchar_t* name) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (::RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS) return std::string();
    if ((type != REG_SZ && type != REG_EXPAND_SZ) || bytes == 0 || bytes > (32u * 1024u)) return std::string();
    std::wstring buf(bytes / sizeof(wchar_t) + 1, L'\0');
    DWORD got = bytes;
    if (::RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&buf[0]), &got) != ERROR_SUCCESS)
        return std::string();
    const std::size_t len = wcsnlen(buf.c_str(), buf.size());
    std::string out = WideToUtf8(buf.c_str(), static_cast<int>(len));
    if (type == REG_EXPAND_SZ) {
        wchar_t exp[MAX_PATH * 2];
        const std::wstring w = Utf8ToWide(out);
        const DWORD n = ::ExpandEnvironmentStringsW(w.c_str(), exp, static_cast<DWORD>(std::size(exp)));
        if (n > 0 && n < std::size(exp)) out = WideToUtf8(exp, static_cast<int>(n > 0 ? n - 1 : 0));
    }
    return Trim(out);
}

bool RegIsComponent(HKEY key) {
    DWORD type = 0;
    DWORD v = 0;
    DWORD bytes = sizeof(v);
    if (::RegQueryValueExW(key, L"SystemComponent", nullptr, &type, reinterpret_cast<LPBYTE>(&v), &bytes) !=
        ERROR_SUCCESS)
        return false;
    return type == REG_DWORD && v != 0;
}

// 从 DisplayIcon 里取出可执行文件路径：可能带引号与 ",0" 索引。
std::string ParseIconExe(std::string s) {
    s = Trim(s);
    if (s.empty()) return std::string();
    if (s.front() == '"') {
        const std::size_t e = s.find('"', 1);
        if (e != std::string::npos) s = s.substr(1, e - 1);
    } else {
        const std::size_t comma = s.rfind(',');
        if (comma != std::string::npos) {
            bool num = comma + 1 < s.size();
            for (std::size_t i = comma + 1; i < s.size() && num; ++i)
                if (!std::isdigit(static_cast<unsigned char>(s[i]))) num = false;
            if (num) s = s.substr(0, comma);
        }
    }
    s = Trim(s);
    if (EndsWithExe(s)) return s;
    return std::string();
}

void EnumUninstallKey(HKEY root, const wchar_t* subKey, std::vector<InstalledApp>* out) {
    HKEY h = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) {
        if (::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_32KEY, &h) != ERROR_SUCCESS) return;
    }
    DWORD idx = 0;
    wchar_t nameBuf[512];
    for (;;) {
        DWORD nameLen = static_cast<DWORD>(std::size(nameBuf));
        const LONG rc = ::RegEnumKeyExW(h, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        HKEY sk = nullptr;
        if (::RegOpenKeyExW(h, nameBuf, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
        const std::string display = RegString(sk, L"DisplayName");
        if (!display.empty() && !RegIsComponent(sk)) {
            std::string exe = ParseIconExe(RegString(sk, L"DisplayIcon"));
            if (exe.empty()) {
                const std::string loc = RegString(sk, L"InstallLocation");
                if (!loc.empty()) {
                    const std::string base = LowerAscii(loc);
                    const std::size_t slash = base.find_last_of("\\/");
                    const std::string leaf = (slash == std::string::npos) ? base : base.substr(slash + 1);
                    if (EndsWithExe(leaf)) exe = loc;
                }
            }
            if (!exe.empty()) {
                InstalledApp app;
                app.name = display;
                app.path = exe;
                app.publisher = RegString(sk, L"Publisher");
                out->push_back(std::move(app));
            }
        }
        ::RegCloseKey(sk);
    }
    ::RegCloseKey(h);
}

std::string QueryProcessPath(std::uint32_t pid) {
    HANDLE hp = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp == nullptr) return std::string();
    wchar_t buf[2048];
    DWORD sz = static_cast<DWORD>(std::size(buf));
    std::string out;
    if (::QueryFullProcessImageNameW(hp, 0, buf, &sz)) out = WideToUtf8(buf, static_cast<int>(sz));
    ::CloseHandle(hp);
    return out;
}

std::string BaseNameOf(const std::string& path) {
    const std::size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

}  // namespace

std::vector<std::string> EnumerateRunningProcessPaths() {
    std::vector<std::string> out;
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    std::vector<std::string> seen;
    if (::Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            std::string path = QueryProcessPath(pe.th32ProcessID);
            if (path.empty()) continue;
            const std::string low = LowerAscii(path);
            if (std::find(seen.begin(), seen.end(), low) != seen.end()) continue;
            seen.push_back(low);
            out.push_back(std::move(path));
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    return out;
}

std::vector<InstalledApp> EnumerateApps() {
    std::vector<InstalledApp> installed;
    EnumUninstallKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &installed);
    EnumUninstallKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                     &installed);
    EnumUninstallKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &installed);
    EnumUninstallKey(HKEY_CURRENT_USER, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                     &installed);

    std::vector<InstalledApp> out;
    out.reserve(installed.size() + 64);
    auto indexOf = [&](const std::string& path) -> int {
        const std::string low = LowerAscii(path);
        for (std::size_t i = 0; i < out.size(); ++i) {
            if (LowerAscii(out[i].path) == low) return static_cast<int>(i);
        }
        return -1;
    };
    for (InstalledApp& a : installed) {
        if (a.path.empty()) continue;
        const int idx = indexOf(a.path);
        if (idx >= 0) {
            if (out[static_cast<std::size_t>(idx)].publisher.empty()) out[static_cast<std::size_t>(idx)].publisher = a.publisher;
            continue;
        }
        out.push_back(std::move(a));
    }
    for (const std::string& path : EnumerateRunningProcessPaths()) {
        const int idx = indexOf(path);
        if (idx >= 0) {
            out[static_cast<std::size_t>(idx)].running = true;
            continue;
        }
        InstalledApp app;
        app.path = path;
        const std::string friendly = QueryFriendlyNameForFile(path);
        app.name = friendly.empty() ? BaseNameOf(path) : friendly;
        app.running = true;
        out.push_back(std::move(app));
    }
    std::sort(out.begin(), out.end(), [](const InstalledApp& a, const InstalledApp& b) {
        const std::string la = LowerAscii(a.name);
        const std::string lb = LowerAscii(b.name);
        if (la != lb) return la < lb;
        return LowerAscii(a.path) < LowerAscii(b.path);
    });
    return out;
}

}  // namespace ssn
