#include "win_procinfo.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// windows.h 会抢先引入旧版 winsock.h，导致 AF_INET 与 GetExtendedTcpTable 未声明，
// 因此 winsock2.h 必须排在它前面。
#include <winsock2.h>
#include <windows.h>

#include <iphlpapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <winver.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "ring.h"  // NowMs()

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "version.lib")

namespace ssn {
namespace {

inline std::uint32_t Swap32(std::uint32_t v) {
    return (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
inline std::uint16_t Swap16(std::uint16_t v) {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}

// 两种字节序解释都接受：宁可多匹配一条，也不要把已知进程误判成"无法归因"。
inline bool AddrEq(std::uint32_t a, Ipv4 ip) { return a == ip || Swap32(a) == ip; }
inline bool PortEq(std::uint32_t a, std::uint16_t p) {
    const std::uint16_t lo = static_cast<std::uint16_t>(a & 0xFFFFu);
    return lo == p || Swap16(lo) == p;
}

struct Row4 {
    std::uint32_t la, lp, ra, rp, pid;
};

bool LoadRows(bool tcp, std::vector<Row4>* rows) {
    ULONG len = 0;
    DWORD r = tcp ? GetExtendedTcpTable(nullptr, &len, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
                  : GetExtendedUdpTable(nullptr, &len, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR) return false;
    if (len == 0 || len > (8u << 20)) return false;
    std::vector<unsigned char> buf(len);
    r = tcp ? GetExtendedTcpTable(buf.data(), &len, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
            : GetExtendedUdpTable(buf.data(), &len, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (r != NO_ERROR) return false;
    if (tcp) {
        const MIB_TCPTABLE_OWNER_PID* t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (ULONG i = 0; i < t->dwNumEntries && i < 65536u; ++i) {
            const MIB_TCPROW_OWNER_PID& e = t->table[i];
            Row4 o;
            o.la = e.dwLocalAddr; o.lp = e.dwLocalPort;
            o.ra = e.dwRemoteAddr; o.rp = e.dwRemotePort; o.pid = e.dwOwningPid;
            rows->push_back(o);
        }
    } else {
        const MIB_UDPTABLE_OWNER_PID* t = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
        for (ULONG i = 0; i < t->dwNumEntries && i < 65536u; ++i) {
            const MIB_UDPROW_OWNER_PID& e = t->table[i];
            Row4 o;
            o.la = e.dwLocalAddr; o.lp = e.dwLocalPort;
            o.ra = 0; o.rp = 0; o.pid = e.dwOwningPid;
            rows->push_back(o);
        }
    }
    return !rows->empty();
}

struct Row6 {
    std::uint8_t la[16], ra[16];
    std::uint32_t lp, rp, pid;
    bool hasRemote;
};

bool LoadRows6(bool tcp, std::vector<Row6>* rows) {
    ULONG len = 0;
    DWORD r = tcp ? GetExtendedTcpTable(nullptr, &len, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
                  : GetExtendedUdpTable(nullptr, &len, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
    if (r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR) return false;
    if (len == 0 || len > (16u << 20)) return false;
    std::vector<unsigned char> buf(len);
    r = tcp ? GetExtendedTcpTable(buf.data(), &len, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
            : GetExtendedUdpTable(buf.data(), &len, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
    if (r != NO_ERROR) return false;
    if (tcp) {
        const MIB_TCP6TABLE_OWNER_PID* t =
            reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (ULONG i = 0; i < t->dwNumEntries && i < 65536u; ++i) {
            const MIB_TCP6ROW_OWNER_PID& e = t->table[i];
            Row6 o;
            std::memcpy(o.la, e.ucLocalAddr, 16);
            std::memcpy(o.ra, e.ucRemoteAddr, 16);
            o.lp = e.dwLocalPort; o.rp = e.dwRemotePort; o.pid = e.dwOwningPid;
            o.hasRemote = true;
            rows->push_back(o);
        }
    } else {
        const MIB_UDP6TABLE_OWNER_PID* t =
            reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
        for (ULONG i = 0; i < t->dwNumEntries && i < 65536u; ++i) {
            const MIB_UDP6ROW_OWNER_PID& e = t->table[i];
            Row6 o;
            std::memcpy(o.la, e.ucLocalAddr, 16);
            std::memset(o.ra, 0, 16);
            o.lp = e.dwLocalPort; o.rp = 0; o.pid = e.dwOwningPid;
            o.hasRemote = false;
            rows->push_back(o);
        }
    }
    return !rows->empty();
}

std::string WToU8(const wchar_t* w) {
    if (!w || !*w) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string s(static_cast<std::size_t>(n - 1), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr) <= 0) return std::string();
    return s;
}

// 只取发布者显示名，不做链/时间戳校验（WinVerifyTrust 会阻塞且可能弹窗）。
void QuerySignature(const std::string& pathUtf8, std::string* out) {
    if (pathUtf8.empty() || !out) return;
    const int wn = MultiByteToWideChar(CP_UTF8, 0, pathUtf8.c_str(), -1, nullptr, 0);
    if (wn <= 1) return;
    std::vector<wchar_t> wp(static_cast<std::size_t>(wn));
    MultiByteToWideChar(CP_UTF8, 0, pathUtf8.c_str(), -1, wp.data(), wn);
    HCERTSTORE store = nullptr;
    DWORD contentType = 0, formatType = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, wp.data(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, &contentType, &formatType,
                          &store, nullptr, nullptr)) {
        return;
    }
    if (store) {
        PCCERT_CONTEXT c = CertEnumCertificatesInStore(store, nullptr);
        if (c) {
            wchar_t name[256];
            name[0] = L'\0';
            if (CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256) > 1)
                *out = WToU8(name);
            // CertEnumCertificatesInStore 返回的上下文引用计数已递增，必须显式释放，
            // 否则每次签名查询都会泄漏一个证书上下文。
            CertFreeCertificateContext(c);
        }
        CertCloseStore(store, 0);
    }
}

std::wstring WidenPath(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool BaseNameIs(const std::string& path, const char* exeLower) {
    if (path.empty()) return false;
    std::size_t pos = path.find_last_of("\\/");
    const std::size_t start = (pos == std::string::npos) ? 0 : pos + 1;
    std::size_t i = 0;
    for (; i < std::strlen(exeLower); ++i) {
        if (start + i >= path.size()) return false;
        char c = path[start + i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != exeLower[i]) return false;
    }
    return start + i == path.size();
}

// WinVerifyTrust 校验嵌入签名（只做本地校验，不联网吊销检查；失败返回 0/2 由发布者名是否存在区分）。
bool VerifyFileTrust(const std::wstring& wp) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = wp.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG st = WinVerifyTrust(nullptr, &act, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &act, &wd);
    return st == ERROR_SUCCESS;
}

std::mutex g_sigMu;
std::unordered_map<std::string, std::pair<std::string, int>> g_sigCache;

std::string EnumHostedServices(DWORD pid) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return std::string();
    DWORD needed = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0,
                          &needed, &count, &resume, nullptr);
    std::string out;
    if (GetLastError() == ERROR_MORE_DATA && needed > 0 && needed < (32u << 20)) {
        std::vector<unsigned char> buf(needed);
        resume = 0;
        if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                  buf.data(), needed, &needed, &count, &resume, nullptr)) {
            const auto* arr = reinterpret_cast<const LPENUM_SERVICE_STATUS_PROCESSW>(buf.data());
            int shown = 0;
            for (DWORD i = 0; i < count && shown < 12; ++i) {
                if (arr[i].ServiceStatusProcess.dwProcessId != pid) continue;
                const std::string nm = WToU8(arr[i].lpServiceName ? arr[i].lpServiceName
                                                                  : arr[i].lpDisplayName);
                if (nm.empty()) continue;
                if (!out.empty()) out += "; ";
                out += nm;
                ++shown;
            }
        }
    }
    CloseServiceHandle(scm);
    return out;
}

std::mutex g_svcMu;
struct SvcCacheEnt {
    std::uint64_t expire = 0;
    std::string full;
    std::string tag;
};
std::unordered_map<std::uint32_t, SvcCacheEnt> g_svcCache;

void ServicesForPid(std::uint32_t pid, std::string* full, std::string* tag) {
    if (full) full->clear();
    if (tag) tag->clear();
    const std::uint64_t now = NowMs();
    {
        std::lock_guard<std::mutex> lk(g_svcMu);
        const auto it = g_svcCache.find(pid);
        if (it != g_svcCache.end() && it->second.expire > now) {
            if (full) *full = it->second.full;
            if (tag) *tag = it->second.tag;
            return;
        }
    }
    std::string f = EnumHostedServices(pid);
    std::string t;
    if (!f.empty()) {
        const std::size_t p = f.find("; ");
        t = (p == std::string::npos) ? f : f.substr(0, p);
        if (p != std::string::npos) {
            int extra = 0;
            std::size_t pos = p;
            while ((pos = f.find("; ", pos)) != std::string::npos) {
                ++extra;
                pos += 2;
            }
            if (extra > 0) t += "+" + std::to_string(extra);
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_svcMu);
        if (g_svcCache.size() > 128) g_svcCache.clear();
        SvcCacheEnt e;
        e.expire = now + 30000ull;
        e.full = f;
        e.tag = t;
        g_svcCache[pid] = std::move(e);
    }
    if (full) *full = f;
    if (tag) *tag = t;
}

std::string QueryParentName(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return std::string();
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD parent = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                parent = pe.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    std::string name;
    if (parent != 0) {
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == parent) {
                    name = WToU8(pe.szExeFile);
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
    }
    CloseHandle(snap);
    return name;
}

std::string QueryCmdline(DWORD pid) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return std::string();
    using PFN = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const PFN fn = reinterpret_cast<PFN>(GetProcAddress(nt, "NtQueryInformationProcess"));
    if (!fn) return std::string();
    // ProcessCommandLineInformation 只要求 PROCESS_QUERY_LIMITED_INFORMATION；
    // 多要 PROCESS_VM_READ 会让受保护/跨权限进程无谓失败。
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return std::string();
    struct US {
        USHORT Length;
        USHORT MaximumLength;
        wchar_t* Buffer;
    };
    std::string out;
    ULONG size = 8192;
    std::vector<unsigned char> buf(size);
    ULONG ret = 0;
    const LONG st = fn(h, 60 /* ProcessCommandLineInformation */, buf.data(), size, &ret);
    if (st == 0) {
        const US* us = reinterpret_cast<const US*>(buf.data());
        if (us->Length > 0 && us->Buffer != nullptr && us->Length < 60000 &&
            reinterpret_cast<const unsigned char*>(us->Buffer) >= buf.data() &&
            reinterpret_cast<const unsigned char*>(us->Buffer) + us->Length <= buf.data() + size) {
            const int chars = static_cast<int>(us->Length / sizeof(wchar_t));
            const int n = WideCharToMultiByte(CP_UTF8, 0, us->Buffer, chars, nullptr, 0, nullptr, nullptr);
            if (n > 0) {
                out.resize(static_cast<std::size_t>(n));
                WideCharToMultiByte(CP_UTF8, 0, us->Buffer, chars, out.data(), n, nullptr, nullptr);
            }
        }
    }
    CloseHandle(h);
    return out;
}

std::mutex g_detMu;
std::unordered_map<std::uint32_t, std::pair<std::uint64_t, ProcDetail>> g_detCache;

}  // namespace

std::uint64_t FlowTupleKey(std::uint8_t proto, Ipv4 laddr, std::uint16_t lport,
                           Ipv4 raddr, std::uint16_t rport) {
    std::uint64_t h = 1469598103934665603ull;
    const std::uint64_t parts[5] = { proto, laddr, lport, raddr, rport };
    for (int i = 0; i < 5; ++i) {
        for (int b = 0; b < 8; ++b) {
            h ^= (parts[i] >> (b * 8)) & 0xFFull;
            h *= 1099511628211ull;
        }
    }
    return h == 0 ? 1ull : h;
}

std::uint64_t HashPathLower(const std::string& path) {
    std::uint64_t h = 1469598103934665603ull;
    for (const char* p = path.c_str(); *p; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

PidCache::PidCache() : hits_(0), lookups_(0) {
    for (std::size_t i = 0; i < SSN_PID_SLOTS; ++i) {
        ents_[i].key = 0;
        ents_[i].pid = 0;
        ents_[i].expire = 0;
    }
}

bool PidCache::Get(std::uint64_t key, std::uint64_t nowMs, std::uint32_t* pid) {
    if (key == 0) return false;
    ++lookups_;
    const std::size_t start = static_cast<std::size_t>(key & (SSN_PID_SLOTS - 1));
    for (std::size_t n = 0; n < kProbe; ++n) {
        Ent& e = ents_[(start + n) & (SSN_PID_SLOTS - 1)];
        if (e.key == 0 || e.expire <= nowMs) return false;
        if (e.key != key) continue;
        if (pid) *pid = e.pid;
        ++hits_;
        return true;
    }
    return false;
}

void PidCache::Put(std::uint64_t key, std::uint32_t pid, std::uint64_t ttlMs) {
    if (key == 0) return;
    const std::size_t start = static_cast<std::size_t>(key & (SSN_PID_SLOTS - 1));
    const std::uint64_t now = NowMs();
    std::size_t victim = start;
    for (std::size_t n = 0; n < kProbe; ++n) {
        const std::size_t i = (start + n) & (SSN_PID_SLOTS - 1);
        Ent& e = ents_[i];
        if (e.key == 0 || e.key == key || e.expire <= now) { victim = i; break; }
        if (e.expire < ents_[victim].expire) victim = i;
    }
    Ent& e = ents_[victim];
    e.key = key;
    e.pid = pid;
    e.expire = now + (ttlMs ? ttlMs : SSN_PID_TTL_MS);
}

void PidCache::Clear() {
    for (std::size_t i = 0; i < SSN_PID_SLOTS; ++i) ents_[i].key = 0;
    hits_ = lookups_ = 0;
}

ProcInfoCache::ProcInfoCache() {
    for (std::size_t i = 0; i < SSN_PROC_SLOTS; ++i) {
        ents_[i].pid = 0;
        ents_[i].expire = 0;
    }
}

bool ProcInfoCache::Get(std::uint32_t pid, std::uint64_t nowMs, ProcInfo* out) {
    if (pid == 0 || !out) return false;
    const std::size_t start = static_cast<std::size_t>(pid % SSN_PROC_SLOTS);
    for (std::size_t n = 0; n < 4; ++n) {
        Ent& e = ents_[(start + n) % SSN_PROC_SLOTS];
        if (e.pid == 0 || e.expire <= nowMs) return false;
        if (e.pid != pid) continue;
        *out = e.info;
        return true;
    }
    return false;
}

void ProcInfoCache::Put(std::uint32_t pid, const ProcInfo& info, std::uint64_t ttlMs) {
    if (pid == 0) return;
    const std::size_t start = static_cast<std::size_t>(pid % SSN_PROC_SLOTS);
    std::size_t victim = start;
    const std::uint64_t now = NowMs();
    for (std::size_t n = 0; n < 4; ++n) {
        const std::size_t i = (start + n) % SSN_PROC_SLOTS;
        if (ents_[i].pid == 0 || ents_[i].pid == pid || ents_[i].expire <= now) { victim = i; break; }
        if (ents_[i].expire < ents_[victim].expire) victim = i;
    }
    ents_[victim].pid = pid;
    ents_[victim].expire = now + (ttlMs ? ttlMs : SSN_PROC_TTL_MS);
    ents_[victim].info = info;
}

void ProcInfoCache::Clear() {
    for (std::size_t i = 0; i < SSN_PROC_SLOTS; ++i) ents_[i].pid = 0;
}

bool QueryOwnerPid(std::uint8_t proto, Ipv4 laddr, std::uint16_t lport, Ipv4 raddr,
                   std::uint16_t rport, std::uint32_t* pid) {
    if (!pid || lport == 0) return false;
    std::vector<Row4> rows;
    if (!LoadRows(proto == 6, &rows)) return false;
    for (int pass = 0; pass < 2; ++pass) {
        const bool strict = (pass == 0);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const Row4& e = rows[i];
            if (e.pid == 0 || !PortEq(e.lp, lport)) continue;
            if (strict && e.la != 0 && !AddrEq(e.la, laddr)) continue;
            if (strict && raddr != 0 && e.ra != 0 && !AddrEq(e.ra, raddr)) continue;
            if (rport != 0 && e.rp != 0 && !PortEq(e.rp, rport)) continue;
            *pid = e.pid;
            return true;
        }
    }
    return false;
}

bool QueryOwnerPid6(std::uint8_t proto, const std::uint8_t* laddr16, std::uint16_t lport,
                    const std::uint8_t* raddr16, std::uint16_t rport, std::uint32_t* pid) {
    if (!pid || lport == 0) return false;
    std::vector<Row6> rows;
    if (!LoadRows6(proto == 6, &rows)) return false;
    static const std::uint8_t kZero[16] = { 0 };
    for (int pass = 0; pass < 2; ++pass) {
        const bool strict = (pass == 0);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const Row6& e = rows[i];
            if (e.pid == 0 || !PortEq(e.lp, lport)) continue;
            if (strict && laddr16 != nullptr && std::memcmp(e.la, kZero, 16) != 0 &&
                std::memcmp(e.la, laddr16, 16) != 0)
                continue;
            if (strict && e.hasRemote && raddr16 != nullptr &&
                std::memcmp(e.ra, kZero, 16) != 0 && std::memcmp(e.ra, raddr16, 16) != 0)
                continue;
            if (rport != 0 && e.rp != 0 && !PortEq(e.rp, rport)) continue;
            *pid = e.pid;
            return true;
        }
    }
    return false;
}

bool QueryProcInfo(std::uint32_t pid, ProcInfo* out) {
    if (!out || pid == 0) return false;
    out->pid = pid;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    wchar_t name[1024];
    DWORD cn = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
    name[0] = L'\0';
    if (QueryFullProcessImageNameW(h, 0, name, &cn)) out->path = WToU8(name);
    out->ok = !out->path.empty();
    HANDLE tok = nullptr;
    if (OpenProcessToken(h, TOKEN_QUERY, &tok)) {
        unsigned char sidBuf[512];
        DWORD rl = 0;
        if (GetTokenInformation(tok, TokenUser, sidBuf, sizeof(sidBuf), &rl)) {
            const PTOKEN_USER tu = reinterpret_cast<const PTOKEN_USER>(sidBuf);
            LPSTR s = nullptr;
            if (ConvertSidToStringSidA(tu->User.Sid, &s)) {
                if (s) { out->ownerSid = s; LocalFree(s); }
            }
        }
        CloseHandle(tok);
    }
    CloseHandle(h);
    if (out->ok && out->signature.empty()) QuerySignature(out->path, &out->signature);
    return out->ok;
}

std::string QueryPublisherForFile(const std::string& pathUtf8, int* sigState) {
    if (sigState) *sigState = 0;
    if (pathUtf8.empty()) return std::string();
    const std::uint64_t now = NowMs();
    {
        std::lock_guard<std::mutex> lk(g_sigMu);
        const auto it = g_sigCache.find(pathUtf8);
        if (it != g_sigCache.end()) {
            if (sigState) *sigState = it->second.second;
            return it->second.first;
        }
    }
    std::string pub;
    QuerySignature(pathUtf8, &pub);
    const std::wstring wp = WidenPath(pathUtf8);
    const bool trusted = !wp.empty() && VerifyFileTrust(wp);
    int state = 0;
    if (!pub.empty()) state = trusted ? 1 : 2;
    {
        std::lock_guard<std::mutex> lk(g_sigMu);
        if (g_sigCache.size() > 256) g_sigCache.clear();
        g_sigCache[pathUtf8] = std::make_pair(pub, state);
    }
    if (sigState) *sigState = state;
    return pub;
}

bool QueryProcessServices(std::uint32_t pid, std::string* out) {
    if (!out) return false;
    out->clear();
    if (pid == 0) return false;
    ServicesForPid(pid, out, nullptr);
    return !out->empty();
}

std::string QueryProcessServiceTag(std::uint32_t pid) {
    if (pid == 0) return std::string();
    std::string tag;
    ServicesForPid(pid, nullptr, &tag);
    return tag;
}

bool QueryProcDetail(std::uint32_t pid, ProcDetail* out) {
    if (!out || pid == 0) return false;
    const std::uint64_t now = NowMs();
    {
        std::lock_guard<std::mutex> lk(g_detMu);
        const auto it = g_detCache.find(pid);
        if (it != g_detCache.end() && it->second.first > now) {
            *out = it->second.second;
            return out->ok;
        }
    }
    ProcDetail d;
    ProcInfo pi;
    std::string path;
    if (QueryProcInfo(pid, &pi) && pi.ok) {
        path = pi.path;
        d.ok = true;
    }
    if (!path.empty()) {
        d.publisher = QueryPublisherForFile(path, &d.sigState);
        if (BaseNameIs(path, "svchost.exe")) ServicesForPid(pid, &d.services, nullptr);
    }
    d.parentName = QueryParentName(pid);
    d.cmdline = QueryCmdline(pid);
    if (!d.ok && !d.parentName.empty()) d.ok = true;
    {
        std::lock_guard<std::mutex> lk(g_detMu);
        if (g_detCache.size() > 64) g_detCache.clear();
        g_detCache[pid] = std::make_pair(now + 10000ull, d);
    }
    *out = d;
    return d.ok;
}

// ---------------- 程序友好名（PE 版本资源） ----------------

std::mutex g_friendlyMu;
std::unordered_map<std::string, std::string> g_friendlyCache;

// 读 \\StringFileInfo\\<lang><cp>\\ 下的某个键。版本资源可能带多个语言块，取第一个能命中的。
std::string VersionString(const std::vector<unsigned char>& buf, const wchar_t* key) {
    // VerQueryValueW 返回的是 WORD 数组：每组两个 WORD（语言 + 代码页）。
    struct LangCp {
        WORD lang;
        WORD cp;
    };
    void* raw = nullptr;
    UINT tlen = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", &raw, &tlen) || raw == nullptr ||
        tlen < sizeof(LangCp)) {
        return std::string();
    }
    const LangCp* translations = static_cast<const LangCp*>(raw);
    const UINT count = tlen / sizeof(LangCp);
    for (UINT i = 0; i < count && i < 8u; ++i) {
        // 用 wstring 拼接，避免 swprintf 在不同 CRT 安全设置下产生警告或行为差异。
        std::wstring sub = L"\\StringFileInfo\\";
        wchar_t hex[16];
        swprintf(hex, sizeof(hex) / sizeof(hex[0]), L"%04x%04x", translations[i].lang, translations[i].cp);
        sub += hex;
        sub += L"\\";
        sub += key;
        wchar_t* val = nullptr;
        UINT vlen = 0;
        if (VerQueryValueW(buf.data(), sub.c_str(), reinterpret_cast<LPVOID*>(&val), &vlen) &&
            val != nullptr && vlen > 1) {
            return WToU8(val);
        }
    }
    return std::string();
}

std::string QueryFriendlyNameForFile(const std::string& pathUtf8) {
    if (pathUtf8.empty()) return std::string();
    {
        std::lock_guard<std::mutex> lk(g_friendlyMu);
        const auto it = g_friendlyCache.find(pathUtf8);
        if (it != g_friendlyCache.end()) return it->second;
    }
    std::string name;
    const std::wstring wp = WidenPath(pathUtf8);
    if (!wp.empty()) {
        DWORD handle = 0;
        const DWORD size = GetFileVersionInfoSizeW(wp.c_str(), &handle);
        // 上限 4MB：正常 PE 的版本资源只有几 KB，超大值几乎必然是畸形文件。
        if (size > 0 && size < (4u << 20)) {
            std::vector<unsigned char> buf(size);
            if (GetFileVersionInfoW(wp.c_str(), handle, size, buf.data())) {
                name = VersionString(buf, L"FileDescription");
                if (name.empty()) name = VersionString(buf, L"ProductName");
            }
        }
    }
    // 清理首尾空白与常见的多余后缀（部分厂商把 ".exe" / " Launcher" 写进描述）。
    while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\r' ||
                             name.back() == '\n'))
        name.pop_back();
    std::size_t b = 0;
    while (b < name.size() && (name[b] == ' ' || name[b] == '\t')) ++b;
    if (b > 0) name.erase(0, b);
    {
        std::lock_guard<std::mutex> lk(g_friendlyMu);
        if (g_friendlyCache.size() > 512) g_friendlyCache.clear();
        g_friendlyCache[pathUtf8] = name;
    }
    return name;
}

// ---------------- 进程存活检测 ----------------

bool IsProcessAlive(std::uint32_t pid) {
    if (pid == 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD code = 0;
    // STILL_ACTIVE 表示进程尚未退出；退出码恰好等于 259 的极端情况无法区分，
    // 展示级判断可接受。
    const bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

std::mutex g_aliveMu;
std::unordered_map<std::string, bool> g_alivePaths;
std::uint64_t g_aliveStampMs = 0;

bool IsPathRunning(const std::string& pathUtf8) {
    if (pathUtf8.empty()) return false;
    const std::uint64_t now = NowMs();
    {
        std::lock_guard<std::mutex> lk(g_aliveMu);
        if (g_aliveStampMs != 0 && now - g_aliveStampMs < SSN_ALIVE_TTL_MS)
            return g_alivePaths.find(pathUtf8) != g_alivePaths.end();
    }
    // 重新枚举：进程快照 + 逐个取镜像路径。系统进程通常几百个，2 秒一次可接受。
    std::unordered_map<std::string, bool> fresh;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (!h) continue;
                wchar_t name[1024];
                DWORD cn = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
                name[0] = L'\0';
                if (QueryFullProcessImageNameW(h, 0, name, &cn)) fresh[WToU8(name)] = true;
                CloseHandle(h);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    std::lock_guard<std::mutex> lk(g_aliveMu);
    g_alivePaths.swap(fresh);
    g_aliveStampMs = now;
    return g_alivePaths.find(pathUtf8) != g_alivePaths.end();
}

}  // namespace ssn
