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
#include <wincrypt.h>

#include <cstring>
#include <vector>

#include "ring.h"  // NowMs()

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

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
        // CertEnumCertificatesInStore 返回的证书归 store 所有，不能单独释放。
        PCCERT_CONTEXT c = CertEnumCertificatesInStore(store, nullptr);
        if (c) {
            wchar_t name[256];
            name[0] = L'\0';
            if (CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256) > 1)
                *out = WToU8(name);
        }
        CertCloseStore(store, 0);
    }
}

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

}  // namespace ssn
