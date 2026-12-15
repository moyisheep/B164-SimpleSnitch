// 系统连接表轮询（iphlpapi）。标准用户可读，不需要管理员，也不加载任何驱动。
// 取到的地址/端口是网络字节序，这里统一转成 core 约定的主机序（Ipv4 高字节在前）。
#include "conntab.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <vector>

#include "ring.h"

#pragma comment(lib, "iphlpapi.lib")

namespace ssn {
namespace {

constexpr std::size_t kMaxRows = 8192;      // 行数上限，超出只保留前 N 行
constexpr std::size_t kNameCap = 2048;      // pid -> 进程名缓存上限
constexpr std::uint64_t kNameTtlMs = 60000; // 进程可能退出后被复用 pid，1 分钟重取

inline std::uint32_t Ntohl(std::uint32_t v) {
    return (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
inline std::uint16_t Ntohs(std::uint32_t v) {
    return static_cast<std::uint16_t>(((v >> 8) | (v << 8)) & 0xFFFFu);
}

struct NameEnt {
    std::string name;
    std::uint64_t expireMs = 0;
};

// 只在 UI 线程（App::Tick）调用，无需加锁。
std::unordered_map<std::uint32_t, NameEnt>& NameCache() {
    static std::unordered_map<std::uint32_t, NameEnt> cache;
    return cache;
}

std::string BaseName(const wchar_t* path) {
    if (path == nullptr) return std::string();
    std::size_t end = 0;
    while (path[end] != L'\0') ++end;
    std::size_t start = end;
    while (start > 0 && path[start - 1] != L'\\' && path[start - 1] != L'/') --start;
    if (start >= end) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, path + start, static_cast<int>(end - start),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, path + start, static_cast<int>(end - start), &s[0], n, nullptr,
                        nullptr);
    return s;
}

// QueryFullProcessImageNameW 对同会话的普通进程可用；系统/提权进程可能被拒，留空。
std::string QueryName(std::uint32_t pid) {
    if (pid == 0) return std::string();
    std::unordered_map<std::uint32_t, NameEnt>& cache = NameCache();
    const std::uint64_t now = NowMs();
    std::unordered_map<std::uint32_t, NameEnt>::const_iterator it = cache.find(pid);
    if (it != cache.end() && it->second.expireMs > now) return it->second.name;
    if (cache.size() >= kNameCap) {
        for (std::unordered_map<std::uint32_t, NameEnt>::iterator k = cache.begin();
             k != cache.end();) {
            k = (k->second.expireMs <= now) ? cache.erase(k) : std::next(k);
        }
        if (cache.size() >= kNameCap) cache.clear();  // 有界兜底
    }
    std::string name;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h != nullptr) {
        wchar_t buf[1024];
        DWORD n = static_cast<DWORD>(sizeof(buf) / sizeof(buf[0]));
        if (QueryFullProcessImageNameW(h, 0, buf, &n)) name = BaseName(buf);
        CloseHandle(h);
    }
    NameEnt& e = cache[pid];
    e.name = name;
    // 取不到的也缓存，但短一些：进程可能刚启动、句柄权限随后就绪。
    e.expireMs = now + (name.empty() ? 5000ull : kNameTtlMs);
    return name;
}

// 把 IPv6 表里的 16 字节地址转成统一 IpAddr；IPv4-mapped（::ffff:a.b.c.d）归一成 v4。
IpAddr FromV6Bytes(const UCHAR* b) {
    IpAddr a;
    a.v6 = 1;
    std::memcpy(a.b, b, 16);
    bool mapped = true;
    for (int i = 0; i < 10; ++i)
        if (a.b[i] != 0) mapped = false;
    if (mapped && a.b[10] == 0xFF && a.b[11] == 0xFF) {
        IpAddr v4;
        v4.v6 = 0;
        std::memcpy(v4.b, a.b + 12, 4);
        return v4;
    }
    return a;
}

// 复用同一块连接表缓冲区，避免每秒两到四次 2MB 级分配/释放（仅轮询线程使用）。
std::vector<unsigned char>& TableBuf() {
    static thread_local std::vector<unsigned char> buf;
    return buf;
}

bool PollV4(std::vector<ConnRow>* rows) {
    ULONG len = 0;
    DWORD r = GetExtendedTcpTable(nullptr, &len, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR) return false;
    if (len == 0 || len > (16u << 20)) return false;
    std::vector<unsigned char>& buf = TableBuf();
    buf.resize(len);
    r = GetExtendedTcpTable(buf.data(), &len, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (r != NO_ERROR) return false;
    const MIB_TCPTABLE_OWNER_PID* t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (t->dwNumEntries > 65536u) return false;
    for (ULONG i = 0; i < t->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID& e = t->table[i];
        if (e.dwState == MIB_TCP_STATE_LISTEN) continue;  // 监听套接字不是"连接"
        if (rows->size() >= kMaxRows) break;
        ConnRow c;
        c.pid = e.dwOwningPid;
        c.laddr = IpAddr::FromV4(Ntohl(e.dwLocalAddr));
        c.lport = Ntohs(e.dwLocalPort);
        c.raddr = IpAddr::FromV4(Ntohl(e.dwRemoteAddr));
        c.rport = Ntohs(e.dwRemotePort);
        c.state = static_cast<std::uint8_t>(e.dwState);
        rows->push_back(c);
    }
    return true;
}

bool PollV6(std::vector<ConnRow>* rows) {
    ULONG len = 0;
    DWORD r = GetExtendedTcpTable(nullptr, &len, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR) return false;
    if (len == 0 || len > (32u << 20)) return false;
    std::vector<unsigned char>& buf = TableBuf();
    buf.resize(len);
    r = GetExtendedTcpTable(buf.data(), &len, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (r != NO_ERROR) return false;
    const MIB_TCP6TABLE_OWNER_PID* t = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
    if (t->dwNumEntries > 65536u) return false;
    for (ULONG i = 0; i < t->dwNumEntries; ++i) {
        const MIB_TCP6ROW_OWNER_PID& e = t->table[i];
        if (e.dwState == MIB_TCP_STATE_LISTEN) continue;
        if (rows->size() >= kMaxRows) break;
        ConnRow c;
        c.pid = e.dwOwningPid;
        c.laddr = FromV6Bytes(e.ucLocalAddr);
        c.lport = Ntohs(e.dwLocalPort);
        c.raddr = FromV6Bytes(e.ucRemoteAddr);
        c.rport = Ntohs(e.dwRemotePort);
        c.state = static_cast<std::uint8_t>(e.dwState);
        rows->push_back(c);
    }
    return true;
}

}  // namespace

const char* TcpStateName(std::uint8_t s) {
    switch (s) {
    case MIB_TCP_STATE_ESTAB: return "已建立";
    case MIB_TCP_STATE_SYN_SENT: return "连接中";
    case MIB_TCP_STATE_SYN_RCVD: return "半开";
    case MIB_TCP_STATE_FIN_WAIT1: return "关闭中";
    case MIB_TCP_STATE_FIN_WAIT2: return "关闭中";
    case MIB_TCP_STATE_CLOSE_WAIT: return "待关闭";
    case MIB_TCP_STATE_CLOSING: return "关闭中";
    case MIB_TCP_STATE_LAST_ACK: return "关闭中";
    case MIB_TCP_STATE_TIME_WAIT: return "已结束";
    case MIB_TCP_STATE_DELETE_TCB: return "已结束";
    default: return "?";
    }
}

// 进程名补充：OpenProcess 对系统/提权进程可能被拒，用进程快照兜底（不打开进程句柄）。
std::unordered_map<std::uint32_t, std::string> BuildProcessNameMap() {
    std::unordered_map<std::uint32_t, std::string> map;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return map;
    PROCESSENTRY32W pe;
    std::memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            const int n = WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nullptr, 0, nullptr, nullptr);
            if (n > 1) {
                std::string s(static_cast<std::size_t>(n - 1), '\0');
                WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, &s[0], n, nullptr, nullptr);
                map[pe.th32ProcessID] = s;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return map;
}

bool PollConnTable(std::vector<ConnRow>* out) {
    if (out == nullptr) return false;
    // 原地复用 out 的容量，不再每次轮询都新建/销毁一批 ConnRow（含进程名字符串）。
    out->clear();
    const bool ok4 = PollV4(out);
    PollV6(out);  // IPv6 失败不影响 v4 结果
    if (!ok4 && out->empty()) return false;
    // 进程名解析放在整表读完后做：缓存未命中时要开句柄，不能在持有表缓冲时逐行查。
    bool needFallback = false;
    for (std::size_t i = 0; i < out->size(); ++i) {
        (*out)[i].name = QueryName((*out)[i].pid);
        if ((*out)[i].name.empty() && (*out)[i].pid != 0) needFallback = true;
    }
    if (needFallback) {
        const std::unordered_map<std::uint32_t, std::string> names = BuildProcessNameMap();
        for (std::size_t i = 0; i < out->size(); ++i) {
            if (!(*out)[i].name.empty()) continue;
            const auto it = names.find((*out)[i].pid);
            if (it != names.end()) (*out)[i].name = it->second;
        }
    }
    return true;
}

}  // namespace ssn
