#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "types.h"

namespace ssn {

constexpr std::uint64_t SSN_PID_TTL_MS = 30000ull;
constexpr std::uint64_t SSN_PROC_TTL_MS = 300000ull;
constexpr std::size_t SSN_PID_SLOTS = 1024;   // 必须是 2 的幂
constexpr std::size_t SSN_PROC_SLOTS = 64;

struct ProcInfo {
    std::uint32_t pid = 0;
    std::string path;      // UTF-8 镜像全路径
    std::string signature; // 证书主题显示名，空=未签名或取不到
    std::string ownerSid;  // S-1-5-21-...
    bool ok = false;       // path 可用
};

std::uint64_t FlowTupleKey(std::uint8_t proto, Ipv4 laddr, std::uint16_t lport,
                           Ipv4 raddr, std::uint16_t rport);
std::uint64_t HashPathLower(const std::string& path);

// 四元组 -> PID 的 TTL 表。
class PidCache {
public:
    PidCache();
    bool Get(std::uint64_t key, std::uint64_t nowMs, std::uint32_t* pid);
    void Put(std::uint64_t key, std::uint32_t pid, std::uint64_t ttlMs);
    void Clear();
    std::uint64_t Hits() const { return hits_; }

private:
    struct Ent {
        std::uint64_t key;
        std::uint32_t pid;
        std::uint64_t expire;
    };
    static constexpr std::size_t kProbe = 4;

    Ent ents_[SSN_PID_SLOTS];
    std::uint64_t hits_;
    std::uint64_t lookups_;
};

// PID -> 路径/签名/SID 的 TTL 表。QueryFullProcessImageNameW 与证书查询都很贵，
// 每个新连接都做一次会把捕获线程拖垮。
class ProcInfoCache {
public:
    ProcInfoCache();
    bool Get(std::uint32_t pid, std::uint64_t nowMs, ProcInfo* out);
    void Put(std::uint32_t pid, const ProcInfo& info, std::uint64_t ttlMs);
    void Clear();

private:
    struct Ent {
        std::uint32_t pid;
        std::uint64_t expire;
        ProcInfo info;
    };

    Ent ents_[SSN_PROC_SLOTS];
};

// 出站四元组反查拥有进程。WinDivert 与 iphlpapi 对字节序的解释不统一，
// 内部对两种序都尝试；laddr 为 0.0.0.0 绑定时放宽匹配（WFP 事件不带 pid 时兜底）。
bool QueryOwnerPid(std::uint8_t proto, Ipv4 laddr, std::uint16_t lport,
                   Ipv4 raddr, std::uint16_t rport, std::uint32_t* pid);

// IPv6 版本：地址为网络字节序的 16 字节。查不到返回 false。
bool QueryOwnerPid6(std::uint8_t proto, const std::uint8_t* laddr16, std::uint16_t lport,
                    const std::uint8_t* raddr16, std::uint16_t rport, std::uint32_t* pid);

// 取镜像路径、发布者显示名、SID。失败只留空字段，不抛异常。
bool QueryProcInfo(std::uint32_t pid, ProcInfo* out);

// 进程详情：发布者签名、父进程、命令行、svchost 托管服务（无权限读取的字段留空）。
struct ProcDetail {
    std::string publisher;
    std::string parentName;
    std::string cmdline;
    std::string services;  // svchost 托管服务，多个用 "; " 连接
    int sigState = 0;      // 0 未签名/未知 1 签名有效 2 签名无效
    bool ok = false;
};
std::string QueryPublisherForFile(const std::string& pathUtf8, int* sigState);
bool QueryProcessServices(std::uint32_t pid, std::string* out);
std::string QueryProcessServiceTag(std::uint32_t pid);
bool QueryProcDetail(std::uint32_t pid, ProcDetail* out);

// 程序友好名：读 PE 版本资源里的 FileDescription（其次 ProductName）。
// 例如 "C:\...\chrome.exe" → "Google Chrome"。取不到返回空串，调用方应回退到 exe 基名。
// 结果按路径缓存（版本资源不会变），并发安全。
std::string QueryFriendlyNameForFile(const std::string& pathUtf8);

// 进程是否仍存活。pid==0 恒为 false。只做存在性判断，不校验 PID 复用
// （PID 复用窗口极短，且调用方只用于「运行中/已退出」的展示级判断）。
bool IsProcessAlive(std::uint32_t pid);

// 按镜像路径判断是否仍有进程在运行（用于历史行没有 PID 时推断运行状态）。
// 内部用进程快照 + 短 TTL 缓存，避免每帧枚举全系统进程。
bool IsPathRunning(const std::string& pathUtf8);

// 进程存活检测的快照缓存 TTL（毫秒）。调用方一般不需要关心，仅供测试与诊断。
constexpr std::uint64_t SSN_ALIVE_TTL_MS = 2000ull;

}  // namespace ssn
