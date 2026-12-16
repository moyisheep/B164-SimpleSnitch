#pragma once

// 流量观测层（方案 A）：采集源与拦截后端解耦。
//   ITrafficSource：独立字节源（Windows 为 ETW Microsoft-Windows-Kernel-Network，IPv4 + IPv6）
//   TrafficStore  ：运行时线程消费增量，按 应用 / IP / (应用,IP) / 端口 聚合 + 1 秒速率 + 120 秒历史
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "backend.h"
#include "ring.h"
#include "types.h"

namespace ssn {

// 采集线程 → 运行时线程 的单条增量（POD）。
struct TrafficDelta {
    std::uint32_t pid = 0;
    std::uint8_t proto = 6;  // 6=TCP 17=UDP
    std::uint8_t dir = 0;    // 0=发送(tx) 1=接收(rx)
    std::uint16_t rport = 0;
    IpAddr raddr;
    std::uint32_t bytes = 0;  // 传输层负载字节
};

class ITrafficSource {
public:
    virtual ~ITrafficSource() = default;
    virtual const char* Name() const = 0;
    virtual bool Start() = 0;
    virtual void Stop() = 0;
    virtual bool Running() const = 0;
    virtual const char* Error() const = 0;
    // 运行时线程周期调用：把采集线程环形缓冲里的增量取走。返回本次取出的条数。
    virtual std::size_t Drain(std::vector<TrafficDelta>* out) = 0;
    virtual std::uint64_t Dropped() const = 0;
};

std::unique_ptr<ITrafficSource> MakeTrafficSource();

constexpr int kAppSparkPoints = 24;  // 快照里每应用的趋势点数（覆盖最近 60 秒）

struct TrafficAppRow {
    std::string name;
    std::string path;
    std::uint32_t pid = 0;
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    std::uint64_t txRate = 0;
    std::uint64_t rxRate = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
    std::int64_t lastDay = 0;  // 历史库最后活跃日（日键；纯历史行无会话 tick）
    std::uint32_t ips = 0;    // 去重远端 IP 数
    std::uint32_t flows = 0;  // 判定流数
    std::uint32_t ports = 0;  // 去重远端端口数
    std::uint16_t topPort = 0;
    std::uint16_t topPort2 = 0;
    std::uint32_t sparkRx[kAppSparkPoints] = {};
    std::uint32_t sparkTx[kAppSparkPoints] = {};
};

struct TrafficIpRow {
    std::string ip;
    std::string host;
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    std::uint64_t txRate = 0;
    std::uint64_t rxRate = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
    std::uint32_t apps = 0;
    std::uint32_t portCount = 0;  // 去重远端端口数
    std::uint16_t topPort = 0;
    std::uint16_t topPort2 = 0;
};

struct TrafficPortRow {
    std::uint16_t port = 0;
    std::uint32_t apps = 0;
    std::uint32_t ips = 0;  // 去重远端 IP 数
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    std::uint64_t txRate = 0;
    std::uint64_t rxRate = 0;
    std::uint64_t tcpBytes = 0;
    std::uint64_t udpBytes = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
};

// 详情查询结果（应用 → 目标 IP / 端口；目标 IP → 应用 / 端口）。
struct TrafficAppPortRow {
    std::uint16_t port = 0;
    std::uint64_t bytes = 0;
};

// 全量 (应用, IP) 对与 (应用, 端口) 扁平行，供历史库计算增量。
// appHash = HashKey(应用归一化键)，与 AppEnt::appHash 同源；历史库据此拼整数键，
// 不必再为每一行拼 "appKey|ip" 字符串。
struct TrafficPairFlat {
    std::string appKey;
    std::string appName;
    std::string appPath;
    std::string ipStr;
    std::string host;
    std::uint64_t appHash = 0;
    IpAddr ip;  // 供历史库拼整数键（ip.Hash()），不必再解析 ipStr
    std::uint16_t rport = 0;
    std::uint64_t tx = 0, rx = 0, denied = 0;
};

struct TrafficAppPortFlat {
    std::string appKey;
    std::string appName;
    std::string appPath;
    std::uint64_t appHash = 0;
    std::uint16_t port = 0;
    std::uint64_t bytes = 0;
};

struct TrafficPairRow {
    IpAddr ip;
    std::string ipStr;
    std::string host;
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    std::uint64_t denied = 0;
    std::uint16_t rport = 0;
    std::uint64_t lastTick = 0;
};

struct TrafficAppDetail {
    bool found = false;
    std::string name;
    std::string path;
    std::string key;
    std::uint32_t pid = 0;
    std::uint64_t tx = 0, rx = 0;
    std::uint64_t txRate = 0, rxRate = 0;
    std::uint64_t denied = 0, flows = 0, lastTick = 0;
    std::vector<TrafficPairRow> ips;
    std::vector<TrafficAppPortRow> ports;
};

struct TrafficIpAppRow {
    std::string name;
    std::string path;
    std::uint64_t tx = 0, rx = 0;
    std::uint64_t denied = 0;
};

struct TrafficIpDetail {
    bool found = false;
    std::string ip;
    std::string host;
    std::uint64_t tx = 0, rx = 0;
    std::uint64_t txRate = 0, rxRate = 0;
    std::uint64_t denied = 0, lastTick = 0;
    std::vector<TrafficIpAppRow> apps;
    std::vector<TrafficAppPortRow> ports;
};

// 单线程持有（运行时线程）。字符串键统一小写归一化。
class TrafficStore {
public:
    using HostLookup = std::function<std::string(const IpAddr& ip)>;
    using ProcLookup = std::function<bool(std::uint32_t pid, std::string* path)>;
    using ServiceLookup = std::function<std::string(std::uint32_t pid)>;

    void SetHostLookup(HostLookup fn) { hostLookup_ = std::move(fn); }
    void SetProcLookup(ProcLookup fn) { procLookup_ = std::move(fn); }
    void SetServiceLookup(ServiceLookup fn) { serviceLookup_ = std::move(fn); }

    void Record(const TrafficDelta& d, std::uint64_t now);
    // 引擎判定回调：累计流数/拒绝计数（允许的流量由 Record 负责字节）。
    void NoteFlow(const FlowEvent& ev, const FlowVerdict& v, std::uint64_t now);
    // 周期调用（建议 250~500ms）：结算速率、推进秒级历史。
    void Tick(std::uint64_t now);

    void Reset();

    void CollectApps(std::vector<TrafficAppRow>* out) const;
    void CollectIps(std::vector<TrafficIpRow>* out) const;
    void CollectPorts(std::vector<TrafficPortRow>* out) const;
    void CollectPairs(std::vector<TrafficPairFlat>* out) const;
    void CollectAppPorts(std::vector<TrafficAppPortFlat>* out) const;
    // ident 可为应用完整路径（不区分大小写）、exe 名称或内部 key。
    bool AppDetail(const std::string& ident, TrafficAppDetail* out) const;
    bool IpDetail(const std::string& ipText, TrafficIpDetail* out) const;
    // 某远端端口在本次会话里访问过的去重 IP 与累计字节（降序）。
    void PortIps(std::uint16_t port, std::vector<std::pair<std::string, std::uint64_t>>* out) const;
    // 取进程的真实 exe 路径（复用内部 proc 缓存，未命中才回调 procLookup_）。
    // 连接表写历史时用它补全路径，避免只按 exe 名生成孤儿应用行。
    bool ProcPath(std::uint32_t pid, std::uint64_t now, std::string* path) const;

    std::uint64_t TxRate() const { return txRate_; }
    std::uint64_t RxRate() const { return rxRate_; }
    std::uint64_t TotalTx() const { return totalTx_; }
    std::uint64_t TotalRx() const { return totalRx_; }
    std::uint64_t TcpTx() const { return tcpTx_; }
    std::uint64_t TcpRx() const { return tcpRx_; }
    std::uint64_t UdpTx() const { return udpTx_; }
    std::uint64_t UdpRx() const { return udpRx_; }
    std::uint64_t PeakTxRate() const { return peakTxRate_; }
    std::uint64_t PeakRxRate() const { return peakRxRate_; }
    std::uint64_t DeniedFlows() const { return deniedFlows_; }
    std::size_t HistCount() const { return histCount_; }
    // 按时间从旧到新拷贝最近 n 个采样（字节/秒）。
    void HistCopy(float* rx, float* tx, std::size_t cap) const;

private:
    static constexpr int kAppHistSec = 60;
    // 去重端口 / 去重 IP 集合与端口累计表的上限：防止扫描式端口与长尾 IP 把单行内存撑爆。
    // 超出后不再新增（已有键照常累计），因此 apps/ports/ips 计数在超限后为下界值。
    static constexpr std::size_t kPortBytesCap = 256;

    struct PortCount {
        std::uint16_t port = 0;
        std::uint64_t bytes = 0;
    };
    struct AppEnt {
        std::string key;  // 归一化路径（或 "pid:N"）
        std::string name;
        std::string path;
        std::uint64_t appHash = 0;  // HashKey(key)，建表时算一次，Record 热路径直接复用
        std::uint32_t pid = 0;
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t accTx = 0, accRx = 0;
        std::uint64_t txRate = 0, rxRate = 0;
        std::uint64_t denied = 0;
        std::uint64_t flows = 0;
        std::uint64_t lastTick = 0;
        std::vector<IpAddr> ipList;     // 去重远端 IP（上限 64）
        std::vector<PortCount> ports;   // 端口字节排行（上限 8，按累计值正确维护）
        // 每个远端端口的精确累计字节（上限 kPortBytesCap）：排行只保留 Top-8，
        // 被淘汰端口的累计值必须留在这里，否则后起端口永远追不上早期端口。
        std::unordered_map<std::uint16_t, std::uint64_t> portBytes;
        std::unordered_set<std::uint16_t> portSet;  // 去重远端端口（精确计数，上限 kPortBytesCap）
        float histRx[kAppHistSec] = { 0 };
        float histTx[kAppHistSec] = { 0 };
        std::uint8_t histHead = 0;
        std::uint8_t histCount = 0;
    };
    struct IpEnt {
        IpAddr ip;
        std::string ipStr;  // FormatIp 结果缓存（建表时算一次）
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t accTx = 0, accRx = 0;
        std::uint64_t txRate = 0, rxRate = 0;
        std::uint64_t denied = 0;
        std::uint64_t lastTick = 0;
        std::vector<std::uint64_t> appKeys;
        std::vector<PortCount> ports;
        std::unordered_map<std::uint16_t, std::uint64_t> portBytes;  // 端口精确累计（上限 kPortBytesCap）
        std::unordered_set<std::uint16_t> portSet;  // 去重远端端口（精确计数，上限 kPortBytesCap）
        mutable std::string host;             // DNS 命中缓存（带 TTL，避免每次采集都加锁查询）
        mutable std::uint64_t hostExpireMs = 0;
    };
    struct PortEnt {
        std::uint16_t port = 0;
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t accTx = 0, accRx = 0;
        std::uint64_t txRate = 0, rxRate = 0;
        std::uint64_t tcpBytes = 0, udpBytes = 0;
        std::uint64_t denied = 0;
        std::uint64_t lastTick = 0;
        std::vector<std::uint64_t> appKeys;
        std::unordered_set<IpAddr, IpAddrHash> ipSet;  // 去重远端 IP（精确计数，上限 kPortBytesCap）
    };
    struct PairEnt {
        std::uint64_t appKey = 0;
        IpAddr ip;
        std::string ipStr;
        std::uint16_t rport = 0;
        std::uint64_t tx = 0, rx = 0, denied = 0, lastTick = 0;
        mutable std::string host;
        mutable std::uint64_t hostExpireMs = 0;
    };
    struct ProcEnt {
        std::string path;
        std::string name;
        std::string serviceTag;  // svchost 托管服务短标签，用于把同一 svchost 按服务拆分为多行
        std::uint64_t expireMs = 0;
        // 缓存对应的 AppEnt 槽位（路径键只在首次解析时归一化/哈希一次；槽位被复用后靠哈希校验失效）。
        std::size_t appSlot = 0;
        std::uint64_t appHash = 0;
        bool appValid = false;
    };

    static std::uint64_t HashKey(const std::string& s);
    static std::uint64_t PairKey(std::uint64_t appKey, const IpAddr& ip);
    static std::string BaseName(const std::string& path);
    static void AddUniqueKey(std::vector<std::uint64_t>& v, std::uint64_t key, std::size_t cap);
    static void AddUniqueIp(std::vector<IpAddr>& v, const IpAddr& ip, std::size_t cap);
    // 累加端口字节：all 保存精确累计（上限 kPortBytesCap），v 只保留按累计值排名的 Top-N。
    static void AddPort(std::vector<PortCount>& v, std::unordered_map<std::uint16_t, std::uint64_t>& all,
                        std::uint16_t port, std::uint64_t bytes);
    static void TopPorts(const std::vector<PortCount>& v, std::uint16_t* first, std::uint16_t* second);
    AppEnt* EnsureApp(const std::string& path, std::uint32_t pid, std::uint64_t now,
                      const std::string& serviceTag = std::string());
    AppEnt* EnsureAppForProc(ProcEnt& pe, std::uint32_t pid, std::uint64_t now);
    IpEnt* EnsureIp(const IpAddr& ip, std::uint64_t now);
    PortEnt* EnsurePort(std::uint16_t port, std::uint64_t now);
    ProcEnt& ProcOf(std::uint32_t pid, std::uint64_t now);
    // 主机名缓存（3s TTL）；hostLookup_ 可能加锁查询 DNS 索引，不能在每次 Collect 时都调。
    const std::string& HostFor(const IpAddr& ip, std::string* cache, std::uint64_t* expireMs) const;

    std::vector<AppEnt> apps_;
    std::unordered_map<std::uint64_t, std::size_t> appIdx_;
    std::vector<IpEnt> ips_;
    std::unordered_map<IpAddr, std::size_t, IpAddrHash> ipIdx_;
    std::vector<PortEnt> ports_;
    std::unordered_map<std::uint16_t, std::size_t> portIdx_;
    std::vector<PairEnt> pairs_;
    std::unordered_map<std::uint64_t, std::size_t> pairIdx_;
    std::unordered_map<std::uint32_t, ProcEnt> procCache_;

    HostLookup hostLookup_;
    ProcLookup procLookup_;
    ServiceLookup serviceLookup_;

    std::uint64_t lastTickMs_ = 0;
    std::uint64_t rateMarkMs_ = 0;
    std::uint64_t totalTx_ = 0, totalRx_ = 0;
    std::uint64_t tcpTx_ = 0, tcpRx_ = 0, udpTx_ = 0, udpRx_ = 0;
    std::uint64_t accTx_ = 0, accRx_ = 0;
    std::uint64_t txRate_ = 0, rxRate_ = 0;
    std::uint64_t peakTxRate_ = 0, peakRxRate_ = 0;
    std::uint64_t deniedFlows_ = 0;

    std::uint64_t histMarkMs_ = 0;
    std::uint64_t histAccRx_ = 0, histAccTx_ = 0;
    float histRx_[120] = { 0 };
    float histTx_[120] = { 0 };
    std::size_t histHead_ = 0;
    std::size_t histCount_ = 0;
};

}  // namespace ssn
