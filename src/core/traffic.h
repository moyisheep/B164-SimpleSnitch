#pragma once

// 流量观测层（方案 A）：采集源与拦截后端解耦。
//   ITrafficSource：独立字节源（Windows 为 ETW Microsoft-Windows-Kernel-Network）
//   TrafficStore  ：运行时线程消费增量，按 应用 / IP / (应用,IP) / 端口 聚合 + 1 秒速率 + 120 秒历史
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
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
    std::uint16_t pad = 0;
    std::uint32_t raddr = 0;  // 主机序 IPv4
    std::uint16_t rport = 0;
    std::uint16_t pad2 = 0;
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
    std::uint32_t ips = 0;    // 去重远端 IP 数
    std::uint32_t flows = 0;  // 判定流数
    std::uint16_t topPort = 0;
    std::uint16_t topPort2 = 0;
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
    std::uint16_t topPort = 0;
    std::uint16_t topPort2 = 0;
};

struct TrafficPortRow {
    std::uint16_t port = 0;
    std::uint32_t apps = 0;
    std::uint64_t tx = 0;
    std::uint64_t rx = 0;
    std::uint64_t tcpBytes = 0;
    std::uint64_t udpBytes = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
};

// 单线程持有（运行时线程）。字符串键统一小写归一化。
class TrafficStore {
public:
    using HostLookup = std::function<std::string(std::uint32_t ip)>;
    using ProcLookup = std::function<bool(std::uint32_t pid, std::string* path)>;

    void SetHostLookup(HostLookup fn) { hostLookup_ = std::move(fn); }
    void SetProcLookup(ProcLookup fn) { procLookup_ = std::move(fn); }

    void Record(const TrafficDelta& d, std::uint64_t now);
    // 引擎判定回调：累计流数/拒绝计数（允许的流量由 Record 负责字节）。
    void NoteFlow(const FlowEvent& ev, const FlowVerdict& v, std::uint64_t now);
    // 周期调用（建议 250~500ms）：结算速率、推进秒级历史。
    void Tick(std::uint64_t now);

    void Reset();

    void CollectApps(std::vector<TrafficAppRow>* out) const;
    void CollectIps(std::vector<TrafficIpRow>* out) const;
    void CollectPorts(std::vector<TrafficPortRow>* out) const;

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
    struct PortCount {
        std::uint16_t port = 0;
        std::uint64_t bytes = 0;
    };
    struct AppEnt {
        std::string key;  // 归一化路径（或 "pid:N"）
        std::string name;
        std::string path;
        std::uint32_t pid = 0;
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t accTx = 0, accRx = 0;
        std::uint64_t txRate = 0, rxRate = 0;
        std::uint64_t denied = 0;
        std::uint64_t flows = 0;
        std::uint64_t lastTick = 0;
        std::vector<std::uint32_t> ipList;  // 去重远端 IP（上限 64）
        std::vector<PortCount> ports;       // 端口字节排行（上限 8）
    };
    struct IpEnt {
        std::uint32_t ip = 0;
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t accTx = 0, accRx = 0;
        std::uint64_t txRate = 0, rxRate = 0;
        std::uint64_t denied = 0;
        std::uint64_t lastTick = 0;
        std::vector<std::uint64_t> appKeys;
        std::vector<PortCount> ports;
    };
    struct PortEnt {
        std::uint16_t port = 0;
        std::uint64_t tx = 0, rx = 0;
        std::uint64_t tcpBytes = 0, udpBytes = 0;
        std::uint64_t denied = 0;
        std::uint64_t lastTick = 0;
        std::vector<std::uint64_t> appKeys;
    };
    struct PairEnt {
        std::uint64_t appKey = 0;
        std::uint32_t ip = 0;
        std::uint64_t tx = 0, rx = 0, denied = 0, lastTick = 0;
    };
    struct ProcEnt {
        std::string path;
        std::string name;
        std::uint64_t expireMs = 0;
    };

    static std::uint64_t HashKey(const std::string& s);
    static std::string BaseName(const std::string& path);
    static void AddUniqueKey(std::vector<std::uint64_t>& v, std::uint64_t key, std::size_t cap);
    static void AddUniqueIp(std::vector<std::uint32_t>& v, std::uint32_t ip, std::size_t cap);
    static void AddPort(std::vector<PortCount>& v, std::uint16_t port, std::uint64_t bytes);
    static void TopPorts(const std::vector<PortCount>& v, std::uint16_t* first, std::uint16_t* second);
    AppEnt* EnsureApp(const std::string& path, std::uint32_t pid, std::uint64_t now);
    IpEnt* EnsureIp(std::uint32_t ip, std::uint64_t now);
    PortEnt* EnsurePort(std::uint16_t port, std::uint64_t now);
    const ProcEnt& ProcOf(std::uint32_t pid, std::uint64_t now);

    std::vector<AppEnt> apps_;
    std::unordered_map<std::uint64_t, std::size_t> appIdx_;
    std::vector<IpEnt> ips_;
    std::unordered_map<std::uint32_t, std::size_t> ipIdx_;
    std::vector<PortEnt> ports_;
    std::unordered_map<std::uint16_t, std::size_t> portIdx_;
    std::vector<PairEnt> pairs_;
    std::unordered_map<std::uint64_t, std::size_t> pairIdx_;
    std::unordered_map<std::uint32_t, ProcEnt> procCache_;

    HostLookup hostLookup_;
    ProcLookup procLookup_;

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
