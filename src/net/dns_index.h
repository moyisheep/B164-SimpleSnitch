#pragma once

// IP → 主机名索引。
// 1) 正向：Poll() 只读取本机 DNS 解析缓存（dnsapi!DnsGetCacheDataTable），**不联网**；
//    但不再把缓存里的每条 A/AAAA 记录都灌进来，只保留「被 Lookup/Want 关注过」的 IP（按需跟踪），
//    这样 map_ 的规模等于我们真正关心的 IP 数（几十~几百），不会顶满上限，
//    也不再为几千条无关记录构造字符串。
// 2) 反向：后台工作线程用 DnsQuery_W(PTR) **真正联网**解析，异步回填 map_；
//    Lookup() 只登记 + 入队并立即返回当前已知值，绝不阻塞调用方（不再在持锁时做同步查询）。
// 普通权限可用、不依赖任何内核驱动。支持 A（IPv4）与 AAAA（IPv6）记录。
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "traffic.h"

namespace ssn {

class DnsIndex {
public:
    DnsIndex() = default;
    ~DnsIndex();
    DnsIndex(const DnsIndex&) = delete;
    DnsIndex& operator=(const DnsIndex&) = delete;

    // 建议 3~5 秒一次；nowMs 用 steady_clock 毫秒。只读本机缓存，不联网。
    void Poll(std::uint64_t nowMs);
    // 命中返回主机名；未命中时登记关注并把 IP 投给后台 PTR 线程，立即返回当前已知值（可能为空）。
    std::string Lookup(const IpAddr& ip) const;
    // 显式标记某个 IP 值得关注（Lookup 未命中时会自动登记）。
    void Want(const IpAddr& ip);
    std::size_t Count() const;
    // 返回错误文本副本（值语义，避免锁外持有内部字符串指针）。
    std::string Error() const;
    void Clear();
    // 启动后台 PTR 线程；Poll()/Lookup()/Want() 首次调用时也会惰性启动。幂等。
    void Start();
    // 停止并 join 后台线程；幂等。析构时自动调用。
    void Stop();

private:
    struct Ent {
        std::string host;
        std::uint64_t expireMs = 0;
    };

    bool LoadApi() const;
    void EnsureStarted() const;
    void WorkerLoop() const;
    // 真正的 PTR 查询（允许联网）。**调用时不得持有 mu_**。
    std::string QueryPtr(const IpAddr& ip) const;
    // 记录关注时间；超出上限时淘汰最久未查询的。
    void NoteWantedLocked(const IpAddr& ip, std::uint64_t nowMs) const;
    // 满足限流条件时把 IP 投进队列。
    void EnqueueLocked(const IpAddr& ip, std::uint64_t nowMs) const;

    mutable std::mutex mu_;
    mutable std::unordered_map<IpAddr, Ent, IpAddrHash> map_;      // IP → 主机名（含过期时间）
    mutable std::unordered_map<IpAddr, std::uint64_t, IpAddrHash> wanted_;   // IP → 最近查询时刻
    mutable std::unordered_map<IpAddr, std::uint64_t, IpAddrHash> revMiss_;  // IP → 负缓存到期时刻
    mutable std::unordered_map<IpAddr, std::uint64_t, IpAddrHash> revNext_;  // IP → 下次允许发起 PTR 的时刻
    mutable std::deque<IpAddr> queue_;                              // 待解析的 PTR 任务
    mutable std::condition_variable cv_;
    mutable std::mutex startMu_;
    mutable std::thread worker_;
    mutable bool started_ = false;
    mutable bool stop_ = false;
    mutable void* dnsapi_ = nullptr;
    mutable void* fnGet_ = nullptr;
    mutable void* fnFree_ = nullptr;
    mutable void* fnQuery_ = nullptr;
    mutable bool apiTried_ = false;
    mutable bool apiOk_ = false;
    mutable std::string err_;
    mutable std::uint64_t lastNowMs_ = 0;
};

}  // namespace ssn
