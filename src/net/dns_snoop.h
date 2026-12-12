#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "ring.h"
#include "types.h"

namespace ssn {

constexpr std::size_t SSN_DNS_CAP = 4096;      // 表容量上限，超了先清过期再挤掉一条
constexpr std::uint64_t SSN_DNS_TTL_MIN = 30ull;
constexpr std::uint64_t SSN_DNS_TTL_MAX = 14400ull;
constexpr std::uint64_t SSN_SNI_TTL = 3600ull;  // SNI 没有 TTL，按 1 小时记

// 独立 WinDivert SNIFF 句柄旁路观察 DNS 应答（可选加 443 出站 ClientHello），
// 维护 IP→域名表。只复制不扣包，打不开句柄就退化成空表，弹窗显示裸 IP。
// 需要 WinDivert 2.2.2 的多实例支持；主后端仍是唯一的拦截句柄。
class DnsSnoop {
public:
    DnsSnoop() = default;
    ~DnsSnoop();

    DnsSnoop(const DnsSnoop&) = delete;
    DnsSnoop& operator=(const DnsSnoop&) = delete;

    // withSni=true 时同时过滤出站 443 取 SNI（CDN/DoH 场景兜底）。
    bool Start(bool withSni, std::string* err);
    void Stop();
    bool Running() const { return running_.load(std::memory_order_acquire); }

    // 命中且未过期则填 out 返回 true；后端线程建 Flow 时每连接调一次。
    bool Lookup(Ipv4 ip, std::string* out) const;

    std::size_t Count() const;

    // ttlSec 会被夹到 [SSN_DNS_TTL_MIN, SSN_DNS_TTL_MAX]。
    void Put(Ipv4 ip, const std::string& host, std::uint64_t ttlSec);

private:
    struct Entry {
        std::string host;
        std::uint64_t expireMs = 0;
    };

    void ThreadMain();
    void IngestDns(const unsigned char* d, unsigned n);
    void IngestSni(const unsigned char* d, unsigned n, Ipv4 peer);
    void PurgeLocked(std::uint64_t now);

    mutable std::mutex mu_;
    std::unordered_map<Ipv4, Entry> byIp_;
    mutable std::atomic<std::uint64_t> hits_{ 0 };
    std::atomic<bool> running_{ false };
    StopSignal stop_;
    std::thread th_;
    void* handle_ = nullptr;
    bool withSni_ = false;
};

}  // namespace ssn
