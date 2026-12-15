#pragma once

// IP → 主机名索引：只读取本机 DNS 解析缓存（dnsapi!DnsGetCacheDataTable），
// 普通权限可用、不联网查询、不依赖任何内核驱动。支持 A（IPv4）与 AAAA（IPv6）记录。
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

#include "traffic.h"

namespace ssn {

class DnsIndex {
public:
    // 建议 3~5 秒一次；nowMs 用 steady_clock 毫秒。
    void Poll(std::uint64_t nowMs);
    std::string Lookup(const IpAddr& ip) const;
    std::size_t Count() const;
    // 返回错误文本副本（值语义，避免锁外持有内部字符串指针）。
    std::string Error() const;
    void Clear();

private:
    struct Ent {
        std::string host;
        std::uint64_t expireMs = 0;
    };
    bool LoadApi();
    // 仅查询本机缓存（DNS_QUERY_NO_WIRE_QUERY）的反向 PTR 解析，作为正向缓存未命中时的兜底。
    std::string ResolveReverseLocked(const IpAddr& ip) const;

    mutable std::mutex mu_;
    mutable std::unordered_map<IpAddr, Ent, IpAddrHash> map_;
    void* dnsapi_ = nullptr;
    void* fnGet_ = nullptr;
    void* fnFree_ = nullptr;
    void* fnQuery_ = nullptr;
    bool apiTried_ = false;
    bool apiOk_ = false;
    std::string err_;
    mutable std::uint64_t lastNowMs_ = 0;
    mutable std::uint64_t lastRevTick_ = 0;
    mutable std::unordered_map<IpAddr, std::uint64_t, IpAddrHash> revMiss_;
};

}  // namespace ssn
