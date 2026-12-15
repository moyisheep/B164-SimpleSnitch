#pragma once

// IP → 主机名索引：轮询系统 DNS 解析缓存（dnsapi!DnsGetCacheDataTable），
// 普通权限可用、不依赖 WinDivert 驱动。只保留 A 记录（IPv4）。
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ssn {

class DnsIndex {
public:
    // 建议 3~5 秒一次；nowMs 用 steady_clock 毫秒。
    void Poll(std::uint64_t nowMs);
    std::string Lookup(std::uint32_t ip) const;
    std::size_t Count() const;
    const char* Error() const;
    void Clear();

private:
    struct Ent {
        std::string host;
        std::uint64_t expireMs = 0;
    };
    bool LoadApi();

    mutable std::mutex mu_;
    std::unordered_map<std::uint32_t, Ent> map_;
    void* dnsapi_ = nullptr;
    void* fnGet_ = nullptr;
    void* fnFree_ = nullptr;
    bool apiTried_ = false;
    bool apiOk_ = false;
    std::string err_;
};

}  // namespace ssn
