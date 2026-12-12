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

constexpr std::size_t SSN_DNS_CAP = 4096;      // è¡¨å®¹éä¸éï¼è¶äºåæ¸è¿æåæ¤æä¸æ¡
constexpr std::uint64_t SSN_DNS_TTL_MIN = 30ull;
constexpr std::uint64_t SSN_DNS_TTL_MAX = 14400ull;
constexpr std::uint64_t SSN_SNI_TTL = 3600ull;  // SNI æ²¡æ TTLï¼æ 1 å°æ¶è®°

// ç¬ç« WinDivert SNIFF å¥ææè·¯è§å¯ DNS åºç­ï¼å¯éå  443 åºç« ClientHelloï¼ï¼
// ç»´æ¤ IPâååè¡¨ãåªå¤å¶ä¸æ£åï¼æä¸å¼å¥æå°±éåæç©ºè¡¨ï¼å¼¹çªæ¾ç¤ºè£¸ IPã
// éè¦ WinDivert 2.2.2 çå¤å®ä¾æ¯æï¼ä¸»åç«¯ä»æ¯å¯ä¸çæ¦æªå¥æã
class DnsSnoop {
public:
    DnsSnoop() = default;
    ~DnsSnoop();

    DnsSnoop(const DnsSnoop&) = delete;
    DnsSnoop& operator=(const DnsSnoop&) = delete;

    // withSni=true æ¶åæ¶è¿æ»¤åºç« 443 å SNIï¼CDN/DoH åºæ¯ååºï¼ã
    bool Start(bool withSni, std::string* err);
    void Stop();
    bool Running() const { return running_.load(std::memory_order_acquire); }

    // å½ä¸­ä¸æªè¿æåå¡« out è¿å trueï¼åç«¯çº¿ç¨å»º Flow æ¶æ¯è¿æ¥è°ä¸æ¬¡ã
    bool Lookup(Ipv4 ip, std::string* out) const;

    std::size_t Count() const;

    // ttlSec ä¼è¢«å¤¹å° [SSN_DNS_TTL_MIN, SSN_DNS_TTL_MAX]ã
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
