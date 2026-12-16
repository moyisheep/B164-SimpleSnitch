#include "dns_index.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <unordered_set>
#include <vector>

#include "log.h"
#include "ring.h"  // ssn::NowMs()：与 runtime/app 的时钟同源（steady_clock 毫秒）

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <windns.h>
#endif

namespace ssn {
namespace {

// map_ 的硬上限。语义已改为「按需」：只有被 Lookup/Want 关注过的 IP 才会进 map_，
// 所以实际规模是几十~几百条，正常不会触及这个上限。
constexpr std::size_t kMaxEntries = 4096;
// 关注列表上限；超出时淘汰最久未查询的 IP。
constexpr std::size_t kMaxWanted = 2048;
// 待解析 PTR 任务队列上限；队满则本次放弃，等下一个周期再试。
constexpr std::size_t kMaxQueue = 512;
constexpr std::uint64_t kMinTtlMs = 60ull * 1000ull;          // 正向缓存最小 TTL
constexpr std::uint64_t kPosTtlMs = 10ull * 60ull * 1000ull;   // PTR 正结果保留 10 分钟
constexpr std::uint64_t kNegTtlMs = 5ull * 60ull * 1000ull;    // PTR 负结果保留 5 分钟
constexpr std::uint64_t kRevRetryMs = 60ull * 1000ull;         // 同一 IP 最小 PTR 重试间隔
constexpr std::uint64_t kWantedIdleMs = 10ull * 60ull * 1000ull;  // 10 分钟没被查询就移出关注
constexpr std::uint64_t kWorkerGapMs = 5ull;                   // 两次 PTR 之间让出，避免打满 DNS

std::string LowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool EndsWithArpa(const std::string& h) {
    return h.size() >= 5 && h.compare(h.size() - 5, 5, ".arpa") == 0;
}

// 值不值得发 PTR：跳过未指定 / 环回 / 组播 / 广播，这些永远没有有意义的域名。
bool PtrWorthQuery(const IpAddr& ip) {
    if (ip.IsZero()) return false;
    if (!ip.v6) {
        const std::uint8_t a = ip.b[0];
        if (a == 0 || a == 127 || a >= 224) return false;
        if (a == 255 && ip.b[1] == 255 && ip.b[2] == 255 && ip.b[3] == 255) return false;
        return true;
    }
    static const std::uint8_t kLoop[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    if (std::memcmp(ip.b, kLoop, 16) == 0) return false;
    if (ip.b[0] == 0xFF) return false;              // 组播
    if (ip.b[0] == 0xFE && (ip.b[1] & 0xC0) == 0x80) return false;  // 链路本地
    return true;
}

#ifdef _WIN32
std::string WideToUtf8(const wchar_t* w) {
    if (!w || !*w) return std::string();
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string s(static_cast<std::size_t>(n - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}
#endif

}  // namespace

DnsIndex::~DnsIndex() { Stop(); }

bool DnsIndex::LoadApi() const {
    if (apiTried_) return apiOk_;
    apiTried_ = true;
    std::string err;
#ifdef _WIN32
    HMODULE m = ::LoadLibraryW(L"dnsapi.dll");
    if (!m) {
        err = "dnsapi.dll 加载失败";
    } else {
        dnsapi_ = m;
        fnGet_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsGetCacheDataTable"));
        fnFree_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsFree"));
        fnQuery_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsQuery_W"));
        if (!fnGet_ || !fnFree_ || !fnQuery_) {
            err = "dnsapi 缺少 DnsGetCacheDataTable/DnsFree/DnsQuery_W";
        } else {
            apiOk_ = true;
        }
    }
#else
    err = "当前平台未实现 DNS 缓存索引";
#endif
    {
        std::lock_guard<std::mutex> lk(mu_);
        err_ = err;
    }
    return apiOk_;
}

void DnsIndex::Start() {
    EnsureStarted();
}

void DnsIndex::Stop() {
    std::thread t;
    {
        std::lock_guard<std::mutex> g(startMu_);
        if (!started_) return;
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            queue_.clear();
        }
        cv_.notify_all();
        t.swap(worker_);
        started_ = false;
    }
    if (t.joinable()) t.join();
}

void DnsIndex::EnsureStarted() const {
    {
        std::lock_guard<std::mutex> g(startMu_);
        if (started_ || stop_) return;
        if (!LoadApi()) return;
        worker_ = std::thread([this]() { WorkerLoop(); });
        started_ = true;
    }
    SSN_LOGI("dns index: async PTR worker started");
}

void DnsIndex::WorkerLoop() const {
    for (;;) {
        IpAddr ip;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this]() { return stop_ || !queue_.empty(); });
            if (stop_) return;
            ip = queue_.front();
            queue_.pop_front();
        }
        // 联网 PTR 查询在锁外进行：既不阻塞 UI/统计线程，也不阻塞 Poll。
        const std::string host = QueryPtr(ip);
        {
            std::lock_guard<std::mutex> lk(mu_);
            const std::uint64_t now = NowMs();
            if (!host.empty()) {
                revMiss_.erase(ip);
                if (map_.find(ip) == map_.end() && map_.size() >= kMaxEntries) {
                    // 顶满（理论上不会发生）：放弃写入，靠下一次正向缓存命中兜底。
                } else {
                    Ent& e = map_[ip];
                    e.host = host;
                    e.expireMs = now + kPosTtlMs;
                }
            } else if (revMiss_.size() < kMaxWanted) {
                revMiss_[ip] = now + kNegTtlMs;
            }
        }
        if (!host.empty()) SSN_LOGI("dns ptr resolved host=%s", host.c_str());
        std::this_thread::sleep_for(std::chrono::milliseconds(kWorkerGapMs));
    }
}

#ifdef _WIN32
std::string DnsIndex::QueryPtr(const IpAddr& ip) const {
    using QueryFn = DNS_STATUS(WINAPI*)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORDW*, PVOID*);
    using FreeFn = void(WINAPI*)(void*, DNS_FREE_TYPE);
    if (!fnQuery_ || !fnFree_) return std::string();
    if (!PtrWorthQuery(ip)) return std::string();
    std::string rev;
    char buf[16];
    if (ip.v6) {
        static const char* const kHex = "0123456789abcdef";
        rev.reserve(72);
        for (int i = 15; i >= 0; --i) {
            rev += kHex[(ip.b[i] >> 4) & 0x0F];
            rev += '.';
            rev += kHex[ip.b[i] & 0x0F];
            rev += '.';
        }
        rev += "ip6.arpa";
    } else {
        for (int i = 3; i >= 0; --i) {
            std::snprintf(buf, sizeof(buf), "%u.", static_cast<unsigned>(ip.b[i]));
            rev += buf;
        }
        rev += "in-addr.arpa";
    }
    std::wstring w;
    w.reserve(rev.size());
    for (char c : rev) w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    PDNS_RECORDW res = nullptr;
    // flags = 0：允许联网查询（不用 DNS_QUERY_NO_WIRE_QUERY），PTR 记录几乎从不进本机缓存。
    const DNS_STATUS st =
        reinterpret_cast<QueryFn>(fnQuery_)(w.c_str(), DNS_TYPE_PTR, 0, nullptr, &res, nullptr);
    std::string host;
    if (st == 0 && res != nullptr) {
        for (PDNS_RECORDW r = res; r != nullptr; r = r->pNext) {
            if (r->wType != DNS_TYPE_PTR || r->Data.PTR.pNameHost == nullptr) continue;
            host = LowerAscii(WideToUtf8(r->Data.PTR.pNameHost));
            while (!host.empty() && host.back() == '.') host.pop_back();
            if (!host.empty() && !EndsWithArpa(host)) break;
            host.clear();
        }
    }
    if (res) reinterpret_cast<FreeFn>(fnFree_)(res, DnsFreeRecordList);
    return host;
}
#else
std::string DnsIndex::QueryPtr(const IpAddr&) const { return std::string(); }
#endif

void DnsIndex::NoteWantedLocked(const IpAddr& ip, std::uint64_t nowMs) const {
    auto it = wanted_.find(ip);
    if (it != wanted_.end()) {
        it->second = nowMs;
        return;
    }
    if (wanted_.size() >= kMaxWanted) {
        auto oldest = wanted_.begin();
        for (auto i = wanted_.begin(); i != wanted_.end(); ++i) {
            if (i->second < oldest->second) oldest = i;
        }
        wanted_.erase(oldest);
    }
    wanted_[ip] = nowMs;
}

void DnsIndex::EnqueueLocked(const IpAddr& ip, std::uint64_t nowMs) const {
    if (queue_.size() >= kMaxQueue) return;
    if (!PtrWorthQuery(ip)) return;
    auto nx = revNext_.find(ip);
    if (nx != revNext_.end() && nowMs < nx->second) return;   // 最小重试间隔
    auto ms = revMiss_.find(ip);
    if (ms != revMiss_.end() && nowMs < ms->second) return;   // 负缓存期内不重查
    revNext_[ip] = nowMs + kRevRetryMs;
    queue_.push_back(ip);
    cv_.notify_one();
}

void DnsIndex::Poll(std::uint64_t nowMs) {
    EnsureStarted();
    if (!apiOk_) {
        std::lock_guard<std::mutex> lk(mu_);
        lastNowMs_ = nowMs;
        return;
    }
    // 先取关注集合快照；没有关注任何 IP 时连缓存都不枚举，直接省掉整轮开销。
    std::unordered_set<IpAddr, IpAddrHash> want;
    {
        std::lock_guard<std::mutex> lk(mu_);
        lastNowMs_ = nowMs;
        want.reserve(wanted_.size());
        for (const auto& kv : wanted_) want.insert(kv.first);
        if (want.empty()) err_.clear();
    }
#ifdef _WIN32
    if (want.empty()) return;
    using GetFn = DNS_STATUS(WINAPI*)(PDNS_RECORDW*);
    using FreeFn = void(WINAPI*)(void*, DNS_FREE_TYPE);
    PDNS_RECORDW list = nullptr;
    const DNS_STATUS st = reinterpret_cast<GetFn>(fnGet_)(&list);
    // 实测部分 Windows 版本在列表有效时仍返回非 0（例如 rc=1），不能因为 st!=0 就丢弃数据。
    if (list == nullptr) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "DnsGetCacheDataTable rc=%ld", static_cast<long>(st));
        std::lock_guard<std::mutex> lk(mu_);
        err_ = buf;
        return;
    }
    struct Hit {
        IpAddr ip;
        std::string host;
        std::uint64_t ttlMs;
    };
    std::vector<Hit> hits;
    for (PDNS_RECORDW r = list; r != nullptr; r = r->pNext) {
        if (r->pName == nullptr) continue;
        if (r->wType != DNS_TYPE_A && r->wType != DNS_TYPE_AAAA) continue;
        IpAddr ip;
        if (r->wType == DNS_TYPE_A) {
            const std::uint32_t raw = static_cast<std::uint32_t>(r->Data.A.IpAddress);
            ip = IpAddr::FromV4(((raw & 0xFFu) << 24) | ((raw & 0xFF00u) << 8) |
                                ((raw >> 8) & 0xFF00u) | ((raw >> 24) & 0xFFu));
        } else {
            ip.v6 = 1;
            std::memcpy(ip.b, &r->Data.AAAA.Ip6Address, 16);
        }
        if (ip.IsZero()) continue;
        // 按需：只有被关注过的 IP 才值得把域名转成 UTF-8（这才是每轮真正的开销所在）。
        if (want.find(ip) == want.end()) continue;
        std::string host = LowerAscii(WideToUtf8(r->pName));
        while (!host.empty() && host.back() == '.') host.pop_back();
        if (host.empty() || EndsWithArpa(host)) continue;
        std::uint64_t ttlMs = static_cast<std::uint64_t>(r->dwTtl) * 1000ull;
        if (ttlMs < kMinTtlMs) ttlMs = kMinTtlMs;
        hits.push_back(Hit{ ip, std::move(host), ttlMs });
    }
    reinterpret_cast<FreeFn>(fnFree_)(list, DnsFreeRecordList);

    std::lock_guard<std::mutex> lk(mu_);
    err_.clear();
    for (Hit& h : hits) {
        if (map_.find(h.ip) == map_.end() && map_.size() >= kMaxEntries) continue;
        Ent& e = map_[h.ip];
        e.host = std::move(h.host);
        e.expireMs = nowMs + h.ttlMs;
    }
    // 过期清理：先清过期超过 5 分钟的，避免抖动；容量压力下全部清过期。
    const bool pressure = map_.size() >= kMaxEntries;
    for (auto it = map_.begin(); it != map_.end();) {
        if (it->second.expireMs <= nowMs &&
            (pressure || it->second.expireMs + 300000ull <= nowMs)) {
            it = map_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = wanted_.begin(); it != wanted_.end();) {
        if (nowMs > it->second && nowMs - it->second > kWantedIdleMs) it = wanted_.erase(it);
        else ++it;
    }
    for (auto it = revMiss_.begin(); it != revMiss_.end();) {
        if (it->second <= nowMs) it = revMiss_.erase(it);
        else ++it;
    }
    for (auto it = revNext_.begin(); it != revNext_.end();) {
        if (it->second <= nowMs) it = revNext_.erase(it);
        else ++it;
    }
#endif
}

std::string DnsIndex::Lookup(const IpAddr& ip) const {
    EnsureStarted();
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t now = NowMs();
    NoteWantedLocked(ip, now);
    auto it = map_.find(ip);
    if (it != map_.end() && it->second.expireMs > now) return it->second.host;
    // 未命中：登记关注（下一轮 Poll 才会把它的正向记录写进 map_），
    // 并投给后台 PTR 线程；立即返回当前已知值，绝不在这里做同步查询。
    EnqueueLocked(ip, now);
    return std::string();
}

void DnsIndex::Want(const IpAddr& ip) {
    EnsureStarted();
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t now = NowMs();
    NoteWantedLocked(ip, now);
    if (map_.find(ip) == map_.end()) EnqueueLocked(ip, now);
}

std::size_t DnsIndex::Count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
}

std::string DnsIndex::Error() const {
    std::lock_guard<std::mutex> lk(mu_);
    return err_;
}

void DnsIndex::Clear() {
    std::lock_guard<std::mutex> lk(mu_);
    map_.clear();
    revMiss_.clear();
    revNext_.clear();
}

}  // namespace ssn
