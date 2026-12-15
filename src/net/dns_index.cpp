#include "dns_index.h"

#include <cstdio>
#include <cstring>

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

constexpr std::size_t kMaxEntries = 4096;
constexpr std::uint64_t kMinTtlMs = 60ull * 1000ull;

std::string LowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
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

bool DnsIndex::LoadApi() {
    if (apiTried_) return apiOk_;
    apiTried_ = true;
#ifdef _WIN32
    HMODULE m = ::LoadLibraryW(L"dnsapi.dll");
    if (!m) {
        err_ = "dnsapi.dll 加载失败";
        return false;
    }
    dnsapi_ = m;
    fnGet_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsGetCacheDataTable"));
    fnFree_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsFree"));
    fnQuery_ = reinterpret_cast<void*>(::GetProcAddress(m, "DnsQuery_W"));
    if (!fnGet_ || !fnFree_) {
        err_ = "dnsapi 缺少 DnsGetCacheDataTable/DnsFree";
        return false;
    }
    apiOk_ = true;
#else
    err_ = "当前平台未实现 DNS 缓存索引";
#endif
    return apiOk_;
}

#ifdef _WIN32
std::string DnsIndex::ResolveReverseLocked(const IpAddr& ip) const {
    using QueryFn = DNS_STATUS(WINAPI*)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORDW*, PVOID*);
    using FreeFn = void(WINAPI*)(void*, DNS_FREE_TYPE);
    if (!fnQuery_ || !fnFree_) return std::string();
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
    // 0x10 = DNS_QUERY_NO_WIRE_QUERY：只读本机缓存，绝不联网。
    const DNS_STATUS st = reinterpret_cast<QueryFn>(fnQuery_)(w.c_str(), DNS_TYPE_PTR, 0x10, nullptr, &res, nullptr);
    std::string host;
    if (st == 0 && res != nullptr) {
        for (PDNS_RECORDW r = res; r != nullptr; r = r->pNext) {
            if (r->wType != DNS_TYPE_PTR || r->Data.PTR.pNameHost == nullptr) continue;
            host = LowerAscii(WideToUtf8(r->Data.PTR.pNameHost));
            while (!host.empty() && host.back() == '.') host.pop_back();
            if (!host.empty()) break;
        }
    }
    if (res) reinterpret_cast<FreeFn>(fnFree_)(res, DnsFreeRecordList);
    return host;
}
#endif

void DnsIndex::Poll(std::uint64_t nowMs) {
    if (!LoadApi()) return;
#ifdef _WIN32
    using GetFn = DNS_STATUS(WINAPI*)(PDNS_RECORDW*);
    using FreeFn = void(WINAPI*)(void*, DNS_FREE_TYPE);
    PDNS_RECORDW list = nullptr;
    const DNS_STATUS st = reinterpret_cast<GetFn>(fnGet_)(&list);
    // 实测部分 Windows 版本在列表有效时仍返回非 0（例如 rc=1），不能因为 st!=0 就丢弃数据。
    if (list == nullptr) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "DnsGetCacheDataTable rc=%ld", static_cast<long>(st));
        std::lock_guard<std::mutex> lk(mu_);
        lastNowMs_ = nowMs;
        err_ = buf;
        return;
    }
    std::lock_guard<std::mutex> lk(mu_);
    lastNowMs_ = nowMs;
    err_.clear();
    for (PDNS_RECORDW r = list; r != nullptr; r = r->pNext) {
        if (r->pName == nullptr) continue;
        if (r->wType != DNS_TYPE_A && r->wType != DNS_TYPE_AAAA) continue;
        IpAddr ip;
        if (r->wType == DNS_TYPE_A) {
            const std::uint32_t raw = static_cast<std::uint32_t>(r->Data.A.IpAddress);
            ip = IpAddr::FromV4(((raw & 0xFFu) << 24) | ((raw & 0xFF00u) << 8) |
                                ((raw >> 8) & 0xFF00u) | ((raw >> 24) & 0xFFu));
            if (ip.IsZero()) continue;
        } else {
            ip.v6 = 1;
            std::memcpy(ip.b, &r->Data.AAAA.Ip6Address, 16);
            if (ip.IsZero()) continue;
        }
        std::string host = LowerAscii(WideToUtf8(r->pName));
        while (!host.empty() && host.back() == '.') host.pop_back();
        if (host.empty()) continue;
        if (host.size() >= 5 && host.compare(host.size() - 5, 5, ".arpa") == 0) continue;
        std::uint64_t ttlMs = static_cast<std::uint64_t>(r->dwTtl) * 1000ull;
        if (ttlMs < kMinTtlMs) ttlMs = kMinTtlMs;
        auto it = map_.find(ip);
        if (it == map_.end() && map_.size() >= kMaxEntries) continue;
        Ent& e = map_[ip];
        e.host = std::move(host);
        e.expireMs = nowMs + ttlMs;
    }
    // 清理过期项：先清过期超过 5 分钟的，避免抖动；容量压力下全部清过期。
    const bool pressure = map_.size() >= kMaxEntries;
    for (auto it = map_.begin(); it != map_.end();) {
        if (it->second.expireMs <= nowMs &&
            (pressure || it->second.expireMs + 300000ull <= nowMs)) {
            it = map_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = revMiss_.begin(); it != revMiss_.end();) {
        if (it->second <= nowMs) it = revMiss_.erase(it);
        else ++it;
    }
    if (list) reinterpret_cast<FreeFn>(fnFree_)(list, DnsFreeRecordList);
#endif
}

std::string DnsIndex::Lookup(const IpAddr& ip) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(ip);
    if (it != map_.end()) return it->second.host;
#ifdef _WIN32
    // 正向缓存未命中时，尝试只读缓存的反向 PTR 记录（例如系统做过反查时可直接命中）。
    if (!fnQuery_ || lastNowMs_ == 0) return std::string();
    auto mi = revMiss_.find(ip);
    if (mi != revMiss_.end() && lastNowMs_ < mi->second) return std::string();
    if (lastNowMs_ < lastRevTick_ || lastNowMs_ - lastRevTick_ < 250ull) return std::string();
    lastRevTick_ = lastNowMs_;
    std::string host = ResolveReverseLocked(ip);
    if (host.empty()) {
        if (revMiss_.size() < 4096) revMiss_[ip] = lastNowMs_ + 30000ull;
        return std::string();
    }
    if (map_.size() < kMaxEntries) {
        Ent& e = map_[ip];
        e.host = host;
        e.expireMs = lastNowMs_ + 300000ull;
    }
    return host;
#else
    return std::string();
#endif
}

std::size_t DnsIndex::Count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
}

const char* DnsIndex::Error() const {
    std::lock_guard<std::mutex> lk(mu_);
    return err_.c_str();
}

void DnsIndex::Clear() {
    std::lock_guard<std::mutex> lk(mu_);
    map_.clear();
}

}  // namespace ssn
