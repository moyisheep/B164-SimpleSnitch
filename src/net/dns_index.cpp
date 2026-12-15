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

void DnsIndex::Poll(std::uint64_t nowMs) {
    if (!LoadApi()) return;
#ifdef _WIN32
    using GetFn = DNS_STATUS(WINAPI*)(PDNS_RECORDW*);
    using FreeFn = void(WINAPI*)(void*, DNS_FREE_TYPE);
    PDNS_RECORDW list = nullptr;
    const DNS_STATUS st = reinterpret_cast<GetFn>(fnGet_)(&list);
    if (st != 0) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "DnsGetCacheDataTable rc=%ld", static_cast<long>(st));
        std::lock_guard<std::mutex> lk(mu_);
        err_ = buf;
        return;
    }
    std::lock_guard<std::mutex> lk(mu_);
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
    if (list) reinterpret_cast<FreeFn>(fnFree_)(list, DnsFreeRecordList);
#endif
}

std::string DnsIndex::Lookup(const IpAddr& ip) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(ip);
    if (it == map_.end()) return std::string();
    return it->second.host;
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
