// 网络环境探测：GetAdaptersAddresses（iphlpapi）判定有线 / 无线 / VPN。
#include "win_netenv.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "log.h"

namespace ssn {
namespace {

constexpr std::int64_t kCacheMs = 3000;

std::mutex g_mu;
std::int64_t g_stampMs = 0;
std::uint32_t g_cached = kNetEnvUnknown;
bool g_hasCache = false;

std::int64_t SteadyMs() {
    return static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

std::string NarrowUtf8(const wchar_t* w) {
    if (!w || !*w) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string out(static_cast<std::size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), n, nullptr, nullptr);
    return out;
}

bool NameLooksTunnel(const std::string& s) {
    static const char* const kKeys[] = { "vpn",     "tunnel",  "wireguard", "openvpn",
                                         "anyconnect", "pptp",  "l2tp",      "sstp",
                                         "tap-",    "tap ",    "tun",       "wintun",
                                         "cisco",   "forti",   "globalprotect", "zscaler" };
    std::string low = s;
    for (char& c : low)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    for (const char* k : kKeys) {
        if (low.find(k) != std::string::npos) return true;
    }
    return false;
}

bool IsTunnelType(ULONG t) {
    return t == IF_TYPE_TUNNEL || t == IF_TYPE_PPP || t == IF_TYPE_PROP_VIRTUAL;
}

bool HasDefaultGateway(const IP_ADAPTER_ADDRESSES* a) {
    for (const IP_ADAPTER_GATEWAY_ADDRESS_LH* g = a->FirstGatewayAddress; g; g = g->Next) {
        const sockaddr* sa = g->Address.lpSockaddr;
        if (!sa) continue;
        if (sa->sa_family == AF_INET) {
            const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(sa);
            if (v4->sin_addr.s_addr != 0) return true;
        } else if (sa->sa_family == AF_INET6) {
            const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(sa);
            bool any = false;
            for (int i = 0; i < 16; ++i) {
                if (v6->sin6_addr.s6_addr[i] != 0) {
                    any = true;
                    break;
                }
            }
            if (any) return true;
        }
    }
    return false;
}

std::uint32_t ProbeNow() {
    ULONG len = 16 * 1024;
    std::vector<unsigned char> buf;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4; ++attempt) {
        buf.assign(len, 0);
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, nullptr,
                                  reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &len);
        if (rc != ERROR_BUFFER_OVERFLOW) break;
        if (len < 16 * 1024) len = 16 * 1024;
    }
    if (rc != NO_ERROR || buf.empty()) {
        SSN_LOGW("netenv probe failed rc=%lu", static_cast<unsigned long>(rc));
        return kNetEnvUnknown;
    }
    bool vpn = false, wiredRoute = false, wirelessRoute = false, wiredAny = false, wirelessAny = false;
    const IP_ADAPTER_ADDRESSES* a = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buf.data());
    for (; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        const bool gw = HasDefaultGateway(a);
        if (IsTunnelType(a->IfType) ||
            NameLooksTunnel(NarrowUtf8(a->Description)) || NameLooksTunnel(NarrowUtf8(a->FriendlyName))) {
            if (gw) {
                vpn = true;
                break;  // VPN 优先级最高
            }
            continue;
        }
        if (a->IfType == IF_TYPE_ETHERNET_CSMACD) {
            if (gw) wiredRoute = true;
            else wiredAny = true;
        } else if (a->IfType == IF_TYPE_IEEE80211) {
            if (gw) wirelessRoute = true;
            else wirelessAny = true;
        }
    }
    if (vpn) return kNetEnvVpn;
    if (wiredRoute) return kNetEnvWired;
    if (wirelessRoute) return kNetEnvWireless;
    if (wiredAny) return kNetEnvWired;
    if (wirelessAny) return kNetEnvWireless;
    return kNetEnvUnknown;
}

}  // namespace

std::uint32_t DetectNetEnv() {
    try {
        const std::int64_t now = SteadyMs();
        {
            std::lock_guard<std::mutex> lk(g_mu);
            if (g_hasCache && now - g_stampMs < kCacheMs) return g_cached;
        }
        const std::uint32_t v = ProbeNow();
        {
            std::lock_guard<std::mutex> lk(g_mu);
            g_cached = v;
            g_stampMs = now;
            g_hasCache = true;
        }
        return v;
    } catch (...) {
        return kNetEnvUnknown;  // 绝不抛异常
    }
}

}  // namespace ssn
