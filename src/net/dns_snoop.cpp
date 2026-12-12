#include "dns_snoop.h"

#include <winsock2.h>
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "log.h"
#include "windivert.h"

namespace ssn {
namespace {

// ä¸ win_backend.h åå¼ï¼ä½æ¬ TU ä¸ include åç«¯å¤´ï¼ç¬ç«å®ä¹é¿åæå¥æ´ä¸ªç±»ã
constexpr std::size_t kBatchPkts = 16;
constexpr std::size_t kMaxPkt = 1536;

// æ¥æå¤´å­æ®µé½æ¯ç½ç»å­èåºï¼core ç Ipv4 çº¦å®ä¸ºä¸»æºå­èåºã
std::uint32_t ToHost(std::uint32_t v) {
    return (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
std::uint16_t ToHost16(std::uint16_t v) {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}
std::uint16_t Be16(const unsigned char* p) {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}
std::uint32_t Be32(const unsigned char* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}

void Lower(std::string& s) {
    for (std::size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') s[i] = static_cast<char>(c - 'A' + 'a');
    }
}

// DNS åå­ï¼ç¹åæ ç­¾ï¼æ¯æ 0xC0 åç¼©æéï¼æå¤è·³ 8 æ¬¡é²ç¯ï¼ï¼ç»æå°åã
// åªå¨ç¬¬ä¸æ¬¡è·³æéåæ´æ° offï¼é¿åæéé¾è®©è§£æè·é£ã
bool ReadName(const unsigned char* p, unsigned len, unsigned& off, std::string& out) {
    unsigned i = off;
    unsigned jumps = 0;
    bool followed = false;
    out.clear();
    for (;;) {
        if (i >= len) return false;
        const unsigned l = p[i];
        if (l == 0) {
            ++i;
            if (!followed) off = i;
            break;
        }
        if ((l & 0xC0u) == 0xC0u) {
            if (i + 1 >= len) return false;
            if (!followed) {
                off = i + 2;
                followed = true;
            }
            const unsigned next = ((l & 0x3Fu) << 8) | p[i + 1];
            if (++jumps > 8 || next >= len || next == i) return false;
            i = next;
            continue;
        }
        if ((l & 0xC0u) != 0) return false;  // ä¿çç±»åï¼ä¸ç
        if (i + 1 + l > len) return false;
        if (!out.empty()) out += '.';
        if (out.size() + l > 250) return false;
        for (unsigned k = 0; k < l; ++k) out += static_cast<char>(p[i + 1 + k]);
        i += 1 + l;
        if (!followed) off = i;
    }
    Lower(out);
    return !out.empty();
}

}  // namespace

DnsSnoop::~DnsSnoop() { Stop(); }

std::size_t DnsSnoop::Count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return byIp_.size();
}

void DnsSnoop::Put(Ipv4 ip, const std::string& host, std::uint64_t ttlSec) {
    if (ip == 0 || host.empty() || host.size() > 253) return;
    if (ttlSec < SSN_DNS_TTL_MIN) ttlSec = SSN_DNS_TTL_MIN;
    if (ttlSec > SSN_DNS_TTL_MAX) ttlSec = SSN_DNS_TTL_MAX;
    const std::uint64_t now = NowMs();
    std::lock_guard<std::mutex> lk(mu_);
    if (byIp_.size() >= SSN_DNS_CAP) {
        PurgeLocked(now);
        if (byIp_.size() >= SSN_DNS_CAP) byIp_.erase(byIp_.begin());  // æçååº
    }
    Entry& e = byIp_[ip];
    e.host = host;
    e.expireMs = now + ttlSec * 1000ull;
}

bool DnsSnoop::Lookup(Ipv4 ip, std::string* out) const {
    if (ip == 0 || !out) return false;
    const std::uint64_t now = NowMs();
    std::lock_guard<std::mutex> lk(mu_);
    std::unordered_map<Ipv4, Entry>::const_iterator it = byIp_.find(ip);
    if (it == byIp_.end() || it->second.expireMs <= now) return false;
    *out = it->second.host;
    hits_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void DnsSnoop::PurgeLocked(std::uint64_t now) {
    for (std::unordered_map<Ipv4, Entry>::iterator it = byIp_.begin(); it != byIp_.end();) {
        if (it->second.expireMs <= now) it = byIp_.erase(it);
        else ++it;
    }
}

bool DnsSnoop::Start(bool withSni, std::string* err) {
    if (running_.load(std::memory_order_acquire)) return true;
    if (err) err->clear();
    const char* const kDns = "udp and (udp.srcPort == 53 or udp.dstPort == 53)";
    const char* const kBoth =
        "(udp and (udp.srcPort == 53 or udp.dstPort == 53)) or "
        "(outbound and tcp and tcp.dstPort == 443)";
    // SNIFF å¤å¶æ¨¡å¼ï¼è¿ä¸ªå¥ææ°¸è¿ä¸æ£åï¼æ¦æªä»åªèµ°ä¸»åç«¯ã
    HANDLE h = WinDivertOpen(withSni ? kBoth : kDns, WINDIVERT_LAYER_NETWORK, 0,
                             WINDIVERT_FLAG_SNIFF);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        char buf[96];
        std::snprintf(buf, sizeof(buf), "WinDivertOpen(dns) err=%lu", (unsigned long)e);
        if (err) *err = buf;
        return false;
    }
    WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_LENGTH, 2048);
    WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_TIME, 1000);
    handle_ = h;
    withSni_ = withSni;
    stop_.Reset();
    running_.store(true, std::memory_order_release);
    try {
        th_ = std::thread(&DnsSnoop::ThreadMain, this);
    } catch (...) {
        WinDivertClose(h);
        handle_ = nullptr;
        running_.store(false, std::memory_order_release);
        if (err) *err = "æè·çº¿ç¨åå»ºå¤±è´¥";
        return false;
    }
    SSN_LOGI("dns snoop started sni=%d", withSni ? 1 : 0);
    return true;
}

void DnsSnoop::Stop() {
    if (running_.exchange(false)) {
        stop_.Stop();
        if (handle_ != nullptr) WinDivertClose(static_cast<HANDLE>(handle_));
    }
    if (th_.joinable()) th_.join();
    handle_ = nullptr;
}

void DnsSnoop::ThreadMain() {
    std::vector<unsigned char> buf(kBatchPkts * kMaxPkt);
    std::vector<WINDIVERT_ADDRESS> add(kBatchPkts);
    while (!stop_.Stopped()) {
        UINT recvLen = 0;
        UINT addrLen = static_cast<UINT>(add.size() * sizeof(WINDIVERT_ADDRESS));
        const BOOL ok = WinDivertRecvEx(static_cast<HANDLE>(handle_), buf.data(),
                                        static_cast<UINT>(buf.size()), &recvLen, 0, add.data(),
                                        &addrLen, nullptr);
        if (!ok) {
            const DWORD e = GetLastError();
            if (stop_.Stopped()) break;
            if (e == ERROR_INSUFFICIENT_BUFFER) continue;
            if (e == ERROR_NO_DATA || e == ERROR_PIPE_NOT_CONNECTED ||
                e == ERROR_OPERATION_ABORTED)
                break;
            if (stop_.Wait(100)) break;  // æçéé¿
            continue;
        }
        std::size_t n = (addrLen > 0) ? (addrLen / sizeof(WINDIVERT_ADDRESS)) : 1;
        if (n > kBatchPkts) n = kBatchPkts;
        void* p = buf.data();
        unsigned len = recvLen;
        for (std::size_t i = 0; i < n && p != nullptr && len > 0; ++i) {
            void* next = nullptr;
            unsigned nextLen = 0;
            PWINDIVERT_IPHDR ip = nullptr;
            PWINDIVERT_TCPHDR th = nullptr;
            PWINDIVERT_UDPHDR uh = nullptr;
            unsigned char* data = nullptr;
            unsigned dataLen = 0;
            // 13 åç­¾åä¸ä¸»åç«¯ä¸è´ï¼icmp/icmp6/protocol ä¼ ç©ºï¼data/dataLen è¦æ¿ã
            if (!WinDivertHelperParsePacket(p, len, &ip, nullptr, nullptr, nullptr, nullptr, &th,
                                            &uh, reinterpret_cast<PVOID*>(&data), &dataLen, &next, &nextLen))
                break;
            if (ip && data != nullptr && dataLen >= 12) {
                if (uh != nullptr) {
                    if (ToHost16(uh->SrcPort) == 53) IngestDns(data, dataLen);
                } else if (th != nullptr && withSni_ && dataLen >= 43 && data[0] == 0x16 &&
                           data[1] == 0x03) {
                    IngestSni(data, dataLen, ToHost(ip->DstAddr));
                }
            }
            p = next;
            len = nextLen;
        }
    }
    running_.store(false, std::memory_order_release);
}

void DnsSnoop::IngestDns(const unsigned char* d, unsigned n) {
    const unsigned flags = Be16(d + 2);
    if ((flags & 0x8000u) == 0) return;              // éåºç­
    if ((flags & 0x000Fu) != 0) return;              // é NOERROR
    const unsigned qd = Be16(d + 4);
    const unsigned an = Be16(d + 6);
    if (an == 0 || an > 32 || qd > 8) return;        // æçï¼é²ç¸å½¢åå·å¾ªç¯
    unsigned off = 12;
    std::string name;
    for (unsigned i = 0; i < qd; ++i) {
        if (!ReadName(d, n, off, name)) return;
        if (off + 4 > n) return;
        off += 4;  // type + class
    }
    for (unsigned i = 0; i < an; ++i) {
        if (!ReadName(d, n, off, name)) return;
        if (off + 10 > n) return;
        const unsigned type = Be16(d + off);
        const std::uint64_t ttl = Be32(d + off + 4);
        const unsigned rdlen = Be16(d + off + 8);
        off += 10;
        if (off + rdlen > n) return;
        if (type == 1 && rdlen == 4) Put(ToHost(Be32(d + off)), name, ttl);  // A è®°å½
        off += rdlen;
    }
}

void DnsSnoop::IngestSni(const unsigned char* d, unsigned n, Ipv4 peer) {
    // è®°å½å¤´5 + æ¡æå¤´4 + çæ¬2 + random32 = 43ï¼d[5] å¿é¡»æ¯ ClientHello(0x01)ã
    if (n < 43 || d[5] != 0x01) return;
    unsigned i = 43;
    if (i >= n) return;
    i += 1 + d[i];  // session id
    if (i + 2 > n) return;
    i += 2 + Be16(d + i - 2);  // cipher suites
    if (i + 1 > n) return;
    i += 1 + d[i];  // compression methods
    if (i + 2 > n) return;
    const unsigned extEnd = i + 2 + Be16(d + i);
    i += 2;
    if (extEnd > n || extEnd < i) return;
    while (i + 4 <= extEnd) {
        const unsigned et = Be16(d + i);
        const unsigned el = Be16(d + i + 2);
        i += 4;
        if (i + el > extEnd) return;
        if (et == 0 && el >= 5) {  // server_nameï¼åè¡¨é¿2 + ç±»å1 + åå­é¿2
            const unsigned nl = ((unsigned)d[i + 3] << 8) | d[i + 4];
            if (nl > 0 && nl <= 253 && i + 5 + nl <= extEnd) {
                std::string host(reinterpret_cast<const char*>(d + i + 5), nl);
                Lower(host);
                Put(peer, host, SSN_SNI_TTL);
            }
            return;
        }
        i += el;
    }
}

}  // namespace ssn
