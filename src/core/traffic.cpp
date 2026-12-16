#include "traffic.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include "etw_net.h"
#endif

namespace ssn {
namespace {

constexpr std::size_t kMaxApps = 512;
constexpr std::size_t kMaxIps = 1024;
constexpr std::size_t kMaxPorts = 2048;
constexpr std::size_t kMaxPairs = 4096;
constexpr std::size_t kMaxProcCache = 2048;
constexpr std::size_t kPortsPerRow = 8;
constexpr std::uint64_t kProcTtlMs = 60000ull;

std::string LowerCopy(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

class NullTrafficSource : public ITrafficSource {
public:
    const char* Name() const override { return "none"; }
    bool Start() override { return false; }
    void Stop() override {}
    bool Running() const override { return false; }
    const char* Error() const override { return "当前平台未实现流量采集"; }
    std::size_t Drain(std::vector<TrafficDelta>*) override { return 0; }
    std::uint64_t Dropped() const override { return 0; }
};

bool ParseV4(const std::string& s, IpAddr* out) {
    unsigned parts[4] = { 0, 0, 0, 0 };
    int pi = 0;
    unsigned cur = 0;
    bool digit = false;
    for (char c : s) {
        if (c >= '0' && c <= '9') {
            cur = cur * 10u + static_cast<unsigned>(c - '0');
            if (cur > 255u) return false;
            digit = true;
        } else if (c == '.') {
            if (!digit || pi >= 3) return false;
            parts[pi++] = cur;
            cur = 0;
            digit = false;
        } else {
            return false;
        }
    }
    if (!digit || pi != 3) return false;
    parts[3] = cur;
    IpAddr a;
    a.v6 = 0;
    for (int i = 0; i < 4; ++i) a.b[i] = static_cast<std::uint8_t>(parts[i]);
    *out = a;
    return true;
}

int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

// 回环地址（127.0.0.0/8、::1、::ffff:127.x.x.x）：本机程序间通信同时产生
// 发送与接收两条 ETW 事件，计入后会重复放大流量，统计时整体忽略。
bool IsLoopbackAddr(const IpAddr& a) {
    if (!a.v6) return a.b[0] == 127;
    bool zero = true;
    for (int i = 0; i < 15; ++i) {
        if (a.b[i] != 0) {
            zero = false;
            break;
        }
    }
    if (zero && a.b[15] == 1) return true;
    bool mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (a.b[i] != 0) {
            mapped = false;
            break;
        }
    }
    return mapped && a.b[10] == 0xFF && a.b[11] == 0xFF && a.b[12] == 127;
}

std::string FormatIp(const IpAddr& a) {
    if (!a.v6) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>(a.b[0]),
                      static_cast<unsigned>(a.b[1]), static_cast<unsigned>(a.b[2]),
                      static_cast<unsigned>(a.b[3]));
        return std::string(buf);
    }
    std::uint16_t g[8];
    for (int i = 0; i < 8; ++i) g[i] = static_cast<std::uint16_t>((a.b[i * 2] << 8) | a.b[i * 2 + 1]);
    // 找出最长的连续 0 段用于 :: 压缩（至少 2 组）。
    int bestStart = -1, bestLen = 0;
    for (int i = 0; i < 8;) {
        if (g[i] != 0) {
            ++i;
            continue;
        }
        int j = i;
        while (j < 8 && g[j] == 0) ++j;
        if (j - i > bestLen) {
            bestLen = j - i;
            bestStart = i;
        }
        i = j;
    }
    if (bestLen < 2) {
        bestStart = -1;
        bestLen = 0;
    }
    std::string out;
    for (int i = 0; i < 8;) {
        if (i == bestStart) {
            out += "::";
            i += bestLen;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%x", static_cast<unsigned>(g[i]));
        out += buf;
        ++i;
    }
    return out;
}

bool ParseIp(const std::string& s, IpAddr* out) {
    if (!out || s.empty()) return false;
    if (s.find(':') == std::string::npos) return ParseV4(s, out);
    // IPv6（支持 :: 压缩与末尾内嵌 IPv4）。
    std::uint16_t head[8] = { 0 }, tail[8] = { 0 };
    int hn = 0, tn = 0;
    bool seenDc = false;
    std::size_t i = 0;
    const std::size_t n = s.size();
    if (s.compare(0, 2, "::") == 0) {
        seenDc = true;
        i = 2;
    }
    while (i < n) {
        // 内嵌 IPv4 尾巴（仅当点号出现在下一个冒号之前，避免把 ::ffff:127.0.0.1 误当成从 "ffff..." 开始的 IPv4）。
        const std::size_t dotPos = s.find('.', i);
        const std::size_t colonPos = s.find(':', i);
        if (dotPos != std::string::npos && (colonPos == std::string::npos || dotPos < colonPos)) {
            IpAddr v4;
            if (!ParseV4(s.substr(i), &v4)) return false;
            std::uint16_t hi = static_cast<std::uint16_t>((v4.b[0] << 8) | v4.b[1]);
            std::uint16_t lo = static_cast<std::uint16_t>((v4.b[2] << 8) | v4.b[3]);
            if (seenDc) {
                if (tn + 2 > 8) return false;
                tail[tn++] = hi;
                tail[tn++] = lo;
            } else {
                if (hn + 2 > 8) return false;
                head[hn++] = hi;
                head[hn++] = lo;
            }
            i = n;
            break;
        }
        std::uint32_t val = 0;
        int digits = 0;
        while (i < n && HexVal(s[i]) >= 0) {
            val = (val << 4) | static_cast<std::uint32_t>(HexVal(s[i]));
            if (val > 0xFFFFu) return false;
            ++digits;
            ++i;
        }
        if (digits == 0) {
            if (i + 1 < n && s[i] == ':' && s[i + 1] == ':' && !seenDc) {
                seenDc = true;
                i += 2;
                continue;
            }
            return false;
        }
        if (seenDc) {
            if (tn >= 8) return false;
            tail[tn++] = static_cast<std::uint16_t>(val);
        } else {
            if (hn >= 8) return false;
            head[hn++] = static_cast<std::uint16_t>(val);
        }
        if (i >= n) break;
        if (s[i] != ':') return false;
        ++i;
        if (i < n && s[i] == ':') {
            if (seenDc) return false;
            seenDc = true;
            ++i;
        } else if (i >= n) {
            return false;  // 末尾单冒号
        }
    }
    if (!seenDc && hn + tn != 8) return false;
    if (seenDc && hn + tn > 7) return false;
    std::uint16_t g[8] = { 0 };
    for (int k = 0; k < hn; ++k) g[k] = head[k];
    const int zeros = 8 - hn - tn;
    for (int k = 0; k < tn; ++k) g[hn + zeros + k] = tail[k];
    IpAddr a;
    a.v6 = 1;
    for (int k = 0; k < 8; ++k) {
        a.b[k * 2] = static_cast<std::uint8_t>((g[k] >> 8) & 0xFFu);
        a.b[k * 2 + 1] = static_cast<std::uint8_t>(g[k] & 0xFFu);
    }
    *out = a;
    return true;
}

std::unique_ptr<ITrafficSource> MakeTrafficSource() {
#ifdef _WIN32
    return MakeEtwTrafficSource();
#else
    return std::unique_ptr<ITrafficSource>(new NullTrafficSource());
#endif
}

std::uint64_t TrafficStore::HashKey(const std::string& s) {
    std::uint64_t h = 1469598103934665603ull;
    for (char ch : s) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        h ^= c;
        h *= 1099511628211ull;
    }
    return h == 0 ? 1ull : h;
}

std::uint64_t TrafficStore::PairKey(std::uint64_t appKey, const IpAddr& ip) {
    return (appKey * 0x9E3779B97F4A7C15ull) ^ (ip.Hash() * 0xBF58476D1CE4E5B9ull);
}

std::string TrafficStore::BaseName(const std::string& path) {
    const std::size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

void TrafficStore::AddUniqueKey(std::vector<std::uint64_t>& v, std::uint64_t key, std::size_t cap) {
    for (std::uint64_t k : v) {
        if (k == key) return;
    }
    if (v.size() < cap) v.push_back(key);
}

void TrafficStore::AddUniqueIp(std::vector<IpAddr>& v, const IpAddr& ip, std::size_t cap) {
    for (const IpAddr& k : v) {
        if (k == ip) return;
    }
    if (v.size() < cap) v.push_back(ip);
}

void TrafficStore::AddPort(std::vector<PortCount>& v,
                           std::unordered_map<std::uint16_t, std::uint64_t>& all,
                           std::uint16_t port, std::uint64_t bytes) {
    if (port == 0) return;
    // 1) 精确累计：排行被淘汰的端口也必须继续累加，否则后起端口永远追不上早期端口。
    auto ait = all.find(port);
    if (ait == all.end()) {
        // 上限保护：长尾端口不再新增（已有键照常累计）。
        if (all.size() >= kPortBytesCap) return;
        ait = all.emplace(port, 0ull).first;
    }
    ait->second += bytes;
    const std::uint64_t total = ait->second;
    // 2) Top-N 排行按累计值比较（不是按单次增量），保证排行不偏向早期端口。
    for (PortCount& pc : v) {
        if (pc.port == port) {
            pc.bytes = total;
            return;
        }
    }
    if (v.size() < kPortsPerRow) {
        v.push_back(PortCount{ port, total });
        return;
    }
    std::size_t minI = 0;
    for (std::size_t i = 1; i < v.size(); ++i) {
        if (v[i].bytes < v[minI].bytes) minI = i;
    }
    if (total > v[minI].bytes) {
        v[minI].port = port;
        v[minI].bytes = total;
    }
}

void TrafficStore::TopPorts(const std::vector<PortCount>& v, std::uint16_t* first,
                            std::uint16_t* second) {
    std::uint16_t p1 = 0, p2 = 0;
    std::uint64_t b1 = 0, b2 = 0;
    for (const PortCount& pc : v) {
        if (pc.port == 0) continue;
        if (pc.bytes > b1) {
            b2 = b1;
            p2 = p1;
            b1 = pc.bytes;
            p1 = pc.port;
        } else if (pc.bytes > b2) {
            b2 = pc.bytes;
            p2 = pc.port;
        }
    }
    if (first) *first = p1;
    if (second) *second = p2;
}

TrafficStore::ProcEnt& TrafficStore::ProcOf(std::uint32_t pid, std::uint64_t now) {
    auto it = procCache_.find(pid);
    if (it != procCache_.end() && it->second.expireMs > now) return it->second;
    if (procCache_.size() >= kMaxProcCache) procCache_.clear();
    ProcEnt e;
    std::string path;
    if (procLookup_ && procLookup_(pid, &path) && !path.empty()) {
        e.path = path;
        e.name = BaseName(path);
        if (serviceLookup_ && LowerCopy(e.name) == "svchost.exe") e.serviceTag = serviceLookup_(pid);
        e.expireMs = now + kProcTtlMs;
    } else {
        e.name = "pid " + std::to_string(pid);
        e.expireMs = now + 5000ull;
    }
    return procCache_.emplace(pid, std::move(e)).first->second;
}

const std::string& TrafficStore::HostFor(const IpAddr& ip, std::string* cache,
                                         std::uint64_t* expireMs) const {
    const std::uint64_t now = NowMs();
    if (*expireMs == 0 || now >= *expireMs) {
        *cache = hostLookup_ ? hostLookup_(ip) : std::string();
        *expireMs = now + 3000ull;
    }
    return *cache;
}

TrafficStore::AppEnt* TrafficStore::EnsureApp(const std::string& path, std::uint32_t pid,
                                              std::uint64_t now, const std::string& serviceTag) {
    std::string key = path.empty() ? ("pid:" + std::to_string(pid)) : LowerCopy(path);
    if (!serviceTag.empty()) key += "|svc:" + serviceTag;
    const std::uint64_t h = HashKey(key);
    auto it = appIdx_.find(h);
    if (it != appIdx_.end()) {
        AppEnt& a = apps_[it->second];
        a.pid = pid;
        a.lastTick = now;
        return &a;
    }
    std::size_t slot = apps_.size();
    if (slot >= kMaxApps) {
        // 淘汰最久未活动的表项（槽位复用，下标稳定）。
        std::uint64_t oldest = ~0ull;
        for (std::size_t i = 0; i < apps_.size(); ++i) {
            if (apps_[i].lastTick < oldest) {
                oldest = apps_[i].lastTick;
                slot = i;
            }
        }
        appIdx_.erase(HashKey(apps_[slot].key));
    } else {
        apps_.emplace_back();
    }
    AppEnt& a = apps_[slot];
    a = AppEnt();
    a.key = key;
    a.appHash = h;
    a.path = path;
    a.name = path.empty() ? key : BaseName(path);
    if (!serviceTag.empty()) a.name += " (" + serviceTag + ")";
    a.pid = pid;
    a.lastTick = now;
    appIdx_[h] = slot;
    return &a;
}

TrafficStore::AppEnt* TrafficStore::EnsureAppForProc(ProcEnt& pe, std::uint32_t pid,
                                                     std::uint64_t now) {
    // 命中缓存：无需对完整路径做 LowerCopy/HashKey（ETW 每秒数万事件的热路径）。
    if (pe.appValid && pe.appSlot < apps_.size()) {
        AppEnt& a = apps_[pe.appSlot];
        if (a.appHash == pe.appHash) {
            a.pid = pid;
            a.lastTick = now;
            return &a;
        }
    }
    AppEnt* a = EnsureApp(pe.path, pid, now, pe.serviceTag);
    if (a) {
        pe.appSlot = static_cast<std::size_t>(a - apps_.data());
        pe.appHash = a->appHash;
        pe.appValid = true;
    }
    return a;
}

TrafficStore::IpEnt* TrafficStore::EnsureIp(const IpAddr& ip, std::uint64_t now) {
    auto it = ipIdx_.find(ip);
    if (it != ipIdx_.end()) {
        IpEnt& e = ips_[it->second];
        e.lastTick = now;
        return &e;
    }
    std::size_t slot = ips_.size();
    if (slot >= kMaxIps) {
        std::uint64_t oldest = ~0ull;
        for (std::size_t i = 0; i < ips_.size(); ++i) {
            if (ips_[i].lastTick < oldest) {
                oldest = ips_[i].lastTick;
                slot = i;
            }
        }
        ipIdx_.erase(ips_[slot].ip);
    } else {
        ips_.emplace_back();
    }
    IpEnt& e = ips_[slot];
    e = IpEnt();
    e.ip = ip;
    e.ipStr = FormatIp(ip);
    e.lastTick = now;
    ipIdx_[ip] = slot;
    return &e;
}

TrafficStore::PortEnt* TrafficStore::EnsurePort(std::uint16_t port, std::uint64_t now) {
    auto it = portIdx_.find(port);
    if (it != portIdx_.end()) {
        PortEnt& e = ports_[it->second];
        e.lastTick = now;
        return &e;
    }
    std::size_t slot = ports_.size();
    if (slot >= kMaxPorts) {
        std::uint64_t oldest = ~0ull;
        for (std::size_t i = 0; i < ports_.size(); ++i) {
            if (ports_[i].lastTick < oldest) {
                oldest = ports_[i].lastTick;
                slot = i;
            }
        }
        portIdx_.erase(ports_[slot].port);
    } else {
        ports_.emplace_back();
    }
    PortEnt& e = ports_[slot];
    e = PortEnt();
    e.port = port;
    e.lastTick = now;
    portIdx_[port] = slot;
    return &e;
}

void TrafficStore::Record(const TrafficDelta& d, std::uint64_t now) {
    if (IsLoopbackAddr(d.raddr)) return;
    ProcEnt& pe = ProcOf(d.pid, now);
    AppEnt* a = EnsureAppForProc(pe, d.pid, now);
    IpEnt* ip = EnsureIp(d.raddr, now);
    PortEnt* pt = d.rport != 0 ? EnsurePort(d.rport, now) : nullptr;
    const bool isTx = (d.dir == 0);
    const std::uint64_t bytes = d.bytes;
    if (isTx) {
        a->tx += bytes;
        a->accTx += bytes;
        ip->tx += bytes;
        ip->accTx += bytes;
        totalTx_ += bytes;
        accTx_ += bytes;
        histAccTx_ += bytes;
    } else {
        a->rx += bytes;
        a->accRx += bytes;
        ip->rx += bytes;
        ip->accRx += bytes;
        totalRx_ += bytes;
        accRx_ += bytes;
        histAccRx_ += bytes;
    }
    if (d.proto == 17) {
        if (isTx) udpTx_ += bytes;
        else udpRx_ += bytes;
        if (pt) pt->udpBytes += bytes;
    } else {
        if (isTx) tcpTx_ += bytes;
        else tcpRx_ += bytes;
        if (pt) pt->tcpBytes += bytes;
    }
    if (pt) {
        if (isTx) {
            pt->tx += bytes;
            pt->accTx += bytes;
        } else {
            pt->rx += bytes;
            pt->accRx += bytes;
        }
    }
    const std::uint64_t appKey = a->appHash;
    AddUniqueKey(ip->appKeys, appKey, 32);
    AddUniqueIp(a->ipList, d.raddr, 64);
    AddPort(a->ports, a->portBytes, d.rport, bytes);
    AddPort(ip->ports, ip->portBytes, d.rport, bytes);
    if (d.rport != 0) {
        // 去重集合加上限：扫描/长尾端口不再无限增长（已有键照常计数）。
        if (a->portSet.size() < kPortBytesCap || a->portSet.count(d.rport) != 0) a->portSet.insert(d.rport);
        if (ip->portSet.size() < kPortBytesCap || ip->portSet.count(d.rport) != 0) ip->portSet.insert(d.rport);
    }
    if (pt) {
        AddUniqueKey(pt->appKeys, appKey, 32);
        if (pt->ipSet.size() < kPortBytesCap || pt->ipSet.count(d.raddr) != 0) pt->ipSet.insert(d.raddr);
    }

    const std::uint64_t pk = PairKey(appKey, d.raddr);
    auto pit = pairIdx_.find(pk);
    if (pit == pairIdx_.end() && pairs_.size() >= kMaxPairs) {
        std::uint64_t oldest = ~0ull;
        std::size_t victim = 0;
        for (std::size_t i = 0; i < pairs_.size(); ++i) {
            if (pairs_[i].lastTick < oldest) {
                oldest = pairs_[i].lastTick;
                victim = i;
            }
        }
        pairIdx_.erase(PairKey(pairs_[victim].appKey, pairs_[victim].ip));
        pairs_[victim] = PairEnt();
        pairs_[victim].appKey = appKey;
        pairs_[victim].ip = d.raddr;
        pairs_[victim].ipStr = ip->ipStr;
        pairs_[victim].rport = d.rport;
        pairs_[victim].lastTick = now;
        pairIdx_[pk] = victim;
        pit = pairIdx_.find(pk);
    } else if (pit == pairIdx_.end()) {
        PairEnt p;
        p.appKey = appKey;
        p.ip = d.raddr;
        p.ipStr = ip->ipStr;
        p.rport = d.rport;
        p.lastTick = now;
        pairs_.push_back(std::move(p));
        pit = pairIdx_.emplace(pk, pairs_.size() - 1).first;
    }
    PairEnt& pr = pairs_[pit->second];
    pr.lastTick = now;
    if (d.rport != 0) pr.rport = d.rport;
    if (isTx) pr.tx += bytes;
    else pr.rx += bytes;
}

void TrafficStore::NoteFlow(const FlowEvent& ev, const FlowVerdict& v, std::uint64_t now) {
    if (IsLoopbackAddr(ev.flow.raddr)) return;
    const bool deny = (v.filter == FilterAction::Deny);
    // 无程序归属的拒绝（按 IP/端口规则 filter 命中）：只累计全局拒绝次数，不生成“pid 0”应用行。
    if (ev.path.empty() && ev.flow.pid == 0) {
        if (deny) deniedFlows_ += ev.count;
        return;
    }
    AppEnt* a = EnsureApp(ev.path, ev.flow.pid, now);
    a->flows += ev.count;
    if (deny) {
        a->denied += ev.count;
        deniedFlows_ += ev.count;
    }
    if (ev.flow.raddr.IsZero()) return;
    const IpAddr ia = ev.flow.raddr;
    IpEnt* ip = EnsureIp(ia, now);
    if (deny) ip->denied += ev.count;
    if (deny && ev.flow.rport != 0) {
        PortEnt* pt = EnsurePort(ev.flow.rport, now);
        pt->denied += ev.count;
        AddUniqueKey(pt->appKeys, a->appHash, 32);
    }
    const std::uint64_t appKey = a->appHash;
    const std::uint64_t pk = PairKey(appKey, ia);
    auto pit = pairIdx_.find(pk);
    if (pit != pairIdx_.end()) {
        PairEnt& pr = pairs_[pit->second];
        pr.lastTick = now;
        if (ev.flow.rport != 0) pr.rport = ev.flow.rport;
        if (deny) pr.denied += ev.count;
    }
}

void TrafficStore::Tick(std::uint64_t now) {
    if (lastTickMs_ == 0) {
        lastTickMs_ = now;
        histMarkMs_ = now;
        rateMarkMs_ = now;
        return;
    }
    const std::uint64_t dt = now - lastTickMs_;
    if (dt < 50ull) return;
    lastTickMs_ = now;
    // 速率按 500ms 窗口结算：避免快照恰好落在两次增量之间时读到 0。
    if (now - rateMarkMs_ >= 500ull) {
        const std::uint64_t rdt = now - rateMarkMs_;
        txRate_ = accTx_ * 1000ull / rdt;
        rxRate_ = accRx_ * 1000ull / rdt;
        if (txRate_ > peakTxRate_) peakTxRate_ = txRate_;
        if (rxRate_ > peakRxRate_) peakRxRate_ = rxRate_;
        accTx_ = 0;
        accRx_ = 0;
        for (AppEnt& a : apps_) {
            a.txRate = a.accTx * 1000ull / rdt;
            a.rxRate = a.accRx * 1000ull / rdt;
            a.accTx = 0;
            a.accRx = 0;
        }
        for (IpEnt& e : ips_) {
            e.txRate = e.accTx * 1000ull / rdt;
            e.rxRate = e.accRx * 1000ull / rdt;
            e.accTx = 0;
            e.accRx = 0;
        }
        for (PortEnt& p : ports_) {
            p.txRate = p.accTx * 1000ull / rdt;
            p.rxRate = p.accRx * 1000ull / rdt;
            p.accTx = 0;
            p.accRx = 0;
        }
        rateMarkMs_ = now;
    }

    const std::uint64_t elapsed = now - histMarkMs_;
    if (elapsed >= 1000ull) {
        const float rx = static_cast<float>(histAccRx_ * 1000ull / elapsed);
        const float tx = static_cast<float>(histAccTx_ * 1000ull / elapsed);
        histRx_[histHead_] = rx;
        histTx_[histHead_] = tx;
        histHead_ = (histHead_ + 1) % 120;
        if (histCount_ < 120) ++histCount_;
        // 每应用趋势同样按秒推进（记录该秒结束时的速率）。
        for (AppEnt& a : apps_) {
            if (a.tx == 0 && a.rx == 0 && a.denied == 0) continue;
            a.histRx[a.histHead] = static_cast<float>(a.rxRate);
            a.histTx[a.histHead] = static_cast<float>(a.txRate);
            a.histHead = static_cast<std::uint8_t>((a.histHead + 1) % kAppHistSec);
            if (a.histCount < kAppHistSec) ++a.histCount;
        }
        // 窗口隐藏/休眠很久后回来：补最多 4 个零样本，让曲线自然回零。
        std::uint64_t extra = elapsed / 1000ull;
        if (extra > 5ull) extra = 5ull;
        for (std::uint64_t i = 1; i < extra; ++i) {
            histRx_[histHead_] = 0.0f;
            histTx_[histHead_] = 0.0f;
            histHead_ = (histHead_ + 1) % 120;
            if (histCount_ < 120) ++histCount_;
        }
        histAccRx_ = 0;
        histAccTx_ = 0;
        histMarkMs_ = now;
    }
}

void TrafficStore::Reset() {
    apps_.clear();
    appIdx_.clear();
    ips_.clear();
    ipIdx_.clear();
    ports_.clear();
    portIdx_.clear();
    pairs_.clear();
    pairIdx_.clear();
    totalTx_ = totalRx_ = 0;
    tcpTx_ = tcpRx_ = udpTx_ = udpRx_ = 0;
    accTx_ = accRx_ = 0;
    txRate_ = rxRate_ = 0;
    peakTxRate_ = peakRxRate_ = 0;
    deniedFlows_ = 0;
    lastTickMs_ = 0;
    histMarkMs_ = 0;
    rateMarkMs_ = 0;
    histAccRx_ = histAccTx_ = 0;
    histHead_ = 0;
    histCount_ = 0;
    std::memset(histRx_, 0, sizeof(histRx_));
    std::memset(histTx_, 0, sizeof(histTx_));
}

void TrafficStore::CollectApps(std::vector<TrafficAppRow>* out) const {
    if (!out) return;
    out->clear();
    std::vector<const AppEnt*> sorted;
    sorted.reserve(apps_.size());
    for (const AppEnt& a : apps_) {
        if (a.tx == 0 && a.rx == 0 && a.denied == 0) continue;
        sorted.push_back(&a);
    }
    std::sort(sorted.begin(), sorted.end(), [](const AppEnt* a, const AppEnt* b) {
        const std::uint64_t ta = a->tx + a->rx;
        const std::uint64_t tb = b->tx + b->rx;
        if (ta != tb) return ta > tb;
        return a->lastTick > b->lastTick;
    });
    out->reserve(sorted.size());
    for (const AppEnt* a : sorted) {
        TrafficAppRow r;
        r.name = a->name;
        r.path = a->path;
        r.pid = a->pid;
        r.tx = a->tx;
        r.rx = a->rx;
        r.txRate = a->txRate;
        r.rxRate = a->rxRate;
        r.denied = a->denied;
        r.lastTick = a->lastTick;
        r.ips = static_cast<std::uint32_t>(a->ipList.size());
        r.flows = static_cast<std::uint32_t>(a->flows);
        r.ports = static_cast<std::uint32_t>(a->portSet.size());
        TopPorts(a->ports, &r.topPort, &r.topPort2);
        // 最近 60 秒下采样到 kAppSparkPoints 个桶（每桶取均值）。
        const int n = a->histCount;
        for (int k = 0; k < kAppSparkPoints; ++k) {
            const int b0 = k * kAppHistSec / kAppSparkPoints;
            const int b1 = (k + 1) * kAppHistSec / kAppSparkPoints;
            const int width = b1 - b0;
            double srx = 0.0, stx = 0.0;
            for (int j = b0; j < b1; ++j) {
                const int pos = n - kAppHistSec + j;
                if (pos < 0 || pos >= n) continue;
                const int idx = (static_cast<int>(a->histHead) + kAppHistSec - n + pos) % kAppHistSec;
                srx += a->histRx[idx];
                stx += a->histTx[idx];
            }
            r.sparkRx[k] = static_cast<std::uint32_t>(srx / (width > 0 ? width : 1));
            r.sparkTx[k] = static_cast<std::uint32_t>(stx / (width > 0 ? width : 1));
        }
        out->push_back(std::move(r));
    }
}

void TrafficStore::CollectIps(std::vector<TrafficIpRow>* out) const {
    if (!out) return;
    out->clear();
    std::vector<const IpEnt*> sorted;
    sorted.reserve(ips_.size());
    for (const IpEnt& e : ips_) {
        if (e.tx == 0 && e.rx == 0 && e.denied == 0) continue;
        sorted.push_back(&e);
    }
    std::sort(sorted.begin(), sorted.end(), [](const IpEnt* a, const IpEnt* b) {
        const std::uint64_t ta = a->tx + a->rx;
        const std::uint64_t tb = b->tx + b->rx;
        if (ta != tb) return ta > tb;
        return a->lastTick > b->lastTick;
    });
    out->reserve(sorted.size());
    for (const IpEnt* e : sorted) {
        TrafficIpRow r;
        r.ip = e->ipStr;
        r.host = HostFor(e->ip, &e->host, &e->hostExpireMs);
        r.tx = e->tx;
        r.rx = e->rx;
        r.txRate = e->txRate;
        r.rxRate = e->rxRate;
        r.denied = e->denied;
        r.lastTick = e->lastTick;
        r.apps = static_cast<std::uint32_t>(e->appKeys.size());
        r.portCount = static_cast<std::uint32_t>(e->portSet.size());
        TopPorts(e->ports, &r.topPort, &r.topPort2);
        out->push_back(std::move(r));
    }
}

void TrafficStore::CollectPorts(std::vector<TrafficPortRow>* out) const {
    if (!out) return;
    out->clear();
    std::vector<const PortEnt*> sorted;
    sorted.reserve(ports_.size());
    for (const PortEnt& e : ports_) {
        if (e.tx == 0 && e.rx == 0 && e.denied == 0) continue;
        sorted.push_back(&e);
    }
    std::sort(sorted.begin(), sorted.end(), [](const PortEnt* a, const PortEnt* b) {
        const std::uint64_t ta = a->tx + a->rx;
        const std::uint64_t tb = b->tx + b->rx;
        if (ta != tb) return ta > tb;
        return a->lastTick > b->lastTick;
    });
    out->reserve(sorted.size());
    for (const PortEnt* e : sorted) {
        TrafficPortRow r;
        r.port = e->port;
        r.apps = static_cast<std::uint32_t>(e->appKeys.size());
        r.ips = static_cast<std::uint32_t>(e->ipSet.size());
        r.tx = e->tx;
        r.rx = e->rx;
        r.tcpBytes = e->tcpBytes;
        r.udpBytes = e->udpBytes;
        r.denied = e->denied;
        r.lastTick = e->lastTick;
        r.txRate = e->txRate;
        r.rxRate = e->rxRate;
        out->push_back(r);
    }
}

bool TrafficStore::AppDetail(const std::string& ident, TrafficAppDetail* out) const {
    if (!out) return false;
    *out = TrafficAppDetail();
    if (ident.empty()) return false;
    const std::string low = LowerCopy(ident);
    const AppEnt* hit = nullptr;
    for (const AppEnt& a : apps_) {
        if (LowerCopy(a.path) == low || LowerCopy(a.name) == low || a.key == low) {
            hit = &a;
            break;
        }
    }
    if (!hit) return false;
    out->found = true;
    out->name = hit->name;
    out->path = hit->path;
    out->key = hit->key;
    out->pid = hit->pid;
    out->tx = hit->tx;
    out->rx = hit->rx;
    out->txRate = hit->txRate;
    out->rxRate = hit->rxRate;
    out->denied = hit->denied;
    out->flows = hit->flows;
    out->lastTick = hit->lastTick;
    const std::uint64_t appKey = HashKey(hit->key);
    for (const PairEnt& p : pairs_) {
        if (p.appKey != appKey) continue;
        TrafficPairRow r;
        r.ip = p.ip;
        r.ipStr = p.ipStr;
        r.host = HostFor(p.ip, &p.host, &p.hostExpireMs);
        r.tx = p.tx;
        r.rx = p.rx;
        r.denied = p.denied;
        r.rport = p.rport;
        r.lastTick = p.lastTick;
        out->ips.push_back(std::move(r));
    }
    std::sort(out->ips.begin(), out->ips.end(), [](const TrafficPairRow& a, const TrafficPairRow& b) {
        return (a.tx + a.rx) > (b.tx + b.rx);
    });
    for (const PortCount& pc : hit->ports) {
        out->ports.push_back(TrafficAppPortRow{ pc.port, pc.bytes });
    }
    std::sort(out->ports.begin(), out->ports.end(),
              [](const TrafficAppPortRow& a, const TrafficAppPortRow& b) { return a.bytes > b.bytes; });
    return true;
}

bool TrafficStore::IpDetail(const std::string& ipText, TrafficIpDetail* out) const {
    if (!out) return false;
    *out = TrafficIpDetail();
    IpAddr ip;
    if (!ParseIp(ipText, &ip)) return false;
    auto it = ipIdx_.find(ip);
    if (it == ipIdx_.end()) return false;
    const IpEnt& e = ips_[it->second];
    out->found = true;
    out->ip = e.ipStr;
    out->host = HostFor(e.ip, &e.host, &e.hostExpireMs);
    out->tx = e.tx;
    out->rx = e.rx;
    out->txRate = e.txRate;
    out->rxRate = e.rxRate;
    out->denied = e.denied;
    out->lastTick = e.lastTick;
    for (const PairEnt& p : pairs_) {
        if (p.ip != ip) continue;
        auto ai = appIdx_.find(p.appKey);
        if (ai == appIdx_.end()) continue;
        const AppEnt& a = apps_[ai->second];
        bool merged = false;
        for (TrafficIpAppRow& r : out->apps) {
            if (r.path == a.path && r.name == a.name) {
                r.tx += p.tx;
                r.rx += p.rx;
                r.denied += p.denied;
                merged = true;
                break;
            }
        }
        if (!merged) out->apps.push_back(TrafficIpAppRow{ a.name, a.path, p.tx, p.rx, p.denied });
    }
    std::sort(out->apps.begin(), out->apps.end(), [](const TrafficIpAppRow& a, const TrafficIpAppRow& b) {
        return (a.tx + a.rx) > (b.tx + b.rx);
    });
    for (const PortCount& pc : e.ports) out->ports.push_back(TrafficAppPortRow{ pc.port, pc.bytes });
    std::sort(out->ports.begin(), out->ports.end(),
              [](const TrafficAppPortRow& a, const TrafficAppPortRow& b) { return a.bytes > b.bytes; });
    return true;
}

void TrafficStore::CollectPairs(std::vector<TrafficPairFlat>* out) const {
    if (!out) return;
    out->clear();
    out->reserve(pairs_.size());
    for (const PairEnt& p : pairs_) {
        if (p.tx == 0 && p.rx == 0 && p.denied == 0) continue;
        auto ai = appIdx_.find(p.appKey);
        if (ai == appIdx_.end()) continue;
        const AppEnt& a = apps_[ai->second];
        TrafficPairFlat r;
        r.appKey = a.key;
        r.appName = a.name;
        r.appPath = a.path;
        r.appHash = a.appHash;
        r.ipStr = p.ipStr;
        r.ip = p.ip;
        r.host = HostFor(p.ip, &p.host, &p.hostExpireMs);
        r.rport = p.rport;
        r.tx = p.tx;
        r.rx = p.rx;
        r.denied = p.denied;
        out->push_back(std::move(r));
    }
}

void TrafficStore::CollectAppPorts(std::vector<TrafficAppPortFlat>* out) const {
    if (!out) return;
    out->clear();
    for (const AppEnt& a : apps_) {
        for (const PortCount& pc : a.ports) {
            if (pc.port == 0 || pc.bytes == 0) continue;
            TrafficAppPortFlat r;
            r.appKey = a.key;
            r.appName = a.name;
            r.appPath = a.path;
            r.appHash = a.appHash;
            r.port = pc.port;
            r.bytes = pc.bytes;
            out->push_back(std::move(r));
        }
    }
}

bool TrafficStore::ProcPath(std::uint32_t pid, std::uint64_t now, std::string* path) const {
    if (!path || pid == 0) return false;
    path->clear();
    auto it = procCache_.find(pid);
    if (it != procCache_.end() && it->second.expireMs > now && !it->second.path.empty()) {
        *path = it->second.path;
        return true;
    }
    std::string p;
    if (procLookup_ && procLookup_(pid, &p) && !p.empty()) {
        *path = p;
        return true;
    }
    return false;
}

void TrafficStore::PortIps(std::uint16_t port,
                           std::vector<std::pair<std::string, std::uint64_t>>* out) const {
    if (!out) return;
    out->clear();
    for (const PairEnt& p : pairs_) {
        if (p.rport != port) continue;
        const std::uint64_t bytes = p.tx + p.rx;
        bool found = false;
        for (auto& kv : *out) {
            if (kv.first == p.ipStr) {
                kv.second += bytes;
                found = true;
                break;
            }
        }
        if (!found) out->emplace_back(p.ipStr, bytes);
    }
    std::sort(out->begin(), out->end(),
              [](const std::pair<std::string, std::uint64_t>& a,
                 const std::pair<std::string, std::uint64_t>& b) { return a.second > b.second; });
}

void TrafficStore::HistCopy(float* rx, float* tx, std::size_t cap) const {
    if (!rx || !tx || cap == 0) return;
    const std::size_t n = histCount_ < cap ? histCount_ : cap;
    const std::size_t start = (histHead_ + 120 - n) % 120;
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t idx = (start + i) % 120;
        rx[i] = histRx_[idx];
        tx[i] = histTx_[idx];
    }
}

}  // namespace ssn
