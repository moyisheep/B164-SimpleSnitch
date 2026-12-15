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

std::string FmtIp(std::uint32_t ip) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu), static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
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

}  // namespace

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

void TrafficStore::AddUniqueIp(std::vector<std::uint32_t>& v, std::uint32_t ip, std::size_t cap) {
    for (std::uint32_t k : v) {
        if (k == ip) return;
    }
    if (v.size() < cap) v.push_back(ip);
}

void TrafficStore::AddPort(std::vector<PortCount>& v, std::uint16_t port, std::uint64_t bytes) {
    if (port == 0) return;
    for (PortCount& pc : v) {
        if (pc.port == port) {
            pc.bytes += bytes;
            return;
        }
    }
    if (v.size() < kPortsPerRow) {
        v.push_back(PortCount{ port, bytes });
        return;
    }
    // 已满：只有比当前最小项更大时才替换，保持容量有界且只保留热门端口。
    std::size_t minI = 0;
    for (std::size_t i = 1; i < v.size(); ++i) {
        if (v[i].bytes < v[minI].bytes) minI = i;
    }
    if (bytes > v[minI].bytes) {
        v[minI].port = port;
        v[minI].bytes = bytes;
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

const TrafficStore::ProcEnt& TrafficStore::ProcOf(std::uint32_t pid, std::uint64_t now) {
    auto it = procCache_.find(pid);
    if (it != procCache_.end() && it->second.expireMs > now) return it->second;
    if (procCache_.size() >= kMaxProcCache) procCache_.clear();
    ProcEnt e;
    std::string path;
    if (procLookup_ && procLookup_(pid, &path) && !path.empty()) {
        e.path = path;
        e.name = BaseName(path);
        e.expireMs = now + kProcTtlMs;
    } else {
        e.name = "pid " + std::to_string(pid);
        e.expireMs = now + 5000ull;
    }
    return procCache_.emplace(pid, std::move(e)).first->second;
}

TrafficStore::AppEnt* TrafficStore::EnsureApp(const std::string& path, std::uint32_t pid,
                                              std::uint64_t now) {
    std::string key = path.empty() ? ("pid:" + std::to_string(pid)) : LowerCopy(path);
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
    a.path = path;
    a.name = path.empty() ? key : BaseName(path);
    a.pid = pid;
    a.lastTick = now;
    appIdx_[h] = slot;
    return &a;
}

TrafficStore::IpEnt* TrafficStore::EnsureIp(std::uint32_t ip, std::uint64_t now) {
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
    const ProcEnt& pe = ProcOf(d.pid, now);
    AppEnt* a = EnsureApp(pe.path, d.pid, now);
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
        if (isTx) pt->tx += bytes;
        else pt->rx += bytes;
    }
    const std::uint64_t appKey = HashKey(a->key);
    AddUniqueKey(ip->appKeys, appKey, 32);
    AddUniqueIp(a->ipList, d.raddr, 64);
    AddPort(a->ports, d.rport, bytes);
    AddPort(ip->ports, d.rport, bytes);
    if (pt) AddUniqueKey(pt->appKeys, appKey, 32);

    const std::uint64_t pk = appKey * 0x9E3779B97F4A7C15ull ^ (static_cast<std::uint64_t>(d.raddr) << 1);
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
        pairIdx_.erase(pairs_[victim].appKey * 0x9E3779B97F4A7C15ull ^
                       (static_cast<std::uint64_t>(pairs_[victim].ip) << 1));
        pairs_[victim] = PairEnt();
        pairs_[victim].appKey = appKey;
        pairs_[victim].ip = d.raddr;
        pairs_[victim].lastTick = now;
        pairIdx_[pk] = victim;
        pit = pairIdx_.find(pk);
    } else if (pit == pairIdx_.end()) {
        PairEnt p;
        p.appKey = appKey;
        p.ip = d.raddr;
        p.lastTick = now;
        pairs_.push_back(p);
        pit = pairIdx_.emplace(pk, pairs_.size() - 1).first;
    }
    PairEnt& pr = pairs_[pit->second];
    pr.lastTick = now;
    if (isTx) pr.tx += bytes;
    else pr.rx += bytes;
}

void TrafficStore::NoteFlow(const FlowEvent& ev, const FlowVerdict& v, std::uint64_t now) {
    const bool deny = (v.filter == FilterAction::Deny);
    AppEnt* a = EnsureApp(ev.path, ev.flow.pid, now);
    a->flows += ev.count;
    if (deny) {
        a->denied += ev.count;
        deniedFlows_ += ev.count;
    }
    if (ev.flow.raddr == 0) return;
    IpEnt* ip = EnsureIp(ev.flow.raddr, now);
    if (deny) ip->denied += ev.count;
    if (deny && ev.flow.rport != 0) {
        PortEnt* pt = EnsurePort(ev.flow.rport, now);
        pt->denied += ev.count;
        AddUniqueKey(pt->appKeys, HashKey(a->key), 32);
    }
    const std::uint64_t appKey = HashKey(a->key);
    const std::uint64_t pk = appKey * 0x9E3779B97F4A7C15ull ^
                             (static_cast<std::uint64_t>(ev.flow.raddr) << 1);
    auto pit = pairIdx_.find(pk);
    if (pit != pairIdx_.end()) {
        PairEnt& pr = pairs_[pit->second];
        pr.lastTick = now;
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
        TopPorts(a->ports, &r.topPort, &r.topPort2);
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
        r.ip = FmtIp(e->ip);
        r.host = hostLookup_ ? hostLookup_(e->ip) : std::string();
        r.tx = e->tx;
        r.rx = e->rx;
        r.txRate = e->txRate;
        r.rxRate = e->rxRate;
        r.denied = e->denied;
        r.lastTick = e->lastTick;
        r.apps = static_cast<std::uint32_t>(e->appKeys.size());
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
        r.tx = e->tx;
        r.rx = e->rx;
        r.tcpBytes = e->tcpBytes;
        r.udpBytes = e->udpBytes;
        r.denied = e->denied;
        r.lastTick = e->lastTick;
        out->push_back(r);
    }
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
