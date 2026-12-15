#include "stats.h"

#include <algorithm>
#include <cstdio>

#include "log.h"

namespace ssn {
namespace {

bool ByTraffic(const AppStat& a, const AppStat& b) { return a.flows > b.flows; }
bool ByHostTraffic(const HostStat& a, const HostStat& b) { return a.flows > b.flows; }

}  // namespace

// 人读字节串，写进调用方缓冲区：B / KB / MB / GB / TB（保留一位小数，<10 时）。
void FormatBytes(std::uint64_t bytes, char* out, std::size_t cap) {
    if (out == nullptr || cap == 0) return;
    static const char* const kUnit[5] = { "B", "KB", "MB", "GB", "TB" };
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        ++u;
    }
    if (u == 0) std::snprintf(out, cap, "%llu B", static_cast<unsigned long long>(bytes));
    else if (v < 10.0) std::snprintf(out, cap, "%.1f %s", v, kUnit[u]);
    else std::snprintf(out, cap, "%.0f %s", v, kUnit[u]);
}

void Stats::Record(const FlowEvent& ev, const FlowVerdict& v) {
    if (v.privacyRuleId != SSN_INVALID_ID) {
        ++privacyHidden_;
        PushLog(ev, v, true);
        return;
    }
    AppStat* a = FindApp(ev.flow.pid, ev.path);
    if (a) {
        a->flows += ev.count;
        a->txBytes += ev.flow.txBytes;
        a->rxBytes += ev.flow.rxBytes;
        a->lastTick = ev.flow.startTick;
        if (v.filter == FilterAction::Deny) a->denied += ev.count;
    } else {
        dropped_ += ev.count;
    }
    HostStat* h = FindHost(ev.flow.host, ev.flow.raddr);
    if (h) {
        h->flows += ev.count;
        h->txBytes += ev.flow.txBytes + ev.flow.rxBytes;
        h->lastTick = ev.flow.startTick;
        if (v.filter == FilterAction::Deny) h->denied += ev.count;
    }
    if (v.filter == FilterAction::Deny) deniedFlows_ += ev.count;
    else allowedFlows_ += ev.count;
    PushLog(ev, v, false);
}

bool Stats::AppAt(std::size_t i, AppStat* out) const {
    if (i >= apps_.size() || !out) return false;
    *out = apps_[i];
    return true;
}

bool Stats::HostAt(std::size_t i, HostStat* out) const {
    if (i >= hosts_.size() || !out) return false;
    *out = hosts_[i];
    return true;
}

bool Stats::LogAt(std::size_t i, LogRow* out) const {
    if (!out || i >= logCount_ || log_.empty()) return false;
    const std::size_t newest = logCount_ - 1;
    *out = log_[(newest - i) % log_.size()];
    return true;
}

void Stats::SortApps() {
    std::sort(apps_.begin(), apps_.end(), ByTraffic);
}

void Stats::SortHosts() {
    std::sort(hosts_.begin(), hosts_.end(), ByHostTraffic);
}

void Stats::Reset() {
    apps_.clear();
    hosts_.clear();
    logCount_ = 0;
    logWrite_ = 0;
    allowedFlows_ = deniedFlows_ = privacyHidden_ = dropped_ = 0;
    SSN_LOGI("stats reset");
}

AppStat* Stats::FindApp(std::uint32_t pid, const std::string& path) {
    for (std::size_t i = 0; i < apps_.size(); ++i)
        if (apps_[i].pid == pid && apps_[i].path == path) return &apps_[i];
    if (apps_.size() >= SSN_MAX_APPS) return nullptr;
    AppStat a;
    a.pid = pid;
    a.path = path;
    apps_.push_back(a);
    return &apps_.back();
}

HostStat* Stats::FindHost(const std::string& host, Ipv4 addr) {
    const bool hasHost = !host.empty();
    for (std::size_t i = 0; i < hosts_.size(); ++i) {
        const HostStat& h = hosts_[i];
        if (hasHost) {
            if (!h.host.empty() && h.host == host) return &hosts_[i];
        } else if (h.host.empty() && h.addr == addr) {
            return &hosts_[i];
        }
    }
    if (hosts_.size() >= SSN_MAX_HOSTS) return nullptr;
    HostStat h;
    h.host = host;
    h.addr = addr;
    hosts_.push_back(h);
    return &hosts_.back();
}

void Stats::PushLog(const FlowEvent& ev, const FlowVerdict& v, bool hidden) {
    LogRow r;
    r.tick = ev.flow.startTick;
    r.proto = ev.flow.proto;
    r.addr = ev.flow.raddr;
    r.rport = ev.flow.rport;
    r.action = v.filter;
    r.ruleId = v.filterRuleId;
    r.bytes = ev.bytes;
    r.degraded = v.degraded;
    if (!hidden) {
        r.pid = ev.flow.pid;
        r.pathHash = ev.flow.pathHash ? ev.flow.pathHash : HashStr(ev.path);
        r.hostHash = ev.flow.host.empty() ? 0 : HashStr(ev.flow.host);
    }
    if (log_.size() < SSN_STATS_LOG_CAP) log_.push_back(r);
    else log_[logWrite_] = r;
    logWrite_ = (logWrite_ + 1) % SSN_STATS_LOG_CAP;
    if (logCount_ < SSN_STATS_LOG_CAP) ++logCount_;
}

}  // namespace ssn
