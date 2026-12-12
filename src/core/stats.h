#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "backend.h"
#include "rules.h"
#include "types.h"

namespace ssn {

constexpr std::size_t SSN_MAX_APPS = 256;
constexpr std::size_t SSN_MAX_HOSTS = 512;
constexpr std::size_t SSN_LOG_CAP = 2048;

struct AppStat {
    std::uint32_t pid = 0;
    std::string path;
    std::uint64_t flows = 0;
    std::uint64_t txBytes = 0;
    std::uint64_t rxBytes = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
};

struct HostStat {
    std::string host;
    Ipv4 addr = 0;
    std::uint64_t flows = 0;
    std::uint64_t txBytes = 0;
    std::uint64_t rxBytes = 0;
    std::uint64_t denied = 0;
    std::uint64_t lastTick = 0;
};

struct LogRow {
    std::uint64_t tick = 0;
    std::uint32_t pid = 0;
    std::uint64_t pathHash = 0;
    std::uint64_t hostHash = 0;
    Ipv4 addr = 0;
    std::uint16_t rport = 0;
    Protocol proto = Protocol::Tcp;
    FilterAction action = FilterAction::Allow;
    std::uint64_t ruleId = SSN_INVALID_ID;
    std::uint64_t bytes = 0;
    bool degraded = false;
};

inline std::uint64_t HashStr(const std::string& s) {
    std::uint64_t h = 1469598103934665603ull;
    for (const char* p = s.c_str(); *p; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

// 单线程（Engine/UI 之一）持有；环形日志满时覆盖最老，不增长内存。
class Stats {
public:
    void Record(const FlowEvent& ev, const FlowVerdict& v) {
        if (v.privacyRuleId != SSN_INVALID_ID) {
            ++privacyHidden_;
            PushLog(ev, v, true);
            return;
        }
        AppStat* a = FindApp(ev.flow.pid, ev.path);
        if (a) {
            ++a->flows;
            a->txBytes += ev.flow.txBytes;
            a->rxBytes += ev.flow.rxBytes;
            a->lastTick = ev.flow.startTick;
            if (v.filter == FilterAction::Deny) ++a->denied;
        }
        HostStat* h = FindHost(ev.flow.host, ev.flow.raddr);
        if (h) {
            ++h->flows;
            h->txBytes += ev.flow.txBytes + ev.flow.rxBytes;
            h->lastTick = ev.flow.startTick;
            if (v.filter == FilterAction::Deny) ++h->denied;
        }
        if (v.filter == FilterAction::Deny) ++deniedFlows_;
        else ++allowedFlows_;
        PushLog(ev, v, false);
    }

    std::size_t AppCount() const { return apps_.size(); }
    std::size_t HostCount() const { return hosts_.size(); }
    const std::vector<AppStat>& Apps() const { return apps_; }
    const std::vector<HostStat>& Hosts() const { return hosts_; }
    bool AppAt(std::size_t i, AppStat* out) const {
        if (i >= apps_.size() || !out) return false;
        *out = apps_[i];
        return true;
    }
    bool HostAt(std::size_t i, HostStat* out) const {
        if (i >= hosts_.size() || !out) return false;
        *out = hosts_[i];
        return true;
    }

    std::size_t LogCount() const { return logCount_; }
    bool LogAt(std::size_t i, LogRow* out) const {
        if (!out || i >= logCount_) return false;
        const std::size_t newest = logCount_ - 1;
        *out = log_[(newest - i) % log_.size()];
        return true;
    }

    std::uint64_t AllowedFlows() const { return allowedFlows_; }
    std::uint64_t DeniedFlows() const { return deniedFlows_; }
    std::uint64_t HiddenRows() const { return privacyHidden_; }
    std::uint64_t DroppedEvents() const { return dropped_; }

    void SortApps() { SortByTraffic(&apps_); }
    void SortHosts() { SortByTraffic(&hosts_); }

    void Reset() {
        apps_.clear();
        hosts_.clear();
        logCount_ = 0;
        allowedFlows_ = deniedFlows_ = privacyHidden_ = dropped_ = 0;
    }

private:
    template <typename V>
    void SortByTraffic(V* v) {
        for (std::size_t i = 1; i < v->size(); ++i) {
            typename V::value_type key = (*v)[i];
            std::size_t j = i;
            while (j > 0 && key.flows > (*v)[j - 1].flows) {
                (*v)[j] = (*v)[j - 1];
                --j;
            }
            (*v)[j] = key;
        }
    }

    AppStat* FindApp(std::uint32_t pid, const std::string& path) {
        for (std::size_t i = 0; i < apps_.size(); ++i)
            if (apps_[i].pid == pid && apps_[i].path == path) return &apps_[i];
        if (apps_.size() >= SSN_MAX_APPS) return nullptr;
        AppStat a;
        a.pid = pid;
        a.path = path;
        apps_.push_back(a);
        return &apps_.back();
    }

    HostStat* FindHost(const std::string& host, Ipv4 addr) {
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

    void PushLog(const FlowEvent& ev, const FlowVerdict& v, bool hidden) {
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
        if (log_.size() < SSN_LOG_CAP) log_.push_back(r);
        else log_[logWrite_] = r;
        logWrite_ = (logWrite_ + 1) % SSN_LOG_CAP;
        if (logCount_ < SSN_LOG_CAP) ++logCount_;
    }

    std::vector<AppStat> apps_;
    std::vector<HostStat> hosts_;
    std::vector<LogRow> log_;
    std::size_t logWrite_ = 0;
    std::size_t logCount_ = 0;
    std::uint64_t allowedFlows_ = 0;
    std::uint64_t deniedFlows_ = 0;
    std::uint64_t privacyHidden_ = 0;
    std::uint64_t dropped_ = 0;
};

}  // namespace ssn
