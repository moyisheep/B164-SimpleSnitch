// 覆盖 b2 的 stats.h：SSN_LOG_CAP 与 log.h 重名（constexpr 全局量在两个头里各定义一次，
// 一旦同一 TU 同时 include 就编译失败），改名 SSN_STATS_LOG_CAP；函数体出线到 stats.cpp。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "backend.h"
#include "rules.h"
#include "types.h"

namespace ssn {

constexpr std::size_t SSN_MAX_APPS = 256;
constexpr std::size_t SSN_MAX_HOSTS = 512;
constexpr std::size_t SSN_STATS_LOG_CAP = 2048;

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

void FormatBytes(std::uint64_t bytes, char* out, std::size_t cap);

// 单线程（Engine/UI 之一）持有；环形日志满时覆盖最老，不增长内存。
// 命中隐私规则的 flow 只保留计数与 IP，抹掉 pid/pathHash/hostHash。
class Stats {
public:
    void Record(const FlowEvent& ev, const FlowVerdict& v);

    std::size_t AppCount() const { return apps_.size(); }
    std::size_t HostCount() const { return hosts_.size(); }
    const std::vector<AppStat>& Apps() const { return apps_; }
    const std::vector<HostStat>& Hosts() const { return hosts_; }
    bool AppAt(std::size_t i, AppStat* out) const;
    bool HostAt(std::size_t i, HostStat* out) const;

    std::size_t LogCount() const { return logCount_; }
    bool LogAt(std::size_t i, LogRow* out) const;

    std::uint64_t AllowedFlows() const { return allowedFlows_; }
    std::uint64_t DeniedFlows() const { return deniedFlows_; }
    std::uint64_t HiddenRows() const { return privacyHidden_; }
    std::uint64_t DroppedEvents() const { return dropped_; }

    void SortApps();
    void SortHosts();
    void Reset();

private:
    AppStat* FindApp(std::uint32_t pid, const std::string& path);
    HostStat* FindHost(const std::string& host, Ipv4 addr);
    void PushLog(const FlowEvent& ev, const FlowVerdict& v, bool hidden);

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
