#include "stats.h"

#include <cstdio>

#include "log.h"

namespace ssn {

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
    if (v.filter != FilterAction::Deny) allowedFlows_ += ev.count;
}

void Stats::Reset() {
    allowedFlows_ = 0;
    SSN_LOGI("stats reset");
}

}  // namespace ssn
