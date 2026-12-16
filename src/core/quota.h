#pragma once

// 流量配额的纯判定逻辑（不依赖 Win32 / SQLite / 时钟），便于单测与复用。
// 用量口径：今日 = 本地自然日、本月 = 本地自然月，rx+tx 合计（字节）。
#include <cstdint>

#include "snapshot.h"

namespace ssn {

// 回落阈值：用量回落到 limit * 0.98 以下才撤销阻断，避免在阈值边缘来回抖动。
constexpr double kQuotaReleaseRatio = 0.98;

// 超限判定：limit>0 且 used>=limit。
inline bool QuotaOverLimit(std::uint64_t used, std::uint64_t limit) {
    return limit > 0 && used >= limit;
}

// 是否已回落到可撤销阈值以下（limit==0 视为无限制，直接可撤销）。
inline bool QuotaReleased(std::uint64_t used, std::uint64_t limit) {
    if (limit == 0) return true;
    const std::uint64_t thr = static_cast<std::uint64_t>(static_cast<double>(limit) * kQuotaReleaseRatio);
    return used <= thr;
}

// 单条配额的运行态（本次会话；跨重启不保留，用量本身来自历史库）。
struct QuotaRuntimeState {
    std::uint64_t usedDay = 0;
    std::uint64_t usedMonth = 0;
    std::uint32_t state = kQuotaNone;  // kQuotaNone / kQuotaOk / kQuotaOver
    std::uint32_t hits = 0;            // 本次会话超限触发次数
    bool blocking = false;             // 是否已加入「配额阻断集合」（action==0 时才有意义）
    std::int64_t dayKey = 0;           // 用量所属的本地日键（用于跨周期复位）
    std::int64_t monthKey = 0;         // 用量所属的本地月起点日键
};

// 评估一步。
// 返回 true 表示「配额阻断集合」发生变化（调用方需要重新下发/撤回拒绝 filter）。
// overNow（可空）输出本轮是否处于超限状态。
// 语义：
//   - 未启用 → state=kQuotaNone，且必须撤回阻断；
//   - used>=limit 视为超限；已超限后需回落到 limit*0.98 以下（或跨周期）才退出；
//   - 跨日/跨月（dayKey/monthKey 变化）自动撤销阻断并重新计数；
//   - action==0 且超限 → blocking=true（由调用方按「紧急放行/暂停/观察/关闭」决定是否真的下发）。
inline bool QuotaEvalStep(QuotaRuntimeState& st, bool enabled, int action, std::uint64_t dayLimit,
                          std::uint64_t monthLimit, std::uint64_t usedDay, std::uint64_t usedMonth,
                          std::int64_t dayKey, std::int64_t monthKey, bool* overNow) {
    st.usedDay = usedDay;
    st.usedMonth = usedMonth;
    const bool periodChanged = (st.dayKey != 0 && st.dayKey != dayKey) ||
                               (st.monthKey != 0 && st.monthKey != monthKey);
    st.dayKey = dayKey;
    st.monthKey = monthKey;
    if (!enabled) {
        const bool changed = st.blocking;
        st.blocking = false;
        st.state = kQuotaNone;
        if (overNow) *overNow = false;
        return changed;
    }
    const bool over = QuotaOverLimit(usedDay, dayLimit) || QuotaOverLimit(usedMonth, monthLimit);
    bool overState = over;
    if (!over && st.state == kQuotaOver) {
        // 已处于超限：只有两条口径都回落到阈值以下才退出（避免抖动）。
        overState = !(QuotaReleased(usedDay, dayLimit) && QuotaReleased(usedMonth, monthLimit));
    }
    const bool wasOver = st.state == kQuotaOver;
    if (overState) {
        st.state = kQuotaOver;
        if (!wasOver || periodChanged) {
            if (st.hits < 0xFFFFFFFFu) ++st.hits;
        }
    } else {
        st.state = kQuotaOk;
    }
    const bool wantBlock = overState && action == 0;
    const bool changed = wantBlock != st.blocking;
    st.blocking = wantBlock;
    if (overNow) *overNow = overState;
    return changed;
}

}  // namespace ssn
