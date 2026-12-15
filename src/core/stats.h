#pragma once

#include <cstdint>
#include <cstddef>

#include "backend.h"

namespace ssn {

void FormatBytes(std::uint64_t bytes, char* out, std::size_t cap);

// 会话累计计数：只保留界面实际展示的放行流数，避免逐事件维护无用明细。
class Stats {
public:
    void Record(const FlowEvent& ev, const FlowVerdict& v);

    std::uint64_t AllowedFlows() const { return allowedFlows_; }

    void Reset();

private:
    std::uint64_t allowedFlows_ = 0;
};

}  // namespace ssn
