#pragma once

#include <memory>

#include "traffic.h"

namespace ssn {

// Windows ETW 流量采集源：实时会话订阅 Microsoft-Windows-Kernel-Network
// （TCP/UDP、IPv4/IPv6 收发事件，带 PID、五元组、字节数）。
// 需要管理员或 Performance Log Users 组；失败时 Start 返回 false，Error() 给出原因。
std::unique_ptr<ITrafficSource> MakeEtwTrafficSource();

}  // namespace ssn
