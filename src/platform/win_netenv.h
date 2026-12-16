#pragma once

// 当前网络环境探测（有线 / 无线 / VPN），供「定时/条件模式」判定使用。
// 放在 platform 层：core 层不直接调用 Win32 API，通过 Runtime::SetNetEnvProbe 注入。
#include <cstdint>

#include "snapshot.h"  // kNetEnvUnknown / kNetEnvWired / kNetEnvWireless / kNetEnvVpn

namespace ssn {

// 返回 kNetEnv*：
//   - 隧道 / PPP / 虚拟网卡类适配器处于 up 且带默认网关 → kNetEnvVpn；
//   - IF_TYPE_ETHERNET_CSMACD 且 up → kNetEnvWired；
//   - IF_TYPE_IEEE80211 且 up → kNetEnvWireless；
//   - 其余或探测失败 → kNetEnvUnknown。
// 内部 3 秒缓存（避免每 5 秒调度判定都打一次 iphlpapi），绝不抛异常。
std::uint32_t DetectNetEnv();

}  // namespace ssn
