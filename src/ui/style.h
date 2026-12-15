#pragma once

#include "gfx.h"

namespace ssn {
namespace ui {

// 深色「仪表盘」配色：近黑蓝底 + 单一强调蓝 + 语义色（放行绿/拒绝红/提醒黄/上行青）。
inline const Color kBg = Hex(0x0B0F16);
inline const Color kSidebar = Hex(0x0D121C);
inline const Color kCard = Hex(0x121826);
inline const Color kCardHover = Hex(0x18202F);
inline const Color kSurface2 = Hex(0x1A2233);
inline const Color kBorder = Hex(0x1F2A3C);
inline const Color kBorderHi = Hex(0x2C3A52);
inline const Color kText = Hex(0xE8EEF8);
inline const Color kDim = Hex(0x8B99B0);
inline const Color kFaint = Hex(0x5B6982);
inline const Color kAccent = Hex(0x5B8DEF);
inline const Color kTeal = Hex(0x2DD4BF);
inline const Color kAllow = Hex(0x34D399);
inline const Color kDeny = Hex(0xF87171);
inline const Color kWarn = Hex(0xFBBF24);

constexpr float kSidebarW = 212.0f;

// 立即模式控件 ID（跨 TU 共用，避免撞号）。
enum : int {
    kIdNav = 500,
    kIdModeBtn = 200,
    kIdModeOpt = 210,
    kIdPause = 220,
    kIdEmergency = 221,
    kIdSearchApps = 300,
    kIdSearchIps = 301,
    kIdSearchConns = 302,
    kIdIoPath = 303,
    kIdAppHdr = 600,
    kIdIpHdr = 620,
    kIdPromptRange = 700,
    kIdPromptAllow = 710,
    kIdPromptDeny = 711,
    kIdPromptDenyAll = 712,
};

}  // namespace ui
}  // namespace ssn
