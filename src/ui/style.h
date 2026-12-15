#pragma once

// 主题配色：默认深色，可切换浅色。卡片/背景采用中性灰（无色系），
// 只有强调色与语义色（放行/拒绝/提醒/上行）带颜色，避免大面积着色看久疲劳。
#include "gfx.h"

namespace ssn {
namespace ui {

struct Palette {
    bool dark = true;
    Color bg, sidebar, card, cardHover, surface2, border, borderHi;
    Color text, dim, faint;
    Color accent, teal, allow, deny, warn;
    Color onAccent, onAllow, onWarn, toggleOff, overlay, shadow, bannerText;
    Color caption, captionBorder;
};

Palette& Pal();
void SetTheme(int theme);  // 0=深色 1=浅色
int Theme();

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
    kIdBackupPath = 304,
    kIdExportPath = 305,
    kIdDataDir = 306,
    kIdAppHdr = 600,
    kIdIpHdr = 620,
    kIdPromptRange = 700,
    kIdPromptAllow = 710,
    kIdPromptDeny = 711,
    kIdPromptDenyAll = 712,
    kIdBack = 730,
};

}  // namespace ui
}  // namespace ssn

// 让现有 `ui::kCard` 等写法在运行时解析到当前主题调色板。
#define kBg (::ssn::ui::Pal().bg)
#define kSidebar (::ssn::ui::Pal().sidebar)
#define kCard (::ssn::ui::Pal().card)
#define kCardHover (::ssn::ui::Pal().cardHover)
#define kSurface2 (::ssn::ui::Pal().surface2)
#define kBorder (::ssn::ui::Pal().border)
#define kBorderHi (::ssn::ui::Pal().borderHi)
#define kText (::ssn::ui::Pal().text)
#define kDim (::ssn::ui::Pal().dim)
#define kFaint (::ssn::ui::Pal().faint)
#define kAccent (::ssn::ui::Pal().accent)
#define kTeal (::ssn::ui::Pal().teal)
#define kAllow (::ssn::ui::Pal().allow)
#define kDeny (::ssn::ui::Pal().deny)
#define kWarn (::ssn::ui::Pal().warn)
#define kOnAccent (::ssn::ui::Pal().onAccent)
#define kOnAllow (::ssn::ui::Pal().onAllow)
#define kOnWarn (::ssn::ui::Pal().onWarn)
#define kToggleOff (::ssn::ui::Pal().toggleOff)
#define kOverlay (::ssn::ui::Pal().overlay)
#define kShadow (::ssn::ui::Pal().shadow)
#define kBannerText (::ssn::ui::Pal().bannerText)
