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
    kIdRecentFilter = 309,
    kIdSearchPorts = 308,
    kIdCsvDir = 310,
    kIdSearchDomains = 311,
    kIdAppHdr = 600,
    kIdIpHdr = 620,
    kIdPortHdr = 640,
    kIdDomHdr = 660,
    kIdPromptRange = 700,
    kIdPromptAllow = 710,
    kIdPromptDeny = 711,
    kIdPromptDenyAll = 712,
    kIdBack = 730,
    // 紧凑下拉（点击 chip 展开，选项列表在帧末绘制）：周期、域名聚合粒度共用一套
    kIdPeriodBtn = 4590,
    kIdDomModeBtn = 4591,
    kIdDropOpt = 4592,    // +0..4 选项
    kIdDropSwallow = 4599,
    // 限速弹窗
    kIdLimitRx = 4530,
    kIdLimitTx = 4531,
    kIdLimitSave = 4532,
    kIdLimitClear = 4533,
    kIdLimitCancel = 4534,
    // 详情页卡片排序表头（应用详情：IP 卡 7 列 4540..4546，端口卡 3 列 4547..4549；
    // 目标详情：应用卡 5 列 4550..4554，端口卡 3 列 4555..4557；
    // 端口详情：应用卡 3 列 4700..4702，目标卡 4 列 4703..4706，连接卡 7 列 4707..4713）
    kIdAppDetIpHdr = 4540,
    kIdAppDetPortHdr = 4547,
    kIdIpDetAppHdr = 4551,
    kIdIpDetPortHdr = 4556,
    kIdPortDetAppHdr = 4700,
    kIdPortDetIpHdr = 4703,
    kIdPortDetConnHdr = 4707,
    // 右键菜单项（按顺序递增）
    kIdCtxMenu = 4600,
    // 行筛选清除按钮
    kIdFilterClear = 4570,
    kIdHistRange = 4571,
    kIdIpGroup = 4572,
    kIdDomFilterClear = 4576,
    // 命令面板（Ctrl+K）
    kIdPalette = 4580,
    // 流量配额弹窗
    kIdQuotaKey = 4650,
    kIdQuotaDay = 4651,
    kIdQuotaMonth = 4652,
    kIdQuotaKind = 4653,   // +0 应用 +1 目标
    kIdQuotaAct = 4656,    // +0 静默拒绝 +1 仅告警
    kIdQuotaSave = 4658,
    kIdQuotaEnable = 4661,  // 启用开关（切换）
    kIdQuotaDel = 4659,
    kIdQuotaCancel = 4660,
    // 定时/条件模式弹窗
    kIdSchedName = 4670,
    kIdSchedStart = 4671,
    kIdSchedEnd = 4672,
    kIdSchedMode = 4673,   // +0..4
    kIdSchedDay = 4680,    // +0..6
    kIdSchedNet = 4690,    // +0..3
    kIdSchedEnable = 4695,
    kIdSchedSave = 4696,
    kIdSchedDel = 4697,
    kIdSchedCancel = 4698,
    // 表头分隔线拖拽（吞掉本次按下，避免误触排序）
    kIdColDrag = 4699,
    // 详情页面包屑（+0 起点列表页，+1..8 各层详情）
    kIdCrumb = 4720,
    // 联网控制页
    kIdNetSearch = 5100,
    kIdNetRefresh = 5101,
    kIdNetSelAll = 5102,      // 全选复选框
    kIdNetBatchAllow = 5103,  // 批量允许
    kIdNetBatchBlock = 5104,  // 批量阻止
    kIdNetBatchClear = 5105,  // 清空选择
    kIdNetFilter = 5130,     // +0 全部 +1 运行中 +2 已自定义 +3 已阻止
    kIdNetModal = 5110,
    kIdNetIpInput = 5111,
    kIdNetIpAllow = 5112,   // +0 拒绝 +1 放行
    kIdNetIpAdd = 5114,
    kIdNetSave = 5115,
    kIdNetCancel = 5116,
    kIdNetModalMaster = 5120,
    kIdNetModalLan = 5121,
    kIdNetModalInet = 5122,
    kIdNetDefault = 5123,
    kIdNetModalClose = 5124,
    kIdNetRow = 20000,      // + row*8 + 0 总开关 1 局域网 2 互联网 3 特定IP 4 删除
    kIdNetIpRow = 10000,    // + idx*2 + 0 放行/拒绝切换 + 1 删除
    // 指定日期（周期 chip 旁的日期选择）
    kIdDayPrev = 4730,
    kIdDayNext = 4731,
    kIdCalBtn = 4732,
    kIdCalPrev = 4733,
    kIdCalNext = 4734,
    kIdCalToday = 4735,
    kIdCalDay = 4740,     // +0..41 日期格
    kIdCalClear = 4791,
    kIdCalSwallow = 4790,
    // 表头右键「显示列」菜单
    kIdColMenu = 4800,    // +0..15 某列的显示开关
    kIdColMenuReset = 4830,
    kIdColMenuAll = 4831,
    kIdColMenuSwallow = 4832,
    // 历史页
    kIdHistCompact = 5600,
    kIdHistExport = 5601,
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
