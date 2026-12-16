// 七个页面与详情页的绘制（App 的成员实现，与 app.cpp 共享状态）。
#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "app.h"
#include "conntab.h"
#include "i18n.h"
#include "log.h"
#include "store.h"
#include "style.h"
#include "transfer.h"
#include "win_autostart.h"

namespace ssn {
namespace {

// 应用/目标图标使用低饱和中性色，避免大面积高饱和色造成视觉疲劳。
const Color kIconPalette[8] = {
    Hex(0x6E7681), Hex(0x73857C), Hex(0x877D70), Hex(0x757A8C),
    Hex(0x83757E), Hex(0x84806F), Hex(0x6F8377), Hex(0x76808A),
};

std::string FirstGlyph(const std::string& s) {
    if (s.empty()) return "?";
    unsigned char c = static_cast<unsigned char>(s[0]);
    if (c < 0x80) {
        char up = static_cast<char>(c);
        if (up >= 'a' && up <= 'z') up = static_cast<char>(up - 'a' + 'A');
        return std::string(1, up);
    }
    std::size_t n = 1;
    if ((c & 0xE0) == 0xC0) n = 2;
    else if ((c & 0xF0) == 0xE0) n = 3;
    else if ((c & 0xF8) == 0xF0) n = 4;
    if (n > s.size()) n = s.size();
    return s.substr(0, n);
}

std::uint32_t NameHash(const std::string& s) {
    std::uint32_t h = 2166136261u;
    for (unsigned char c : s) {
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

void AppIcon(Painter& p, float x, float y, const std::string& name, float size = 28.0f) {
    const std::uint32_t h = NameHash(name);
    const Color c = kIconPalette[h % 8];
    p.FillRoundRect(x, y, size, size, size * 0.28f, WithA(c, 235));
    const std::string g = FirstGlyph(name);
    const float th = p.TextHeight(Font::Medium);
    p.DrawTextCenter(Font::Medium, g, x + size * 0.5f, y + (size - th) * 0.5f, Rgba(255, 255, 255));
}

}  // namespace

void App::DrawAppIcon(Painter& p, float x, float y, const std::string& path, const std::string& name,
                      float size) {
    if (!path.empty()) {
        const std::string key = MetaCache::KeyOf(path);
        auto it = icons_.find(key);
        if (it == icons_.end()) {
            IconSlot s;
            s.path = path;
            icons_.emplace(key, std::move(s));
            if (iconQueue_.size() < 512) iconQueue_.push_back(key);
            it = icons_.find(key);
        }
        if (it->second.tex != nullptr) {
            p.DrawImage(it->second.tex, x, y, size, size);
            return;
        }
    }
    AppIcon(p, x, y, name, size);
}

namespace {

std::string TcpStateText(std::uint8_t s) { return TR(TcpStateName(s)); }

std::string PortsLabel(std::uint16_t a, std::uint16_t b) {
    if (a == 0) return "-";
    std::string s = std::to_string(a);
    if (b != 0) s += "·" + std::to_string(b);
    return s;
}

std::string RateStr(std::uint64_t v) {
    if (v == 0) return "0 B/s";
    char b[32];
    FormatBytes(v, b, sizeof(b));
    return std::string(b) + "/s";
}

std::string PctStr(double part, double total) {
    if (total <= 0.0) return "0%";
    char b[24];
    const double pct = part * 100.0 / total;
    if (pct >= 10.0) std::snprintf(b, sizeof(b), "%.0f%%", pct);
    else std::snprintf(b, sizeof(b), "%.1f%%", pct);
    return std::string(b);
}

// 迷你趋势图：下载/上传共用同一峰值比例，叠加绘制。
void DrawSpark(Painter& p, float x, float y, float w, float h, const std::uint32_t* rx,
               const std::uint32_t* tx, int n) {
    if (n < 2) return;
    std::uint32_t mx = 0;
    for (int i = 0; i < n; ++i) {
        mx = std::max(mx, rx[i]);
        mx = std::max(mx, tx[i]);
    }
    if (mx == 0) {
        p.FillRoundRect(x, y + h * 0.5f, w, 1.0f, 0.5f, WithA(kBorderHi, 160));
        return;
    }
    float a[SNAP_SPARK];
    float b[SNAP_SPARK];
    const float inv = 1.0f / static_cast<float>(mx);
    for (int i = 0; i < n; ++i) {
        a[i] = static_cast<float>(rx[i]) * inv;
        b[i] = static_cast<float>(tx[i]) * inv;
    }
    p.Sparkline(x, y, w, h, a, n, WithA(kAccent, 220));
    p.Sparkline(x, y, w, h, b, n, WithA(kTeal, 220));
}

// 连接持续时长（紧凑格式：45s / 3m20s / 2h5m / 1d3h）。
std::string FmtDuration(std::uint32_t sec) {
    if (sec < 60) return std::to_string(sec) + "s";
    const std::uint32_t m = sec / 60;
    const std::uint32_t s = sec % 60;
    if (m < 60) return std::to_string(m) + "m" + (s ? std::to_string(s) + "s" : std::string());
    const std::uint32_t h = m / 60;
    const std::uint32_t mm = m % 60;
    if (h < 24) return std::to_string(h) + "h" + (mm ? std::to_string(mm) + "m" : std::string());
    return std::to_string(h / 24) + "d" + std::to_string(h % 24) + "h";
}

// 表格列描述见 app.h 的 ColDef（主页列表与详情页子列表共用同一套表头）。

std::string PeriodLabel(int p) {
    static const char* const k[kPeriodCount] = { "今日", "本周", "本月", "本年", "全部", "指定日期" };
    if (p < 0) p = 0;
    if (p >= kPeriodCount) p = kPeriodCount - 1;
    return TR(k[p]);
}


// 活动状态小圆点：绿色实心表示当前正在活动，灰色表示历史记录。
void DrawActiveDot(Painter& p, float cx, float cy, bool active) {
    if (active) {
        p.FillCircle(cx, cy, 4.6f, WithA(kAllow, 50));
        p.FillCircle(cx, cy, 3.0f, kAllow);
    } else {
        p.FillCircle(cx, cy, 2.6f, WithA(kFaint, 130));
    }
}

// 表头高度（主页列表与详情页子列表共用，保证两处标题栏完全一致）。
constexpr float kTableHeaderH = 38.0f;
// 详情页卡片标题区高度：卡片标题 + 右侧说明占位，其下接统一表头。
constexpr float kSubTitleH = 34.0f;
// 详情页单个子卡片最多绘制的行数（首帧文本纹理与排序成本随行数线性增长，超出部分只计数）。
constexpr std::size_t kDetRowCap = 120;

// 详情页子卡片标题栏：标题（垂直居中）+ 右侧计数说明；三处详情页共用同一套样式。
void SubCardTitle(Painter& p, float x, float cy, float w, const std::string& title, const std::string& right) {
    const float pad = 18.0f;
    p.DrawText(Font::Medium, title, x + pad, cy + (kSubTitleH - p.TextHeight(Font::Medium)) * 0.5f, kText);
    if (!right.empty()) {
        p.DrawTextRight(Font::Small, right, x + w - pad, cy + (kSubTitleH - p.TextHeight(Font::Small)) * 0.5f,
                        kFaint);
    }
}

// 状态单元格：圆点 + 文本（主页与详情页子列表共用）。cy 为行的垂直中心。
void DrawStateCell(Painter& p, float x, float cy, bool active, const char* onText, const char* offText) {
    DrawActiveDot(p, x + 7.0f, cy, active);
    p.DrawText(Font::Small, TR(active ? onText : offText), x + 16.0f,
               cy - p.TextHeight(Font::Small) * 0.5f, active ? kAllow : kFaint);
}

// 按列定义计算列宽与列起点：flex 为弹性列下标（<0 表示没有弹性列）。
void LayoutCols(const ColDef* cols, int n, float x0, float inner, int flex, float* cw, float* colX) {
    float fixed = 0.0f;
    for (int i = 0; i < n; ++i) {
        cw[i] = cols[i].w;
        if (i != flex) fixed += cols[i].w;
    }
    if (flex >= 0 && flex < n) cw[flex] = std::max(cols[flex].w, inner - fixed);
    colX[0] = x0;
    for (int i = 0; i < n; ++i) colX[i + 1] = colX[i] + cw[i];
}

template <typename T>
int CmpVal(T a, T b) {
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

// 大小写不敏感的子串匹配（不分配字符串）。
bool TermContains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto low = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    const std::size_t n = needle.size();
    if (n > hay.size()) return false;
    for (std::size_t i = 0; i + n <= hay.size(); ++i) {
        std::size_t k = 0;
        while (k < n && low(hay[i + k]) == low(needle[k])) ++k;
        if (k == n) return true;
    }
    return false;
}

// 空格 / 逗号 / 分号 / 中文逗号分隔的多关键词（“仅显示”按任一命中，“排除”按任一命中即排除）。
std::vector<std::string> SplitTerms(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < s.size();) {
        const unsigned char ch = static_cast<unsigned char>(s[i]);
        const bool fullComma = (i + 2 < s.size() && ch == 0xEF &&
                                static_cast<unsigned char>(s[i + 1]) == 0xBC &&
                                static_cast<unsigned char>(s[i + 2]) == 0x8C);
        if (ch == ',' || ch == ' ' || ch == ';' || ch == '\t' || fullComma) {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
            i += fullComma ? 3 : 1;
            continue;
        }
        cur.push_back(s[i]);
        ++i;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

bool TermsMatch(const std::string& a, const std::string& b, const std::string& inc, const std::string& exc) {
    for (const std::string& t : SplitTerms(exc)) {
        if (TermContains(a, t) || TermContains(b, t)) return false;
    }
    const std::vector<std::string> incs = SplitTerms(inc);
    if (incs.empty()) return true;
    for (const std::string& t : incs) {
        if (TermContains(a, t) || TermContains(b, t)) return true;
    }
    return false;
}

// host 是否属于某个域名（等于该域名或以「.域名」结尾，大小写不敏感）。
bool HostUnderDomain(const std::string& host, const std::string& domain) {
    if (domain.empty()) return true;
    if (host.size() < domain.size()) return false;
    auto low = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    const std::size_t off = host.size() - domain.size();
    for (std::size_t i = 0; i < domain.size(); ++i) {
        if (low(host[off + i]) != low(domain[i])) return false;
    }
    return off == 0 || host[off - 1] == '.';
}

// 规则能否在默认黑名单模式下直接落成 WFP BLOCK filter（判定与 Runtime::PushDenyRules 保持一致）。
bool RuleDirectFilter(const Rule& r) {
    if (r.filter != FilterAction::Deny) return false;
    const MatchSpec& s = r.spec;
    std::string appPath;
    if (!s.procPattern.empty()) {
        if (s.procPattern.find('\\') == std::string::npos && s.procPattern.find('/') == std::string::npos)
            return false;
        appPath = s.procPattern;
    }
    bool hasIp = false;
    if (s.netKind == NetKind::Ipv4Exact || s.netKind == NetKind::Ipv6Exact) {
        hasIp = true;
    } else if (s.netKind != NetKind::Any) {
        return false;
    }
    bool hasPort = false;
    if (!s.ports.empty()) {
        if (!(s.ports.size() == 1 && s.ports[0].lo == s.ports[0].hi)) return false;
        hasPort = true;
    }
    return !appPath.empty() || hasIp || hasPort;
}

// 最近连接记录的时间文本（本地时间 MM-DD HH:MM）。
std::string FmtRecentTime(std::int64_t ts) {
    if (ts <= 0) return "-";
    const std::time_t t = static_cast<std::time_t>(ts);
    std::tm tm;
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%m-%d %H:%M", &tm);
    return std::string(buf);
}

void OpenFolderInExplorer(const std::string& path) {
    if (path.empty()) return;
    const int n = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), static_cast<int>(path.size()), nullptr, 0);
    if (n <= 0) return;
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path.c_str(), static_cast<int>(path.size()), w.data(), n);
    ShellExecuteW(nullptr, L"open", w.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

bool DirExistsUtf8(const std::string& path) {
    if (path.empty()) return false;
    const int n = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), static_cast<int>(path.size()), nullptr, 0);
    if (n <= 0) return false;
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path.c_str(), static_cast<int>(path.size()), w.data(), n);
    const DWORD a = GetFileAttributesW(w.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

}  // namespace

// 周期起始日（口径与 HistoryDb::PeriodStartDay 一致：周一为周起点）；全部返回「不限时间」。
std::string App::PeriodRangeText(int period) const {
    if (period == 5) return DayKeyText(periodDay_ > 0 ? periodDay_ : TodayDayKey());
    if (period >= 4) return TR("不限时间");
    // 用墙上时间（而非 now_ 单调时钟）计算自然日/周/月/年起点，避免日期错位。
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    if (period == 1) {
        const int days = (tm.tm_wday + 6) % 7;  // 周一=0
        t -= static_cast<std::time_t>(days) * 86400;
    } else if (period == 2) {
        t -= static_cast<std::time_t>(tm.tm_mday - 1) * 86400;
    } else if (period == 3) {
        static const int kCumDays[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
        int doy = kCumDays[tm.tm_mon % 12] + (tm.tm_mday - 1);
        const int y = tm.tm_year + 1900;
        if (tm.tm_mon > 1 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) ++doy;
        t -= static_cast<std::time_t>(doy) * 86400;
    }
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02d-%02d", tm.tm_mon + 1, tm.tm_mday);
    return std::string(TR("自 ")) + buf;
}

// 周期合计：列表页直接显示，切换周期后数值变化一目了然。
std::string App::PeriodSumText() const {
    std::string s = std::string(TR("周期合计")) + " ↓" + FmtBytes(model_.periodRx) + " ↑" +
                    FmtBytes(model_.periodTx);
    if (model_.periodDenied > 0) s += std::string(" · ") + TR("拒绝") + " " + FmtNum(model_.periodDenied);
    return s;
}

float App::DropChip(Painter& p, int idBtn, int kind, float x, float y, const std::string& label,
                    const char* const* opts, const std::vector<std::string>& subs, int n, int sel) {
    const float bh = 30.0f;
    const float bw = p.TextWidth(Font::Small, label) + 34.0f;
    const bool open = (dropOpen_ == kind);
    const bool hit = Hover(x, y, bw, bh);
    if (Clickable(idBtn, x, y, bw, bh)) {
        if (open) {
            dropOpen_ = 0;
        } else {
            dropOpen_ = kind;
            dropOpts_.clear();
            dropSubs_.clear();
            for (int i = 0; i < n; ++i) {
                dropOpts_.push_back(TR(opts[i]));
                dropSubs_.push_back(static_cast<std::size_t>(i) < subs.size() ? subs[static_cast<std::size_t>(i)]
                                                                              : std::string());
            }
        }
    }
    if (dropOpen_ == kind) {
        dropX_ = x;
        dropY_ = y;
        dropW_ = bw;
        dropH_ = bh;
        dropSel_ = sel;
    }
    p.FillRoundRect(x, y, bw, bh, 8.0f, open ? kSurface2 : (hit ? kCardHover : kCard));
    p.StrokeRoundRect(x, y, bw, bh, 8.0f, 1.0f, open ? kAccent : (hit ? kBorderHi : kBorder));
    p.DrawText(Font::Small, label, x + 10.0f, y + (bh - p.TextHeight(Font::Small)) * 0.5f, kText);
    const float ax = x + bw - 14.0f, ay = y + bh * 0.5f - 1.0f;
    p.Line(ax - 4.0f, ay - 1.5f, ax, ay + 2.5f, 1.5f, kDim);
    p.Line(ax, ay + 2.5f, ax + 4.0f, ay - 1.5f, 1.5f, kDim);
    return bw;
}

// 周期下拉：chip 显示「周期名 · 起始日」，展开后每项右侧带起始日。
float App::PeriodChip(Painter& p, float x, float y) {
    static const char* const kNames[5] = { "今日", "本周", "本月", "本年", "全部" };
    std::vector<std::string> subs;
    subs.reserve(5);
    for (int i = 0; i < 5; ++i) subs.push_back(PeriodRangeText(i));
    const bool dayMode = (period_ == 5);
    const float bh = 30.0f;
    float cx = x;
    cx += DropChip(p, ui::kIdPeriodBtn, 1, cx, y, PeriodLabel(period_) + " · " + PeriodRangeText(period_),
                   kNames, subs, 5, dayMode ? -1 : period_);
    if (dropOpen_ == 1) calOpen_ = false;
    cx += 8.0f;

    const std::int64_t today = TodayDayKey();
    const std::int64_t sel = periodDay_ > 0 ? periodDay_ : today;
    const std::string dateTxt = dayMode ? DayKeyText(sel) : std::string(TR("选择日期"));
    const float dw = p.TextWidth(Font::Small, dateTxt) + 30.0f;
    const bool hit = Hover(cx, y, dw, bh);
    if (Clickable(ui::kIdCalBtn, cx, y, dw, bh)) {
        calOpen_ = !calOpen_;
        dropOpen_ = 0;
        pressId_ = ui::kIdCalBtn;  // 吞掉本次按下，避免日历弹窗被同一帧的“点外部关闭”逻辑立即关掉
        if (calOpen_) {
            calX_ = cx;
            calY_ = y + bh + 4.0f;
            calYm_ = DayKeyYm(sel);
        }
    }
    p.FillRoundRect(cx, y, dw, bh, 8.0f, calOpen_ ? kSurface2 : (hit ? kCardHover : kCard));
    p.StrokeRoundRect(cx, y, dw, bh, 8.0f, 1.0f, calOpen_ || dayMode ? kAccent : (hit ? kBorderHi : kBorder));
    p.DrawText(Font::Small, dateTxt, cx + 12.0f, y + (bh - p.TextHeight(Font::Small)) * 0.5f,
               dayMode ? kText : kDim);
    cx += dw;

    if (dayMode) {
        auto arrow = [&](int id, float ax, const char* glyph, bool enabled) {
            const float w = 26.0f;
            const bool hov = enabled && Hover(ax, y, w, bh);
            if (hov) {
                hoverId_ = id;
                hand_ = true;
            }
            const bool clicked = enabled && Clickable(id, ax, y, w, bh);
            p.FillRoundRect(ax, y, w, bh, 8.0f, hov ? kCardHover : kCard);
            p.StrokeRoundRect(ax, y, w, bh, 8.0f, 1.0f, hov ? kBorderHi : kBorder);
            p.DrawTextCenter(Font::Small, glyph, ax + w * 0.5f, y + (bh - p.TextHeight(Font::Small)) * 0.5f,
                             enabled ? kText : kFaint);
            return clicked;
        };
        cx += 6.0f;
        if (arrow(ui::kIdDayPrev, cx, "‹", true)) DoSetPeriodDay(sel - 1);
        cx += 30.0f;
        if (arrow(ui::kIdDayNext, cx, "›", sel < today)) DoSetPeriodDay(sel + 1);
        cx += 26.0f;
    }
    return cx - x;
}

void App::RenderCalPopup(Painter& p) {
    if (OnboardingActive()) {
        calOpen_ = false;
        return;
    }
    const float pad = 10.0f, headH = 32.0f, wkH = 22.0f, cellH = 30.0f, footH = 34.0f;
    const float cw = 274.0f;
    const float cellW = (cw - pad * 2.0f) / 7.0f;
    const std::int64_t today = TodayDayKey();
    const std::int64_t sel = periodDay_ > 0 ? periodDay_ : today;
    const int ym = calYm_ < 0 ? DayKeyYm(sel) : calYm_;
    const int year = ym / 12;
    const int month = ym % 12 + 1;
    const float h = pad + headH + wkH + 6.0f * cellH + 6.0f + footH + pad;
    float x = calX_, y = calY_;
    if (y + h > h_ - 8.0f) y = std::max(8.0f, calY_ - h - 38.0f);
    if (x + cw > w_ - 8.0f) x = w_ - cw - 8.0f;
    if (x < 8.0f) x = 8.0f;
    if (in_.pressed && pressId_ != ui::kIdCalBtn && !Hover(x, y, cw, h)) {
        calOpen_ = false;
        pressId_ = ui::kIdCalSwallow;  // 吞掉这次按下，避免同时触发下层行点击
        return;
    }
    p.FillRoundRect(x, y + 3.0f, cw, h, 10.0f, kShadow);
    p.FillRoundRect(x, y, cw, h, 10.0f, kCard);
    p.StrokeRoundRect(x, y, cw, h, 10.0f, 1.0f, kBorderHi);

    // 标题行：上一月 / 年-月 / 下一月
    const float hy = y + pad;
    const int curYm = DayKeyYm(today);
    auto nav = [&](int id, float nx, const char* glyph, bool enabled) {
        const float w = 28.0f;
        const bool hov = enabled && Hover(nx, hy, w, headH);
        if (hov) {
            hoverId_ = id;
            hand_ = true;
        }
        const bool clicked = enabled && Clickable(id, nx, hy, w, headH);
        p.FillRoundRect(nx, hy, w, headH, 8.0f, hov ? kSurface2 : kCard);
        p.DrawTextCenter(Font::Medium, glyph, nx + w * 0.5f, hy + (headH - p.TextHeight(Font::Medium)) * 0.5f,
                         enabled ? kText : kFaint);
        return clicked;
    };
    if (nav(ui::kIdCalPrev, x + pad, "‹", true)) calYm_ = ym - 1;
    if (nav(ui::kIdCalNext, x + cw - pad - 28.0f, "›", ym < curYm)) calYm_ = ym + 1;
    char title[32];
    std::snprintf(title, sizeof(title), "%04d-%02d", year, month);
    p.DrawTextCenter(Font::Medium, title, x + cw * 0.5f, hy + (headH - p.TextHeight(Font::Medium)) * 0.5f, kText);

    // 星期表头（周一起）
    static const char* const kWk[7] = { "一", "二", "三", "四", "五", "六", "日" };
    const float wy = y + pad + headH;
    for (int i = 0; i < 7; ++i)
        p.DrawTextCenter(Font::Small, TR(kWk[i]), x + pad + cellW * (static_cast<float>(i) + 0.5f),
                         wy + (wkH - p.TextHeight(Font::Small)) * 0.5f, kFaint);

    // 当月首日是周几、当月天数
    const std::time_t first = static_cast<std::time_t>(
        HistoryDb::DayToUnix(YmdToDayKey(year, month, 1)));
    std::tm ftm{};
#ifdef _WIN32
    localtime_s(&ftm, &first);
#else
    localtime_r(&first, &ftm);
#endif
    const int offset = (ftm.tm_wday + 6) % 7;
    const std::int64_t lastKey = YmdToDayKey(month == 12 ? year + 1 : year, month == 12 ? 1 : month + 1, 1);
    int days = 0;
    for (int d = 1; d <= 31; ++d) {
        const std::int64_t k = YmdToDayKey(year, month, d);
        if (k >= lastKey) break;
        days = d;
    }

    const float gy = wy + wkH;
    for (int i = 0; i < 42; ++i) {
        const int day = i - offset + 1;
        if (day < 1 || day > days) continue;
        const std::int64_t key = YmdToDayKey(year, month, day);
        const float cx = x + pad + cellW * static_cast<float>(i % 7);
        const float cy = gy + cellH * static_cast<float>(i / 7);
        const bool future = key > today;
        const bool hov = !future && Hover(cx + 2.0f, cy + 1.0f, cellW - 4.0f, cellH - 2.0f);
        if (hov) {
            hoverId_ = ui::kIdCalDay + i;
            hand_ = true;
        }
        const bool chosen = (period_ == 5 && key == sel);
        if (chosen) p.FillRoundRect(cx + 2.0f, cy + 1.0f, cellW - 4.0f, cellH - 2.0f, 6.0f, kAccent);
        else if (hov) p.FillRoundRect(cx + 2.0f, cy + 1.0f, cellW - 4.0f, cellH - 2.0f, 6.0f, kSurface2);
        if (key == today && !chosen)
            p.StrokeRoundRect(cx + 2.0f, cy + 1.0f, cellW - 4.0f, cellH - 2.0f, 6.0f, 1.0f, kBorderHi);
        const std::string txt = std::to_string(day);
        p.DrawTextCenter(Font::Small, txt, cx + cellW * 0.5f, cy + (cellH - p.TextHeight(Font::Small)) * 0.5f,
                         chosen ? kOnAccent : (future ? kFaint : kText));
        if (!future && Clickable(ui::kIdCalDay + i, cx + 2.0f, cy + 1.0f, cellW - 4.0f, cellH - 2.0f)) {
            DoSetPeriodDay(key);
            calOpen_ = false;
        }
    }

    const float fy = gy + 6.0f * cellH + 6.0f;
    if (Button(p, ui::kIdCalToday, x + pad, fy, 72.0f, footH - 6.0f, TR("今天"), kAccent, kOnAccent, true)) {
        DoSetPeriodDay(today);
        calOpen_ = false;
    }
    if (period_ == 5 &&
        Button(p, ui::kIdCalClear, x + cw - pad - 96.0f, fy, 96.0f, footH - 6.0f, TR("取消指定日期"),
               kDim, kText, true)) {
        DoSetPeriod(4);
        calOpen_ = false;
    }
}

void App::RenderDropPopup(Painter& p) {
    if (dropOpen_ == 0) return;
    if (OnboardingActive()) {
        dropOpen_ = 0;
        return;
    }
    const int n = static_cast<int>(dropOpts_.size());
    const float rowH = 26.0f, pad = 6.0f;
    float w = dropW_;
    for (int i = 0; i < n; ++i) {
        w = std::max(w, p.TextWidth(Font::Small, dropOpts_[static_cast<std::size_t>(i)]) +
                            p.TextWidth(Font::Small, dropSubs_[static_cast<std::size_t>(i)]) + 60.0f);
    }
    const float h = pad * 2.0f + n * rowH;
    float x = dropX_, y = dropY_ + dropH_ + 4.0f;
    if (y + h > h_ - 8.0f) y = dropY_ - h - 4.0f;
    if (x + w > w_ - 8.0f) x = w_ - w - 8.0f;
    if (x < 8.0f) x = 8.0f;
    if (in_.pressed && !Hover(x, y, w, h)) {
        dropOpen_ = 0;
        pressId_ = ui::kIdDropSwallow;  // 吞掉这次按下，避免同时触发下层行点击
        return;
    }
    p.FillRoundRect(x, y + 3.0f, w, h, 10.0f, kShadow);
    p.FillRoundRect(x, y, w, h, 10.0f, kCard);
    p.StrokeRoundRect(x, y, w, h, 10.0f, 1.0f, kBorderHi);
    for (int i = 0; i < n; ++i) {
        const float ry = y + pad + static_cast<float>(i) * rowH;
        if (Hover(x + 4.0f, ry, w - 8.0f, rowH)) p.FillRoundRect(x + 4.0f, ry, w - 8.0f, rowH, 6.0f, kSurface2);
        if (Clickable(ui::kIdDropOpt + i, x + 4.0f, ry, w - 8.0f, rowH)) {
            if (dropOpen_ == 1) {
                DoSetPeriod(i);
            } else if (dropOpen_ == 2 && domMode_ != i) {
                domMode_ = i;
                RebuildDomains();
            }
            dropOpen_ = 0;
        }
        const float ty = ry + (rowH - p.TextHeight(Font::Small)) * 0.5f;
        if (i == dropSel_) p.FillCircle(x + 12.0f, ry + rowH * 0.5f, 2.6f, kAccent);
        p.DrawText(Font::Small, dropOpts_[static_cast<std::size_t>(i)], x + 22.0f, ty,
                   i == dropSel_ ? kText : kDim);
        if (!dropSubs_[static_cast<std::size_t>(i)].empty()) {
            p.DrawTextRight(Font::Small, dropSubs_[static_cast<std::size_t>(i)], x + w - 14.0f, ty, kFaint);
        }
    }
}

// ================= 概览 =================

void App::RenderOverview(Painter& p, float x, float y, float w, float h) {
    const float gap = 14.0f;
    const float cardW = (w - gap * 3.0f) / 4.0f;
    const float cardH = 98.0f;
    StatCard(p, x, y, cardW, cardH, TR("下载速率"), FmtRate(model_.rxRate), TR("接收 · 实时"), kAccent);
    StatCard(p, x + (cardW + gap), y, cardW, cardH, TR("上传速率"), FmtRate(model_.txRate), TR("发送 · 实时"),
             kTeal);
    StatCard(p, x + (cardW + gap) * 2.0f, y, cardW, cardH, TR("今日流量"),
             FmtBytes(model_.todayRx + model_.todayTx),
             std::string(TR("下载 ")) + FmtBytes(model_.todayRx) + TR(" · 上传 ") + FmtBytes(model_.todayTx),
             kAllow);
    StatCard(p, x + (cardW + gap) * 3.0f, y, cardW, cardH, TR("历史总流量"),
             FmtBytes(model_.histTotalRx + model_.histTotalTx),
             std::string(TR("下载 ")) + FmtBytes(model_.histTotalRx) + TR(" · 上传 ") +
                 FmtBytes(model_.histTotalTx),
             kWarn);

    const float chartY = y + cardH + gap;
    const float rankMin = 176.0f;
    float chartH = h - cardH - gap - rankMin - gap;
    if (chartH < 150.0f) chartH = std::max(110.0f, h - cardH - gap - 100.0f);
    Card(p, x, chartY, w, chartH);
    p.DrawText(Font::Medium, TR("实时流量"), x + 18.0f, chartY + 14.0f, kText);
    p.DrawText(Font::Small, TR("最近 120 秒 · 字节/秒"), x + 92.0f, chartY + 17.0f, kFaint);

    float lx = x + w - 18.0f;
    auto legend = [&](const std::string& label, const std::string& val, Color c) {
        lx -= p.TextWidth(Font::Small, val);
        p.DrawText(Font::Small, val, lx, chartY + 17.0f, c);
        lx -= 12.0f;
        p.FillCircle(lx, chartY + 25.0f, 3.2f, c);
        lx -= 8.0f;
        lx -= p.TextWidth(Font::Small, label);
        p.DrawText(Font::Small, label, lx, chartY + 17.0f, kDim);
        lx -= 22.0f;
    };
    legend(TR("上传"), FmtRate(model_.txRate), kTeal);
    legend(TR("下载"), FmtRate(model_.rxRate), kAccent);

    const float gx = x + 18.0f, gy = chartY + 50.0f, gw = w - 36.0f, gh = chartH - 50.0f - 28.0f;
    const int n = static_cast<int>(model_.histRx.size() < model_.histTx.size() ? model_.histRx.size()
                                                                               : model_.histTx.size());
    float peakV = 0.0f;
    for (int i = 0; i < n; ++i) {
        peakV = std::max(peakV, model_.histRx[i]);
        peakV = std::max(peakV, model_.histTx[i]);
    }
    const bool hasData = peakV > 0.0f;
    const float maxV = hasData ? std::max(peakV * 1.15f, 65536.0f) : 65536.0f;
    // 网格与刻度
    for (int i = 0; i <= 3; ++i) {
        const float ly = gy + gh * static_cast<float>(i) / 3.0f;
        p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, i == 3 ? 200 : 120));
    }
    if (hasData) {
        char mbuf[48], mbuf2[48];
        FormatBytes(static_cast<std::uint64_t>(maxV), mbuf, sizeof(mbuf));
        FormatBytes(static_cast<std::uint64_t>(maxV * 0.5f), mbuf2, sizeof(mbuf2));
        p.DrawText(Font::Small, std::string(mbuf) + "/s", gx + 6.0f, gy - 15.0f, kFaint);
        p.DrawText(Font::Small, std::string(mbuf2) + "/s", gx + 6.0f,
                   gy + gh * 0.5f - 15.0f, WithA(kFaint, 190));
    }
    p.DrawText(Font::Small, TR("-120 秒"), gx, gy + gh + 7.0f, kFaint);
    p.DrawTextCenter(Font::Small, TR("-90 秒"), gx + gw * 0.25f, gy + gh + 7.0f, kFaint);
    p.DrawTextCenter(Font::Small, TR("-60 秒"), gx + gw * 0.5f, gy + gh + 7.0f, kFaint);
    p.DrawTextCenter(Font::Small, TR("-30 秒"), gx + gw * 0.75f, gy + gh + 7.0f, kFaint);
    p.DrawTextRight(Font::Small, TR("现在"), gx + gw, gy + gh + 7.0f, kFaint);
    if (n >= 2) {
        p.AreaChart(gx, gy, gw, gh, model_.histRx.data(), model_.histTx.data(), n, maxV, kAccent, kTeal);
        if (!hasData) {
            p.DrawTextCenter(Font::Body, TR("暂无流量数据"), gx + gw * 0.5f, gy + gh * 0.5f - 9.0f, kFaint);
        }
        ovChartValid_ = true;
        ovGx_ = gx;
        ovGy_ = gy;
        ovGw_ = gw;
        ovGh_ = gh;
        ovN_ = n;
        if (Hover(gx, gy, gw, gh)) {
            float rel = (in_.mx - gx) / gw;
            if (rel < 0.0f) rel = 0.0f;
            if (rel > 1.0f) rel = 1.0f;
            int idx = static_cast<int>(rel * static_cast<float>(n - 1) + 0.5f);
            if (idx < 0) idx = 0;
            if (idx > n - 1) idx = n - 1;
            const float px = gx + gw * static_cast<float>(idx) / static_cast<float>(n - 1);
            const float yRx = gy + gh * (1.0f - static_cast<float>(model_.histRx[static_cast<std::size_t>(idx)]) / maxV);
            const float yTx = gy + gh * (1.0f - static_cast<float>(model_.histTx[static_cast<std::size_t>(idx)]) / maxV);
            p.FillRect(px, gy, 1.0f, gh, WithA(kBorderHi, 220));
            p.FillCircle(px, yRx, 3.4f, kAccent);
            p.FillCircle(px, yTx, 3.4f, kTeal);
            const int ago = n - 1 - idx;
            const std::string t0 = ago == 0 ? std::string(TR("现在"))
                                            : (std::to_string(ago) + TR(" 秒前"));
            const std::string t1 = std::string(TR("下载 ")) +
                                   FmtRate(static_cast<std::uint64_t>(
                                       model_.histRx[static_cast<std::size_t>(idx)]));
            const std::string t2 = std::string(TR("上传 ")) +
                                   FmtRate(static_cast<std::uint64_t>(
                                       model_.histTx[static_cast<std::size_t>(idx)]));
            const float bw = std::max(p.TextWidth(Font::Small, t1), p.TextWidth(Font::Small, t2)) + 24.0f;
            const float bh = 70.0f;
            float bx = px + 12.0f;
            if (bx + bw > x + w - 8.0f) bx = px - bw - 12.0f;
            if (bx < x + 8.0f) bx = x + 8.0f;
            float by = gy + 6.0f;
            if (by + bh > chartY + chartH - 4.0f) by = chartY + chartH - bh - 4.0f;
            p.FillRoundRect(bx, by + 2.0f, bw, bh, 9.0f, kShadow);
            p.FillRoundRect(bx, by, bw, bh, 9.0f, kCard);
            p.StrokeRoundRect(bx, by, bw, bh, 9.0f, 1.0f, kBorderHi);
            p.DrawText(Font::Small, t0, bx + 12.0f, by + 8.0f, kDim);
            p.FillCircle(bx + 16.0f, by + 34.0f, 3.0f, kAccent);
            p.DrawText(Font::Small, t1, bx + 24.0f, by + 26.0f, kText);
            p.FillCircle(bx + 16.0f, by + 52.0f, 3.0f, kTeal);
            p.DrawText(Font::Small, t2, bx + 24.0f, by + 44.0f, kText);
        }
    } else {
        ovChartValid_ = false;
        p.DrawTextCenter(Font::Body, TR("采样中…"), gx + gw * 0.5f, gy + gh * 0.5f - 9.0f, kFaint);
    }

    // 排行卡片
    const float rankY = chartY + chartH + gap;
    const float rankH = y + h - rankY;
    if (rankH < 90.0f) return;
    const float rw = (w - gap) * 0.5f;

    // 应用排行
    Card(p, x, rankY, rw, rankH);
    p.DrawText(Font::Medium, TR("应用流量排行"), x + 18.0f, rankY + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("周期：")) + PeriodLabel(period_), x + rw - 18.0f, rankY + 16.0f,
                    kFaint);
    {
        std::vector<const AppRow*> top;
        for (const AppRow& a : model_.apps) {
            if (top.size() >= 6) break;
            if (a.rx + a.tx == 0) continue;
            top.push_back(&a);
        }
        std::sort(top.begin(), top.end(), [](const AppRow* a, const AppRow* b) {
            return (a->rx + a->tx) > (b->rx + b->tx);
        });
        const std::uint64_t maxB = top.empty() ? 1 : (top[0]->rx + top[0]->tx);
        const float rowH = 30.0f;
        for (std::size_t i = 0; i < top.size(); ++i) {
            const float ry = rankY + 44.0f + static_cast<float>(i) * rowH;
            if (ry + rowH > rankY + rankH) break;
            const AppRow& a = *top[i];
            p.DrawText(Font::Small, p.Fit(Font::Small, a.name, 118.0f), x + 18.0f, ry + 4.0f, kDim);
            const float bx = x + 142.0f, bw = rw - 142.0f - 86.0f;
            p.FillRoundRect(bx, ry + 8.0f, bw, 6.0f, 3.0f, WithA(kBorder, 160));
            const float frac = static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
            if (frac > 0.0f) p.FillRoundRect(bx, ry + 8.0f, std::max(6.0f, bw * frac), 6.0f, 3.0f, kAccent);
            p.DrawTextRight(Font::Small, FmtBytes(a.rx + a.tx), x + rw - 18.0f, ry + 4.0f, kText);
        }
        if (top.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无流量数据"), x + rw * 0.5f, rankY + rankH * 0.5f, kFaint);
        }
    }

    // 目标排行
    const float rx0 = x + rw + gap;
    Card(p, rx0, rankY, rw, rankH);
    p.DrawText(Font::Medium, TR("IP 流量排行"), rx0 + 18.0f, rankY + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("IP / 域名 · ")) + PeriodLabel(period_), rx0 + rw - 18.0f,
                    rankY + 16.0f, kFaint);
    {
        std::vector<const IpRow*> top;
        for (const IpRow& a : model_.ips) {
            if (top.size() >= 6) break;
            if (a.rx + a.tx == 0) continue;
            top.push_back(&a);
        }
        std::sort(top.begin(), top.end(), [](const IpRow* a, const IpRow* b) {
            return (a->rx + a->tx) > (b->rx + b->tx);
        });
        const std::uint64_t maxB = top.empty() ? 1 : (top[0]->rx + top[0]->tx);
        const float rowH = 30.0f;
        for (std::size_t i = 0; i < top.size(); ++i) {
            const float ry = rankY + 44.0f + static_cast<float>(i) * rowH;
            if (ry + rowH > rankY + rankH) break;
            const IpRow& a = *top[i];
            const std::string lab = a.host.empty() ? a.ip : a.host;
            p.DrawText(Font::Small, p.Fit(Font::Small, lab, 118.0f), rx0 + 18.0f, ry + 4.0f, kDim);
            const float bx = rx0 + 142.0f, bw = rw - 142.0f - 86.0f;
            p.FillRoundRect(bx, ry + 8.0f, bw, 6.0f, 3.0f, WithA(kBorder, 160));
            const float frac = static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
            if (frac > 0.0f) p.FillRoundRect(bx, ry + 8.0f, std::max(6.0f, bw * frac), 6.0f, 3.0f, kTeal);
            p.DrawTextRight(Font::Small, FmtBytes(a.rx + a.tx), rx0 + rw - 18.0f, ry + 4.0f, kText);
        }
        if (top.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无流量数据"), rx0 + rw * 0.5f, rankY + rankH * 0.5f, kFaint);
        }
    }
}

// ================= 统计 =================

void App::RenderStats(Painter& p, float x, float y, float w, float h) {
    const float gap = 14.0f;
    const float cw = w - 16.0f;  // 右侧预留滚动条留白
    const float pad = 18.0f;
    const float cardH = 92.0f;
    const float cardW = (cw - gap * 3.0f) / 4.0f;
    const float hRow2 = 182.0f;
    const float hRow3 = 190.0f;
    const float hRow4 = 190.0f;
    const float hTrend = 196.0f;
    const float hCmp = 174.0f;
    const float hApps = 50.0f + 8.0f * 32.0f + 14.0f;
    const float barH = 44.0f;
    const float total = barH + cardH + hCmp + hRow2 + hRow3 + hRow4 + hTrend + hApps + gap * 6.0f;

    // 最近 120 秒均值
    double sumRx = 0.0, sumTx = 0.0;
    const int hn = static_cast<int>(std::min(model_.histRx.size(), model_.histTx.size()));
    for (int i = 0; i < hn; ++i) {
        sumRx += model_.histRx[static_cast<std::size_t>(i)];
        sumTx += model_.histTx[static_cast<std::size_t>(i)];
    }
    const std::uint64_t avgRx = hn > 0 ? static_cast<std::uint64_t>(sumRx / hn) : 0;
    const std::uint64_t avgTx = hn > 0 ? static_cast<std::uint64_t>(sumTx / hn) : 0;
    const std::uint64_t peakAll = std::max(model_.peakRx, model_.peakTx);

    if (Hover(x, y, w, h)) statsScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (statsScroll_ < 0.0f) statsScroll_ = 0.0f;
    if (statsScroll_ > maxScroll) statsScroll_ = maxScroll;

    p.PushClip(x - 4.0f, y, w + 4.0f, h);
    const float cyTop = y - statsScroll_ + barH;
    const float chipW = PeriodChip(p, x, cyTop - barH + 2.0f);
    p.DrawText(Font::Small, PeriodSumText(), x + chipW + 12.0f, cyTop - barH + 9.0f, kFaint);

    StatCard(p, x, cyTop, cardW, cardH, TR("今日流量"), FmtBytes(model_.todayRx + model_.todayTx),
             std::string(TR("下载 ")) + FmtBytes(model_.todayRx) + TR(" · 上传 ") + FmtBytes(model_.todayTx),
             kAccent);
    StatCard(p, x + (cardW + gap), cyTop, cardW, cardH, TR("近 7 天"),
             FmtBytes(model_.weekRx + model_.weekTx),
             std::string(TR("下载 ")) + FmtBytes(model_.weekRx) + TR(" · 上传 ") + FmtBytes(model_.weekTx),
             kTeal);
    StatCard(p, x + (cardW + gap) * 2.0f, cyTop, cardW, cardH, TR("近 30 天"),
             FmtBytes(model_.monthRx + model_.monthTx),
             std::string(TR("下载 ")) + FmtBytes(model_.monthRx) + TR(" · 上传 ") + FmtBytes(model_.monthTx),
             kAllow);
    StatCard(p, x + (cardW + gap) * 3.0f, cyTop, cardW, cardH, TR("历史总流量"),
             FmtBytes(model_.histTotalRx + model_.histTotalTx),
             std::string(TR("下载 ")) + FmtBytes(model_.histTotalRx) + TR(" · 上传 ") +
                 FmtBytes(model_.histTotalTx),
             kWarn);

    // ---- 周期对比（自然周 / 滚动 7 天 / 滚动 30 天）----
    const float yCmp = cyTop + cardH + gap;
    Card(p, x, yCmp, cw, hCmp);
    p.DrawText(Font::Medium, TR("周期对比"), x + pad, yCmp + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("总流量 = 下载 + 上传 · 自然周以周一为起点"), x + cw - pad, yCmp + 16.0f,
                    kFaint);
    {
        struct CmpRow {
            std::string label;
            std::uint64_t curRx, curTx, curDen, prevRx, prevTx, prevDen;
        };
        const CmpRow rows[3] = {
            { std::string(TR("本周（自然周）")), model_.thisWeekRx, model_.thisWeekTx, model_.thisWeekDenied,
              model_.lastWeekRx, model_.lastWeekTx, model_.lastWeekDenied },
            { std::string(TR("近 7 天")), model_.weekRx, model_.weekTx, 0ull, model_.prev7Rx, model_.prev7Tx,
              0ull },
            { std::string(TR("近 30 天")), model_.monthRx, model_.monthTx, 0ull, model_.prev30Rx,
              model_.prev30Tx, 0ull },
        };
        const float hx = x + pad;
        const float hw = cw - pad * 2.0f;
        const float cx1 = hx + std::min(170.0f, hw * 0.22f);  // 本期
        const float cx2 = cx1 + std::min(150.0f, hw * 0.20f);  // 上期
        const float cx3 = cx2 + std::min(150.0f, hw * 0.20f);  // 变化
        const float yHead = yCmp + 40.0f;
        p.DrawText(Font::Small, TR("口径"), hx, yHead, kFaint);
        p.DrawTextRight(Font::Small, TR("本期"), cx1 + 120.0f, yHead, kFaint);
        p.DrawTextRight(Font::Small, TR("上期"), cx2 + 120.0f, yHead, kFaint);
        p.DrawTextRight(Font::Small, TR("变化"), cx3 + 110.0f, yHead, kFaint);
        p.DrawTextRight(Font::Small, TR("拦截（本期 / 上期）"), hx + hw, yHead, kFaint);
        p.FillRect(hx, yHead + 20.0f, hw, 1.0f, WithA(kBorder, 150));
        for (int i = 0; i < 3; ++i) {
            const CmpRow& r = rows[i];
            const float ry = yHead + 28.0f + static_cast<float>(i) * 32.0f;
            const std::uint64_t curTot = r.curRx + r.curTx;
            const std::uint64_t prevTot = r.prevRx + r.prevTx;
            p.FillCircle(hx + 4.0f, ry + 9.0f, 3.0f, i == 0 ? kAccent : (i == 1 ? kTeal : kAllow));
            p.DrawText(Font::Small, r.label, hx + 14.0f, ry + 2.0f, kDim);
            p.DrawTextRight(Font::Body, FmtBytes(curTot), cx1 + 120.0f, ry, kText);
            p.DrawTextRight(Font::Body, FmtBytes(prevTot), cx2 + 120.0f, ry, kDim);
            char buf[48];
            std::string dtxt;
            Color dc = kFaint;
            if (prevTot > 0) {
                const double pct = (static_cast<double>(curTot) - static_cast<double>(prevTot)) /
                                   static_cast<double>(prevTot) * 100.0;
                std::snprintf(buf, sizeof(buf), "%+.1f%%", pct);
                dtxt = buf;
                dc = pct > 0.0 ? kWarn : (pct < 0.0 ? kAllow : kDim);
            } else if (curTot > 0) {
                dtxt = TR("上期暂无");
                dc = kDim;
            } else {
                dtxt = "-";
            }
            p.DrawTextRight(Font::Small, dtxt, cx3 + 110.0f, ry + 2.0f, dc);
            if (i == 0) {
                p.DrawTextRight(Font::Small,
                                FmtNum(r.curDen) + " / " + FmtNum(r.prevDen), hx + hw, ry + 2.0f, kDim);
            } else {
                p.DrawTextRight(Font::Small, "-", hx + hw, ry + 2.0f, kFaint);
            }
        }
    }

    const float y2 = yCmp + hCmp + gap;
    const float h2 = hRow2;
    const float w2 = (cw - gap) * 0.5f;
    const float px0 = x + w2 + gap;

    // ---- 上传与下载 ----
    Card(p, x, y2, w2, h2);
    p.DrawText(Font::Medium, TR("上传与下载"), x + pad, y2 + 13.0f, kText);
    {
        const std::uint64_t allRx = model_.histTotalRx;
        const std::uint64_t allTx = model_.histTotalTx;
        const std::uint64_t all = allRx + allTx;
        p.DrawTextRight(Font::Small,
                        std::string(TR("下载 ")) +
                            PctStr(static_cast<double>(allRx), static_cast<double>(all)) + TR(" · 上传 ") +
                            PctStr(static_cast<double>(allTx), static_cast<double>(all)),
                        x + w2 - pad, y2 + 16.0f, kFaint);
        struct SplitRow {
            const char* label;
            std::uint64_t rx, tx;
        };
        const SplitRow rows[4] = {
            { "今日", model_.todayRx, model_.todayTx },
            { "近 7 天", model_.weekRx, model_.weekTx },
            { "近 30 天", model_.monthRx, model_.monthTx },
            { "历史总计", model_.histTotalRx, model_.histTotalTx },
        };
        std::uint64_t maxTot = 1;
        for (const SplitRow& r : rows) maxTot = std::max(maxTot, r.rx + r.tx);
        const float bx = x + pad, bw = w2 - pad * 2.0f;
        for (int i = 0; i < 4; ++i) {
            const float ry = y2 + 42.0f + static_cast<float>(i) * 33.0f;
            p.DrawText(Font::Small, TR(rows[i].label), bx, ry, kDim);
            const std::string val = std::string(TR("下载 ")) + FmtBytes(rows[i].rx) + TR(" · 上传 ") +
                                    FmtBytes(rows[i].tx);
            p.DrawTextRight(Font::Small, p.Fit(Font::Small, val, bw - 96.0f), bx + bw, ry, kDim);
            const float barX = bx + 78.0f, barW = std::max(60.0f, bw - 78.0f);
            p.FillRoundRect(barX, ry + 20.0f, barW, 7.0f, 3.5f, WithA(kBorder, 170));
            const std::uint64_t tot = rows[i].rx + rows[i].tx;
            if (tot > 0) {
                const float totW = std::max(4.0f, barW * static_cast<float>(tot) / static_cast<float>(maxTot));
                const float rxW = totW * static_cast<float>(rows[i].rx) / static_cast<float>(tot);
                const float txW = totW - rxW;
                if (txW > 0.5f) {
                    p.FillRoundRect(barX + std::max(0.0f, rxW - 1.0f), ry + 20.0f, std::max(2.0f, txW + 1.0f),
                                    7.0f, 3.5f, kTeal);
                }
                if (rxW > 0.5f) p.FillRoundRect(barX, ry + 20.0f, std::max(2.0f, rxW), 7.0f, 3.5f, kAccent);
            }
        }
    }

    // ---- 协议与判决 ----
    Card(p, px0, y2, w2, h2);
    p.DrawText(Font::Medium, TR("协议与判决"), px0 + pad, y2 + 13.0f, kText);
    p.DrawTextRight(Font::Small,
                    std::string(TR("流量源 ")) +
                        p.Fit(Font::Small, model_.trafficName.empty() ? "-" : model_.trafficName, 130.0f),
                    px0 + w2 - pad, y2 + 16.0f, kFaint);
    {
        const std::uint64_t sessTotal = model_.totalRx + model_.totalTx;
        const std::uint64_t tcp = model_.tcpRx + model_.tcpTx;
        const std::uint64_t udp = model_.udpRx + model_.udpTx;
        const float bx = px0 + pad, bw = w2 - pad * 2.0f;
        auto protoRow = [&](float ry, const char* label, std::uint64_t bytes, Color c) {
            p.DrawText(Font::Medium, label, bx, ry, kText);
            const std::string right =
                FmtBytes(bytes) + "  " + PctStr(static_cast<double>(bytes), static_cast<double>(sessTotal));
            p.DrawTextRight(Font::Small, right, bx + bw, ry + 3.0f, kDim);
            p.FillRoundRect(bx, ry + 21.0f, bw, 8.0f, 4.0f, WithA(kBorder, 170));
            if (sessTotal > 0 && bytes > 0) {
                const float frac = static_cast<float>(bytes) / static_cast<float>(sessTotal);
                p.FillRoundRect(bx, ry + 21.0f, std::max(4.0f, bw * frac), 8.0f, 4.0f, c);
            }
        };
        protoRow(y2 + 40.0f, "TCP", tcp, kAccent);
        protoRow(y2 + 74.0f, "UDP", udp, kTeal);
        p.FillRect(bx, y2 + 112.0f, bw, 1.0f, WithA(kBorder, 170));

        const std::uint64_t allow = model_.allowed;
        const std::uint64_t deny = model_.denied;
        const std::uint64_t jtot = allow + deny;
        p.DrawText(Font::Small, TR("连接判决"), bx, y2 + 120.0f, kDim);
        p.DrawTextRight(Font::Small,
                        std::string(TR("允许 ")) + FmtNum(allow) + TR(" · 拒绝 ") + FmtNum(deny),
                        bx + bw, y2 + 120.0f, kFaint);
        p.FillRoundRect(bx, y2 + 140.0f, bw, 8.0f, 4.0f, WithA(kBorder, 170));
        if (jtot > 0) {
            const float allowW = bw * static_cast<float>(allow) / static_cast<float>(jtot);
            if (allowW > 0.5f) p.FillRoundRect(bx, y2 + 140.0f, std::max(4.0f, allowW - 1.0f), 8.0f, 4.0f, kAllow);
            if (bw - allowW > 0.5f) {
                const float denyW = std::max(4.0f, bw - allowW);
                p.FillRoundRect(bx + bw - denyW, y2 + 140.0f, denyW, 8.0f, 4.0f, kDeny);
            }
        }
        std::string foot = std::string(TR("待处理 ")) + FmtNum(model_.pending) + TR(" · 活动连接 ") +
                           FmtNum(model_.activeConns) + TR(" · 已解析域名 ") + FmtNum(model_.dnsHosts) +
                           TR(" 个");
        if (model_.trafficDropped > 0) foot += std::string(TR(" · 采集丢弃 ")) + FmtNum(model_.trafficDropped);
        p.DrawText(Font::Small, p.Fit(Font::Small, foot, bw), bx, y2 + 158.0f, kFaint);
    }

    // ---- 热门端口 + 会话实时 ----
    const float y3 = y2 + h2 + gap;
    const float h3 = hRow3;
    Card(p, x, y3, w2, h3);
    p.DrawText(Font::Medium, TR("热门端口"), x + pad, y3 + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("按端口 · ")) + PeriodLabel(period_), x + w2 - pad, y3 + 16.0f,
                    kFaint);
    if (model_.ports.empty()) {
        p.DrawTextCenter(Font::Small, TR("暂无端口数据"), x + w2 * 0.5f, y3 + h3 * 0.52f, kFaint);
    } else {
        const std::uint64_t maxB = std::max<std::uint64_t>(1, model_.ports[0].tx + model_.ports[0].rx);
        const float bx = x + pad;
        const float barX = bx + 132.0f, barW = std::max(60.0f, w2 - pad - 132.0f - 92.0f);
        const int rows = std::min<int>(5, static_cast<int>(model_.ports.size()));
        for (int i = 0; i < rows; ++i) {
            const PortRow& r = model_.ports[static_cast<std::size_t>(i)];
            const float ry = y3 + 44.0f + static_cast<float>(i) * 27.0f;
            const std::string portS = std::to_string(r.port);
            p.DrawText(Font::Medium, portS, bx, ry, kText);
            const char* svc = PortService(r.port);
            if (svc && *svc) p.DrawText(Font::Small, p.Fit(Font::Small, svc, 72.0f), bx + 42.0f, ry + 3.0f, kFaint);
            p.FillRoundRect(barX, ry + 6.0f, barW, 7.0f, 3.5f, WithA(kBorder, 170));
            const std::uint64_t bytes = r.tx + r.rx;
            const float frac = static_cast<float>(bytes) / static_cast<float>(maxB);
            if (frac > 0.0f) {
                const Color c = (r.udpBytes > r.tcpBytes) ? kTeal : kAccent;
                p.FillRoundRect(barX, ry + 6.0f, std::max(5.0f, barW * frac), 7.0f, 3.5f, c);
            }
            p.DrawTextRight(Font::Small, FmtBytes(bytes), x + w2 - pad, ry + 3.0f, kText);
        }
    }

    // ---- 热门目标 ----
    Card(p, px0, y3, w2, h3);
    p.DrawText(Font::Medium, TR("热门目标"), px0 + pad, y3 + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("按目标 · ")) + PeriodLabel(period_), px0 + w2 - pad, y3 + 16.0f,
                    kFaint);
    {
        std::vector<const IpRow*> topIps;
        topIps.reserve(model_.ips.size());
        for (const IpRow& a : model_.ips)
            if (a.rx + a.tx > 0) topIps.push_back(&a);
        std::sort(topIps.begin(), topIps.end(), [](const IpRow* a, const IpRow* b) {
            return (a->rx + a->tx) > (b->rx + b->tx);
        });
        if (topIps.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无目标数据"), px0 + w2 * 0.5f, y3 + h3 * 0.52f, kFaint);
        } else {
            const std::uint64_t maxB = std::max<std::uint64_t>(1, topIps[0]->rx + topIps[0]->tx);
            const float bx = px0 + pad;
            const float barX = bx + 150.0f, barW = std::max(50.0f, w2 - pad - 150.0f - 92.0f);
            const int rows = std::min<int>(5, static_cast<int>(topIps.size()));
            for (int i = 0; i < rows; ++i) {
                const IpRow& r = *topIps[static_cast<std::size_t>(i)];
                const float ry = y3 + 44.0f + static_cast<float>(i) * 27.0f;
                const std::string nm = r.host.empty() ? r.ip : r.host;
                p.DrawText(Font::Body, p.Fit(Font::Body, nm, 140.0f), bx, ry, kText);
                p.FillRoundRect(barX, ry + 6.0f, barW, 7.0f, 3.5f, WithA(kBorder, 170));
                const std::uint64_t bytes = r.rx + r.tx;
                const float frac = static_cast<float>(bytes) / static_cast<float>(maxB);
                if (frac > 0.0f) p.FillRoundRect(barX, ry + 6.0f, std::max(5.0f, barW * frac), 7.0f, 3.5f, kTeal);
                p.DrawTextRight(Font::Small, FmtBytes(bytes), px0 + w2 - pad, ry + 3.0f, kText);
            }
        }
    }

    // ---- 会话实时 + 活跃时段 ----
    const float y4 = y3 + h3 + gap;
    const float h4 = hRow4;
    Card(p, x, y4, w2, h4);
    p.DrawText(Font::Medium, TR("会话实时"), x + pad, y4 + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("本次运行"), x + w2 - pad, y4 + 16.0f, kFaint);
    {
        struct Line {
            const char* label;
            std::string val;
            Color c;
        };
        const std::string denAcc = FmtNum(model_.denied) + " / " + FmtNum(model_.allowed);
        const Line lines[6] = {
            { "实时下载", FmtRate(model_.rxRate), kAccent },
            { "实时上传", FmtRate(model_.txRate), kTeal },
            { "平均速率", RateStr(avgRx + avgTx), kText },
            { "峰值速率", RateStr(peakAll), kWarn },
            { "会话累计", FmtBytes(model_.totalRx + model_.totalTx), kText },
            { "拦截 / 放行", denAcc, kDeny },
        };
        const float bx = x + pad, bw = w2 - pad * 2.0f;
        for (int i = 0; i < 6; ++i) {
            const float ry = y4 + 42.0f + static_cast<float>(i) * 21.0f;
            p.DrawText(Font::Small, TR(lines[i].label), bx, ry, kDim);
            p.DrawTextRight(Font::Body, p.Fit(Font::Body, lines[i].val, bw - 90.0f), bx + bw, ry - 3.0f, lines[i].c);
        }
        const std::string foot = std::string(TR("待处理 ")) + FmtNum(model_.pending) + TR(" · 当前连接 ") +
                                 FmtNum(model_.activeConns);
        p.DrawText(Font::Small, p.Fit(Font::Small, foot, bw), bx, y4 + h4 - 24.0f, kFaint);    }

    // ---- 活跃时段（24 小时分布） ----
    Card(p, px0, y4, w2, h4);
    p.DrawText(Font::Medium, TR("活跃时段"), px0 + pad, y4 + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("按小时 · ")) + PeriodLabel(period_), px0 + w2 - pad, y4 + 16.0f,
                    kFaint);
    {
        std::uint64_t peak = 0;
        for (int h = 0; h < 24; ++h) {
            const std::uint64_t rx = h < static_cast<int>(model_.hourRx.size()) ? model_.hourRx[static_cast<std::size_t>(h)] : 0;
            const std::uint64_t tx = h < static_cast<int>(model_.hourTx.size()) ? model_.hourTx[static_cast<std::size_t>(h)] : 0;
            peak = std::max(peak, rx + tx);
        }
        const float gx = px0 + pad, gy = y4 + 44.0f, gw = w2 - pad * 2.0f, gh = h4 - 44.0f - 30.0f;
        if (peak == 0) {
            p.DrawTextCenter(Font::Small, TR("暂无小时数据"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
        } else {
            char mbuf[48];
            FormatBytes(peak, mbuf, sizeof(mbuf));
            p.DrawText(Font::Small, mbuf, gx, gy - 8.0f, kFaint);
            p.FillRect(gx, gy + gh * 0.5f, gw, 1.0f, WithA(kBorder, 100));
            const float slot = gw / 24.0f;
            const float bw2 = std::max(3.0f, slot - 2.5f);
            int hoverH = -1;
            if (Hover(gx, gy, gw, gh)) {
                hoverH = static_cast<int>((in_.mx - gx) / slot);
                if (hoverH < 0) hoverH = 0;
                if (hoverH > 23) hoverH = 23;
            }
            for (int h = 0; h < 24; ++h) {
                const std::uint64_t rx = h < static_cast<int>(model_.hourRx.size()) ? model_.hourRx[static_cast<std::size_t>(h)] : 0;
                const std::uint64_t tx = h < static_cast<int>(model_.hourTx.size()) ? model_.hourTx[static_cast<std::size_t>(h)] : 0;
                const std::uint64_t tot = rx + tx;
                const float bh2 = tot == 0 ? 0.0f
                                           : std::max(2.0f, gh * static_cast<float>(tot) / static_cast<float>(peak));
                const float bx = gx + static_cast<float>(h) * slot;
                const Color bc = h == hoverH ? kWarn : (tot == 0 ? WithA(kBorder, 120) : kAccent);
                p.FillRoundRect(bx, gy + gh - bh2, bw2, bh2, 2.0f, bc);
            }
            p.FillRect(gx, gy + gh, gw, 1.0f, WithA(kBorder, 160));
            for (int h = 0; h < 24; h += 6) {
                char lab[8];
                std::snprintf(lab, sizeof(lab), "%d", h);
                p.DrawText(Font::Small, lab, gx + static_cast<float>(h) * slot, gy + gh + 5.0f, kFaint);
            }
            p.DrawTextRight(Font::Small, "23", gx + gw, gy + gh + 5.0f, kFaint);
            if (hoverH >= 0) {
                const std::uint64_t hrx = static_cast<std::size_t>(hoverH) < model_.hourRx.size()
                                              ? model_.hourRx[static_cast<std::size_t>(hoverH)] : 0;
                const std::uint64_t htx = static_cast<std::size_t>(hoverH) < model_.hourTx.size()
                                              ? model_.hourTx[static_cast<std::size_t>(hoverH)] : 0;
                char hlab[16];
                std::snprintf(hlab, sizeof(hlab), "%02d:00", hoverH);
                const std::string t0 = std::string(hlab) + TR(" 时段");
                const std::string t1 = std::string(TR("下载 ")) + FmtBytes(hrx);
                const std::string t2 = std::string(TR("上传 ")) + FmtBytes(htx);
                const float bw3 = std::max(p.TextWidth(Font::Small, t1), p.TextWidth(Font::Small, t2)) + 24.0f;
                const float bh3 = 64.0f;
                float bx = gx + static_cast<float>(hoverH) * slot + slot * 0.5f + 10.0f;
                if (bx + bw3 > px0 + w2 - 8.0f) bx = px0 + w2 - bw3 - 8.0f;
                if (bx < px0 + 8.0f) bx = px0 + 8.0f;
                const float by = gy + 4.0f;
                p.FillRoundRect(bx, by + 2.0f, bw3, bh3, 9.0f, kShadow);
                p.FillRoundRect(bx, by, bw3, bh3, 9.0f, kCard);
                p.StrokeRoundRect(bx, by, bw3, bh3, 9.0f, 1.0f, kBorderHi);
                p.DrawText(Font::Small, t0, bx + 12.0f, by + 7.0f, kDim);
                p.DrawText(Font::Small, t1, bx + 12.0f, by + 25.0f, kAccent);
                p.DrawText(Font::Small, t2, bx + 12.0f, by + 43.0f, kTeal);
            }
        }
    }

    // ---- 近 30 天流量趋势 ----
    const float y5 = y4 + h4 + gap;
    const float h5 = hTrend;
    Card(p, x, y5, cw, h5);
    p.DrawText(Font::Medium, TR("近 30 天流量趋势"), x + pad, y5 + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("每日下载 / 上传"), x + cw - pad, y5 + 16.0f, kFaint);
    {
        const int hn = static_cast<int>(std::min(model_.histDailyRx.size(), model_.histDailyTx.size()));
        const float gx = x + pad, gy = y5 + 46.0f, gw = cw - pad * 2.0f, gh = h5 - 46.0f - 22.0f;
        if (hn <= 0) {
            p.DrawTextCenter(Font::Small, TR("正在积累历史数据…"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
        } else {
            std::vector<float> rx, tx;
            float peak = 0.0f;
            for (int i = 0; i < hn; ++i) {
                rx.push_back(static_cast<float>(model_.histDailyRx[static_cast<std::size_t>(i)]));
                tx.push_back(static_cast<float>(model_.histDailyTx[static_cast<std::size_t>(i)]));
                peak = std::max(peak, rx.back());
                peak = std::max(peak, tx.back());
            }
            if (peak > 0.0f) {
                const float maxV = peak * 1.1f;
                for (int i = 0; i <= 2; ++i) {
                    const float ly = gy + gh * static_cast<float>(i) / 2.0f;
                    p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, i == 2 ? 190 : 110));
                }
                char mbuf[48];
                FormatBytes(static_cast<std::uint64_t>(maxV), mbuf, sizeof(mbuf));
                p.DrawText(Font::Small, mbuf, gx + 4.0f, gy + 2.0f, kFaint);
                p.AreaChart(gx, gy, gw, gh, rx.data(), tx.data(), hn, maxV, kAccent, kTeal);
                p.DrawText(Font::Small, TR("30 天前"), gx, gy + gh + 3.0f, kFaint);
                p.DrawTextCenter(Font::Small, TR("15 天前"), gx + gw * 0.5f, gy + gh + 3.0f, kFaint);
                p.DrawTextRight(Font::Small, TR("今天"), gx + gw, gy + gh + 3.0f, kFaint);
                stTrendValid_ = true;
                stTx_ = gx;
                stTy_ = gy;
                stTw_ = gw;
                stTh_ = gh;
                stTn_ = hn;
                if (Hover(gx, gy, gw, gh)) {
                    float rel = (in_.mx - gx) / gw;
                    if (rel < 0.0f) rel = 0.0f;
                    if (rel > 1.0f) rel = 1.0f;
                    int idx = static_cast<int>(rel * static_cast<float>(hn - 1) + 0.5f);
                    if (idx < 0) idx = 0;
                    if (idx > hn - 1) idx = hn - 1;
                    const float px = gx + (hn > 1 ? gw * static_cast<float>(idx) / static_cast<float>(hn - 1) : 0.0f);
                    const float yRx = gy + gh * (1.0f - rx[idx] / maxV);
                    const float yTx = gy + gh * (1.0f - tx[idx] / maxV);
                    p.FillRect(px, gy, 1.0f, gh, WithA(kBorderHi, 220));
                    p.FillCircle(px, yRx, 3.2f, kAccent);
                    p.FillCircle(px, yTx, 3.2f, kTeal);
                    const int ago = hn - 1 - idx;
                    const std::string t0 = ago == 0 ? std::string(TR("今天"))
                                                    : (std::to_string(ago) + TR(" 天前"));
                    const std::string t1 = std::string(TR("下载 ")) +
                                           FmtBytes(static_cast<std::uint64_t>(rx[idx]));
                    const std::string t2 = std::string(TR("上传 ")) +
                                           FmtBytes(static_cast<std::uint64_t>(tx[idx]));
                    const float bw = std::max(p.TextWidth(Font::Small, t1), p.TextWidth(Font::Small, t2)) + 24.0f;
                    const float bh = 70.0f;
                    float bx = px + 12.0f;
                    if (bx + bw > x + cw - 8.0f) bx = px - bw - 12.0f;
                    if (bx < x + 8.0f) bx = x + 8.0f;
                    float by = gy + 4.0f;
                    p.FillRoundRect(bx, by + 2.0f, bw, bh, 9.0f, kShadow);
                    p.FillRoundRect(bx, by, bw, bh, 9.0f, kCard);
                    p.StrokeRoundRect(bx, by, bw, bh, 9.0f, 1.0f, kBorderHi);
                    p.DrawText(Font::Small, t0, bx + 12.0f, by + 8.0f, kDim);
                    p.FillCircle(bx + 16.0f, by + 34.0f, 3.0f, kAccent);
                    p.DrawText(Font::Small, t1, bx + 24.0f, by + 26.0f, kText);
                    p.FillCircle(bx + 16.0f, by + 52.0f, 3.0f, kTeal);
                    p.DrawText(Font::Small, t2, bx + 24.0f, by + 44.0f, kText);
                }
            } else {
                stTrendValid_ = false;
                p.DrawTextCenter(Font::Small, TR("暂无历史数据"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
            }
        }
    }

    // ---- 应用流量构成 ----
    const float y6 = y5 + h5 + gap;
    const float h6 = hApps;
    Card(p, x, y6, cw, h6);
    p.DrawText(Font::Medium, TR("应用流量构成"), x + pad, y6 + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(PeriodLabel(period_)) + TR(" · 前 8 名"), x + cw - 118.0f,
                    y6 + 16.0f, kFaint);
    if (Button(p, 4100, x + cw - 104.0f, y6 + 8.0f, 86.0f, 28.0f, TR("清空统计"), kDeny, kDeny, true)) {
        DoReset();
    }

    std::vector<const AppRow*> top;
    for (const AppRow& a : model_.apps) {
        if (a.rx + a.tx == 0) continue;
        top.push_back(&a);
    }
    std::sort(top.begin(), top.end(), [](const AppRow* a, const AppRow* b) {
        return (a->rx + a->tx) > (b->rx + b->tx);
    });
    if (top.empty()) {
        p.DrawTextCenter(Font::Body, TR("暂无流量数据"), x + cw * 0.5f, y6 + h6 * 0.55f, kFaint);
    } else {
        std::uint64_t totalAll = 0;
        for (const AppRow& a : model_.apps) totalAll += a.rx + a.tx;
        if (totalAll == 0) totalAll = 1;
        const std::uint64_t maxB = std::max<std::uint64_t>(1, top[0]->rx + top[0]->tx);
        const int rows = std::min<int>(8, static_cast<int>(top.size()));
        const float barX = x + 206.0f, barW = std::max(80.0f, cw - 206.0f - 176.0f);
        for (int i = 0; i < rows; ++i) {
            const AppRow& a = *top[static_cast<std::size_t>(i)];
            const float ry = y6 + 46.0f + static_cast<float>(i) * 32.0f;
            char rk[8];
            std::snprintf(rk, sizeof(rk), "%d", i + 1);
            p.DrawText(Font::Small, rk, x + pad, ry + 7.0f, i < 3 ? kAccent : kFaint);
            p.DrawText(Font::Medium, p.Fit(Font::Medium, a.name, 152.0f), x + 40.0f, ry + 4.0f, kText);
            p.FillRoundRect(barX, ry + 11.0f, barW, 8.0f, 4.0f, WithA(kBorder, 150));
            const float totW = barW * static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
            if (totW > 0.5f) {
                const float rxW = totW * static_cast<float>(a.rx) / static_cast<float>(a.rx + a.tx);
                const float txW = totW - rxW;
                if (txW > 0.5f) {
                    p.FillRoundRect(barX + std::max(0.0f, rxW - 1.0f), ry + 11.0f, std::max(2.0f, txW + 1.0f),
                                    8.0f, 4.0f, kTeal);
                }
                if (rxW > 0.5f) p.FillRoundRect(barX, ry + 11.0f, std::max(2.0f, rxW), 8.0f, 4.0f, kAccent);
            }
            p.DrawTextRight(Font::Body, FmtBytes(a.rx + a.tx), x + cw - 62.0f, ry + 4.0f, kText);
            p.DrawTextRight(Font::Small, PctStr(static_cast<double>(a.rx + a.tx), static_cast<double>(totalAll)),
                            x + cw - pad, ry + 7.0f, kFaint);
        }
    }
    p.PopClip();
    Scrollbar(p, x + w - 9.0f, y, h, total, h, statsScroll_);
}

// 统一表头：主页列表与详情页子列表共用（高度、字体、排序箭头、分隔线完全一致）。
bool App::DrawTableHeader(Painter& p, const ColDef* cols, int n, const float* colX, const float* cw, float x0,
                          float innerW, float y, int idBase, int* sortCol, bool* sortDesc, bool colDrag) {
    bool changed = false;
    for (int i = 0; i < n; ++i) {
        const int key = cols[i].key;
        if (sortCol != nullptr && sortDesc != nullptr && !colDrag &&
            Clickable(idBase + i, colX[i], y + 4.0f, cw[i] - 6.0f, kTableHeaderH - 8.0f)) {
            if (*sortCol == key) {
                *sortDesc = !*sortDesc;
            } else {
                *sortCol = key;
                *sortDesc = cols[i].desc;
            }
            changed = true;
        }
        const bool active = (sortCol != nullptr && *sortCol == key);
        std::string lab = TR(cols[i].title);
        if (active) lab += *sortDesc ? " ↓" : " ↑";
        const Color c = active ? kText : kDim;
        if (cols[i].right) p.DrawTextRight(Font::Small, lab, colX[i + 1] - 10.0f, y + 12.0f, c);
        else p.DrawText(Font::Small, lab, colX[i] + 6.0f, y + 12.0f, c);
    }
    // 列分隔线：常驻淡线让列边界清晰可见（拖拽热区有提示，不再靠猜）。
    for (int i = 0; i + 1 <= n; ++i) {
        const float bx = colX[i + 1];
        if (bx <= x0 + 1.0f || bx >= x0 + innerW - 1.0f) continue;  // 跳过表左右边缘
        p.FillRect(bx - 0.5f, y + 5.0f, 1.0f, kTableHeaderH - 10.0f, WithA(kBorder, 150));
    }
    // 悬停/拖拽中的那条分隔线用强调色高亮。
    if (colHotX_ >= x0 && colHotX_ <= x0 + innerW)
        p.FillRect(colHotX_ - 1.0f, y + 3.0f, 2.0f, kTableHeaderH - 6.0f, kAccent);
    p.FillRect(x0, y + kTableHeaderH, innerW, 1.0f, WithA(kBorder, 180));
    return changed;
}

// ================= 视图缓存（过滤 / 排序结果按脏键复用） =================
// 键 = model 版本号（FromSnapshot / SortModel / RebuildIpGroups 自增）+ 搜索词 + 筛选词 + 排序列与方向。
// 只有键变化才重算；否则直接复用上一次的结果，避免每帧对 512/128 行做全量过滤、排序与字符串构造。
// 匹配语义与 App::Contains 完全一致（大小写不敏感子串），但不做 Lower() 的堆分配。

void App::EnsureAppsView() {
    if (appViewVer_ == modelVersion_ && appViewSearch_ == searchApps_ && appViewInc_ == appFilterInc_ &&
        appViewExc_ == appFilterExc_) {
        return;
    }
    appViewVer_ = modelVersion_;
    appViewSearch_ = searchApps_;
    appViewInc_ = appFilterInc_;
    appViewExc_ = appFilterExc_;
    const bool filterOn = !appFilterInc_.empty() || !appFilterExc_.empty();
    const bool noSearch = searchApps_.empty();
    appView_.clear();
    appView_.reserve(model_.apps.size());
    std::uint64_t live = 0;
    for (const AppRow& a : model_.apps) {
        // 搜索词为空时三项 Contains 必然为真，直接跳过（省掉每行一次 PortsLabel 构造）。
        const bool base = noSearch || TermContains(a.name, searchApps_) || TermContains(a.path, searchApps_) ||
                          TermContains(PortsLabel(a.topPort, a.topPort2), searchApps_);
        if (!base) continue;
        if (filterOn && !TermsMatch(a.name, a.path, appFilterInc_, appFilterExc_)) continue;
        appView_.push_back(&a);
        live += a.live;
    }
    appViewLive_ = live;
}

void App::EnsureIpsView() {
    if (ipViewVer_ == modelVersion_ && ipViewSearch_ == searchIps_ && ipViewInc_ == ipFilterInc_ &&
        ipViewExc_ == ipFilterExc_ && ipViewGroup_ == ipGroup_ && ipViewDomain_ == ipDomainFilter_) {
        return;
    }
    ipViewVer_ = modelVersion_;
    ipViewSearch_ = searchIps_;
    ipViewInc_ = ipFilterInc_;
    ipViewExc_ = ipFilterExc_;
    ipViewGroup_ = ipGroup_;
    ipViewDomain_ = ipDomainFilter_;
    const bool filterOn = !ipFilterInc_.empty() || !ipFilterExc_.empty();
    const bool noSearch = searchIps_.empty();
    const std::vector<IpRow>& baseRows = ipGroup_ ? ipGroups_ : model_.ips;
    ipView_.clear();
    ipView_.reserve(baseRows.size());
    std::size_t resolved = 0;
    for (const IpRow& a : baseRows) {
        bool base = noSearch || TermContains(a.host, searchIps_) || TermContains(a.ip, searchIps_) ||
                    TermContains(PortsLabel(a.topPort, a.topPort2), searchIps_);
        if (!base) {
            for (const std::string& m : a.members) {
                if (TermContains(m, searchIps_)) {
                    base = true;
                    break;
                }
            }
        }
        if (!base) continue;
        // 域名页跳转带过来的域名筛选：只保留属于该域名的行。
        if (!ipDomainFilter_.empty() && !HostUnderDomain(a.host, ipDomainFilter_)) continue;
        if (filterOn) {
            // 排除条件对整组生效；包含条件命中组内任一 IP 即可（支持聚合视图下按次级 IP 筛选）。
            if (!ipFilterExc_.empty()) {
                if (!TermsMatch(a.host, a.ip, std::string(), ipFilterExc_)) continue;
                bool allOk = true;
                for (const std::string& m : a.members) {
                    if (!TermsMatch(a.host, m, std::string(), ipFilterExc_)) {
                        allOk = false;
                        break;
                    }
                }
                if (!allOk) continue;
            }
            if (!ipFilterInc_.empty()) {
                bool inc = TermsMatch(a.host, a.ip, ipFilterInc_, std::string());
                for (const std::string& m : a.members) {
                    if (!inc && TermsMatch(a.host, m, ipFilterInc_, std::string())) inc = true;
                }
                if (!inc) continue;
            }
        }
        ipView_.push_back(&a);
        if (!a.host.empty()) ++resolved;
    }
    ipViewResolved_ = resolved;
}

void App::EnsurePortsView() {
    if (portViewVer_ == modelVersion_ && portViewSearch_ == searchPorts_ && portViewInc_ == portFilterInc_ &&
        portViewExc_ == portFilterExc_ && portViewSortCol_ == portsSortCol_ &&
        portViewSortDesc_ == portsSortDesc_) {
        return;
    }
    portViewVer_ = modelVersion_;
    portViewSearch_ = searchPorts_;
    portViewInc_ = portFilterInc_;
    portViewExc_ = portFilterExc_;
    portViewSortCol_ = portsSortCol_;
    portViewSortDesc_ = portsSortDesc_;
    const bool filterOn = !portFilterInc_.empty() || !portFilterExc_.empty();
    const bool needText = !searchPorts_.empty() || filterOn;
    portView_.clear();
    portView_.reserve(model_.ports.size());
    for (const PortRow& r : model_.ports) {
        if (needText) {
            const char* svc = PortService(r.port);
            const std::string svcName = svc ? svc : "";
            const std::string pnum = std::to_string(r.port);
            if (!TermContains(pnum, searchPorts_) && !TermContains(svcName, searchPorts_)) continue;
            if (filterOn && !TermsMatch(pnum, svcName, portFilterInc_, portFilterExc_)) continue;
        }
        portView_.push_back(&r);
    }
    // 排序（与原实现语义一致；服务名列改用 strcmp 比较，不再每次比较构造两个临时 std::string）
    const int sc = portsSortCol_;
    const bool sdesc = portsSortDesc_;
    std::sort(portView_.begin(), portView_.end(), [sc, sdesc](const PortRow* a, const PortRow* b) {
        int cmp = 0;
        switch (sc) {
        case 0: cmp = CmpVal(a->port, b->port); break;
        case 1: {
            const char* sa = PortService(a->port);
            const char* sb = PortService(b->port);
            cmp = std::strcmp(sa ? sa : "", sb ? sb : "");
            break;
        }
        case 2: cmp = CmpVal(a->apps, b->apps); break;
        case 3: cmp = CmpVal(a->rx, b->rx); break;
        case 4: cmp = CmpVal(a->tx, b->tx); break;
        case 5: cmp = CmpVal(a->denied, b->denied); break;
        case 7: cmp = CmpVal(a->live, b->live); break;
        case 8: cmp = CmpVal(a->ips, b->ips); break;
        case 9: cmp = CmpVal(static_cast<int>(a->running), static_cast<int>(b->running)); break;
        default: cmp = CmpVal(a->lastTick, b->lastTick); break;
        }
        if (cmp == 0) cmp = CmpVal(a->port, b->port);
        return sdesc ? (cmp > 0) : (cmp < 0);
    });
}

void App::EnsureConnsView() {
    if (connViewVer_ != modelVersion_ || connViewSearch_ != searchConns_) {
        connViewVer_ = modelVersion_;
        connViewSearch_ = searchConns_;
        const bool noSearch = searchConns_.empty();
        connView_.clear();
        connView_.reserve(model_.conns.size());
        std::size_t est = 0;
        for (const ConnItem& c : model_.conns) {
            if (!noSearch && !TermContains(c.name, searchConns_) && !TermContains(c.raddr, searchConns_) &&
                !TermContains(c.laddr, searchConns_) &&
                !TermContains(std::to_string(c.rport), searchConns_)) {
                continue;
            }
            connView_.push_back(&c);
            if (c.state == 5u) ++est;
        }
        connViewEst_ = est;
    }
    if (connViewFadingVer_ != fadingVersion_ || connFadingSearch_ != searchConns_) {
        connViewFadingVer_ = fadingVersion_;
        connFadingSearch_ = searchConns_;
        connFadingView_.clear();
        if (!fadingConns_.empty()) {
            const bool noSearch = searchConns_.empty();
            connFadingView_.reserve(fadingConns_.size());
            for (const FadingConn& f : fadingConns_) {
                const ConnItem& c = f.item;
                if (!noSearch && !TermContains(c.name, searchConns_) && !TermContains(c.raddr, searchConns_) &&
                    !TermContains(c.laddr, searchConns_) &&
                    !TermContains(std::to_string(c.rport), searchConns_)) {
                    continue;
                }
                connFadingView_.push_back(&f);
            }
        }
    }
}

void App::EnsureDomainsView() {
    if (domViewVer_ == modelVersion_ && domViewSearch_ == searchDomains_) return;
    domViewVer_ = modelVersion_;
    domViewSearch_ = searchDomains_;
    const bool noSearch = searchDomains_.empty();
    domView_.clear();
    domView_.reserve(domains_.size());
    for (const DomainRow& d : domains_) {
        if (!noSearch) {
            bool hit = TermContains(d.domain, searchDomains_) || TermContains(d.mainIp, searchDomains_);
            for (const std::string& h : d.hostNames) {
                if (hit) break;
                hit = TermContains(h, searchDomains_);
            }
            for (const std::string& m : d.members) {
                if (hit) break;
                hit = TermContains(m, searchDomains_);
            }
            if (!hit) continue;
        }
        domView_.push_back(&d);
    }
}

void App::EnsureRuleConflicts() {
    if (ruleViewVer_ == rulesVersion_) return;
    ruleViewVer_ = rulesVersion_;
    // 冲突/重复检测：按当前规则集计算并缓存（O(n²)，≤256 条 → 3.2 万次比较），编辑后下一帧自动刷新。
    // 与服务端诊断口径一致：只扫描自身启用且所属组启用的规则，按启用数限流。
    std::vector<Rule> activeRules;
    activeRules.reserve(uiRules_.Rules().size());
    for (const Rule& r : uiRules_.Rules())
        if (r.enabled && uiRules_.GroupIsEnabled(r.groupId)) activeRules.push_back(r);
    ruleConflictSkipped_ = activeRules.size() > kRuleConflictScanLimit;
    ruleConflicts_.clear();
    if (!ruleConflictSkipped_) ruleConflicts_ = DetectRuleConflicts(activeRules);
    ruleNames_.clear();
    ruleConflictIds_.clear();
    if (!ruleConflicts_.empty()) {
        for (const Rule& r : uiRules_.Rules()) ruleNames_[r.id] = r.name;
        for (const RuleConflict& c : ruleConflicts_) {
            ruleConflictIds_.insert(c.ruleA);
            ruleConflictIds_.insert(c.ruleB);
        }
    }
}

// ---------------- 详情页子列表视图（按「数据版本 + 排序列 + 筛选词」复用） ----------------
// 详情数据约 2.5 秒刷新一次，但每帧都要绘制：排序结果必须缓存，
// 否则每帧都要拷贝整表再排序（进入详情页时的卡顿主要来自这里）。

void App::EnsureAppDetViews() {
    if (appDetIpsVer_ != detailVer_ || appDetIpsCol_ != appDetIpCol_ || appDetIpsDesc_ != appDetIpDesc_) {
        appDetIpsVer_ = detailVer_;
        appDetIpsCol_ = appDetIpCol_;
        appDetIpsDesc_ = appDetIpDesc_;
        appDetIpsView_ = appDetail_.ips;
        const int sc = appDetIpCol_;
        const bool sdesc = appDetIpDesc_;
        std::sort(appDetIpsView_.begin(), appDetIpsView_.end(),
                  [sc, sdesc](const DetailPair& a, const DetailPair& b) {
                      int cmp = 0;
                      switch (sc) {
                      case 0: cmp = CmpVal(static_cast<int>(a.active), static_cast<int>(b.active)); break;
                      case 1: cmp = a.ip.compare(b.ip); break;
                      case 2: cmp = a.host.compare(b.host); break;
                      case 3: cmp = CmpVal(a.rport, b.rport); break;
                      case 4: cmp = CmpVal(a.rx, b.rx); break;
                      case 5: cmp = CmpVal(a.tx, b.tx); break;
                      default: cmp = CmpVal(a.denied, b.denied); break;
                      }
                      if (cmp == 0) cmp = a.ip.compare(b.ip);
                      return sdesc ? (cmp > 0) : (cmp < 0);
                  });
        if (appDetIpsView_.size() > kDetRowCap) appDetIpsView_.resize(kDetRowCap);
    }
    if (appDetPortsVer_ != detailVer_ || appDetPortsCol_ != appDetPortCol_ ||
        appDetPortsDesc_ != appDetPortDesc_) {
        appDetPortsVer_ = detailVer_;
        appDetPortsCol_ = appDetPortCol_;
        appDetPortsDesc_ = appDetPortDesc_;
        appDetPortsView_ = appDetail_.ports;
        const int sc = appDetPortCol_;
        const bool sdesc = appDetPortDesc_;
        std::sort(appDetPortsView_.begin(), appDetPortsView_.end(),
                  [sc, sdesc](const DetailPort& a, const DetailPort& b) {
                      int cmp = 0;
                      if (sc == 0) cmp = CmpVal(static_cast<int>(a.active), static_cast<int>(b.active));
                      else if (sc == 1) cmp = CmpVal(a.port, b.port);
                      else if (sc == 2) {
                          const char* sa = PortService(a.port);
                          const char* sb = PortService(b.port);
                          cmp = std::strcmp(sa ? sa : "", sb ? sb : "");
                      } else cmp = CmpVal(a.bytes, b.bytes);
                      if (cmp == 0) cmp = CmpVal(a.port, b.port);
                      return sdesc ? (cmp > 0) : (cmp < 0);
                  });
        if (appDetPortsView_.size() > kDetRowCap) appDetPortsView_.resize(kDetRowCap);
    }
    if (appDetRecentVer_ != detailVer_ || appDetRecentFilter_ != recentFilter_) {
        appDetRecentVer_ = detailVer_;
        appDetRecentFilter_ = recentFilter_;
        appDetRecentView_.clear();
        for (const DetailRecent& r : appDetail_.recent) {
            if (recentFilter_.empty() || Contains(r.ip, recentFilter_) || Contains(r.host, recentFilter_) ||
                Contains(std::to_string(r.port), recentFilter_) ||
                Contains(r.proto == 17 ? "UDP" : "TCP", recentFilter_))
                appDetRecentView_.push_back(&r);
        }
        if (appDetRecentView_.size() > kDetRowCap) appDetRecentView_.resize(kDetRowCap);
    }
}

void App::EnsureIpDetViews() {
    if (ipDetAppsVer_ != detailVer_ || ipDetAppsCol_ != ipDetAppCol_ || ipDetAppsDesc_ != ipDetAppDesc_) {
        ipDetAppsVer_ = detailVer_;
        ipDetAppsCol_ = ipDetAppCol_;
        ipDetAppsDesc_ = ipDetAppDesc_;
        ipDetAppsView_ = ipDetail_.apps;
        const int sc = ipDetAppCol_;
        const bool sdesc = ipDetAppDesc_;
        std::sort(ipDetAppsView_.begin(), ipDetAppsView_.end(),
                  [sc, sdesc](const DetailAppRef& a, const DetailAppRef& b) {
                      const std::string& na = a.name.empty() ? a.path : a.name;
                      const std::string& nb = b.name.empty() ? b.path : b.name;
                      int cmp = 0;
                      switch (sc) {
                      case 0: cmp = CmpVal(static_cast<int>(a.active), static_cast<int>(b.active)); break;
                      case 1: cmp = na.compare(nb); break;
                      case 2: cmp = CmpVal(a.rx, b.rx); break;
                      case 3: cmp = CmpVal(a.tx, b.tx); break;
                      default: cmp = CmpVal(a.denied, b.denied); break;
                      }
                      if (cmp == 0) cmp = na.compare(nb);
                      return sdesc ? (cmp > 0) : (cmp < 0);
                  });
        if (ipDetAppsView_.size() > kDetRowCap) ipDetAppsView_.resize(kDetRowCap);
    }
    if (ipDetPortsVer_ != detailVer_ || ipDetPortsCol_ != ipDetPortCol_ || ipDetPortsDesc_ != ipDetPortDesc_) {
        ipDetPortsVer_ = detailVer_;
        ipDetPortsCol_ = ipDetPortCol_;
        ipDetPortsDesc_ = ipDetPortDesc_;
        ipDetPortsView_ = ipDetail_.ports;
        const int sc = ipDetPortCol_;
        const bool sdesc = ipDetPortDesc_;
        std::sort(ipDetPortsView_.begin(), ipDetPortsView_.end(),
                  [sc, sdesc](const DetailPort& a, const DetailPort& b) {
                      int cmp = 0;
                      if (sc == 0) cmp = CmpVal(static_cast<int>(a.active), static_cast<int>(b.active));
                      else if (sc == 1) cmp = CmpVal(a.port, b.port);
                      else if (sc == 2) {
                          const char* sa = PortService(a.port);
                          const char* sb = PortService(b.port);
                          cmp = std::strcmp(sa ? sa : "", sb ? sb : "");
                      } else cmp = CmpVal(a.bytes, b.bytes);
                      if (cmp == 0) cmp = CmpVal(a.port, b.port);
                      return sdesc ? (cmp > 0) : (cmp < 0);
                  });
        if (ipDetPortsView_.size() > kDetRowCap) ipDetPortsView_.resize(kDetRowCap);
    }
    if (ipDetRecentVer_ != detailVer_) {
        ipDetRecentVer_ = detailVer_;
        ipDetRecentView_.clear();
        for (const DetailRecent& r : ipDetail_.recent) ipDetRecentView_.push_back(&r);
        if (ipDetRecentView_.size() > kDetRowCap) ipDetRecentView_.resize(kDetRowCap);
    }
}

// ================= 应用 =================

// 行内配额进度：今日 / 本月两条用量条 + 百分比；超限用告警色并显示触发次数。
// 上限为 0（不限）的周期只画占位，不参与百分比。
void App::DrawQuotaCell(Painter& p, float x, float y, float w, float h, std::uint64_t usedDay,
                        std::uint64_t limDay, std::uint64_t usedMonth, std::uint64_t limMonth,
                        std::uint32_t state, std::uint32_t hits) {
    (void)h;
    if (limDay == 0 && limMonth == 0) return;
    const bool over = (state == kQuotaOver);
    const float bw = std::max(24.0f, w - 46.0f);
    auto bar = [&](float by, std::uint64_t used, std::uint64_t lim) {
        if (lim == 0) {
            p.DrawText(Font::Small, "∞", x, by - 5.0f, kFaint);
            return;
        }
        double r = static_cast<double>(used) / static_cast<double>(lim);
        if (r > 1.0) r = 1.0;
        if (r < 0.0) r = 0.0;
        p.FillRoundRect(x, by, bw, 5.0f, 2.5f, WithA(kBorderHi, 120));
        p.FillRoundRect(x, by, std::max(3.0f, bw * static_cast<float>(r)), 5.0f, 2.5f,
                        over ? kDeny : (r > 0.8 ? kWarn : kAccent));
        char b[16];
        std::snprintf(b, sizeof(b), "%d%%", static_cast<int>(r * 100.0 + 0.5));
        p.DrawTextRight(Font::Small, b, x + w, by - 5.0f, over ? kDeny : kDim);
    };
    bar(y + 8.0f, usedDay, limDay);
    bar(y + 24.0f, usedMonth, limMonth);
    if (over) {
        const std::string t = std::string(TR("已超限")) + (hits > 0 ? (" ×" + std::to_string(hits)) : std::string());
        p.DrawText(Font::Small, p.Fit(Font::Small, t, w), x, y + 31.0f, kDeny);
    }
}

void App::RenderApps(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchApps, x, y, fieldW, fieldH, &searchApps_, TR("搜索应用名称、路径或端口"), true);
    const float sumLeft = x + fieldW + 12.0f + PeriodChip(p, x + fieldW + 12.0f, y + 3.0f) + 16.0f;
    const bool filterOn = !appFilterInc_.empty() || !appFilterExc_.empty();
    EnsureAppsView();
    const std::size_t shown = appView_.size();
    const std::uint64_t liveSum = appViewLive_;
    const std::string sumTxt = std::to_string(shown) + TR(" 个应用 · 当前连接 ") + FmtNum(liveSum) + " · " +
                               PeriodSumText();
    p.DrawTextRight(Font::Small, p.Fit(Font::Small, sumTxt, x + w - sumLeft), x + w, y + 10.0f, kFaint);

    float filterH = 0.0f;
    if (filterOn) {
        filterH = 32.0f;
        const std::string ftxt = appFilterInc_.empty() ? (std::string(TR("排除：")) + appFilterExc_)
                                                       : (std::string(TR("仅显示：")) + appFilterInc_);
        const float chipW = std::min(360.0f, p.TextWidth(Font::Small, ftxt) + 58.0f);
        const float cy2 = y + fieldH + 6.0f;
        p.FillRoundRect(x, cy2, chipW, 26.0f, 13.0f, WithA(kAccent, 34));
        p.StrokeRoundRect(x, cy2, chipW, 26.0f, 13.0f, 1.0f, WithA(kAccent, 120));
        p.DrawText(Font::Small, p.Fit(Font::Small, ftxt, chipW - 44.0f), x + 12.0f, cy2 + 5.0f, kText);
        if (Clickable(ui::kIdFilterClear, x + chipW - 28.0f, cy2 + 2.0f, 24.0f, 22.0f)) {
            appFilterInc_.clear();
            appFilterExc_.clear();
        }
        p.DrawText(Font::Small, "×", x + chipW - 21.0f, cy2 + 4.0f, kDim);
    }

    const float ty = y + fieldH + 12.0f + filterH;
    const float th = h - fieldH - 12.0f - filterH;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    // 全部列（表头右键「显示列」菜单按此清单开关）：状态、应用（弹性主列）、文件位置、PID、
    // 可选列（窄窗口自动隐藏）与核心列。
    const ColDef all[14] = {
        { "状态", 64.0f, false, 11, true },       { "应用", 170.0f, false, 0, false },
        { "文件位置", 170.0f, false, 12, false }, { "PID", 64.0f, true, 13, true },
        { "连接数", 50.0f, true, 1, true },       { "IP 数", 46.0f, true, 2, true },
        { "端口数", 52.0f, true, 3, true },       { "下载速率", 78.0f, true, 4, true },
        { "上传速率", 78.0f, true, 5, true },     { "下载", 72.0f, true, 6, true },
        { "上传", 72.0f, true, 7, true },         { "趋势", 70.0f, false, 10, true },
        { "拒绝", 50.0f, true, 8, true },         { "最近", 60.0f, true, 9, true },
    };
    const bool opt[14] = { false, false, false, false, true, true, true,
                           false, false, false, false, false, true, false };
    ColDef cols[16];
    float cw[16];
    float colX[17];
    int keys[16];
    int flexIdx = -1;
    const int nc = BuildVisibleCols(all, opt, 14, colApps_, inner, 1, all[1].w, 100, cols, cw, keys, &flexIdx);
    auto layout = [&]() {
        FitCols(colApps_, nc, keys, cw, inner, flexIdx);
        colX[0] = x + padX;
        for (int i = 0; i < nc; ++i) colX[i + 1] = colX[i] + cw[i];
    };
    layout();
    RegisterCols(&colApps_, all, 14, 1, x + padX, ty, inner, kTableHeaderH);

    // 表头分隔线拖拽：命中当帧吞掉按下，避免误触排序。
    const bool colDrag = DragCols(colApps_, 1, nc, keys, colX, cw, ty + 4.0f, kTableHeaderH - 8.0f);
    if (colDrag) layout();
    if (DrawTableHeader(p, cols, nc, colX, cw, x + padX, inner, ty, ui::kIdAppHdr, &appsSortCol_,
                        &appsSortDesc_, colDrag)) {
        SortModel();
    }

    const float headerH = kTableHeaderH;

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 46.0f;

    // 表头点击可能刚改了排序（SortModel 自增 modelVersion_），筛选清除也可能改了筛选词：按新键重算一次。
    EnsureAppsView();
    const std::vector<const AppRow*>& rows = appView_;
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) appsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (appsScroll_ < 0.0f) appsScroll_ = 0.0f;
    if (appsScroll_ > maxScroll) appsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, TR("暂无流量数据"), x + w * 0.5f, ry0 + rh * 0.36f, kDim);
        p.DrawTextCenter(Font::Small, TR("需要管理员权限或已安装后台服务，流量统计才可用"), x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
        const int first = static_cast<int>(appsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const AppRow& a = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - appsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            // 配额超限行整行标红（左侧红条 + 淡红底），便于一眼定位。
            const bool qOver = (a.quotaState == kQuotaOver);
            if (qOver) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, WithA(kDeny, 26));
                p.FillRoundRect(x + 6.0f, ry + 6.0f, 3.0f, rowH - 14.0f, 1.5f, kDeny);
            }
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, kCardHover);
                hoverTarget_.kind = 1;
                hoverTarget_.key = a.path.empty() ? a.name : a.path;
                hoverTarget_.label = a.name.empty() ? hoverTarget_.key : a.name;
                hoverTarget_.path = a.path;
                hoverTarget_.port = 0;
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            for (int c = 0; c < nc; ++c) {
                const float rx = colX[c + 1] - 10.0f;
                const Color dim = kDim;
                switch (cols[c].key) {
                case 11:
                    // 状态列：运行中 / 已退出（与详情页子列表同一套样式）。
                    DrawStateCell(p, colX[c], ry + rowH * 0.5f - 1.0f, a.running, "运行中", "已退出");
                    break;
                case 0: {
                    // 应用列：图标 + 程序名（友好名优先；svchost 补上托管服务名以区分同一进程）。
                    const bool hasQuota = (a.quotaDayLimit > 0 || a.quotaMonthLimit > 0);
                    const float qw = hasQuota ? std::min(150.0f, cw[c] * 0.42f) : 0.0f;
                    const float textW = cw[c] - 46.0f - (qw > 0.0f ? qw + 12.0f : 0.0f);
                    DrawAppIcon(p, colX[c], ry + 9.0f, a.path, a.name);
                    const std::string title = AppTitle(a.name, a.friendly);
                    p.DrawText(Font::Medium, p.Fit(Font::Medium, title, std::max(40.0f, textW)), colX[c] + 38.0f,
                               ry + (rowH - p.TextHeight(Font::Medium)) * 0.5f - 1.0f, qOver ? kDeny : kText);
                    if (qw > 0.0f) {
                        DrawQuotaCell(p, colX[c] + cw[c] - qw, ry, qw, rowH - 2.0f, a.quotaDayBytes,
                                      a.quotaDayLimit, a.quotaMonthBytes, a.quotaMonthLimit, a.quotaState,
                                      a.quotaHits);
                    }
                    // 悬浮应用列显示完整路径（「文件位置」列默认隐藏，路径改由此处提示呈现）。
                    if (!a.path.empty() && Hover(colX[c], ry, cw[c], rowH - 2.0f)) pathTip_ = a.path;
                    break;
                }
                case 12: {
                    // 文件位置列：首行程序名加重，次行目录弱化（中间省略），悬浮显示完整路径。
                    if (a.path.empty()) {
                        p.DrawText(Font::Body, "-", colX[c] + 6.0f, nty, kFaint);
                        break;
                    }
                    const std::size_t sep = a.path.find_last_of("\\/");
                    const std::string dir = sep == std::string::npos ? std::string() : a.path.substr(0, sep + 1);
                    const std::string file = sep == std::string::npos ? a.path : a.path.substr(sep + 1);
                    const float avail = cw[c] - 12.0f;
                    const Color fileC = a.running ? kText : kDim;
                    if (dir.empty()) {
                        p.DrawText(Font::Medium, p.Fit(Font::Medium, file, avail), colX[c] + 6.0f, nty, fileC);
                    } else {
                        p.DrawText(Font::Medium, p.Fit(Font::Medium, file, avail), colX[c] + 6.0f, ry + 6.0f, fileC);
                        p.DrawText(Font::Small, FitDir(p, dir, avail), colX[c] + 6.0f,
                                   ry + rowH - p.TextHeight(Font::Small) - 7.0f, kFaint);
                    }
                    if (Hover(colX[c], ry, cw[c], rowH - 2.0f)) pathTip_ = a.path;
                    break;
                }
                case 13:
                    // PID 列：仅在程序仍在运行时显示；进程退出后 PID 失效，不保留缓存值。
                    p.DrawTextRight(Font::Body, (a.running && a.pid != 0) ? std::to_string(a.pid) : std::string("-"),
                                    rx, nty, a.running ? kText : kFaint);
                    break;
                case 1: {
                    p.DrawTextRight(Font::Body, a.live > 0 ? std::to_string(a.live) : std::string("-"), rx, nty,
                                    a.live > 0 ? kAllow : kFaint);
                    if (a.live > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(1, 0, a.path.empty() ? a.name : a.path, a.name + " · " + TR("连接数"));
                    }
                    break;
                }
                case 2: {
                    p.DrawTextRight(Font::Body, a.ips > 0 ? std::to_string(a.ips) : std::string("-"), rx, nty,
                                    a.ips > 0 ? dim : kFaint);
                    if (a.ips > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(1, 1, a.path.empty() ? a.name : a.path, a.name + " · " + TR("IP 数"));
                    }
                    break;
                }
                case 3: {
                    p.DrawTextRight(Font::Body, a.ports > 0 ? std::to_string(a.ports) : std::string("-"), rx, nty,
                                    a.ports > 0 ? dim : kFaint);
                    if (a.ports > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(1, 2, a.path.empty() ? a.name : a.path, a.name + " · " + TR("端口数"));
                    }
                    break;
                }
                case 4:
                    if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), rx, nty, kAccent);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 5:
                    if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), rx, nty, kTeal);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 6: p.DrawTextRight(Font::Body, FmtBytes(a.rx), rx, nty, kText); break;
                case 7: p.DrawTextRight(Font::Body, FmtBytes(a.tx), rx, nty, kText); break;
                case 8:
                    if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), rx, nty, kDeny);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 10:
                    DrawSpark(p, colX[c] + 4.0f, ry + 14.0f, cw[c] - 16.0f, 18.0f, a.sparkRx, a.sparkTx,
                              SNAP_SPARK);
                    break;
                default:
                    p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), rx, ry + 15.0f, dim);
                    break;
                }
            }
            if (Clickable(5000 + i, x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenAppDetail(AppIdentityKey(a.name, a.path));
                return;
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, appsScroll_);
    }
}

// ================= 应用详情 =================

void App::RenderAppDetail(Painter& p, float x, float y, float w, float h) {
    if (DrawDetailNav(p, x, y, w, DetailLabel(1, detailKey_))) return;

    const float topY = y + 44.0f;
    const float viewH = h - 44.0f;
    const float gap = 14.0f;
    const float pad = 18.0f;

    if (!appDetail_.ok) {
        Card(p, x, topY, w, viewH);
        p.DrawTextCenter(Font::Medium, TR("加载中…"), x + w * 0.5f, topY + viewH * 0.4f, kDim);
        p.DrawTextCenter(Font::Small, detailKey_, x + w * 0.5f, topY + viewH * 0.4f + 26.0f, kFaint);
        return;
    }
    const AppDetailData& d = appDetail_;
    {
        const bool hasLim = d.limitRx > 0 || d.limitTx > 0;
        std::string limLabel;
        if (hasLim) {
            limLabel = std::string(TR("限速中")) + " ↓" +
                       (d.limitRx > 0 ? std::to_string(d.limitRx) : std::string("∞")) + " ↑" +
                       (d.limitTx > 0 ? std::to_string(d.limitTx) : std::string("∞"));
            if (d.limitHits > 0) limLabel += " · " + std::to_string(d.limitHits) + TR(" 次");
        } else {
            limLabel = TR("限速设置");
        }
        if (Button(p, 4560, x + w - 176.0f, y, 176.0f, 32.0f, limLabel, hasLim ? kAccent : kSurface2,
                   hasLim ? kOnAccent : kText)) {
            const std::string key = d.path.empty() ? d.name : d.path;
            OpenLimitDialog(0, key, d.name.empty() ? key : d.name, d.limitRx, d.limitTx, d.limitHits);
        }
    }
    std::vector<std::string> infoLines;
    {
        if (!d.publisher.empty() || d.sigState != 0) {
            std::string l = std::string(TR("发布者：")) +
                            (d.publisher.empty() ? std::string(TR("未知")) : d.publisher);
            l += d.sigState == 1 ? TR("（签名有效）") : (d.sigState == 2 ? TR("（签名无效）") : TR("（未签名）"));
            if (!d.parent.empty()) l += std::string(TR(" · 父进程：")) + d.parent;
            infoLines.push_back(l);
        } else if (!d.parent.empty()) {
            infoLines.push_back(std::string(TR("父进程：")) + d.parent);
        }
        if (!d.cmdline.empty()) infoLines.push_back(std::string(TR("命令行：")) + d.cmdline);
        if (!d.services.empty()) infoLines.push_back(std::string(TR("托管服务：")) + d.services);
    }
    const float hHead = 94.0f + static_cast<float>(infoLines.size()) * 19.0f;
    const float hStats = 86.0f, hChart = 168.0f;
    // 子列表排序视图按「详情数据版本 + 排序列」缓存，卡片高度按实际绘制的行数计算。
    EnsureAppDetViews();
    const std::size_t nConns = std::min(d.conns.size(), kDetRowCap);
    // 卡片标题区 + 统一表头 + 每行高度 + 底部留白，确保最后一行完整落在卡片内。
    const float hIps = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, appDetIpsView_.size())) * 38.0f + 10.0f;
    const float hPorts = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, appDetPortsView_.size())) * 30.0f + 12.0f;
    const float hConns = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, nConns)) * 34.0f + 10.0f;
    const float hRecent = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, appDetRecentView_.size())) * 32.0f + 12.0f;
    const float total = hHead + hStats + hChart + hIps + hPorts + hConns + hRecent + gap * 6.0f;

    if (Hover(x, topY, w, viewH)) appDetailScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - viewH);
    if (appDetailScroll_ < 0.0f) appDetailScroll_ = 0.0f;
    if (appDetailScroll_ > maxScroll) appDetailScroll_ = maxScroll;

    p.PushClip(x - 4.0f, topY, w + 8.0f, viewH);
    float cy = topY - appDetailScroll_;

    // 头部
    Card(p, x, cy, w, hHead);
    DrawAppIcon(p, x + pad, cy + 22.0f, d.path, d.name.empty() ? detailKey_ : d.name, 46.0f);
    {
        const std::string titleStr =
            p.Fit(Font::Title, d.name.empty() ? detailKey_ : d.name, w - 330.0f);
        p.DrawText(Font::Title, titleStr, x + pad + 60.0f, cy + 16.0f, kText);
        const float tw = p.TextWidth(Font::Title, titleStr);
        const std::string st = d.active ? TR("活动中") : TR("历史");
        const Color sc = d.active ? kAllow : kFaint;
        const float sw = p.TextWidth(Font::Small, st) + 30.0f;
        const float sx = x + pad + 60.0f + tw + 12.0f;
        if (sx + sw < x + w - 160.0f) {
            p.FillRoundRect(sx, cy + 20.0f, sw, 22.0f, 11.0f, WithA(sc, d.active ? 32 : 20));
            p.FillCircle(sx + 12.0f, cy + 31.0f, 3.0f, sc);
            p.DrawText(Font::Small, st, sx + 20.0f, cy + 25.0f, sc);
        }
    }
    std::string sub = d.pid != 0 ? ("PID " + std::to_string(d.pid)) : std::string(TR("历史累计"));
    if (!d.path.empty()) sub += " · " + d.path;
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, w - 300.0f), x + pad + 60.0f, cy + 48.0f, kFaint);
    for (std::size_t i = 0; i < infoLines.size(); ++i) {
        p.DrawText(Font::Small, p.Fit(Font::Small, infoLines[i], w - 300.0f), x + pad + 60.0f,
                   cy + 68.0f + static_cast<float>(i) * 19.0f, kFaint);
    }
    p.DrawTextRight(Font::Medium, std::string("↓ ") + FmtRate(d.rxRate), x + w - pad, cy + 20.0f, kAccent);
    p.DrawTextRight(Font::Medium, std::string("↑ ") + FmtRate(d.txRate), x + w - pad, cy + 46.0f, kTeal);
    cy += hHead + gap;

    // 统计卡
    {
        const float cw4 = (w - gap * 3.0f) / 4.0f;
        StatCard(p, x, cy, cw4, hStats, TR("接收"), FmtBytes(d.rx), FmtRate(d.rxRate), kAccent);
        StatCard(p, x + cw4 + gap, cy, cw4, hStats, TR("发送"), FmtBytes(d.tx), FmtRate(d.txRate), kTeal);
        StatCard(p, x + (cw4 + gap) * 2.0f, cy, cw4, hStats, TR("已拦截"), FmtNum(d.denied),
                 TR("被规则拒绝的连接"), kDeny);
        StatCard(p, x + (cw4 + gap) * 3.0f, cy, cw4, hStats, TR("当前连接"), FmtNum(d.live),
                 std::string(TR("累计流 ")) + FmtNum(d.flows), kAllow);
    }
    cy += hStats + gap;

    // 趋势图
    Card(p, x, cy, w, hChart);
    const bool useDaily = d.hist.size() >= 2;
    p.DrawText(Font::Medium, TR("流量趋势"), x + pad, cy + 13.0f, kText);
    p.DrawText(Font::Small, useDaily ? TR("近 14 天每日流量（下载 / 上传）") : TR("近 120 秒速率（下载 / 上传）"),
               x + pad + 84.0f, cy + 16.0f, kFaint);
    {
        std::vector<float> rx, tx;
        if (useDaily) {
            for (const auto& e : d.hist) {
                rx.push_back(static_cast<float>(e.first));
                tx.push_back(static_cast<float>(e.second));
            }
        } else {
            const AppRow* row = nullptr;
            for (const AppRow& a : model_.apps) {
                if (a.path == detailKey_ || a.name == detailKey_) {
                    row = &a;
                    break;
                }
            }
            if (row) {
                for (int i = 0; i < SNAP_SPARK; ++i) {
                    rx.push_back(static_cast<float>(row->sparkRx[i]));
                    tx.push_back(static_cast<float>(row->sparkTx[i]));
                }
            }
        }
        float peak = 0.0f;
        for (std::size_t i = 0; i < rx.size(); ++i) {
            peak = std::max(peak, rx[i]);
            peak = std::max(peak, tx[i]);
        }
        const float gx = x + pad, gy = cy + 46.0f, gw = w - pad * 2.0f, gh = hChart - 46.0f - 22.0f;
        for (int i = 0; i <= 2; ++i) {
            const float ly = gy + gh * static_cast<float>(i) / 2.0f;
            p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, 140));
        }
        if (rx.size() >= 2 && peak > 0.0f) {
            p.AreaChart(gx, gy, gw, gh, rx.data(), tx.data(), static_cast<int>(rx.size()), peak * 1.1f, kAccent,
                        kTeal);
        } else {
            p.DrawTextCenter(Font::Small, TR("暂无趋势数据"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
        }
    }
    cy += hChart + gap;

    // 目标（表头与 IP 页一致：状态 / IP / 域名 / 端口 / 接收 / 发送 / 拒绝；点击行跳转目标详情）
    Card(p, x, cy, w, hIps);
    SubCardTitle(p, x, cy, w, TR("目标"), std::to_string(d.ips.size()) + TR(" 个目标"));
    {
        const ColDef cols[7] = {
            { "状态", 62.0f, false, 0, true }, { "IP", 150.0f, false, 1, false },
            { "域名", 190.0f, false, 2, false }, { "端口", 60.0f, true, 3, true },
            { "接收", 84.0f, true, 4, true },  { "发送", 84.0f, true, 5, true },
            { "拒绝", 56.0f, true, 6, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[7];
        float colX[8];
        cw[0] = cols[0].w;
        cw[1] = std::max(cols[1].w, innerW - cols[0].w - cols[2].w - cols[3].w - cols[4].w - cols[5].w -
                                      cols[6].w);
        for (int i = 2; i < 7; ++i) cw[i] = cols[i].w;
        colX[0] = x + pad;
        for (int i = 0; i < 7; ++i) colX[i + 1] = colX[i] + cw[i];
        DrawTableHeader(p, cols, 7, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdAppDetIpHdr,
                        &appDetIpCol_, &appDetIpDesc_, false);
        EnsureAppDetViews();  // 表头点击可能刚改了排序
        const std::vector<DetailPair>& ips = appDetIpsView_;
        const float rowH = 38.0f;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (ips.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无目标数据"), x + w * 0.5f, ry0 + 16.0f, kFaint);
        }
        for (std::size_t i = 0; i < ips.size(); ++i) {
            const DetailPair& e = ips[i];
            const float ry = ry0 + static_cast<float>(i) * rowH;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, kCardHover);
            const float ty2 = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, e.active, "活动中", "历史");
            p.FillCircle(colX[1] + 8.0f, ry + rowH * 0.5f - 1.0f, 4.0f, kIconPalette[NameHash(e.ip) % 8]);
            p.DrawText(Font::Body, p.Fit(Font::Body, e.ip, cw[1] - 30.0f), colX[1] + 22.0f, ty2, kText);
            if (e.host.empty()) p.DrawText(Font::Small, TR("未解析域名"), colX[2] + 6.0f, ty2 + 3.0f, kFaint);
            else p.DrawText(Font::Body, p.Fit(Font::Body, e.host, cw[2] - 12.0f), colX[2] + 6.0f, ty2, kText);
            p.DrawTextRight(Font::Small, e.rport ? std::to_string(e.rport) : std::string("-"), colX[4] - 10.0f,
                            ty2 + 3.0f, kDim);
            p.DrawTextRight(Font::Body, FmtBytes(e.rx), colX[5] - 10.0f, ty2, kText);
            p.DrawTextRight(Font::Body, FmtBytes(e.tx), colX[6] - 10.0f, ty2, kText);
            if (e.denied > 0) p.DrawTextRight(Font::Body, FmtNum(e.denied), colX[7] - 10.0f, ty2, kDeny);
            else p.DrawTextRight(Font::Body, "-", colX[7] - 10.0f, ty2, kFaint);
            if (Clickable(5200 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenIpDetail(e.ip);
                return;
            }
        }
    }
    cy += hIps + gap;

    // 端口（表头与端口页一致：状态 / 端口 / 服务 / 流量；点击端口设置限速）
    Card(p, x, cy, w, hPorts);
    SubCardTitle(p, x, cy, w, TR("端口"), std::to_string(d.ports.size()) + TR(" 个端口"));
    {
        const ColDef cols[4] = {
            { "状态", 62.0f, false, 0, true }, { "端口", 60.0f, false, 1, false },
            { "服务", 80.0f, false, 2, false }, { "流量", 150.0f, true, 3, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[4];
        float colX[5];
        cw[0] = cols[0].w;
        cw[1] = cols[1].w;
        cw[2] = std::max(cols[2].w, innerW - cols[0].w - cols[1].w - cols[3].w);
        cw[3] = cols[3].w;
        colX[0] = x + pad;
        for (int i = 0; i < 4; ++i) colX[i + 1] = colX[i] + cw[i];
        DrawTableHeader(p, cols, 4, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdAppDetPortHdr,
                        &appDetPortCol_, &appDetPortDesc_, false);
        EnsureAppDetViews();  // 表头点击可能刚改了排序
        const std::vector<DetailPort>& ports = appDetPortsView_;
        std::uint64_t maxB = 1;
        for (const DetailPort& e : ports) maxB = std::max(maxB, e.bytes);
        const float barX = colX[3] + 6.0f;
        const float barW = std::max(40.0f, cw[3] - 6.0f - 66.0f);
        const float rowH = 30.0f;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (ports.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无端口数据"), x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < ports.size(); ++i) {
            const DetailPort& e = ports[i];
            const float ry = ry0 + static_cast<float>(i) * rowH;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, kCardHover);
            const float ty2 = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, e.active, "活动中", "历史");
            const bool hasLim = e.limitRx > 0 || e.limitTx > 0;
            p.DrawText(Font::Medium, std::to_string(e.port), colX[1] + 6.0f, ty2, hasLim ? kWarn : kText);
            if (hasLim) {
                std::string ls = std::string(TR("限")) + " ↓" +
                                 (e.limitRx > 0 ? std::to_string(e.limitRx) : std::string("∞")) + " ↑" +
                                 (e.limitTx > 0 ? std::to_string(e.limitTx) : std::string("∞"));
                p.DrawText(Font::Small, p.Fit(Font::Small, ls, cw[2] - 12.0f), colX[2] + 6.0f, ty2 + 3.0f, kWarn);
            } else {
                const char* svc = PortService(e.port);
                if (svc && *svc) {
                    p.DrawText(Font::Small, p.Fit(Font::Small, svc, cw[2] - 12.0f), colX[2] + 6.0f, ty2 + 3.0f,
                               kFaint);
                }
            }
            p.FillRoundRect(barX, ry + rowH * 0.5f - 3.5f, barW, 7.0f, 3.5f, WithA(kBorder, 160));
            const float frac = static_cast<float>(e.bytes) / static_cast<float>(maxB);
            if (frac > 0.0f) {
                p.FillRoundRect(barX, ry + rowH * 0.5f - 3.5f, std::max(5.0f, barW * frac), 7.0f, 3.5f, kAccent);
            }
            p.DrawTextRight(Font::Small, FmtBytes(e.bytes), colX[4] - 10.0f, ty2 + 3.0f, kText);
            if (Clickable(5800 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
                const std::string pstr = std::to_string(e.port);
                OpenLimitDialog(2, pstr, std::string(TR("端口 ")) + pstr, e.limitRx, e.limitTx, e.limitHits);
            }
        }
    }
    cy += hPorts + gap;

    // 当前连接（表头与连接页同一套样式）
    Card(p, x, cy, w, hConns);
    SubCardTitle(p, x, cy, w, TR("当前连接"), std::to_string(d.conns.size()) + TR(" 条"));
    {
        const ColDef cols[5] = {
            { "远程地址", 160.0f, false, 0 }, { "远程端口", 88.0f, true, 1 }, { "本地端口", 88.0f, true, 2 },
            { "协议", 60.0f, false, 3 },     { "状态", 84.0f, false, 4 },
        };
        const float innerW = w - pad * 2.0f;
        float cw[5];
        float colX[6];
        LayoutCols(cols, 5, x + pad, innerW, 0, cw, colX);
        DrawTableHeader(p, cols, 5, colX, cw, x + pad, innerW, cy + kSubTitleH, 0, nullptr, nullptr, false);
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (d.conns.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无连接"), x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < nConns; ++i) {
            const DetailConn& c = d.conns[i];
            const float ry = ry0 + static_cast<float>(i) * 34.0f;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, 32.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, 32.0f, 8.0f, kCardHover);
            const float ty2 = ry + (34.0f - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            p.DrawText(Font::Body, p.Fit(Font::Body, c.raddr, cw[0] - 12.0f), colX[0] + 6.0f, ty2, kText);
            p.DrawTextRight(Font::Body, std::to_string(c.rport), colX[2] - 10.0f, ty2, kText);
            p.DrawTextRight(Font::Body, std::to_string(c.lport), colX[3] - 10.0f, ty2, kDim);
            p.DrawText(Font::Small, c.proto == 17 ? "UDP" : "TCP", colX[3] + 6.0f, ty2 + 3.0f, kDim);
            const bool isEst = (c.state == 5u);
            const Color sc = isEst ? kAllow : kWarn;
            p.DrawText(Font::Small, TcpStateText(c.state), colX[4] + 6.0f, ty2 + 3.0f, sc);
            if (Clickable(6000 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, 32.0f)) {
                p.PopClip();
                OpenIpDetail(c.raddr);
                return;
            }
        }
    }
    cy += hConns + gap;

    // 最近连接（来自历史库，按分钟聚合，保留 30 天，可筛选）
    Card(p, x, cy, w, hRecent);
    SubCardTitle(p, x, cy, w, TR("最近连接"), std::string());
    p.DrawText(Font::Small, std::to_string(d.recent.size()) + TR(" 条 · 保留 30 天"), x + pad + 76.0f,
               cy + (kSubTitleH - p.TextHeight(Font::Small)) * 0.5f, kFaint);
    TextField(p, ui::kIdRecentFilter, x + w - pad - 190.0f, cy + 3.0f, 190.0f, 28.0f, &recentFilter_,
              TR("筛选目标或端口"), true);
    {
        const ColDef cols[5] = {
            { "时间", 128.0f, false, 0 }, { "目标", 160.0f, false, 1 }, { "端口", 68.0f, true, 2 },
            { "协议", 56.0f, false, 3 },  { "次数", 60.0f, true, 4 },
        };
        const float innerW = w - pad * 2.0f;
        float cw[5];
        float colX[6];
        LayoutCols(cols, 5, x + pad, innerW, 1, cw, colX);
        DrawTableHeader(p, cols, 5, colX, cw, x + pad, innerW, cy + kSubTitleH, 0, nullptr, nullptr, false);
        EnsureAppDetViews();  // 筛选词可能刚变化
        const std::vector<const DetailRecent*>& recRows = appDetRecentView_;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (recRows.empty()) {
            p.DrawTextCenter(Font::Small, TR(d.recent.empty() ? "暂无最近连接记录" : "无匹配记录"),
                             x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < recRows.size(); ++i) {
            const DetailRecent& r = *recRows[i];
            const float ry = ry0 + static_cast<float>(i) * 32.0f;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, 30.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, 30.0f, 8.0f, kCardHover);
            const float ty2 = ry + (30.0f - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            p.DrawText(Font::Small, FmtRecentTime(r.ts), colX[0] + 6.0f, ty2 + 3.0f, kDim);
            const std::string nm = r.host.empty() ? r.ip : r.host;
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, cw[1] - 12.0f), colX[1] + 6.0f, ty2, kText);
            p.DrawTextRight(Font::Body, std::to_string(r.port), colX[3] - 10.0f, ty2, kText);
            p.DrawText(Font::Small, r.proto == 17 ? "UDP" : "TCP", colX[3] + 6.0f, ty2 + 3.0f, kDim);
            p.DrawTextRight(Font::Small, std::to_string(r.count), colX[5] - 10.0f, ty2 + 3.0f, kFaint);
            if (Clickable(6100 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, 30.0f)) {
                p.PopClip();
                OpenIpDetail(r.ip);
                return;
            }
        }
    }

    p.PopClip();
    Scrollbar(p, x + w + 7.0f, topY, viewH, total, viewH, appDetailScroll_);
}

// ================= 目标 =================

void App::RenderTargets(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchIps, x, y, fieldW, fieldH, &searchIps_, TR("搜索域名、IP 或端口"), true);
    const float pbx = x + fieldW + 12.0f;
    const float gx = pbx + PeriodChip(p, pbx, y + 3.0f) + 10.0f;
    float sumLeft = gx;
    {
        // 按域名聚合开关：同一域名的多个 IP 合并成一行（展示 IP 数与流量合计）
        const std::string gl = TR("按域名聚合");
        const float gw = p.TextWidth(Font::Small, gl) + 28.0f;
        const bool hitG = Hover(gx, y + 3.0f, gw, 30.0f);
        if (hitG) hand_ = true;
        if (Clickable(ui::kIdIpGroup, gx, y + 3.0f, gw, 30.0f)) {
            ipGroup_ = !ipGroup_;
            RebuildIpGroups();
        }
        p.FillRoundRect(gx, y + 3.0f, gw, 30.0f, 8.0f, ipGroup_ ? kAccent : (hitG ? kSurface2 : kCard));
        if (!ipGroup_) p.StrokeRoundRect(gx, y + 3.0f, gw, 30.0f, 8.0f, 1.0f, hitG ? kBorderHi : kBorder);
        p.DrawTextCenter(Font::Small, gl, gx + gw * 0.5f, y + 3.0f + (30.0f - p.TextHeight(Font::Small)) * 0.5f,
                         ipGroup_ ? kOnAccent : kDim);
        sumLeft = gx + gw + 16.0f;
    }
    const bool filterOn = !ipFilterInc_.empty() || !ipFilterExc_.empty();
    EnsureIpsView();
    const std::size_t shown = ipView_.size();
    const std::size_t resolved = ipViewResolved_;
    std::string summary = std::to_string(shown) + (ipGroup_ ? TR(" 个域名") : TR(" 个目标"));
    if (model_.resolveHostnames) summary += std::string(TR(" · 已解析域名 ")) + std::to_string(resolved);
    else summary += TR(" · 域名解析已关闭");
    summary += " · " + PeriodSumText();
    p.DrawTextRight(Font::Small, p.Fit(Font::Small, summary, x + w - sumLeft), x + w, y + 10.0f, kFaint);

    float filterH = 0.0f;
    if (filterOn || !ipDomainFilter_.empty()) {
        filterH = 32.0f;
        const float cy2 = y + fieldH + 6.0f;
        float chipX = x;
        // 域名筛选（从域名页跳转带过来）：与「仅显示 / 排除」并排显示，可单独清除。
        if (!ipDomainFilter_.empty()) {
            const std::string dtxt = std::string(TR("域名：")) + ipDomainFilter_;
            const float dw = std::min(360.0f, p.TextWidth(Font::Small, dtxt) + 58.0f);
            p.FillRoundRect(chipX, cy2, dw, 26.0f, 13.0f, WithA(kTeal, 30));
            p.StrokeRoundRect(chipX, cy2, dw, 26.0f, 13.0f, 1.0f, WithA(kTeal, 110));
            p.DrawText(Font::Small, p.Fit(Font::Small, dtxt, dw - 44.0f), chipX + 12.0f, cy2 + 5.0f, kText);
            if (Clickable(ui::kIdDomFilterClear, chipX + dw - 28.0f, cy2 + 2.0f, 24.0f, 22.0f)) {
                ipDomainFilter_.clear();
            }
            p.DrawText(Font::Small, "×", chipX + dw - 21.0f, cy2 + 4.0f, kDim);
            chipX += dw + 8.0f;
        }
        if (filterOn) {
            const std::string ftxt = ipFilterInc_.empty() ? (std::string(TR("排除：")) + ipFilterExc_)
                                                          : (std::string(TR("仅显示：")) + ipFilterInc_);
            const float chipW = std::min(360.0f, p.TextWidth(Font::Small, ftxt) + 58.0f);
            p.FillRoundRect(chipX, cy2, chipW, 26.0f, 13.0f, WithA(kAccent, 34));
            p.StrokeRoundRect(chipX, cy2, chipW, 26.0f, 13.0f, 1.0f, WithA(kAccent, 120));
            p.DrawText(Font::Small, p.Fit(Font::Small, ftxt, chipW - 44.0f), chipX + 12.0f, cy2 + 5.0f, kText);
            if (Clickable(ui::kIdFilterClear + 1, chipX + chipW - 28.0f, cy2 + 2.0f, 24.0f, 22.0f)) {
                ipFilterInc_.clear();
                ipFilterExc_.clear();
            }
            p.DrawText(Font::Small, "×", chipX + chipW - 21.0f, cy2 + 4.0f, kDim);
        }
    }

    const float ty = y + fieldH + 12.0f + filterH;
    const float th = h - fieldH - 12.0f - filterH;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const ColDef all[12] = {
        { "状态", 64.0f, false, 12, true },   { "IP", 150.0f, false, 1, false },
        { "域名", 180.0f, false, 0, false },  { "连接数", 50.0f, true, 10, true },
        { "应用数", 50.0f, true, 3, true },   { "端口数", 50.0f, true, 11, true },
        { "下载速率", 84.0f, true, 4, true }, { "上传速率", 84.0f, true, 5, true },
        { "下载", 78.0f, true, 6, true },     { "上传", 78.0f, true, 7, true },
        { "拒绝", 50.0f, true, 8, true },     { "最近", 66.0f, true, 9, true },
    };
    const bool opt[12] = { false, false, false, true, true, true, false, false, false, false, true, false };
    ColDef cols[13];
    float cw[13];
    float colX[14];
    int keys[13];
    int flexIdx = -1;
    const int nc = BuildVisibleCols(all, opt, 12, colIps_, inner, 1, all[1].w, 101, cols, cw, keys, &flexIdx);
    auto layout = [&]() {
        FitCols(colIps_, nc, keys, cw, inner, flexIdx);
        colX[0] = x + padX;
        for (int i = 0; i < nc; ++i) colX[i + 1] = colX[i] + cw[i];
    };
    layout();
    RegisterCols(&colIps_, all, 12, 1, x + padX, ty, inner, kTableHeaderH);

    const bool colDrag = DragCols(colIps_, 2, nc, keys, colX, cw, ty + 4.0f, kTableHeaderH - 8.0f);
    if (colDrag) layout();
    if (DrawTableHeader(p, cols, nc, colX, cw, x + padX, inner, ty, ui::kIdIpHdr, &ipsSortCol_, &ipsSortDesc_,
                        colDrag)) {
        SortModel();
    }
    const float headerH = kTableHeaderH;

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 44.0f;
    // 表头点击可能刚改了排序、聚合开关也可能刚切换：按新键重算一次。
    EnsureIpsView();
    const std::vector<const IpRow*>& rows = ipView_;
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) ipsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (ipsScroll_ < 0.0f) ipsScroll_ = 0.0f;
    if (ipsScroll_ > maxScroll) ipsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, TR("暂无 IP 数据"), x + w * 0.5f, ry0 + rh * 0.36f, kDim);
        p.DrawTextCenter(Font::Small, TR("流量采集可用后，这里会按 IP / 域名统计收发流量与端口"), x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
        const int first = static_cast<int>(ipsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const IpRow& a = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - ipsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            const bool qOver = (a.quotaState == kQuotaOver);
            if (qOver) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, WithA(kDeny, 26));
                p.FillRoundRect(x + 6.0f, ry + 6.0f, 3.0f, rowH - 14.0f, 1.5f, kDeny);
            }
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, kCardHover);
                hoverTarget_.kind = 2;
                hoverTarget_.key = a.ip;
                hoverTarget_.label = a.host.empty() ? a.ip : a.host;
                hoverTarget_.path.clear();
                hoverTarget_.port = 0;
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            const std::string& main = a.host.empty() ? a.ip : a.host;
            for (int c = 0; c < nc; ++c) {
                const float rx = colX[c + 1] - 10.0f;
                switch (cols[c].key) {
                case 12:
                    // 状态列：有活动连接 / 历史。
                    DrawStateCell(p, colX[c], ry + rowH * 0.5f - 1.0f, a.running, "活动中", "历史");
                    break;
                case 1: {
                    // IP 列（弹性）：色点 + IP（配额超限标红），右侧配额小条。
                    const bool hasQuota = (a.quotaDayLimit > 0 || a.quotaMonthLimit > 0);
                    const float qw = hasQuota ? std::min(150.0f, cw[c] * 0.42f) : 0.0f;
                    const float textW = cw[c] - 30.0f - (qw > 0.0f ? qw + 12.0f : 0.0f);
                    const Color dot = kIconPalette[NameHash(a.ip) % 8];
                    p.FillCircle(colX[c] + 8.0f, ry + rowH * 0.5f - 1.0f, 4.0f, dot);
                    p.DrawText(Font::Medium, p.Fit(Font::Medium, a.ip, textW), colX[c] + 22.0f,
                               ry + (rowH - p.TextHeight(Font::Medium)) * 0.5f - 1.0f, qOver ? kDeny : kText);
                    if (qw > 0.0f) {
                        DrawQuotaCell(p, colX[c] + cw[c] - qw, ry, qw, rowH - 2.0f, a.quotaDayBytes,
                                      a.quotaDayLimit, a.quotaMonthBytes, a.quotaMonthLimit, a.quotaState,
                                      a.quotaHits);
                    }
                    break;
                }
                case 0:
                    // 域名列：解析不到时给出明确提示（域名解析关闭时留空）。
                    if (a.host.empty()) {
                        if (model_.resolveHostnames) {
                            p.DrawText(Font::Small, TR("未解析域名"), colX[c] + 6.0f, nty + 3.0f, kFaint);
                        }
                    } else {
                        p.DrawText(Font::Body, p.Fit(Font::Body, a.host, cw[c] - 12.0f), colX[c] + 6.0f, nty, kText);
                    }
                    break;
                case 3: {
                    p.DrawTextRight(Font::Body, a.apps > 0 ? std::to_string(a.apps) : std::string("-"), rx, nty,
                                    a.apps > 0 ? kDim : kFaint);
                    if (a.apps > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(2, 3, a.ip, main + " · " + TR("应用数"));
                    }
                    break;
                }
                case 10: {
                    p.DrawTextRight(Font::Body, a.live > 0 ? std::to_string(a.live) : std::string("-"), rx, nty,
                                    a.live > 0 ? kAllow : kFaint);
                    if (a.live > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(2, 0, a.ip, main + " · " + TR("连接数"));
                    }
                    break;
                }
                case 11: {
                    p.DrawTextRight(Font::Body, a.portCount > 0 ? std::to_string(a.portCount) : std::string("-"), rx,
                                    nty, a.portCount > 0 ? kDim : kFaint);
                    if (a.portCount > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(2, 2, a.ip, main + " · " + TR("端口数"));
                    }
                    break;
                }
                case 4:
                    if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), rx, nty, kAccent);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 5:
                    if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), rx, nty, kTeal);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 6: p.DrawTextRight(Font::Body, FmtBytes(a.rx), rx, nty, kText); break;
                case 7: p.DrawTextRight(Font::Body, FmtBytes(a.tx), rx, nty, kText); break;
                case 8:
                    if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), rx, nty, kDeny);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                default:
                    p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), rx, ry + 14.0f, kDim);
                    break;
                }
            }
            if (Clickable(5050 + i, x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenIpDetail(a.ip);
                return;
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, ipsScroll_);
    }
}

// ================= 目标详情 =================

void App::RenderIpDetail(Painter& p, float x, float y, float w, float h) {
    if (DrawDetailNav(p, x, y, w, DetailLabel(2, detailKey_))) return;

    const float topY = y + 44.0f;
    const float viewH = h - 44.0f;
    const float gap = 14.0f;
    const float pad = 18.0f;

    if (!ipDetail_.ok) {
        Card(p, x, topY, w, viewH);
        p.DrawTextCenter(Font::Medium, TR("加载中…"), x + w * 0.5f, topY + viewH * 0.4f, kDim);
        p.DrawTextCenter(Font::Small, detailKey_, x + w * 0.5f, topY + viewH * 0.4f + 26.0f, kFaint);
        return;
    }
    const IpDetailData& d = ipDetail_;
    {
        const bool hasLim = d.limitRx > 0 || d.limitTx > 0;
        std::string limLabel;
        if (hasLim) {
            limLabel = std::string(TR("限速中")) + " ↓" +
                       (d.limitRx > 0 ? std::to_string(d.limitRx) : std::string("∞")) + " ↑" +
                       (d.limitTx > 0 ? std::to_string(d.limitTx) : std::string("∞"));
            if (d.limitHits > 0) limLabel += " · " + std::to_string(d.limitHits) + TR(" 次");
        } else {
            limLabel = TR("限速设置");
        }
        if (Button(p, 4561, x + w - 176.0f, y, 176.0f, 32.0f, limLabel, hasLim ? kAccent : kSurface2,
                   hasLim ? kOnAccent : kText)) {
            OpenLimitDialog(1, d.ip, d.host.empty() ? d.ip : d.host, d.limitRx, d.limitTx, d.limitHits);
        }
    }
    const float hHead = 94.0f, hStats = 86.0f;
    // 子列表排序视图按「详情数据版本 + 排序列」缓存，卡片高度按实际绘制的行数计算。
    EnsureIpDetViews();
    const std::size_t nConns = std::min(d.conns.size(), kDetRowCap);
    // 卡片标题区 + 统一表头 + 每行高度 + 底部留白。
    const float hApps = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, ipDetAppsView_.size())) * 40.0f + 10.0f;
    const float hPorts = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, ipDetPortsView_.size())) * 30.0f + 12.0f;
    const float hConns = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, nConns)) * 34.0f + 10.0f;
    const float hRecent = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, ipDetRecentView_.size())) * 32.0f + 12.0f;
    const float total = hHead + hStats + hApps + hPorts + hConns + hRecent + gap * 5.0f;

    if (Hover(x, topY, w, viewH)) ipDetailScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - viewH);
    if (ipDetailScroll_ < 0.0f) ipDetailScroll_ = 0.0f;
    if (ipDetailScroll_ > maxScroll) ipDetailScroll_ = maxScroll;

    p.PushClip(x - 4.0f, topY, w + 8.0f, viewH);
    float cy = topY - ipDetailScroll_;

    // 头部
    Card(p, x, cy, w, hHead);
    const bool isV6 = d.ip.find(':') != std::string::npos;
    const Color dot = kIconPalette[NameHash(d.ip) % 8];
    p.FillCircle(x + pad + 22.0f, cy + 44.0f, 16.0f, WithA(dot, 235));
    p.DrawTextCenter(Font::Medium, "IP", x + pad + 22.0f, cy + 35.0f, Rgba(255, 255, 255));
    const std::string title = d.host.empty() ? d.ip : d.host;
    {
        const std::string titleStr = p.Fit(Font::Title, title, w - 330.0f);
        p.DrawText(Font::Title, titleStr, x + pad + 54.0f, cy + 16.0f, kText);
        const float tw = p.TextWidth(Font::Title, titleStr);
        const std::string st = d.active ? TR("活动中") : TR("历史");
        const Color sc = d.active ? kAllow : kFaint;
        const float sw = p.TextWidth(Font::Small, st) + 30.0f;
        const float sx = x + pad + 54.0f + tw + 12.0f;
        if (sx + sw < x + w - 160.0f) {
            p.FillRoundRect(sx, cy + 20.0f, sw, 22.0f, 11.0f, WithA(sc, d.active ? 32 : 20));
            p.FillCircle(sx + 12.0f, cy + 31.0f, 3.0f, sc);
            p.DrawText(Font::Small, st, sx + 20.0f, cy + 25.0f, sc);
        }
    }
    std::string sub = d.host.empty() ? std::string(isV6 ? TR("IPv6 目标") : TR("IPv4 目标"))
                                     : (d.ip + " · " + (isV6 ? TR("IPv6") : TR("IPv4")));
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, w - 300.0f), x + pad + 54.0f, cy + 48.0f, kFaint);
    p.DrawTextRight(Font::Medium, std::string("↓ ") + FmtRate(d.rxRate), x + w - pad, cy + 20.0f, kAccent);
    p.DrawTextRight(Font::Medium, std::string("↑ ") + FmtRate(d.txRate), x + w - pad, cy + 46.0f, kTeal);
    cy += hHead + gap;

    // 统计卡
    {
        const float cw4 = (w - gap * 3.0f) / 4.0f;
        StatCard(p, x, cy, cw4, hStats, TR("接收"), FmtBytes(d.rx), FmtRate(d.rxRate), kAccent);
        StatCard(p, x + cw4 + gap, cy, cw4, hStats, TR("发送"), FmtBytes(d.tx), FmtRate(d.txRate), kTeal);
        StatCard(p, x + (cw4 + gap) * 2.0f, cy, cw4, hStats, TR("已拦截"), FmtNum(d.denied),
                 TR("被规则拒绝的连接"), kDeny);
        StatCard(p, x + (cw4 + gap) * 3.0f, cy, cw4, hStats, TR("关联应用"), FmtNum(d.apps.size()),
                 std::to_string(d.ports.size()) + TR(" 个端口"), kAllow);
    }
    cy += hStats + gap;

    // 关联应用（表头与应用页一致：状态 / 名称 / 接收 / 发送 / 拒绝；点击行跳转应用详情）
    Card(p, x, cy, w, hApps);
    SubCardTitle(p, x, cy, w, TR("关联应用"), std::to_string(d.apps.size()) + TR(" 个应用"));
    {
        const ColDef cols[5] = {
            { "状态", 62.0f, false, 0, true }, { "名称", 160.0f, false, 1, false }, { "接收", 84.0f, true, 2, true },
            { "发送", 84.0f, true, 3, true },  { "拒绝", 56.0f, true, 4, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[5];
        float colX[6];
        LayoutCols(cols, 5, x + pad, innerW, 1, cw, colX);
        DrawTableHeader(p, cols, 5, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdIpDetAppHdr,
                        &ipDetAppCol_, &ipDetAppDesc_, false);
        EnsureIpDetViews();  // 表头点击可能刚改了排序
        const std::vector<DetailAppRef>& apps = ipDetAppsView_;
        const float rowH = 40.0f;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (apps.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无应用数据"), x + w * 0.5f, ry0 + 16.0f, kFaint);
        }
        for (std::size_t i = 0; i < apps.size(); ++i) {
            const DetailAppRef& a = apps[i];
            const float ry = ry0 + static_cast<float>(i) * rowH;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, kCardHover);
            const float ty2 = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, a.active, "活动中", "历史");
            DrawAppIcon(p, colX[1] + 6.0f, ry + 6.0f, a.path, a.name.empty() ? a.path : a.name, 28.0f);
            const std::string nm = a.name.empty() ? a.path : a.name;
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, cw[1] - 50.0f), colX[1] + 42.0f, ry + 2.0f, kText);
            if (!a.path.empty()) {
                p.DrawText(Font::Small, p.Fit(Font::Small, a.path, cw[1] - 50.0f), colX[1] + 42.0f, ry + 20.0f,
                           kFaint);
            }
            p.DrawTextRight(Font::Body, FmtBytes(a.rx), colX[3] - 10.0f, ty2, kText);
            p.DrawTextRight(Font::Body, FmtBytes(a.tx), colX[4] - 10.0f, ty2, kText);
            if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), colX[5] - 10.0f, ty2, kDeny);
            else p.DrawTextRight(Font::Body, "-", colX[5] - 10.0f, ty2, kFaint);
            if (Clickable(5400 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenAppDetail(AppIdentityKey(a.name, a.path));
                return;
            }
        }
    }
    cy += hApps + gap;

    // 端口（表头与端口页一致：状态 / 端口 / 服务 / 流量；点击端口设置限速）
    Card(p, x, cy, w, hPorts);
    SubCardTitle(p, x, cy, w, TR("端口"), std::to_string(d.ports.size()) + TR(" 个端口"));
    {
        const ColDef cols[4] = {
            { "状态", 62.0f, false, 0, true }, { "端口", 60.0f, false, 1, false },
            { "服务", 80.0f, false, 2, false }, { "流量", 150.0f, true, 3, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[4];
        float colX[5];
        LayoutCols(cols, 4, x + pad, innerW, 2, cw, colX);
        DrawTableHeader(p, cols, 4, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdIpDetPortHdr,
                        &ipDetPortCol_, &ipDetPortDesc_, false);
        EnsureIpDetViews();  // 表头点击可能刚改了排序
        const std::vector<DetailPort>& ports = ipDetPortsView_;
        std::uint64_t maxB = 1;
        for (const DetailPort& e : ports) maxB = std::max(maxB, e.bytes);
        const float barX = colX[3] + 6.0f;
        const float barW = std::max(40.0f, cw[3] - 6.0f - 66.0f);
        const float rowH = 30.0f;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (ports.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无端口数据"), x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < ports.size(); ++i) {
            const DetailPort& e = ports[i];
            const float ry = ry0 + static_cast<float>(i) * rowH;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, kCardHover);
            const float ty2 = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, e.active, "活动中", "历史");
            const bool hasLim = e.limitRx > 0 || e.limitTx > 0;
            p.DrawText(Font::Medium, std::to_string(e.port), colX[1] + 6.0f, ty2, hasLim ? kWarn : kText);
            if (hasLim) {
                std::string ls = std::string(TR("限")) + " ↓" +
                                 (e.limitRx > 0 ? std::to_string(e.limitRx) : std::string("∞")) + " ↑" +
                                 (e.limitTx > 0 ? std::to_string(e.limitTx) : std::string("∞"));
                p.DrawText(Font::Small, p.Fit(Font::Small, ls, cw[2] - 12.0f), colX[2] + 6.0f, ty2 + 3.0f, kWarn);
            } else {
                const char* svc = PortService(e.port);
                if (svc && *svc) {
                    p.DrawText(Font::Small, p.Fit(Font::Small, svc, cw[2] - 12.0f), colX[2] + 6.0f, ty2 + 3.0f,
                               kFaint);
                }
            }
            p.FillRoundRect(barX, ry + rowH * 0.5f - 3.5f, barW, 7.0f, 3.5f, WithA(kBorder, 160));
            const float frac = static_cast<float>(e.bytes) / static_cast<float>(maxB);
            if (frac > 0.0f) {
                p.FillRoundRect(barX, ry + rowH * 0.5f - 3.5f, std::max(5.0f, barW * frac), 7.0f, 3.5f, kTeal);
            }
            p.DrawTextRight(Font::Small, FmtBytes(e.bytes), colX[4] - 10.0f, ty2 + 3.0f, kText);
            if (Clickable(6800 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
                const std::string pstr = std::to_string(e.port);
                OpenLimitDialog(2, pstr, std::string(TR("端口 ")) + pstr, e.limitRx, e.limitTx, e.limitHits);
            }
        }
    }
    cy += hPorts + gap;

    // 当前连接（表头与连接页同一套样式）
    Card(p, x, cy, w, hConns);
    SubCardTitle(p, x, cy, w, TR("当前连接"), std::to_string(d.conns.size()) + TR(" 条"));
    {
        const ColDef cols[6] = {
            { "应用", 160.0f, false, 0 }, { "PID", 64.0f, false, 1 },     { "远程端口", 88.0f, true, 2 },
            { "本地端口", 88.0f, true, 3 }, { "协议", 56.0f, false, 4 },   { "状态", 80.0f, false, 5 },
        };
        const float innerW = w - pad * 2.0f;
        float cw[6];
        float colX[7];
        LayoutCols(cols, 6, x + pad, innerW, 0, cw, colX);
        DrawTableHeader(p, cols, 6, colX, cw, x + pad, innerW, cy + kSubTitleH, 0, nullptr, nullptr, false);
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (d.conns.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无连接"), x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < nConns; ++i) {
            const DetailConn& c = d.conns[i];
            const float ry = ry0 + static_cast<float>(i) * 34.0f;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, 34.0f - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, 34.0f - 2.0f, 8.0f, kCardHover);
            const float ty2 = ry + (34.0f - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            const std::string nm = c.name.empty() ? ("pid " + std::to_string(c.pid)) : c.name;
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, cw[0] - 12.0f), colX[0] + 6.0f, ty2, kText);
            p.DrawText(Font::Small, std::to_string(c.pid), colX[1] + 6.0f, ty2 + 3.0f, kDim);
            p.DrawTextRight(Font::Body, std::to_string(c.rport), colX[3] - 10.0f, ty2, kText);
            p.DrawTextRight(Font::Body, std::to_string(c.lport), colX[4] - 10.0f, ty2, kDim);
            p.DrawText(Font::Small, c.proto == 17 ? "UDP" : "TCP", colX[4] + 6.0f, ty2 + 3.0f, kDim);
            const bool isEst = (c.state == 5u);
            const Color sc = isEst ? kAllow : kWarn;
            p.DrawText(Font::Small, TcpStateText(c.state), colX[5] + 6.0f, ty2 + 3.0f, sc);
            if (Clickable(6600 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, 34.0f - 2.0f)) {
                if (!c.name.empty()) {
                    p.PopClip();
                    OpenAppDetail(AppIdentForConn(c.name, c.pid));
                    return;
                }
            }
        }
    }
    cy += hConns + gap;

    // 最近连接（来自历史库，按分钟聚合，保留 30 天）
    Card(p, x, cy, w, hRecent);
    SubCardTitle(p, x, cy, w, TR("最近连接"), std::to_string(d.recent.size()) + TR(" 条 · 保留 30 天"));
    {
        const ColDef cols[5] = {
            { "时间", 128.0f, false, 0 }, { "应用", 160.0f, false, 1 }, { "端口", 68.0f, true, 2 },
            { "协议", 56.0f, false, 3 },  { "次数", 60.0f, true, 4 },
        };
        const float innerW = w - pad * 2.0f;
        float cw[5];
        float colX[6];
        LayoutCols(cols, 5, x + pad, innerW, 1, cw, colX);
        DrawTableHeader(p, cols, 5, colX, cw, x + pad, innerW, cy + kSubTitleH, 0, nullptr, nullptr, false);
        const std::vector<const DetailRecent*>& recRows = ipDetRecentView_;
        const float ry0 = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (recRows.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无最近连接记录"), x + w * 0.5f, ry0 + 14.0f, kFaint);
        }
        for (std::size_t i = 0; i < recRows.size(); ++i) {
            const DetailRecent& r = *recRows[i];
            const float ry = ry0 + static_cast<float>(i) * 32.0f;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, 30.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, 30.0f, 8.0f, kCardHover);
            const float ty2 = ry + (30.0f - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            p.DrawText(Font::Small, FmtRecentTime(r.ts), colX[0] + 6.0f, ty2 + 3.0f, kDim);
            const std::string nm = r.name.empty() ? r.path : r.name;
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, cw[1] - 12.0f), colX[1] + 6.0f, ty2, kText);
            p.DrawTextRight(Font::Body, std::to_string(r.port), colX[3] - 10.0f, ty2, kText);
            p.DrawText(Font::Small, r.proto == 17 ? "UDP" : "TCP", colX[3] + 6.0f, ty2 + 3.0f, kDim);
            p.DrawTextRight(Font::Small, std::to_string(r.count), colX[5] - 10.0f, ty2 + 3.0f, kFaint);
            if (Clickable(6900 + static_cast<int>(i), x + 6.0f, ry, w - 12.0f, 30.0f)) {
                const std::string ident = AppIdentityKey(r.name, r.path);
                if (!ident.empty()) {
                    p.PopClip();
                    OpenAppDetail(ident);
                    return;
                }
            }
        }
    }

    p.PopClip();
    Scrollbar(p, x + w + 7.0f, topY, viewH, total, viewH, ipDetailScroll_);
}

// ================= 端口 =================

void App::RenderPorts(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchPorts, x, y, fieldW, fieldH, &searchPorts_, TR("搜索端口号或服务名称"), true);
    const float sumLeft = x + fieldW + 12.0f + PeriodChip(p, x + fieldW + 12.0f, y + 3.0f) + 16.0f;
    const bool filterOn = !portFilterInc_.empty() || !portFilterExc_.empty();
    // 过滤 + 排序结果按「model 版本 + 搜索词 + 筛选词 + 排序列/方向」缓存（表头点击下一帧生效，与原实现一致）。
    EnsurePortsView();
    const std::vector<const PortRow*>& rows = portView_;

    const std::string sumTxt = std::to_string(rows.size()) + TR(" 个端口") + " · " + PeriodSumText();
    p.DrawTextRight(Font::Small, p.Fit(Font::Small, sumTxt, x + w - sumLeft), x + w, y + 10.0f, kFaint);

    float filterH = 0.0f;
    if (filterOn) {
        filterH = 32.0f;
        const std::string ftxt = portFilterInc_.empty() ? (std::string(TR("排除：")) + portFilterExc_)
                                                        : (std::string(TR("仅显示：")) + portFilterInc_);
        const float chipW = std::min(360.0f, p.TextWidth(Font::Small, ftxt) + 58.0f);
        const float cy2 = y + fieldH + 6.0f;
        p.FillRoundRect(x, cy2, chipW, 26.0f, 13.0f, WithA(kAccent, 34));
        p.StrokeRoundRect(x, cy2, chipW, 26.0f, 13.0f, 1.0f, WithA(kAccent, 120));
        p.DrawText(Font::Small, p.Fit(Font::Small, ftxt, chipW - 44.0f), x + 12.0f, cy2 + 5.0f, kText);
        if (Clickable(ui::kIdFilterClear + 2, x + chipW - 28.0f, cy2 + 2.0f, 24.0f, 22.0f)) {
            portFilterInc_.clear();
            portFilterExc_.clear();
        }
        p.DrawText(Font::Small, "×", x + chipW - 21.0f, cy2 + 4.0f, kDim);
    }

    const float ty = y + fieldH + 12.0f + filterH;
    const float th = h - fieldH - 12.0f - filterH;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    constexpr int kCols = 10;
    const ColDef all[kCols] = {
        { "状态", 72.0f, false, 9, true }, { "端口", 80.0f, false, 0, false }, { "服务", 150.0f, false, 1, false },
        { "应用数", 56.0f, true, 2, true }, { "连接数", 54.0f, true, 7, true }, { "IP 数", 50.0f, true, 8, true },
        { "下载", 84.0f, true, 3, true },   { "上传", 84.0f, true, 4, true },   { "拒绝", 54.0f, true, 5, true },
        { "最近", 68.0f, true, 6, true },
    };
    const bool opt[kCols] = {};
    ColDef cols[kCols];
    float cw[kCols];
    float colX[kCols + 1];
    int keys[kCols];
    int flexIdx = -1;
    const int nc = BuildVisibleCols(all, opt, kCols, colPorts_, inner, 1, 80.0f, 0, cols, cw, keys, &flexIdx);
    auto layout = [&]() {
        FitCols(colPorts_, nc, keys, cw, inner, flexIdx);  // 端口列为主栏（弹性列）
        colX[0] = x + padX;
        for (int i = 0; i < nc; ++i) colX[i + 1] = colX[i] + cw[i];
    };
    layout();
    RegisterCols(&colPorts_, all, kCols, 1, x + padX, ty, inner, kTableHeaderH);

    const float headerH = kTableHeaderH;
    const bool colDrag = DragCols(colPorts_, 3, nc, keys, colX, cw, ty + 4.0f, headerH - 8.0f);
    if (colDrag) layout();
    DrawTableHeader(p, cols, nc, colX, cw, x + padX, inner, ty, ui::kIdPortHdr, &portsSortCol_,
                    &portsSortDesc_, colDrag);
    // 表头点击可能刚改了排序：按新键重算一次视图。
    EnsurePortsView();

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 44.0f;
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) portsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (portsScroll_ < 0.0f) portsScroll_ = 0.0f;
    if (portsScroll_ > maxScroll) portsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, TR("暂无端口数据"), x + w * 0.5f, ry0 + rh * 0.36f, kDim);
        p.DrawTextCenter(Font::Small, TR("流量采集可用后，这里会按端口统计流量与服务用途"), x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
        const int first = static_cast<int>(portsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const PortRow& r = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - portsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, kCardHover);
                hoverTarget_.kind = 3;
                hoverTarget_.key = std::to_string(r.port);
                hoverTarget_.label = std::to_string(r.port);
                hoverTarget_.path.clear();
                hoverTarget_.port = r.port;
            }
            const bool limited = std::any_of(limitsList_.begin(), limitsList_.end(), [&](const LimitRow& l) {
                return l.kind == 2 && l.key == std::to_string(r.port);
            });
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            const std::string pstr = std::to_string(r.port);
            for (int c = 0; c < nc; ++c) {
                const float rxr = colX[c + 1] - 10.0f;
                switch (cols[c].key) {
                case 9:
                    // 状态列：当前有活动连接 / 仅历史记录。
                    DrawStateCell(p, colX[c], ry + rowH * 0.5f - 1.0f, r.running, "活动中", "历史");
                    break;
                case 0:
                    p.DrawText(Font::Medium, pstr, colX[c] + 6.0f, nty - 1.0f, limited ? kWarn : kText);
                    break;
                case 1: {
                    // 服务列只显示服务名，不再在下方叠加程序名。
                    const char* svc = PortService(r.port);
                    p.DrawText(Font::Body, p.Fit(Font::Body, svc && *svc ? svc : "-", cw[c] - 12.0f), colX[c] + 6.0f,
                               nty, svc && *svc ? kText : kFaint);
                    break;
                }
                case 2: {
                    p.DrawTextRight(Font::Body, r.apps ? std::to_string(r.apps) : std::string("-"), rxr, nty,
                                    r.apps ? kDim : kFaint);
                    if (r.apps > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(3, 3, pstr, pstr + " · " + TR("应用数"));
                    }
                    break;
                }
                case 7: {
                    p.DrawTextRight(Font::Body, r.live > 0 ? std::to_string(r.live) : std::string("-"), rxr, nty,
                                    r.live > 0 ? kAllow : kFaint);
                    if (r.live > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(3, 0, pstr, pstr + " · " + TR("连接数"));
                    }
                    break;
                }
                case 8: {
                    p.DrawTextRight(Font::Body, r.ips > 0 ? std::to_string(r.ips) : std::string("-"), rxr, nty,
                                    r.ips > 0 ? kDim : kFaint);
                    if (r.ips > 0 && Hover(colX[c], ry, cw[c], rowH - 2.0f)) {
                        hand_ = true;
                        NoteHoverBrief(3, 1, pstr, pstr + " · " + TR("IP 数"));
                    }
                    break;
                }
                case 3: p.DrawTextRight(Font::Body, FmtBytes(r.rx), rxr, nty, kText); break;
                case 4: p.DrawTextRight(Font::Body, FmtBytes(r.tx), rxr, nty, kText); break;
                case 5:
                    if (r.denied > 0) p.DrawTextRight(Font::Body, FmtNum(r.denied), rxr, nty, kDeny);
                    else p.DrawTextRight(Font::Body, "-", rxr, nty, kFaint);
                    break;
                default: p.DrawTextRight(Font::Small, FmtAgo(r.lastTick, now_), rxr, nty + 3.0f, kDim); break;
                }
            }
            if (Clickable(5500 + i, x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenPortDetail(r.port);
                return;
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, portsScroll_);
    }
}

// ================= 端口详情 =================

void App::RenderPortDetail(Painter& p, float x, float y, float w, float h) {
    if (DrawDetailNav(p, x, y, w, DetailLabel(3, detailKey_))) return;
    const float topY = y + 44.0f;
    const float viewH = h - 44.0f;
    const float gap = 14.0f;
    const float pad = 18.0f;
    if (!portDetail_.ok) {
        Card(p, x, topY, w, viewH);
        p.DrawTextCenter(Font::Medium, TR("加载中…"), x + w * 0.5f, topY + viewH * 0.4f, kDim);
        p.DrawTextCenter(Font::Small, std::string(TR("端口 ")) + detailKey_, x + w * 0.5f, topY + viewH * 0.4f + 26.0f,
                         kFaint);
        return;
    }
    const PortDetailData& d = portDetail_;
    {
        const bool hasLim = d.limitRx > 0 || d.limitTx > 0;
        std::string limLabel;
        if (hasLim) {
            limLabel = std::string(TR("限速中")) + " ↓" +
                       (d.limitRx > 0 ? std::to_string(d.limitRx) : std::string("∞")) + " ↑" +
                       (d.limitTx > 0 ? std::to_string(d.limitTx) : std::string("∞"));
            if (d.limitHits > 0) limLabel += " · " + std::to_string(d.limitHits) + TR(" 次");
        } else {
            limLabel = TR("限速设置");
        }
        if (Button(p, 4562, x + w - 176.0f, y, 176.0f, 32.0f, limLabel, hasLim ? kAccent : kSurface2,
                   hasLim ? kOnAccent : kText)) {
            OpenLimitDialog(2, std::to_string(d.port), std::string(TR("端口 ")) + std::to_string(d.port), d.limitRx,
                            d.limitTx, d.limitHits);
        }
    }
    const char* svc = PortService(d.port);
    const std::string svcName = svc && *svc ? svc : "-";
    const float hHead = 96.0f, hStats = 86.0f;
    // 卡片标题区 + 统一表头 + 每行高度 + 底部留白（子列表最多绘制 40 行，高度按实际绘制行数计算）。
    const float hApps = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, std::min<std::size_t>(d.apps.size(), 40))) * 38.0f + 12.0f;
    const float hIps = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, std::min<std::size_t>(d.ips.size(), 40))) * 34.0f + 12.0f;
    const float hConns = kSubTitleH + kTableHeaderH + static_cast<float>(std::max<std::size_t>(1, std::min<std::size_t>(d.conns.size(), 40))) * 34.0f + 12.0f;
    const float totalH = hHead + hStats + hApps + hIps + hConns + gap * 4.0f;
    if (Hover(x, topY, w, viewH)) portDetailScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, totalH - viewH);
    if (portDetailScroll_ < 0.0f) portDetailScroll_ = 0.0f;
    if (portDetailScroll_ > maxScroll) portDetailScroll_ = maxScroll;

    p.PushClip(x - 4.0f, topY, w + 8.0f, viewH);
    float cy = topY - portDetailScroll_;

    // 头部
    Card(p, x, cy, w, hHead);
    p.FillCircle(x + pad + 22.0f, cy + 44.0f, 16.0f, WithA(kAccent, 60));
    p.DrawTextCenter(Font::Medium, "#", x + pad + 22.0f, cy + 34.0f, kAccent);
    p.DrawText(Font::Title, std::to_string(d.port), x + pad + 54.0f, cy + 16.0f, kText);
    {
        const std::string st = d.active ? TR("活动中") : TR("历史");
        const Color sc = d.active ? kAllow : kFaint;
        const float sw = p.TextWidth(Font::Small, st) + 30.0f;
        const float tw = p.TextWidth(Font::Title, std::to_string(d.port));
        const float sx = x + pad + 54.0f + tw + 12.0f;
        p.FillRoundRect(sx, cy + 20.0f, sw, 22.0f, 11.0f, WithA(sc, d.active ? 32 : 20));
        p.FillCircle(sx + 12.0f, cy + 31.0f, 3.0f, sc);
        p.DrawText(Font::Small, st, sx + 20.0f, cy + 25.0f, sc);
    }
    p.DrawText(Font::Small, p.Fit(Font::Small, svcName, w - pad * 2.0f - 54.0f), x + pad + 54.0f, cy + 50.0f, kFaint);
    cy += hHead + gap;

    // 统计卡
    const float sw3 = (w - gap * 2.0f) / 3.0f;
    {
        const std::string cardTitle[3] = { TR("接收"), TR("发送"), TR("拒绝") };
        const std::string cardVal[3] = { FmtBytes(d.rx), FmtBytes(d.tx), FmtNum(d.denied) };
        const std::string cardSub[3] = { d.rxRate > 0 ? FmtRate(d.rxRate) : PeriodLabel(period_),
                                         d.txRate > 0 ? FmtRate(d.txRate) : PeriodLabel(period_),
                                         PeriodLabel(period_) + TR(" 累计") };
        const Color dots[3] = { kAccent, kTeal, kDeny };
        for (int i = 0; i < 3; ++i) {
            const float sx = x + (sw3 + gap) * static_cast<float>(i);
            Card(p, sx, cy, sw3, hStats);
            p.FillCircle(sx + 16.0f, cy + 20.0f, 3.2f, dots[i]);
            p.DrawText(Font::Small, cardTitle[i], sx + 28.0f, cy + 12.0f, kDim);
            p.DrawText(Font::Hero, p.Fit(Font::Hero, cardVal[i], sw3 - 32.0f), sx + 16.0f, cy + 30.0f, kText);
            p.DrawText(Font::Small, p.Fit(Font::Small, cardSub[i], sw3 - 32.0f), sx + 16.0f, cy + hStats - 24.0f,
                       kFaint);
        }
    }
    cy += hStats + gap;

    // 子列表的「活动中」判定：当前连接里还有该应用 / 该目标即视为活动中。
    // 先把当前连接的应用名与目标做成集合，避免排序比较时反复线性扫描连接表。
    std::unordered_set<std::string> liveApps, liveIps;
    for (const PortDetailData::Conn& c : d.conns) {
        if (!c.name.empty()) liveApps.insert(c.name);
        liveIps.insert(c.raddr);
    }
    auto appActive = [&liveApps](const std::string& name) {
        return !name.empty() && liveApps.count(name) > 0;
    };
    auto ipActive = [&liveIps](const std::string& ip) { return liveIps.count(ip) > 0; };
    auto ipHost = [this](const std::string& ip) -> std::string {
        auto it = model_.ipHost.find(ip);
        return it == model_.ipHost.end() ? std::string() : it->second;
    };

    // 使用该端口的应用（表头与应用页一致：状态 / 名称 / 流量）
    {
        Card(p, x, cy, w, hApps);
        SubCardTitle(p, x, cy, w, TR("使用该端口的应用"), std::to_string(d.apps.size()) + TR(" 个应用"));
        std::vector<const PortDetailData::AppRef*> list;
        list.reserve(d.apps.size());
        for (const auto& a : d.apps) list.push_back(&a);
        const int col = portDetAppCol_;
        const bool desc = portDetAppDesc_;
        std::sort(list.begin(), list.end(), [col, desc, &appActive](const PortDetailData::AppRef* a,
                                                                    const PortDetailData::AppRef* b) {
            int cmp = 0;
            if (col == 0) {
                cmp = CmpVal(static_cast<int>(appActive(a->name)), static_cast<int>(appActive(b->name)));
            } else if (col == 1) {
                cmp = a->name.compare(b->name);
            } else {
                cmp = CmpVal(a->bytes, b->bytes);
            }
            if (cmp == 0) cmp = a->name.compare(b->name);
            return desc ? (cmp > 0) : (cmp < 0);
        });
        const ColDef cols[3] = {
            { "状态", 62.0f, false, 0, true }, { "名称", 160.0f, false, 1, false }, { "流量", 90.0f, true, 2, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[3];
        float colX[4];
        LayoutCols(cols, 3, x + pad, innerW, 1, cw, colX);
        DrawTableHeader(p, cols, 3, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdPortDetAppHdr,
                        &portDetAppCol_, &portDetAppDesc_, false);
        const float rowH = 38.0f;
        float ry = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (list.empty()) p.DrawText(Font::Small, TR("暂无记录"), colX[1] + 6.0f, ry + 2.0f, kFaint);
        for (std::size_t k = 0; k < list.size() && k < 40; ++k) {
            const PortDetailData::AppRef& a = *list[k];
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 8.0f, kCardHover);
                hand_ = true;
            }
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, appActive(a.name), "活动中", "历史");
            DrawAppIcon(p, colX[1] + 6.0f, ry + 5.0f, a.path, a.name.empty() ? a.path : a.name, 28.0f);
            p.DrawText(Font::Body, p.Fit(Font::Body, a.name.empty() ? a.path : a.name, cw[1] - 50.0f),
                       colX[1] + 42.0f, ry + 1.0f, kText);
            if (!a.path.empty()) {
                p.DrawText(Font::Small, p.Fit(Font::Small, a.path, cw[1] - 50.0f), colX[1] + 42.0f, ry + 19.0f,
                           kFaint);
            }
            p.DrawTextRight(Font::Body, a.bytes > 0 ? FmtBytes(a.bytes) : std::string("-"), colX[3] - 10.0f,
                            ry + 9.0f, a.bytes > 0 ? kText : kFaint);
            if (Clickable(6200 + static_cast<int>(k), x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenAppDetail(AppIdentityKey(a.name, a.path));
                return;
            }
            ry += rowH;
        }
    }
    cy += hApps + gap;

    // 访问过的目标 IP（表头与 IP 页一致：状态 / IP / 域名 / 流量）
    {
        Card(p, x, cy, w, hIps);
        SubCardTitle(p, x, cy, w, TR("访问过的目标 IP"), std::to_string(d.ips.size()) + TR(" 个目标"));
        std::vector<const PortDetailData::IpRef*> list;
        list.reserve(d.ips.size());
        for (const auto& a : d.ips) list.push_back(&a);
        const int col = portDetIpCol_;
        const bool desc = portDetIpDesc_;
        std::sort(list.begin(), list.end(), [col, desc, &ipActive, &ipHost](const PortDetailData::IpRef* a,
                                                                           const PortDetailData::IpRef* b) {
            int cmp = 0;
            if (col == 0) cmp = CmpVal(static_cast<int>(ipActive(a->ip)), static_cast<int>(ipActive(b->ip)));
            else if (col == 1) cmp = a->ip.compare(b->ip);
            else if (col == 2) cmp = ipHost(a->ip).compare(ipHost(b->ip));
            else cmp = CmpVal(a->bytes, b->bytes);
            if (cmp == 0) cmp = a->ip.compare(b->ip);
            return desc ? (cmp > 0) : (cmp < 0);
        });
        const ColDef cols[4] = {
            { "状态", 62.0f, false, 0, true }, { "IP", 150.0f, false, 1, false },
            { "域名", 160.0f, false, 2, false }, { "流量", 90.0f, true, 3, true },
        };
        const float innerW = w - pad * 2.0f;
        float cw[4];
        float colX[5];
        LayoutCols(cols, 4, x + pad, innerW, 2, cw, colX);
        DrawTableHeader(p, cols, 4, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdPortDetIpHdr,
                        &portDetIpCol_, &portDetIpDesc_, false);
        const float rowH = 34.0f;
        float ry = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (list.empty()) p.DrawText(Font::Small, TR("暂无记录"), colX[1] + 6.0f, ry + 2.0f, kFaint);
        for (std::size_t k = 0; k < list.size() && k < 40; ++k) {
            const PortDetailData::IpRef& a = *list[k];
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 8.0f, kCardHover);
                hand_ = true;
            }
            const float ty2 = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            DrawStateCell(p, colX[0], ry + rowH * 0.5f - 1.0f, ipActive(a.ip), "活动中", "历史");
            p.DrawText(Font::Body, p.Fit(Font::Body, a.ip, cw[1] - 12.0f), colX[1] + 6.0f, ty2, kText);
            const std::string host = ipHost(a.ip);
            if (host.empty()) p.DrawText(Font::Small, TR("未解析域名"), colX[2] + 6.0f, ty2 + 3.0f, kFaint);
            else p.DrawText(Font::Body, p.Fit(Font::Body, host, cw[2] - 12.0f), colX[2] + 6.0f, ty2, kText);
            p.DrawTextRight(Font::Body, a.bytes > 0 ? FmtBytes(a.bytes) : std::string("-"), colX[4] - 10.0f, ty2,
                            a.bytes > 0 ? kText : kFaint);
            if (Clickable(6300 + static_cast<int>(k), x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                p.PopClip();
                OpenIpDetail(a.ip);
                return;
            }
            ry += rowH;
        }
    }
    cy += hIps + gap;

    // 当前活动连接（表头与连接页一致：应用 / PID / 协议 / 远程地址 / 远程端口 / 本地端口 / 状态）
    {
        Card(p, x, cy, w, hConns);
        SubCardTitle(p, x, cy, w, TR("当前活动连接"), std::to_string(d.conns.size()) + TR(" 条"));
        std::vector<const PortDetailData::Conn*> list;
        list.reserve(d.conns.size());
        for (const auto& c : d.conns) list.push_back(&c);
        const int col = portDetConnCol_;
        const bool desc = portDetConnDesc_;
        std::sort(list.begin(), list.end(), [col, desc](const PortDetailData::Conn* a, const PortDetailData::Conn* b) {
            int cmp = 0;
            if (col == 0) cmp = a->name.compare(b->name);
            else if (col == 1) cmp = CmpVal(a->pid, b->pid);
            else if (col == 2) cmp = CmpVal(a->proto, b->proto);
            else if (col == 3) cmp = a->raddr.compare(b->raddr);
            else if (col == 4) cmp = CmpVal(a->rport, b->rport);
            else if (col == 5) cmp = CmpVal(a->lport, b->lport);
            else cmp = CmpVal(a->state, b->state);
            if (cmp == 0) cmp = a->name.compare(b->name);
            return desc ? (cmp > 0) : (cmp < 0);
        });
        const ColDef cols[7] = {
            { "应用", 140.0f, false, 0, false }, { "PID", 64.0f, false, 1, true },
            { "协议", 56.0f, false, 2, false }, { "远程地址", 170.0f, false, 3, false },
            { "远程端口", 86.0f, true, 4, true }, { "本地端口", 86.0f, true, 5, true },
            { "状态", 80.0f, false, 6, false },
        };
        const float innerW = w - pad * 2.0f;
        float cw[7];
        float colX[8];
        LayoutCols(cols, 7, x + pad, innerW, 0, cw, colX);
        DrawTableHeader(p, cols, 7, colX, cw, x + pad, innerW, cy + kSubTitleH, ui::kIdPortDetConnHdr,
                        &portDetConnCol_, &portDetConnDesc_, false);
        const float rowH = 34.0f;
        float ry = cy + kSubTitleH + kTableHeaderH + 2.0f;
        if (list.empty()) p.DrawText(Font::Small, TR("当前没有活动连接"), colX[0] + 6.0f, ry + 2.0f, kFaint);
        for (std::size_t k = 0; k < list.size() && k < 40; ++k) {
            const PortDetailData::Conn& c = *list[k];
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 8.0f, kCardHover);
                hand_ = true;
            }
            const float ty2 = ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f;
            p.DrawText(Font::Small, p.Fit(Font::Small, c.name, cw[0] - 12.0f), colX[0] + 6.0f, ty2,
                       c.name.empty() ? kFaint : kText);
            p.DrawText(Font::Small, std::to_string(c.pid), colX[1] + 6.0f, ty2, kDim);
            p.DrawText(Font::Small, c.proto == 17 ? "UDP" : "TCP", colX[2] + 6.0f, ty2, kDim);
            p.DrawText(Font::Small, p.Fit(Font::Small, c.raddr, cw[3] - 12.0f), colX[3] + 6.0f, ty2, kDim);
            p.DrawTextRight(Font::Small, std::to_string(c.rport), colX[5] - 10.0f, ty2, kText);
            p.DrawTextRight(Font::Small, std::to_string(c.lport), colX[6] - 10.0f, ty2, kDim);
            const bool ended = (c.state == 8 || c.state == 12 || c.state == 11 || c.state == 9 || c.state == 10);
            p.DrawTextRight(Font::Small, TR(TcpStateName(c.state)), colX[7] - 10.0f, ty2,
                            ended ? kFaint : kAllow);
            ry += rowH;
        }
    }
    p.PopClip();
}

// ================= 域名 =================

void App::RenderDomains(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchDomains, x, y, fieldW, fieldH, &searchDomains_, TR("搜索域名或 IP"), true);
    const float pbx = x + fieldW + 12.0f;
    const float mbx = pbx + PeriodChip(p, pbx, y + 3.0f) + 10.0f;
    static const char* const kMode[3] = { "完整域名", "主域名", "顶级域名" };
    const float sumLeft =
        mbx + DropChip(p, ui::kIdDomModeBtn, 2, mbx, y + 3.0f, TR(kMode[domMode_]), kMode, {}, 3, domMode_) + 16.0f;
    EnsureDomainsView();
    std::string sum = std::to_string(domView_.size()) + TR(" 个域名");
    if (domUnresolved_ > 0) {
        sum += std::string(TR(" · 未解析域名 ")) + std::to_string(domUnresolved_) + TR(" 个 IP");
    }
    sum += " · " + PeriodSumText();
    p.DrawTextRight(Font::Small, p.Fit(Font::Small, sum, x + w - sumLeft), x + w, y + 10.0f, kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const ColDef all[13] = {
        { "状态", 64.0f, false, 12, true },     { "域名", 200.0f, false, 0, false },
        { "IP 数", 56.0f, true, 1, true },      { "域名数", 56.0f, true, 2, true },
        { "应用数", 56.0f, true, 3, true },     { "端口数", 56.0f, true, 4, true },
        { "连接数", 56.0f, true, 5, true },     { "下载速率", 84.0f, true, 10, true },
        { "上传速率", 84.0f, true, 11, true },  { "下载", 78.0f, true, 6, true },
        { "上传", 78.0f, true, 7, true },       { "拒绝", 54.0f, true, 8, true },
        { "最近", 66.0f, true, 9, true },
    };
    const bool opt[13] = { false, false, true, true, true, true, true, false, false, false, false, true, false };
    ColDef cols[14];
    float cw[14];
    float colX[15];
    int keys[14];
    int flexIdx = -1;
    const int nc = BuildVisibleCols(all, opt, 13, colDomains_, inner, 1, all[1].w, 100, cols, cw, keys, &flexIdx);
    auto layout = [&]() {
        FitCols(colDomains_, nc, keys, cw, inner, flexIdx);
        colX[0] = x + padX;
        for (int i = 0; i < nc; ++i) colX[i + 1] = colX[i] + cw[i];
    };
    layout();
    RegisterCols(&colDomains_, all, 13, 1, x + padX, ty, inner, kTableHeaderH);

    const float headerH = kTableHeaderH;
    const bool colDrag = DragCols(colDomains_, 5, nc, keys, colX, cw, ty + 4.0f, headerH - 8.0f);
    if (colDrag) layout();
    if (DrawTableHeader(p, cols, nc, colX, cw, x + padX, inner, ty, ui::kIdDomHdr, &domSortCol_, &domSortDesc_,
                        colDrag)) {
        RebuildDomains();  // 表头点击改了排序：重新聚合排序
    }

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 44.0f;
    // 表头点击可能刚改了排序（RebuildDomains 自增 modelVersion_）：按新键重算一次。
    EnsureDomainsView();
    const std::vector<const DomainRow*>& rows = domView_;
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) domainsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (domainsScroll_ < 0.0f) domainsScroll_ = 0.0f;
    if (domainsScroll_ > maxScroll) domainsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, TR("暂无域名数据"), x + w * 0.5f, ry0 + rh * 0.36f, kDim);
        p.DrawTextCenter(Font::Small, TR("域名解析可用后，这里会按域名聚合统计流量与 IP"), x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
        const int first = static_cast<int>(domainsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1, first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const DomainRow& d = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - domainsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) {
                p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, kCardHover);
                if (!d.mainIp.empty()) {
                    hand_ = true;
                    NoteHoverBrief(2, 3, d.mainIp, d.domain + " · " + TR("应用"));
                }
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            for (int c = 0; c < nc; ++c) {
                const float rx = colX[c + 1] - 10.0f;
                switch (cols[c].key) {
                case 12:
                    DrawStateCell(p, colX[c], ry + rowH * 0.5f - 1.0f, d.running, "活动中", "历史");
                    break;
                case 0:
                    // 域名列只显示域名本身，不再显示色点与副标题。
                    p.DrawText(Font::Medium, p.Fit(Font::Medium, d.domain, cw[c] - 12.0f), colX[c] + 6.0f,
                               ry + (rowH - p.TextHeight(Font::Medium)) * 0.5f - 1.0f, kText);
                    break;
                case 1: p.DrawTextRight(Font::Body, std::to_string(d.ips), rx, nty, kDim); break;
                case 2:
                    p.DrawTextRight(Font::Body, d.hostCount > 0 ? std::to_string(d.hostCount) : std::string("-"), rx,
                                    nty, d.hostCount > 0 ? kDim : kFaint);
                    break;
                case 3:
                    p.DrawTextRight(Font::Body, d.apps > 0 ? std::to_string(d.apps) : std::string("-"), rx, nty,
                                    d.apps > 0 ? kDim : kFaint);
                    break;
                case 4:
                    p.DrawTextRight(Font::Body, d.ports > 0 ? std::to_string(d.ports) : std::string("-"), rx, nty,
                                    d.ports > 0 ? kDim : kFaint);
                    break;
                case 5:
                    p.DrawTextRight(Font::Body, d.live > 0 ? std::to_string(d.live) : std::string("-"), rx, nty,
                                    d.live > 0 ? kAllow : kFaint);
                    break;
                case 10:
                    if (d.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(d.rxRate), rx, nty, kAccent);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 11:
                    if (d.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(d.txRate), rx, nty, kTeal);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                case 6: p.DrawTextRight(Font::Body, FmtBytes(d.rx), rx, nty, kText); break;
                case 7: p.DrawTextRight(Font::Body, FmtBytes(d.tx), rx, nty, kText); break;
                case 8:
                    if (d.denied > 0) p.DrawTextRight(Font::Body, FmtNum(d.denied), rx, nty, kDeny);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, kFaint);
                    break;
                default: p.DrawTextRight(Font::Small, FmtAgo(d.lastTick, now_), rx, ry + 14.0f, kDim); break;
                }
            }
            if (Clickable(5600 + i, x + 6.0f, ry, w - 20.0f, rowH - 2.0f)) {
                // 跳到 IP 页并按该域名精确筛选（host 等于该域名或以「.域名」结尾）。
                p.PopClip();
                ipDomainFilter_ = d.domain;
                ipsScroll_ = 0.0f;
                SwitchPage(3);
                return;
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, domainsScroll_);
    }
}

// ================= 连接 =================

void App::RenderConnections(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchConns, x, y, fieldW, fieldH, &searchConns_, TR("搜索应用、地址或端口"), true);
    EnsureConnsView();
    const std::size_t shown = connView_.size();
    const std::size_t est = connViewEst_;
    p.DrawTextRight(Font::Small,
                    std::to_string(shown) + TR(" 条连接 · 已建立 ") + std::to_string(est) + TR(" · 每秒刷新"),
                    x + w, y + 10.0f, kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const float fixedW = 56.0f + 46.0f + 86.0f + 86.0f + 74.0f + 82.0f;
    const float rem = std::max(200.0f, inner - fixedW);
    const ColDef all[8] = {
        { "应用", rem * 0.42f, false, 0, false },      { "PID", 56.0f, false, 1, true },
        { "协议", 46.0f, false, 2, false },            { "远程地址", rem - rem * 0.42f, false, 3, false },
        { "远程端口", 86.0f, false, 4, true },         { "本地端口", 86.0f, false, 5, true },
        { "时长", 74.0f, false, 6, true },             { "状态", 82.0f, false, 7, false },
    };
    const bool opt[8] = {};
    ColDef cols[8];
    float cw[8];
    float colX[9];
    int keys[8];
    int flexIdx = -1;
    const int nc = BuildVisibleCols(all, opt, 8, colConns_, inner, 0, 200.0f, 0, cols, cw, keys, &flexIdx);
    auto layout = [&]() {
        // 应用列与远程地址列同为弹性列：总宽富余时先补应用列，压缩时等比缩放。
        FitCols(colConns_, nc, keys, cw, inner, flexIdx);
        colX[0] = x + padX;
        for (int i = 0; i < nc; ++i) colX[i + 1] = colX[i] + cw[i];
    };
    layout();
    RegisterCols(&colConns_, all, 8, 0, x + padX, ty, inner, 38.0f);
    // 列键 → 可见列下标（被隐藏的列为 -1），行内按列键取位置。
    int ci[8];
    for (int k = 0; k < 8; ++k) ci[k] = -1;
    for (int c = 0; c < nc; ++c) ci[cols[c].key] = c;

    const float headerH = 38.0f;
    const bool colDrag = DragCols(colConns_, 4, nc, keys, colX, cw, ty + 4.0f, headerH - 8.0f);
    if (colDrag) layout();
    for (int c = 0; c < nc; ++c) {
        const int key = cols[c].key;
        if (!colDrag && Clickable(3030 + c, colX[c], ty + 4.0f, cw[c] - 6.0f, headerH - 8.0f)) {
            if (connsSortCol_ == key) connsSortDesc_ = !connsSortDesc_;
            else {
                connsSortCol_ = key;
                connsSortDesc_ = (key == 1 || key == 4 || key == 5 || key == 6);
            }
            SortModel();
        }
        const bool active = (connsSortCol_ == key);
        std::string lab = TR(cols[c].title);
        if (active) lab += connsSortDesc_ ? " ↓" : " ↑";
        p.DrawText(Font::Small, lab, colX[c], ty + 12.0f, active ? kText : kDim);
    }
    p.FillRect(x + padX, ty + headerH, inner, 1.0f, WithA(kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 42.0f;
    // 表头点击可能刚改了排序（SortModel 自增 modelVersion_）：按新键重算一次。
    EnsureConnsView();
    const std::vector<const ConnItem*>& rows = connView_;
    const std::vector<const FadingConn*>& fading = connFadingView_;
    const std::size_t totalRows = rows.size() + fading.size();
    const float contentH = static_cast<float>(totalRows) * rowH;
    if (Hover(x, ty, w, th)) connsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (connsScroll_ < 0.0f) connsScroll_ = 0.0f;
    if (connsScroll_ > maxScroll) connsScroll_ = maxScroll;

    if (rows.empty() && fading.empty()) {
        p.DrawTextCenter(Font::Medium, TR("没有活动连接"), x + w * 0.5f, ry0 + rh * 0.4f, kDim);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
        const int first = static_cast<int>(connsScroll_ / rowH);
        const int last = std::min(static_cast<int>(totalRows) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const float ry = ry0 + static_cast<float>(i) * rowH - connsScroll_;
            if (static_cast<std::size_t>(i) >= rows.size()) {
                // 刚消失的连接：线性淡出（只画简化信息，不响应点击）
                const FadingConn& f = *fading[static_cast<std::size_t>(i) - rows.size()];
                const ConnItem& c = f.item;
                const float t = static_cast<float>(now_ - f.goneAt) / 900.0f;
                const float left = 1.0f - (t < 0.0f ? 0.0f : (t > 1.0f ? 1.0f : t));
                const int a = static_cast<int>(170.0f * left);
                if (a <= 4) continue;
                const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
                const std::string nm = c.name.empty()
                                           ? (c.pid == 0 ? TR("系统") : ("pid " + std::to_string(c.pid)))
                                           : c.name;
                std::string host;
                auto it = model_.ipHost.find(c.raddr);
                if (it != model_.ipHost.end()) host = it->second;
                if (ci[0] >= 0) {
                    p.DrawText(Font::Body, p.Fit(Font::Body, nm, cw[ci[0]] - 22.0f), colX[ci[0]] + 16.0f, nty,
                               WithA(kDim, a));
                }
                if (ci[3] >= 0) {
                    p.DrawText(Font::Body, p.Fit(Font::Body, host.empty() ? c.raddr : host, cw[ci[3]] - 12.0f),
                               colX[ci[3]], nty, WithA(kDim, a));
                }
                if (ci[6] >= 0) {
                    p.DrawText(Font::Small, FmtDuration(c.ageSec), colX[ci[6]],
                               ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, WithA(kFaint, a));
                }
                if (ci[7] >= 0) {
                    p.DrawText(Font::Small, TcpStateText(c.state), colX[ci[7]] + 14.0f,
                               ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, WithA(kFaint, a));
                }
                continue;
            }
            const ConnItem& c = *rows[static_cast<std::size_t>(i)];
            // “已结束”连接（TIME_WAIT / DELETE_TCB）整体降低对比度，与连接中/关闭中等状态拉开层次。
            const bool ended = (c.state == 11u || c.state == 12u);
            const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f,
                                     ended ? WithA(kCardHover, 90) : kCardHover);
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            const std::string nm = c.name.empty()
                                       ? (c.pid == 0 ? TR("系统") : ("pid " + std::to_string(c.pid)))
                                       : c.name;
            const Color dot = kIconPalette[NameHash(nm) % 8];
            const Color textC = ended ? kFaint : kText;
            const Color dimC = ended ? kFaint : kDim;
            std::string host;
            auto it = model_.ipHost.find(c.raddr);
            if (it != model_.ipHost.end()) host = it->second;
            for (int k = 0; k < 8; ++k) {
                const int cidx = ci[k];
                if (cidx < 0) continue;
                const float cx = colX[cidx];
                const float cwid = cw[cidx];
                switch (k) {
                case 0:
                    p.FillCircle(cx + 6.0f, ry + rowH * 0.5f - 1.0f, 3.6f, ended ? WithA(dot, 90) : dot);
                    p.DrawText(Font::Body, p.Fit(Font::Body, nm, cwid - 22.0f), cx + 16.0f, nty, textC);
                    break;
                case 1: p.DrawText(Font::Body, std::to_string(c.pid), cx, nty, dimC); break;
                case 2: p.DrawText(Font::Body, c.proto == 17 ? "UDP" : "TCP", cx, nty, dimC); break;
                case 3:
                    if (!host.empty()) {
                        p.DrawText(Font::Body, p.Fit(Font::Body, host, cwid - 12.0f), cx, ry + 3.0f, textC);
                        p.DrawText(Font::Small, c.raddr, cx, ry + 22.0f, ended ? WithA(kFaint, 160) : kFaint);
                    } else {
                        p.DrawText(Font::Body, p.Fit(Font::Body, c.raddr, cwid - 12.0f), cx, nty, textC);
                    }
                    break;
                case 4: p.DrawText(Font::Body, std::to_string(c.rport), cx, nty, textC); break;
                case 5: p.DrawText(Font::Body, std::to_string(c.lport), cx, nty, dimC); break;
                case 6:
                    p.DrawText(Font::Small, FmtDuration(c.ageSec), cx,
                               ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, dimC);
                    break;
                default: {
                    const bool isEst = (c.state == 5u);
                    const Color sc = ended ? WithA(kFaint, 190) : (isEst ? kAllow : kWarn);
                    p.FillCircle(cx + 4.0f, ry + rowH * 0.5f - 1.0f, 3.0f, ended ? WithA(kFaint, 110) : sc);
                    p.DrawText(Font::Small, TcpStateText(c.state), cx + 14.0f,
                               ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, sc);
                    break;
                }
                }
            }
            if (ci[0] >= 0 && Clickable(5300 + i, colX[ci[0]], ry, cw[ci[0]], rowH - 2.0f)) {
                p.PopClip();
                OpenAppDetail(AppIdentForConn(nm, c.pid));
                return;
            }
            if (ci[3] >= 0 && Clickable(5350 + i, colX[ci[3]], ry, cw[ci[3]], rowH - 2.0f)) {
                p.PopClip();
                OpenIpDetail(c.raddr);
                return;
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, connsScroll_);
    }
}

// ================= 规则 =================

void App::RenderRules(Painter& p, float x, float y, float w, float h) {
    if (!rulesSynced_) {
        Card(p, x, y, w, h);
        p.DrawTextCenter(Font::Medium, TR("正在同步规则…"), x + w * 0.5f, y + h * 0.45f, kDim);
        return;
    }
    // 工具条
    p.DrawText(Font::Small, TR("未命中规则时"), x, y + 8.0f, kDim);
    static const char* const kAct[3] = { "询问", "允许", "拒绝" };
    const Color actCol[3] = { kWarn, kAllow, kDeny };
    // 默认动作就是运行模式对“未命中规则”的默认行为：询问→弹窗询问(Alert)、允许→静默放行、拒绝→静默拒绝。
    const int def = model_.mode == 0 ? 0 : (model_.mode == 2 ? 2 : 1);
    float bx = x + 92.0f;
    for (int i = 0; i < 3; ++i) {
        const float bw = 54.0f;
        const bool sel = (def == i);
        if (Clickable(3000 + i, bx, y, bw, 30.0f)) {
            if (def != i) DoSetMode(i == 0 ? 0 : (i == 1 ? 1 : 2));
        }
        const bool hit = Hover(bx, y, bw, 30.0f);
        p.FillRoundRect(bx, y, bw, 30.0f, 8.0f, sel ? WithA(actCol[i], 42) : (hit ? kSurface2 : kCard));
        if (sel) p.StrokeRoundRect(bx, y, bw, 30.0f, 8.0f, 1.0f, WithA(actCol[i], 200));
        p.DrawTextCenter(Font::Small, TR(kAct[i]), bx + bw * 0.5f, y + (30.0f - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? kText : kDim);
        bx += bw + 6.0f;
    }
    bool ob = uiRules_.ObserveOnly();
    bool obChanged = false;
    const float ox = x + 268.0f;
    Toggle(p, 3010, ox, y + 6.0f, ob, &obChanged);
    if (obChanged) {
        uiRules_.SetObserveOnly(!ob);
        ++rulesVersion_;  // 规则集变化：下一帧重算冲突
        DoSetObserve(!ob);
    }
    p.DrawText(Font::Small, TR("只观察（拒绝降级为放行）"), ox + 44.0f, y + 8.0f, kDim);
    if (Button(p, 3011, x + w - 92.0f, y, 92.0f, 30.0f, TR("新增规则"), kAccent, kOnAccent)) {
        Rule r;
        r.name = TR("新规则");
        r.filter = uiRules_.DefaultFilter();
        uiRules_.AddRule(r);
        ++rulesVersion_;  // 规则集变化：下一帧重算冲突
        PushRules();
    }

    // 生效范围说明：黑名单模式下只有可落成 WFP filter 的拒绝规则直接生效。
    p.DrawText(Font::Small,
               p.Fit(Font::Small, TR("绿点：拒绝规则已直接下发拦截（进程路径 / 精确 IP / 单端口）；未命中规则的流量按上方默认动作处理，命中规则的按规则执行。"), w),
               x, y + 37.0f, kFaint);
    // 冲突/重复检测：按规则集版本缓存（O(n²)，≤256 条 → 3.2 万次比较），编辑后下一帧自动刷新。
    // 与服务端诊断口径一致：只扫描自身启用且所属组启用的规则，按启用数限流，
    // 避免「总规则数超限但实际启用很少」时误跳过，或禁用组规则被误报冲突。
    EnsureRuleConflicts();
    const bool conflictScanSkipped = ruleConflictSkipped_;
    const std::vector<RuleConflict>& conflicts = ruleConflicts_;
    const std::unordered_map<std::uint64_t, std::string>& ruleNames = ruleNames_;
    const std::unordered_set<std::uint64_t>& conflictIds = ruleConflictIds_;
    float ty = y + 62.0f;
    if (!conflicts.empty()) {
        const int totalC = static_cast<int>(conflicts.size());
        const int shown = std::min(3, totalC);
        const int more = totalC > shown ? 1 : 0;
        const int lines = shown + more;
        const float bh = 34.0f + static_cast<float>(lines) * 18.0f;
        p.FillRoundRect(x, ty, w, bh, 10.0f, WithA(kWarn, 22));
        p.StrokeRoundRect(x, ty, w, bh, 10.0f, 1.0f, WithA(kWarn, 90));
        p.FillCircle(x + 16.0f, ty + 17.0f, 3.2f, kWarn);
        const std::string head = TR("发现 ") + std::to_string(totalC) +
                                 TR(" 处规则冲突/重复：同范围不同动作按规则优先级（更具体者优先）执行");
        p.DrawText(Font::Small, p.Fit(Font::Small, head, w - 40.0f), x + 28.0f, ty + 9.0f, kWarn);
        auto nameOf = [&ruleNames](std::uint64_t id) -> std::string {
            const auto it = ruleNames.find(id);
            if (it == ruleNames.end() || it->second.empty()) return TR("(未命名)");
            return it->second;
        };
        for (int i = 0; i < shown; ++i) {
            const RuleConflict& c = conflicts[static_cast<std::size_t>(i)];
            const std::string ln = nameOf(c.ruleA) + " ↔ " + nameOf(c.ruleB) + "：" + TR(c.reason.c_str());
            p.DrawText(Font::Small, p.Fit(Font::Small, ln, w - 58.0f), x + 32.0f, ty + 29.0f + i * 18.0f,
                       kText);
        }
        if (more) {
            const std::string ln =
                TR("…另有 ") + std::to_string(totalC - shown) + TR(" 处，见下方标有 ! 的行");
            p.DrawText(Font::Small, p.Fit(Font::Small, ln, w - 58.0f), x + 32.0f,
                       ty + 29.0f + shown * 18.0f, kDim);
        }
        ty += bh + 8.0f;
    }
    if (conflictScanSkipped) {
        // 与诊断页口径一致：超过阈值时明确告知已跳过，而不是显示「无冲突」的假象。
        const float bh = 34.0f;
        p.FillRoundRect(x, ty, w, bh, 10.0f, WithA(kWarn, 22));
        p.StrokeRoundRect(x, ty, w, bh, 10.0f, 1.0f, WithA(kWarn, 90));
        p.FillCircle(x + 16.0f, ty + 17.0f, 3.2f, kWarn);
        const std::string head = TR("启用规则过多，已跳过冲突扫描") + "（> " +
                                 std::to_string(kRuleConflictScanLimit) + "）";
        p.DrawText(Font::Small, p.Fit(Font::Small, head, w - 40.0f), x + 28.0f, ty + 9.0f, kWarn);
        ty += bh + 8.0f;
    }
    const float th = h - (ty - y);
    Card(p, x, ty, w, th);
    const float padX = 18.0f;
    const float colEn = 56.0f, colAct = 76.0f, colProto = 58.0f, colHit = 96.0f, colOps = 108.0f;
    const float flex = w - padX * 2.0f - colEn - colAct - colProto - colHit - colOps;
    const float colName = flex * 0.46f, colTarget = flex - colName;
    float colX[8];
    colX[0] = x + padX;
    colX[1] = colX[0] + colEn;
    colX[2] = colX[1] + colAct;
    colX[3] = colX[2] + colName;
    colX[4] = colX[3] + colTarget;
    colX[5] = colX[4] + colProto;
    colX[6] = colX[5] + colHit;
    colX[7] = colX[6] + colOps;

    static const char* const kHead[7] = { "启用", "动作", "名称", "目标", "协议", "命中 / 最近", "操作" };
    const float headerH = 38.0f;
    for (int i = 0; i < 7; ++i) {
        p.DrawText(Font::Small, TR(kHead[i]), colX[i], ty + 12.0f, kDim);
    }
    p.FillRect(x + padX, ty + headerH, w - padX * 2.0f, 1.0f, WithA(kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 42.0f;
    std::vector<Rule>& rules = uiRules_.RulesMut();
    const float contentH = static_cast<float>(rules.size()) * rowH;
    if (Hover(x, ty, w, th)) rulesScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (rulesScroll_ < 0.0f) rulesScroll_ = 0.0f;
    if (rulesScroll_ > maxScroll) rulesScroll_ = maxScroll;

    if (rules.empty()) {
        p.DrawTextCenter(Font::Medium, TR("暂无规则"), x + w * 0.5f, ry0 + rh * 0.38f, kDim);
        p.DrawTextCenter(Font::Small, TR("点击右上角「新增规则」，或在弹窗里选择「永久」自动生成"), x + w * 0.5f,
                         ry0 + rh * 0.38f + 26.0f, kFaint);
        return;
    }

    std::uint64_t delId = SSN_INVALID_ID, upId = SSN_INVALID_ID, dnId = SSN_INVALID_ID;
    bool changed = false;
    p.PushClip(x + 2.0f, ry0, w - 16.0f, rh);
    const int first = static_cast<int>(rulesScroll_ / rowH);
    const int last = std::min(static_cast<int>(rules.size()) - 1,
                              first + static_cast<int>(rh / rowH) + 1);
    for (int i = first; i <= last; ++i) {
        Rule& r = rules[static_cast<std::size_t>(i)];
        const float ry = ry0 + static_cast<float>(i) * rowH - rulesScroll_;
        const bool hit = Hover(x + 6.0f, ry, w - 20.0f, rowH - 2.0f);
        const bool conflictRow = conflictIds.find(r.id) != conflictIds.end();
        if (hit) {
            p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f,
                            conflictRow ? Mix(kCardHover, kWarn, 0.12f) : kCardHover);
        } else if (conflictRow) {
            p.FillRoundRect(x + 6.0f, ry, w - 20.0f, rowH - 2.0f, 9.0f, WithA(kWarn, 18));
        }
        const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
        // 启用
        bool en = r.enabled;
        bool enChanged = false;
        Toggle(p, 3100 + i * 8 + 0, colX[0] + 4.0f, ry + 11.0f, en, &enChanged);
        if (enChanged) {
            r.enabled = !en;
            ++rulesVersion_;  // 规则集变化：下一帧重算冲突
            changed = true;
        }
        // 动作 chip（点击循环）
        const int act = static_cast<int>(r.filter);
        const Color ac = actCol[act % 3];
        const float chipW = 44.0f;
        if (Clickable(3100 + i * 8 + 1, colX[1], ry + 9.0f, chipW, 24.0f)) {
            r.filter = static_cast<FilterAction>((act + 1) % 3);
            ++rulesVersion_;  // 规则集变化：下一帧重算冲突
            changed = true;
        }
        const bool chit = Hover(colX[1], ry + 9.0f, chipW, 24.0f);
        p.FillRoundRect(colX[1], ry + 9.0f, chipW, 24.0f, 12.0f, WithA(ac, chit ? 64 : 38));
        p.DrawTextCenter(Font::Small, TR(kAct[act % 3]), colX[1] + chipW * 0.5f,
                         ry + 9.0f + (24.0f - p.TextHeight(Font::Small)) * 0.5f, ac);
        // 名称（左侧圆点表示该规则是否已在黑名单模式下直接下发拦截；冲突规则追加黄色 ! 徽标）
        const bool direct = RuleDirectFilter(r);
        p.FillCircle(colX[2] + 4.0f, ry + rowH * 0.5f - 1.0f, 3.0f, direct ? kAllow : kFaint);
        float nameX = colX[2] + 12.0f;
        float nameMaxW = colName - 26.0f;
        if (conflictRow) {
            p.FillCircle(colX[2] + 14.5f, ry + rowH * 0.5f - 1.0f, 6.0f, WithA(kWarn, 55));
            p.DrawTextCenter(Font::Small, "!", colX[2] + 14.5f,
                             ry + rowH * 0.5f - 1.0f - p.TextHeight(Font::Small) * 0.5f, kWarn);
            nameX = colX[2] + 24.0f;
            nameMaxW = colName - 38.0f;
        }
        p.DrawText(Font::Body, p.Fit(Font::Body, r.name.empty() ? TR("(未命名)") : r.name, nameMaxW), nameX, nty,
                   conflictRow ? kWarn : kText);
        // 目标
        const std::string target = !r.spec.netValue.empty()
            ? std::string(ToString(r.spec.netKind)) + ":" + r.spec.netValue
            : (r.spec.procPattern.empty() ? "*" : r.spec.procPattern);
        p.DrawText(Font::Small, p.Fit(Font::Small, target, colTarget - 14.0f), colX[3],
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, kDim);
        p.DrawText(Font::Small, ToString(r.spec.proto), colX[4],
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, kDim);
        // 命中次数与最近命中时间
        if (r.stats.hits > 0) {
            p.DrawText(Font::Small, FmtNum(r.stats.hits), colX[5], ry + 5.0f, kText);
            p.DrawText(Font::Small, FmtAgo(r.stats.lastUsedTick, now_), colX[5], ry + 22.0f, kFaint);
        } else {
            p.DrawText(Font::Small, "-", colX[5], ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, kFaint);
        }
        // 操作按钮
        const float obx = colX[6];
        auto opBtn = [&](int id, float bx0, const char* lab, Color col) -> bool {
            const bool oh = Hover(bx0, ry + 9.0f, 28.0f, 24.0f);
            if (oh) hand_ = true;
            const bool oc = Clickable(id, bx0, ry + 9.0f, 28.0f, 24.0f);
            p.FillRoundRect(bx0, ry + 9.0f, 28.0f, 24.0f, 6.0f, oh ? kSurface2 : WithA(kSurface2, 0));
            p.DrawTextCenter(Font::Small, lab, bx0 + 14.0f, ry + 9.0f + (24.0f - p.TextHeight(Font::Small)) * 0.5f,
                             col);
            return oc;
        };
        if (opBtn(3100 + i * 8 + 2, obx, "↑", kDim)) upId = r.id;
        if (opBtn(3100 + i * 8 + 3, obx + 30.0f, "↓", kDim)) dnId = r.id;
        if (opBtn(3100 + i * 8 + 4, obx + 60.0f, "×", kDeny)) delId = r.id;
    }
    p.PopClip();
    Scrollbar(p, x + w - 9.0f, ry0, rh, contentH, rh, rulesScroll_);

    if (delId != SSN_INVALID_ID) {
        if (uiRules_.RemoveRule(delId)) {
            ++rulesVersion_;  // 规则集变化：下一帧重算冲突
            changed = true;
        }
    }
    if (upId != SSN_INVALID_ID) {
        if (uiRules_.MoveRule(upId, -1)) {
            ++rulesVersion_;
            changed = true;
        }
    }
    if (dnId != SSN_INVALID_ID) {
        if (uiRules_.MoveRule(dnId, 1)) {
            ++rulesVersion_;
            changed = true;
        }
    }
    if (changed) PushRules();
}

// ================= 设置 =================

void App::RenderSettings(Painter& p, float x, float y, float wOut, float h) {
    const float pad = 20.0f;
    // 右侧预留 16px 滚动条留白，滚动条不再压住卡片边框。
    const float w = wOut - 16.0f;
    const float innerW = w - pad * 2.0f;
    float cy = y - setScroll_;

    const float hApp = 246.0f, hData = 164.0f, hSvc = 250.0f, hStart = 118.0f, hTraffic = 122.0f,
                hBackup = 158.0f, hExport = 132.0f, hHist = 384.0f, hDb = 130.0f, hRules = 124.0f,
                hAbout = 104.0f, gap = 14.0f;
    const int limRows = std::min<int>(12, static_cast<int>(limitsList_.size()));
    const float hLim = 56.0f + static_cast<float>(std::max(1, limRows)) * 34.0f +
                       (limitsList_.size() > 12 ? 22.0f : 0.0f) + 12.0f;
    const int qRows = std::min<int>(8, static_cast<int>(quotasList_.size()));
    const float hQuota = 100.0f + static_cast<float>(std::max(1, qRows)) * 34.0f +
                         (quotasList_.size() > 8 ? 22.0f : 0.0f) + 12.0f;
    const int sRows = std::min<int>(8, static_cast<int>(schedList_.size()));
    const float hSched = 100.0f + static_cast<float>(std::max(1, sRows)) * 34.0f +
                         (schedList_.size() > 8 ? 22.0f : 0.0f) + 12.0f;
    const float total = hApp + hData + hSvc + hStart + hTraffic + hBackup + hExport + hHist + hDb + hLim +
                        hQuota + hSched + hRules + hAbout + gap * 13.0f;
    if (Hover(x, y, wOut, h)) setScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (setScroll_ < 0.0f) setScroll_ = 0.0f;
    if (setScroll_ > maxScroll) setScroll_ = maxScroll;
    cy = y - setScroll_;

    p.PushClip(x, y, wOut, h);

    auto optBtn = [&](int id, float bx, float by, float bw, float bh, const char* label, bool sel) -> bool {
        const bool hit = Hover(bx, by, bw, bh);
        if (hit) {
            hoverId_ = id;
            hand_ = true;
        }
        const bool clicked = Clickable(id, bx, by, bw, bh);
        p.FillRoundRect(bx, by, bw, bh, 8.0f, sel ? kAccent : (hit ? kSurface2 : kCard));
        if (!sel) p.StrokeRoundRect(bx, by, bw, bh, 8.0f, 1.0f, kBorder);
        p.DrawTextCenter(Font::Small, TR(label), bx + bw * 0.5f, by + (bh - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? kOnAccent : kDim);
        return clicked;
    };

    // 1. 外观与语言
    Card(p, x, cy, w, hApp);
    p.DrawText(Font::Medium, TR("外观与语言"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Body, TR("主题"), x + pad, cy + 56.0f, kText);
    if (optBtn(4040, x + pad + 72.0f, cy + 48.0f, 84.0f, 32.0f, "深色", theme_ == 0)) DoSetTheme(0);
    if (optBtn(4041, x + pad + 164.0f, cy + 48.0f, 84.0f, 32.0f, "浅色", theme_ == 1)) DoSetTheme(1);
    p.DrawText(Font::Body, TR("语言"), x + pad, cy + 100.0f, kText);
    if (optBtn(4042, x + pad + 72.0f, cy + 92.0f, 96.0f, 32.0f, "简体中文", lang_ == 0)) DoSetLang(0);
    if (optBtn(4043, x + pad + 176.0f, cy + 92.0f, 84.0f, 32.0f, "English", lang_ == 1)) DoSetLang(1);
    p.DrawTextRight(Font::Small, TR("界面偏好保存在数据目录 ui.json"), x + w - pad, cy + 100.0f, kFaint);
    p.DrawText(Font::Body, TR("界面缩放"), x + pad, cy + 150.0f, kText);
    {
        static const int kScaleVals[6] = { 0, 100, 125, 150, 175, 200 };
        static const char* const kScaleLabels[6] = { "跟随系统", "100%", "125%", "150%", "175%", "200%" };
        float bx = x + pad + 72.0f;
        for (int i = 0; i < 6; ++i) {
            const float bw = i == 0 ? 88.0f : 58.0f;
            if (optBtn(4060 + i, bx, cy + 142.0f, bw, 32.0f, kScaleLabels[i], scalePref_ == kScaleVals[i])) {
                DoSetScale(kScaleVals[i]);
            }
            bx += bw + 8.0f;
        }
        p.DrawTextRight(Font::Small, TR("跟随系统或手动缩放界面（立即生效）"), x + w - pad, cy + 150.0f, kFaint);
    }
    // 首次使用引导入口：仅重新打开引导，不改动任何已有配置。
    p.FillRect(x + pad, cy + 186.0f, innerW, 1.0f, WithA(kBorder, 170));
    {
        const std::string gs = TR("重新打开使用引导");
        const float gw = std::max(150.0f, p.TextWidth(Font::Medium, gs) + 30.0f);
        if (Button(p, 4066, x + pad, cy + 198.0f, gw, 32.0f, gs, kSurface2, kText)) OpenOnboarding();
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, TR("首次使用引导：默认动作、后台服务与域名解析"), innerW - gw - 12.0f),
                   x + pad + gw + 12.0f, cy + 198.0f + (32.0f - p.TextHeight(Font::Small)) * 0.5f, kFaint);
    }
    cy += hApp + gap;

    // 2. 数据保存位置
    Card(p, x, cy, w, hData);
    p.DrawText(Font::Medium, TR("数据保存位置"), x + pad, cy + 16.0f, kText);
    {
        const std::string cur = CurrentDataDir();
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, std::string(TR("当前保存位置：")) + cur, innerW),
                   x + pad, cy + 44.0f, kDim);
        p.DrawText(Font::Small,
                   p.Fit(Font::Small,
                         TR("包含配置、规则、历史数据库与界面偏好；更改后会复制现有数据到新目录，目标已有数据时保留目标数据。留空恢复默认目录。"),
                         innerW),
                   x + pad, cy + 64.0f, kFaint);
        const float bh = 34.0f, bGap = 8.0f;
        const float bOpenW = 104.0f, bResetW = 92.0f, bApplyW = 84.0f;
        const float bApplyX = x + w - pad - bApplyW;
        const float bResetX = bApplyX - bGap - bResetW;
        const float bOpenX = bResetX - bGap - bOpenW;
        const float fieldW = std::max(120.0f, bOpenX - bGap - (x + pad));
        TextField(p, ui::kIdDataDir, x + pad, cy + 88.0f, fieldW, bh, &dataDirInput_,
                  TR("数据文件夹绝对路径，例如 D:\\SimpleSnitchData"));
        if (Button(p, 4050, bApplyX, cy + 88.0f, bApplyW, bh, TR("应用更改"), kAccent, kOnAccent)) DoSetDataDir();
        if (Button(p, 4051, bResetX, cy + 88.0f, bResetW, bh, TR("恢复默认"), kSurface2, kText)) {
            dataDirInput_ = defaultRoot_;
            DoSetDataDir();
        }
        if (Button(p, 4052, bOpenX, cy + 88.0f, bOpenW, bh, TR("打开文件夹"), kSurface2, kText)) {
            OpenFolderInExplorer(cur);
        }
        const std::string msg = dataDirMsg_.empty() ? TR("默认目录随系统用户配置保存；修改后立即生效并持久化。") : dataDirMsg_;
        p.DrawText(Font::Small, p.Fit(Font::Small, msg, innerW), x + pad, cy + 132.0f,
                   dataDirMsg_.empty() ? kFaint : kDim);
    }
    cy += hData + gap;

    // 3. 后台服务
    Card(p, x, cy, w, hSvc);
    p.DrawText(Font::Medium, TR("后台服务"), x + pad, cy + 16.0f, kText);
    {
        const char* stKey = "未知";
        Color sc = kWarn;
        switch (svcState_) {
        case 0: stKey = "未安装"; sc = kFaint; break;
        case 1: stKey = "已停止"; sc = kDeny; break;
        case 2: stKey = "运行中"; sc = kAllow; break;
        case 3: stKey = "切换中"; sc = kWarn; break;
        default: break;
        }
        const std::string st = std::string(TR("服务状态：")) + TR(stKey);
        const float sw = p.TextWidth(Font::Small, st) + 32.0f;
        p.FillRoundRect(x + w - pad - sw, cy + 12.0f, sw, 24.0f, 12.0f, WithA(sc, 30));
        p.FillCircle(x + w - pad - sw + 13.0f, cy + 24.0f, 3.0f, sc);
        p.DrawText(Font::Small, st, x + w - pad - sw + 22.0f, cy + 17.0f, sc);
    }
    {
        const bool conn = remote_ && client_.Connected();
        const bool okAll = conn && model_.backendState == 0 && model_.trafficError.empty() && !serviceMismatch_;
        std::string l1 = std::string(TR("运行状态："));
        if (serviceMismatch_)
            l1 += TR("服务版本与界面不一致，请在下方重新安装服务");
        else if (conn)
            l1 += okAll ? TR("后台服务已连接，运行正常") : TR("后台服务已连接，部分功能异常（见下）");
        else
            l1 += TR("本机模式（未连接后台服务）");
        p.DrawText(Font::Small, p.Fit(Font::Small, l1, innerW), x + pad, cy + 48.0f,
                   okAll ? kAllow : (conn ? kWarn : kDim));
        const std::string l2 = std::string(TR("拦截后端：")) +
                               (model_.backendName.empty() ? std::string("-") : model_.backendName) + " · " +
                               BackendHint(model_.backendState);
        p.DrawText(Font::Small, p.Fit(Font::Small, l2, innerW), x + pad, cy + 68.0f,
                   model_.backendState == 0 ? kDim : kWarn);
        std::string l3 = std::string(TR("流量采集：")) +
                         (model_.trafficName.empty() ? std::string("-") : model_.trafficName) + " · " +
                         (model_.trafficError.empty() ? TR("运行中")
                                                      : (std::string(TR("不可用：")) + model_.trafficError));
        p.DrawText(Font::Small, p.Fit(Font::Small, l3, innerW), x + pad, cy + 88.0f,
                   model_.trafficError.empty() ? kDim : kDeny);
        if (!serviceVersion_.empty()) {
            const std::string lver = std::string(TR("服务版本：")) + serviceVersion_ + " · " +
                                     TR("界面版本：") + kAppVersion;
            p.DrawText(Font::Small, p.Fit(Font::Small, lver, innerW), x + pad, cy + 108.0f,
                       serviceMismatch_ ? kWarn : kFaint);
        }
    }
    p.DrawText(Font::Small, TR("方案 A：后台服务以 SYSTEM 运行（WFP 拦截 + ETW 流量采集），界面普通权限连接，日常不再弹 UAC。"),
               x + pad, cy + 132.0f, kFaint);
    p.DrawText(Font::Small, TR("服务数据目录：C:\\ProgramData\\SimpleSnitch（首次安装会自动迁移用户目录数据）"), x + pad,
               cy + 150.0f, kFaint);
    {
        const bool installed = svcState_ != 0;
        const std::string s1 = installed ? TR("更新并重启服务") : TR("安装并启动服务");
        const std::string s2 = TR("卸载服务"), s3 = TR("以管理员重启");
        const float w1 = std::max(140.0f, p.TextWidth(Font::Medium, s1) + 30.0f);
        const float w2 = std::max(88.0f, p.TextWidth(Font::Medium, s2) + 30.0f);
        const float w3 = std::max(132.0f, p.TextWidth(Font::Medium, s3) + 30.0f);
        if (Button(p, 4001, x + pad, cy + 178.0f, w1, 32.0f, s1, kAccent, kOnAccent)) {
            LaunchElevated(L"--install-service");
        }
        float bx2 = x + pad + w1 + 8.0f;
        if (installed) {
            if (Button(p, 4002, bx2, cy + 178.0f, w2, 32.0f, s2, kDeny, kDeny, true)) {
                LaunchElevated(L"--uninstall-service");
            }
            bx2 += w2 + 8.0f;
        }
        if (!model_.elevated) {
            if (Button(p, 4003, bx2, cy + 178.0f, w3, 32.0f, s3, kText, kDim, true)) {
                std::string err;
                if (RelaunchElevated(&err)) quit_ = true;
                else Toast(err.empty() ? TR("取消") : err);
            }
        }
    }
    if (!setMsg_.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, setMsg_, innerW - 20.0f), x + pad, cy + 222.0f, kDim);
    }
    cy += hSvc + gap;

    // 3. 启动与行为
    Card(p, x, cy, w, hStart);
    p.DrawText(Font::Medium, TR("启动与行为"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Body, TR("开机自启（最小化到托盘）"), x + pad, cy + 48.0f, kText);
    bool aon = autoOn_;
    bool achg = false;
    Toggle(p, 4010, x + w - pad - 38.0f, cy + 48.0f, aon, &achg);
    if (achg) {
        std::string err;
        if (!SetAutostart(!aon, &err)) {
            Toast(std::string(TR("开机自启设置失败：")) + err);
            autoTick_ = 0;
        } else {
            autoOn_ = !aon;
            autoTick_ = 0;
            Toast(!aon ? TR("已开启开机自启") : TR("已关闭开机自启"));
        }
    }
    p.DrawText(Font::Small, TR("快捷键   F8 暂停 / 继续      F9 静默      F10 应急放行 30 秒"), x + pad, cy + 82.0f,
               kFaint);
    cy += hStart + gap;

    // 4. 流量与解析
    Card(p, x, cy, w, hTraffic);
    p.DrawText(Font::Medium, TR("流量统计与域名解析"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Body, TR("解析 IP 域名（仅读取本机 DNS 缓存，不联网查询）"), x + pad, cy + 48.0f, kText);
    bool ron = model_.resolveHostnames;
    bool rchg = false;
    Toggle(p, 4011, x + w - pad - 38.0f, cy + 48.0f, ron, &rchg);
    if (rchg) DoSetResolve(!ron);
    p.DrawText(Font::Small,
               p.Fit(Font::Small,
                     TR("开启后目标与连接页显示域名；关闭后只显示 IP 并停止轮询 DNS 缓存，占用更低。只读本机缓存，不发起网络请求。"),
                     innerW),
               x + pad, cy + 78.0f, kDim);
    {
        std::string info = std::string(TR("流量源 ")) +
                           (model_.trafficName.empty() ? std::string("-") : model_.trafficName) +
                           TR(" · 已解析域名 ") + FmtNum(model_.dnsHosts) + TR(" 个");
        if (model_.trafficDropped > 0) info += std::string(TR(" · 采集丢弃 ")) + FmtNum(model_.trafficDropped);
        if (model_.resolveHostnames && !model_.dnsError.empty()) info += " · " + model_.dnsError;
        else if (model_.resolveHostnames && model_.dnsHosts == 0) info += TR(" · 本机 DNS 缓存暂无记录");
        p.DrawText(Font::Small, p.Fit(Font::Small, info, innerW), x + pad, cy + 98.0f, kFaint);
    }
    cy += hTraffic + gap;

    // 5. 数据备份与恢复
    Card(p, x, cy, w, hBackup);
    p.DrawText(Font::Medium, TR("数据备份与恢复"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Small, TR("备份包含配置、规则、放行记录与长期历史数据库；恢复会覆盖当前数据（需再次点击确认）。"),
               x + pad, cy + 44.0f, kDim);
    {
        const float bw = 82.0f, bgap = 8.0f;
        const float restoreX = x + w - pad - bw;
        const float backupX = restoreX - bw - bgap;
        const float fieldW = innerW - (bw * 2.0f + bgap) - 12.0f;
        TextField(p, ui::kIdBackupPath, x + pad, cy + 72.0f, fieldW, 34.0f, &backupPath_,
                  TR("备份文件路径，例如 C:\\backup.pssnbak"));
        if (Button(p, 4044, backupX, cy + 72.0f, bw, 34.0f, TR("备份"), kAccent, kOnAccent)) DoBackup();
        const bool armed = restoreArmed_ && now_ <= restoreArmUntil_;
        if (Button(p, 4045, restoreX, cy + 72.0f, bw, 34.0f, armed ? TR("确认恢复") : TR("恢复"),
                   armed ? kDeny : kDeny, kDeny, !armed)) {
            DoRestore();
        }
    }
    if (!dataMsg_.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, dataMsg_, innerW), x + pad, cy + 120.0f, kDim);
    } else {
        p.DrawText(Font::Small, TR("命令行同样支持：SimpleSnitch.exe --backup <文件> / --restore <文件>"), x + pad,
                   cy + 120.0f, kFaint);
    }
    cy += hBackup + gap;

    // 6. 导出统计
    Card(p, x, cy, w, hExport);
    p.DrawText(Font::Medium, TR("导出统计"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Small, TR("导出当前会话的汇总、应用、目标、端口与连接统计，CSV 带 UTF-8 BOM 可直接用 Excel 打开。"),
               x + pad, cy + 44.0f, kDim);
    {
        const float bw = 92.0f, bgap = 8.0f;
        const float jsonX = x + w - pad - bw;
        const float csvX = jsonX - bw - bgap;
        const float fieldW = innerW - (bw * 2.0f + bgap) - 12.0f;
        TextField(p, ui::kIdExportPath, x + pad, cy + 72.0f, fieldW, 34.0f, &exportPath_,
                  TR("导出文件路径，例如 C:\\stats.csv"));
        if (Button(p, 4046, csvX, cy + 72.0f, bw, 34.0f, TR("导出 CSV"), kSurface2, kText)) DoExport(false);
        if (Button(p, 4047, jsonX, cy + 72.0f, bw, 34.0f, TR("导出 JSON"), kSurface2, kText)) DoExport(true);
    }
    if (!exportMsg_.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, exportMsg_, innerW), x + pad, cy + 112.0f, kDim);
    }
    cy += hExport + gap;

    // 7. 长期历史
    Card(p, x, cy, w, hHist);
    p.DrawText(Font::Medium, TR("长期历史"), x + pad, cy + 16.0f, kText);
    p.DrawTextRight(Font::Small, TR("SQLite · 永久保留 · 不自动删除数据"), x + w - pad, cy + 19.0f, kFaint);
    if (!model_.histReady) {
        p.DrawTextCenter(Font::Small, TR("历史数据库未就绪"), x + w * 0.5f, cy + 110.0f, kFaint);
    } else {
        p.DrawText(Font::Small,
                   std::string(TR("已保存 ")) + std::to_string(model_.histDays) + TR(" 天 · 占用 ") +
                       FmtBytes(model_.histDbBytes),
                   x + pad, cy + 44.0f, kDim);
        p.DrawText(Font::Small,
                   std::string(TR("今日 ")) + FmtBytes(model_.todayRx + model_.todayTx) + TR(" · 近 7 天 ") +
                       FmtBytes(model_.weekRx + model_.weekTx) + TR(" · 近 30 天 ") +
                       FmtBytes(model_.monthRx + model_.monthTx),
                   x + pad, cy + 64.0f, kDim);
        p.DrawText(Font::Small,
                   p.Fit(Font::Small,
                         std::string(TR("历史表行数：")) + TR("日 ") + FmtNum(model_.histDays) + TR(" · ") +
                             TR("小时 ") + FmtNum(model_.histHourRows) + TR(" · ") + TR("分钟 ") +
                             FmtNum(model_.histMinuteRows) + TR(" · ") + TR("应用 ") +
                             FmtNum(model_.histAppRows) + TR(" · ") + TR("目标 ") +
                             FmtNum(model_.histTargetRows) + TR(" · ") + TR("端口 ") +
                             FmtNum(model_.histPortRows),
                         innerW),
                   x + pad, cy + 84.0f, kFaint);
        const int hn = static_cast<int>(std::min(model_.histDailyRx.size(), model_.histDailyTx.size()));
        const float gx = x + pad, gy = cy + 106.0f, gw = innerW, gh = 78.0f;
        for (int i = 0; i <= 2; ++i) {
            const float ly = gy + gh * static_cast<float>(i) / 2.0f;
            p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, 140));
        }
        if (hn >= 1) {
            std::vector<float> rx, tx;
            float peak = 0.0f;
            for (int i = 0; i < hn; ++i) {
                rx.push_back(static_cast<float>(model_.histDailyRx[static_cast<std::size_t>(i)]));
                tx.push_back(static_cast<float>(model_.histDailyTx[static_cast<std::size_t>(i)]));
                peak = std::max(peak, rx.back());
                peak = std::max(peak, tx.back());
            }
            if (peak > 0.0f) {
                if (hn == 1) {
                    // 只有今天一天：画一对柱子，避免空白等待次日。
                    const float bw = 20.0f;
                    const float hRx = std::max(3.0f, gh * rx[0] / (peak * 1.1f));
                    const float hTx = std::max(3.0f, gh * tx[0] / (peak * 1.1f));
                    const float bx = gx + gw - bw * 2.0f - 12.0f;
                    p.FillRoundRect(bx, gy + gh - hRx, bw, hRx, 3.0f, kAccent);
                    p.FillRoundRect(bx + bw + 8.0f, gy + gh - hTx, bw, hTx, 3.0f, kTeal);
                } else {
                    p.AreaChart(gx, gy, gw, gh, rx.data(), tx.data(), hn, peak * 1.1f, kAccent, kTeal);
                }
            } else {
                p.DrawTextCenter(Font::Small, TR("暂无历史数据"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
            }
            p.DrawText(Font::Small, TR("近 30 天每日流量（下载 / 上传）"), gx, gy + gh + 4.0f, kFaint);
        } else {
            p.DrawTextCenter(Font::Small, TR("正在积累历史数据…"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
        }
        const float rangeY = cy + 220.0f;
        TextField(p, ui::kIdHistRange, x + pad, rangeY, innerW, 32.0f, &histCsvRange_,
                  TR("导出日期范围 YYYY-MM-DD~YYYY-MM-DD（留空按当前统计周期）"), true);
        const float hy = cy + 262.0f;
        const float bW = 132.0f;
        TextField(p, ui::kIdCsvDir, x + pad, hy, innerW - bW - 10.0f, 34.0f, &csvDir_,
                  TR("CSV 导出目录（留空默认：数据目录\\history_csv）"), true);
        if (Button(p, 4055, x + w - pad - bW, hy, bW, 34.0f, TR("导出历史 CSV"), kSurface2, kText)) {
            DoExportHistory();
        }
        const std::string hm = histExportMsg_.empty()
                                   ? TR("导出 daily / apps / targets / ports / recent_conns，CSV 带 UTF-8 BOM")
                                   : histExportMsg_;
        p.DrawText(Font::Small, p.Fit(Font::Small, hm, innerW), x + pad, hy + 42.0f,
                   histExportMsg_.empty() ? kFaint : kDim);
        // 按当前筛选导出：只导出选定范围，并把对应列表页的搜索词与行筛选词一起下发。
        {
            const float fy = hy + 70.0f;
            static const char* const kScope[4] = { "全部", "应用", "目标", "端口" };
            float bx = x + pad;
            p.DrawText(Font::Small, TR("筛选范围"), bx, fy + 8.0f, kDim);
            bx += 62.0f;
            for (int i = 0; i < 4; ++i) {
                if (optBtn(4080 + i, bx, fy, 58.0f, 30.0f, kScope[i], expScope_ == i)) {
                    expScope_ = i;
                    SaveUiPrefs();
                }
                bx += 66.0f;
            }
            const float bW2 = 148.0f;
            if (Button(p, 4085, x + w - pad - bW2, fy, bW2, 30.0f, TR("按当前筛选导出"), kAccent, kOnAccent)) {
                DoExportHistoryFiltered();
            }
            const std::string flt = std::string(TR("将使用对应页面的搜索词与「仅显示 / 排除」筛选词；选「全部」时不做筛选"));
            p.DrawText(Font::Small, p.Fit(Font::Small, flt, std::max(60.0f, x + w - pad - bW2 - 12.0f - bx)),
                       bx, fy + 8.0f, kFaint);
        }
    }
    cy += hHist + gap;

    // 数据库维护
    Card(p, x, cy, w, hDb);
    p.DrawText(Font::Medium, TR("数据库维护"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Body, TR("自动压缩数据库（仅回收空闲页，不删除任何历史数据）"), x + pad, cy + 48.0f, kText);
    {
        bool con = model_.dbAutoCompress;
        bool cchg = false;
        Toggle(p, 4012, x + w - pad - 38.0f, cy + 48.0f, con, &cchg);
        if (cchg) DoSetDbCompress(!con);
    }
    if (Button(p, 4057, x + pad, cy + 78.0f, 120.0f, 32.0f, TR("立即压缩"), kSurface2, kText)) {
        DoCompactDb();
    }
    {
        const std::string dm = dbCompressMsg_.empty()
                                   ? TR("自动压缩在每日切换时回收空闲页；关闭后不执行任何自动压缩。")
                                   : dbCompressMsg_;
        p.DrawText(Font::Small, p.Fit(Font::Small, dm, innerW - 140.0f), x + pad + 132.0f, cy + 86.0f,
                   dbCompressMsg_.empty() ? kFaint : kDim);
    }
    cy += hDb + gap;

    // 限速规则集中管理
    Card(p, x, cy, w, hLim);
    p.DrawText(Font::Medium, TR("限速规则管理"), x + pad, cy + 16.0f, kText);
    p.DrawTextRight(Font::Small,
                    std::string(TR("共 ")) + std::to_string(limitsList_.size()) + TR(" 条 · 应用 / 目标 / 端口"),
                    x + w - pad, cy + 19.0f, kFaint);
    if (limitsList_.empty()) {
        p.DrawTextCenter(Font::Small, TR("暂无限速规则（可在应用 / 目标 / 端口页右键设置）"), x + w * 0.5f,
                         cy + 54.0f, kFaint);
    } else {
        static const char* const kKind[3] = { "应用", "目标", "端口" };
        const Color kCol[3] = { kAccent, kTeal, kWarn };
        const int showRows = std::min<int>(12, static_cast<int>(limitsList_.size()));
        for (int i = 0; i < showRows; ++i) {
            const LimitRow& l = limitsList_[static_cast<std::size_t>(i)];
            const float ry = cy + 44.0f + static_cast<float>(i) * 34.0f;
            const int kk = (l.kind >= 0 && l.kind < 3) ? l.kind : 0;
            p.FillRoundRect(x + pad, ry + 4.0f, 44.0f, 22.0f, 11.0f, WithA(kCol[kk], 36));
            p.DrawTextCenter(Font::Small, TR(kKind[kk]), x + pad + 22.0f, ry + 8.0f, kCol[kk]);
            p.DrawText(Font::Body, p.Fit(Font::Body, l.key, 250.0f), x + pad + 56.0f, ry + 4.0f, kText);
            const std::string lv = std::string("↓") +
                                   (l.rx > 0 ? std::to_string(l.rx) : std::string("∞")) + " ↑" +
                                   (l.tx > 0 ? std::to_string(l.tx) : std::string("∞")) + " KB/s";
            p.DrawText(Font::Small, lv, x + pad + 330.0f, ry + 8.0f, kDim);
            if (l.hits > 0) {
                p.DrawText(Font::Small, std::string(TR("命中 ")) + std::to_string(l.hits), x + pad + 470.0f,
                           ry + 8.0f, kWarn);
            }
            if (Button(p, 4200 + i * 2, x + w - pad - 136.0f, ry + 2.0f, 64.0f, 28.0f, TR("编辑"), kSurface2,
                       kText)) {
                const std::string key = l.key;
                OpenLimitDialog(l.kind, key, key, l.rx, l.tx, l.hits);
            }
            if (Button(p, 4201 + i * 2, x + w - pad - 64.0f, ry + 2.0f, 64.0f, 28.0f, TR("删除"), kDeny, kDeny,
                       true)) {
                const int kind = l.kind;
                const std::string key = l.key;
                DoSetLimit(kind, key, 0, 0);
                limitsTick_ = 0;
            }
        }
        if (limitsList_.size() > 12) {
            p.DrawText(Font::Small,
                       std::string(TR("另有 ")) + std::to_string(limitsList_.size() - 12) + TR(" 条，可在对应页面右键编辑"),
                       x + pad, cy + 44.0f + 12.0f * 34.0f + 4.0f, kFaint);
        }
    }
    cy += hLim + gap;

    // 流量配额集中管理
    Card(p, x, cy, w, hQuota);
    p.DrawText(Font::Medium, TR("流量配额"), x + pad, cy + 16.0f, kText);
    p.DrawTextRight(Font::Small,
                    std::string(TR("共 ")) + std::to_string(quotasList_.size()) + TR(" 条 · 已超限 ") +
                        std::to_string(model_.quotaOver) + TR(" 条"),
                    x + w - pad, cy + 19.0f, model_.quotaOver > 0 ? kDeny : kFaint);
    p.DrawText(Font::Small,
               p.Fit(Font::Small, TR("按应用或目标 IP 限制日 / 月流量（收发合计）；超限可静默拒绝或仅告警。"), innerW),
               x + pad, cy + 42.0f, kFaint);
    if (Button(p, 4300, x + pad, cy + 62.0f, 112.0f, 28.0f, TR("新建配额"), kAccent, kOnAccent)) {
        OpenQuotaDialog(0, std::string(), std::string(), 0, 0, 0, true);
    }
    if (quotasList_.empty()) {
        p.DrawText(Font::Small, TR("暂无配额（点击「新建配额」或在应用 / 目标页右键设置）"), x + pad,
                   cy + 104.0f, kFaint);
    } else {
        static const char* const kQKind[2] = { "应用", "目标" };
        const Color kQCol[2] = { kAccent, kTeal };
        const float keyX = x + pad + 56.0f;
        const float keyW = std::min(320.0f, std::max(120.0f, innerW - 560.0f));
        const float dayX = keyX + keyW + 12.0f;
        const float monX = dayX + 108.0f;
        const float stX = monX + 108.0f;
        for (int i = 0; i < qRows; ++i) {
            const QuotaRow& q = quotasList_[static_cast<std::size_t>(i)];
            const float ry = cy + 100.0f + static_cast<float>(i) * 34.0f;
            const int kk = (q.kind == 1) ? 1 : 0;
            const bool over = (q.state == static_cast<int>(kQuotaOver));
            if (over) p.FillRoundRect(x + pad - 6.0f, ry, innerW + 12.0f, 32.0f, 8.0f, WithA(kDeny, 22));
            p.FillRoundRect(x + pad, ry + 4.0f, 44.0f, 22.0f, 11.0f, WithA(kQCol[kk], 36));
            p.DrawTextCenter(Font::Small, TR(kQKind[kk]), x + pad + 22.0f, ry + 8.0f, kQCol[kk]);
            p.DrawText(Font::Body, p.Fit(Font::Body, q.key, keyW), keyX, ry + 4.0f, over ? kDeny : kText);
            p.DrawText(Font::Small,
                       (q.day > 0 ? FmtBytes(q.usedDay) + " / " + FmtBytes(q.day) : std::string(TR("不限"))),
                       dayX, ry + 8.0f, kDim);
            p.DrawText(Font::Small,
                       (q.month > 0 ? FmtBytes(q.usedMonth) + " / " + FmtBytes(q.month)
                                    : std::string(TR("不限"))),
                       monX, ry + 8.0f, kDim);
            const std::string st = !q.enabled ? TR("已停用")
                                              : (over ? (std::string(TR("已超限")) +
                                                         (q.hits > 0 ? " ×" + std::to_string(q.hits)
                                                                     : std::string()))
                                                      : (q.state == static_cast<int>(kQuotaOk) ? TR("正常")
                                                                                               : TR("未配置")));
            p.DrawText(Font::Small, p.Fit(Font::Small, st, 84.0f), stX, ry + 8.0f,
                       over ? kDeny : (q.enabled ? kDim : kFaint));
            if (Button(p, 4310 + i * 2, x + w - pad - 136.0f, ry + 2.0f, 64.0f, 28.0f, TR("编辑"), kSurface2,
                       kText)) {
                const std::string key = q.key;
                OpenQuotaDialog(q.kind, key, key, q.day, q.month, q.action, q.enabled);
            }
            if (Button(p, 4311 + i * 2, x + w - pad - 64.0f, ry + 2.0f, 64.0f, 28.0f, TR("删除"), kDeny, kDeny,
                       true)) {
                const int kind = q.kind;
                const std::string key = q.key;
                DoSetQuota(kind, key, 0, 0, q.action, false);  // 两者皆 0 且 enabled=false = 删除
            }
        }
        if (quotasList_.size() > 8) {
            p.DrawText(Font::Small,
                       std::string(TR("另有 ")) + std::to_string(quotasList_.size() - 8) + TR(" 条未显示"),
                       x + pad, cy + 100.0f + 8.0f * 34.0f + 4.0f, kFaint);
        }
    }
    cy += hQuota + gap;

    // 定时 / 条件模式集中管理
    Card(p, x, cy, w, hSched);
    p.DrawText(Font::Medium, TR("定时模式"), x + pad, cy + 16.0f, kText);
    {
        const std::string sc = std::string(TR("共 ")) + std::to_string(schedList_.size()) + TR(" 条 · 网络环境：") +
                               TR(NetEnvLabel(static_cast<int>(model_.netEnv)));
        p.DrawTextRight(Font::Small, sc, x + w - pad, cy + 19.0f, kFaint);
    }
    p.DrawText(Font::Small,
               p.Fit(Font::Small, TR("命中条件时临时覆盖全局模式，条件不满足后自动恢复；多条同时命中取第一条。"), innerW),
               x + pad, cy + 42.0f, kFaint);
    if (Button(p, 4400, x + pad, cy + 62.0f, 112.0f, 28.0f, TR("新建定时规则"), kAccent, kOnAccent)) {
        OpenSchedDialog(-1);
    }
    if (schedList_.empty()) {
        p.DrawText(Font::Small, TR("暂无定时规则（点击「新建定时规则」添加）"), x + pad, cy + 104.0f, kFaint);
    } else {
        static const char* const kDayCh[7] = { "一", "二", "三", "四", "五", "六", "日" };
        const float nameX = x + pad;
        const float nameW = std::min(200.0f, std::max(100.0f, innerW - 620.0f));
        const float modeX = nameX + nameW + 12.0f;
        const float daysX = modeX + 96.0f;
        const float timeX = daysX + 118.0f;
        const float netX = timeX + 112.0f;
        for (int i = 0; i < sRows; ++i) {
            const SchedRow& s = schedList_[static_cast<std::size_t>(i)];
            const float ry = cy + 100.0f + static_cast<float>(i) * 34.0f;
            if (s.active) p.FillRoundRect(x + pad - 6.0f, ry, innerW + 12.0f, 32.0f, 8.0f, WithA(kAccent, 20));
            p.DrawText(Font::Body, p.Fit(Font::Body, s.name, nameW), nameX, ry + 4.0f,
                       s.enabled ? kText : kFaint);
            p.DrawText(Font::Small, ModeName(s.mode), modeX, ry + 8.0f, kDim);
            std::string ds;
            for (int d = 0; d < 7; ++d) {
                if (!((s.days >> d) & 1u)) continue;
                ds += TR(kDayCh[d]);
            }
            if (ds.empty()) ds = TR("每天");
            p.DrawText(Font::Small, p.Fit(Font::Small, ds, 110.0f), daysX, ry + 8.0f, kDim);
            char tb[32];
            std::snprintf(tb, sizeof(tb), "%02d:%02d - %02d:%02d", s.startMin / 60, s.startMin % 60,
                          s.endMin / 60, s.endMin % 60);
            p.DrawText(Font::Small, tb, timeX, ry + 8.0f, kDim);
            p.DrawText(Font::Small, TR(NetEnvLabel(s.net)), netX, ry + 8.0f, kDim);
            const std::string st = !s.enabled ? TR("已停用") : (s.active ? TR("生效中") : TR("未命中"));
            p.DrawText(Font::Small, st, netX + 52.0f, ry + 8.0f,
                       s.active ? kAccent : (s.enabled ? kFaint : kFaint));
            if (Button(p, 4410 + i * 2, x + w - pad - 136.0f, ry + 2.0f, 64.0f, 28.0f, TR("编辑"), kSurface2,
                       kText)) {
                OpenSchedDialog(i);
            }
            if (Button(p, 4411 + i * 2, x + w - pad - 64.0f, ry + 2.0f, 64.0f, 28.0f, TR("删除"), kDeny, kDeny,
                       true)) {
                schedList_.erase(schedList_.begin() + i);
                PushSchedules();
                break;
            }
        }
        if (schedList_.size() > 8) {
            p.DrawText(Font::Small,
                       std::string(TR("另有 ")) + std::to_string(schedList_.size() - 8) + TR(" 条未显示"),
                       x + pad, cy + 100.0f + 8.0f * 34.0f + 4.0f, kFaint);
        }
    }
    cy += hSched + gap;

    // 8. 规则导入导出
    Card(p, x, cy, w, hRules);
    p.DrawText(Font::Medium, TR("规则导入导出"), x + pad, cy + 16.0f, kText);
    TextField(p, ui::kIdIoPath, x + pad, cy + 48.0f, innerW - 160.0f, 34.0f, &ioPath_,
              TR("JSON 文件路径，例如 C:\\rules.json"));
    if (Button(p, 4020, x + w - pad - 74.0f, cy + 48.0f, 74.0f, 34.0f, TR("导出"), kSurface2, kText)) {
        if (ioPath_.empty()) Toast(TR("请先填写文件路径"));
        else {
            std::string err;
            if (Transfer::ExportRules(uiRules_, ioPath_, &err)) Toast(std::string(TR("已导出到 ")) + ioPath_);
            else Toast(std::string(TR("导出失败：")) + err);
        }
    }
    if (Button(p, 4021, x + w - pad - 74.0f - 80.0f, cy + 48.0f, 74.0f, 34.0f, TR("导入"), kSurface2, kText)) {
        if (ioPath_.empty()) Toast(TR("请先填写文件路径"));
        else {
            const ImportStat st = Transfer::ImportRules(&uiRules_, ioPath_, false);
            if (st.ok) {
                ++rulesVersion_;  // 规则集变化：规则页冲突扫描缓存失效
                PushRules();
                Toast(std::string(TR("导入 +")) + std::to_string(st.added) + TR(" 条，跳过重复 ") +
                      std::to_string(st.skippedDup));
            } else {
                Toast(std::string(TR("导入失败：")) + st.error);
            }
        }
    }
    p.DrawText(Font::Small, TR("导出为 JSON；导入按「同名同目标」合并，不会覆盖现有规则。"), x + pad, cy + 92.0f,
               kFaint);
    cy += hRules + gap;

    // 9. 关于
    Card(p, x, cy, w, hAbout);
    p.DrawText(Font::Medium, TR("关于"), x + pad, cy + 16.0f, kText);
    p.DrawText(Font::Small, TR("SimpleSnitch 0.5 · 纯 SDL3 自绘界面 · WFP 拦截 + ETW 流量统计"), x + pad, cy + 46.0f,
               kDim);
    p.DrawText(Font::Small, p.Fit(Font::Small, std::string(TR("数据目录：")) + CurrentDataDir(), innerW), x + pad,
               cy + 66.0f, kFaint);
    p.DrawText(Font::Small, "SDL3 + SDL3_ttf + nlohmann-json + SQLite3", x + pad, cy + 84.0f, kFaint);

    p.PopClip();
    Scrollbar(p, x + wOut - 9.0f, y, h, total, h, setScroll_);
}

// ================= 诊断 =================

void App::RenderDiagnostics(Painter& p, float x, float y, float wOut, float h) {
    const float gap = 14.0f;
    const float pad = 20.0f;
    // 右侧预留 16px 滚动条留白，滚动条不压住卡片边框。
    const float w = wOut - 16.0f;
    const float innerW = w - pad * 2.0f;
    const bool loaded = diagLoaded_;
    const bool hasInfo = loaded && diag_.ok;
    const int checkCount = hasInfo ? static_cast<int>(diag_.checks.size()) : 0;

    const float hTool = 110.0f;
    const float hChecks =
        hasInfo ? (48.0f + static_cast<float>(std::max(1, checkCount)) * 48.0f + 12.0f) : 104.0f;
    const float hBackend = 148.0f + (diag_.backendError.empty() ? 0.0f : 20.0f);
    const float hTraffic = 110.0f + (diag_.trafficError.empty() ? 0.0f : 20.0f);
    const float hRules = 138.0f;
    const float hHistory = 138.0f;
    const float hPaths = 138.0f;
    float total = hTool + gap + hChecks;
    if (hasInfo) {
        // 7 个卡片后各有一次 cy += ... + gap，滚动上限需把全部 gap 计入，
        // 否则最后一张卡片底部约 2*gap（28px）永远滚不到。
        total += (hBackend + gap) + (hTraffic + gap) + (hRules + gap) + (hHistory + gap) +
                 (hPaths + 2.0f * gap);
    }

    if (Hover(x, y, wOut, h)) diagScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (diagScroll_ < 0.0f) diagScroll_ = 0.0f;
    if (diagScroll_ > maxScroll) diagScroll_ = maxScroll;
    float cy = y - diagScroll_;

    p.PushClip(x, y, wOut, h);

    auto line = [&](float ly, const std::string& s, Color c) {
        p.DrawText(Font::Small, p.Fit(Font::Small, s, innerW), x + pad, ly, c);
    };
    auto yn = [](bool b) -> std::string { return b ? TR("是") : TR("否"); };

    // 1. 工具栏：标题、版本与操作按钮
    Card(p, x, cy, w, hTool);
    p.DrawText(Font::Medium, TR("诊断与自检"), x + pad, cy + 14.0f, kText);
    std::string sub;
    if (hasInfo) {
        sub = TR("界面/服务版本 v") + (diag_.version.empty() ? std::string(kAppVersion) : diag_.version) +
              TR(" · 快照协议 v") + std::to_string(diag_.snapshotVersion) +
              (remote_ ? TR(" · 远程服务模式") : TR(" · 本机模式"));
        if (diag_.demo) sub += TR(" · 演示模式");
        if (diag_.elevated) sub += TR(" · 管理员权限");
    } else {
        sub = TR("运行自检、后端/采集/历史库状态与数据路径");
    }
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, innerW), x + pad, cy + 40.0f, kFaint);
    {
        float bx = x + pad;
        auto tbBtn = [&](int id, const std::string& label, Color bg, Color fg, bool ghost) -> bool {
            const float bw = std::max(88.0f, p.TextWidth(Font::Medium, label) + 28.0f);
            if (bx + bw > x + w - pad) return false;  // 极窄宽度保护：放不下的按钮不绘制
            const bool clicked = Button(p, id, bx, cy + 66.0f, bw, 32.0f, label, bg, fg, ghost);
            bx += bw + 8.0f;
            return clicked;
        };
        if (tbBtn(4700, TR("重新自检"), kAccent, kOnAccent, false)) {
            RequestDiagnostics();
            Toast(TR("正在重新自检…"));
        }
        if (tbBtn(4701, TR("复制诊断信息"), kSurface2, kText, false)) {
            if (diagRaw_.empty()) Toast(TR("暂无诊断信息可复制"));
            else if (SDL_SetClipboardText(diagRaw_.c_str())) Toast(TR("诊断信息已复制到剪贴板"));
            else Toast(TR("复制失败：无法写入剪贴板"));
        }
        if (tbBtn(4702, TR("打开数据目录"), kSurface2, kText, false)) {
            const std::string root = !diag_.pathRoot.empty() ? diag_.pathRoot : uiPaths_.root;
            if (root.empty()) Toast(TR("数据目录为空"));
            else OpenFolderInExplorer(root);
        }
        if (tbBtn(4703, TR("崩溃转储目录"), kSurface2, kText, false)) {
            const std::string root = !diag_.pathRoot.empty() ? diag_.pathRoot : uiPaths_.root;
            const std::string crash = root.empty() ? std::string() : root + "\\crash";
            if (crash.empty()) Toast(TR("数据目录为空"));
            else if (DirExistsUtf8(crash)) OpenFolderInExplorer(crash);
            else {
                OpenFolderInExplorer(root);
                Toast(TR("崩溃转储目录尚未创建，已打开数据目录"));
            }
        }
    }
    cy += hTool + gap;

    // 2. 自检结果
    Card(p, x, cy, w, hChecks);
    p.DrawText(Font::Medium, TR("自检结果"), x + pad, cy + 14.0f, kText);
    if (!hasInfo) {
        const std::string msg = loaded ? (diag_.msg.empty() ? TR("诊断信息获取失败") : TR(diag_.msg.c_str()))
                                       : TR("正在收集诊断信息…");
        p.FillCircle(x + pad + 6.0f, cy + 56.0f, 3.6f, loaded ? kDeny : kDim);
        p.DrawText(Font::Small, p.Fit(Font::Small, msg, innerW - 24.0f), x + pad + 20.0f, cy + 48.0f,
                   loaded ? kDeny : kDim);
    } else {
        float ry = cy + 44.0f;
        if (diag_.checks.empty()) {
            p.DrawText(Font::Small, TR("正在收集诊断信息…"), x + pad, ry + 12.0f, kDim);
        }
        for (const DiagCheck& ck : diag_.checks) {
            const Color lc = ck.level == "ok" ? kAllow : (ck.level == "warn" ? kWarn : kDeny);
            p.FillCircle(x + pad + 6.0f, ry + 13.0f, 3.6f, lc);
            p.DrawText(Font::Medium, p.Fit(Font::Medium, TR(ck.title.c_str()), innerW - 110.0f),
                       x + pad + 20.0f, ry + 2.0f, kText);
            const std::string lv =
                ck.level == "ok" ? TR("正常") : (ck.level == "warn" ? TR("警告") : TR("异常"));
            p.DrawTextRight(Font::Small, lv, x + w - pad, ry + 5.0f, lc);
            p.DrawText(Font::Small, p.Fit(Font::Small, TR(ck.detail.c_str()), innerW - 26.0f),
                       x + pad + 20.0f, ry + 23.0f, kDim);
            ry += 48.0f;
        }
    }
    cy += hChecks + gap;

    if (hasInfo) {
        // 3. 拦截后端
        Card(p, x, cy, w, hBackend);
        const Color bcol = diag_.backendRunning ? kAllow : (diag_.backendState == 1 ? kWarn : kDeny);
        p.FillCircle(x + pad + 6.0f, cy + 22.0f, 3.6f, bcol);
        p.DrawText(Font::Medium, TR("拦截后端"), x + pad + 20.0f, cy + 14.0f, kText);
        line(cy + 44.0f,
             TR("后端：") + (diag_.backendName.empty() ? std::string("-") : diag_.backendName) + " · " +
                 (diag_.backendStateText.empty() ? TR("状态未知") : TR(diag_.backendStateText.c_str())) +
                 (diag_.backendRunning ? TR("（运行中）") : TR("（未运行）")),
             diag_.backendRunning ? kDim : kWarn);
        line(cy + 64.0f,
             TR("统计：收包 ") + FmtNum(diag_.backendPkts) + TR(" · 流 ") + FmtNum(diag_.backendFlows) +
                 TR(" · 扣留 ") + FmtNum(diag_.backendHeld) + TR(" · 丢弃 ") + FmtNum(diag_.backendDropped),
             kDim);
        line(cy + 84.0f,
             TR("能力：可阻断 ") + yn(diag_.canBlock) + TR(" · 扣包 SYN ") + yn(diag_.canHoldSyn) +
                 TR(" · 决定时取 PID ") + yn(diag_.hasPidAtDecision) + TR(" · 可获取远端主机名 ") +
                 yn(diag_.hasRemoteHostname),
             kDim);
        line(cy + 104.0f,
             TR("可暂停流 ") + yn(diag_.canPauseFlow) + TR(" · 支持仅观察 ") + yn(diag_.canObserveOnly) +
                 TR(" · 需要管理员提权 ") + yn(diag_.needsElevation),
             kDim);
        if (!diag_.backendError.empty()) {
            line(cy + 124.0f, TR("错误：") + TR(diag_.backendError.c_str()), kDeny);
        }
        cy += hBackend + gap;

        // 4. 流量采集
        Card(p, x, cy, w, hTraffic);
        const Color tcol = diag_.trafficRunning ? kAllow : (diag_.trafficError.empty() ? kWarn : kDeny);
        p.FillCircle(x + pad + 6.0f, cy + 22.0f, 3.6f, tcol);
        p.DrawText(Font::Medium, TR("流量采集"), x + pad + 20.0f, cy + 14.0f, kText);
        line(cy + 44.0f,
             TR("采集源：") + (diag_.trafficSource.empty() ? std::string("-") : diag_.trafficSource) + " · " +
                 (diag_.trafficRunning ? TR("运行中") : TR("未运行")),
             diag_.trafficRunning ? kDim : kWarn);
        line(cy + 64.0f,
             TR("接收 ") + FmtBytes(diag_.trafficRx) + TR(" · 发送 ") + FmtBytes(diag_.trafficTx) +
                 TR(" · 拒绝连接 ") + FmtNum(diag_.trafficDenied) + TR(" · 丢弃 ") +
                 FmtNum(diag_.trafficDropped),
             kDim);
        if (!diag_.trafficError.empty()) {
            line(cy + 84.0f, TR("错误：") + TR(diag_.trafficError.c_str()), kDeny);
        }
        cy += hTraffic + gap;

        // 5. 规则与限速
        Card(p, x, cy, w, hRules);
        p.DrawText(Font::Medium, TR("规则与限速"), x + pad, cy + 14.0f, kText);
        {
            const std::string lab = TR("查看规则");
            const float bw = std::max(84.0f, p.TextWidth(Font::Medium, lab) + 24.0f);
            if (Button(p, 4704, x + w - pad - bw, cy + 8.0f, bw, 28.0f, lab, kSurface2, kText)) SwitchPage(6);
        }
        line(cy + 44.0f,
             TR("规则共 ") + FmtNum(diag_.rulesTotal) + TR(" 条，已启用 ") + FmtNum(diag_.rulesEnabled) +
                 TR(" 条（放行 ") + FmtNum(diag_.rulesAllow) + TR(" / 拒绝 ") + FmtNum(diag_.rulesDeny) +
                 TR(" / 询问 ") + FmtNum(diag_.rulesAsk) + "）",
             kDim);
        line(cy + 64.0f,
             TR("规则组：共 ") + FmtNum(diag_.groups) + TR(" 个，已启用 ") + FmtNum(diag_.groupsEnabled) +
                 TR(" 组"),
             kDim);
        if (diag_.rulesConflictScanSkipped) {
            line(cy + 84.0f, TR("启用规则过多，已跳过冲突扫描"), kWarn);
        } else if (diag_.rulesConflicts == 0) {
            line(cy + 84.0f, TR("未发现规则冲突或重复"), kAllow);
        } else {
            line(cy + 84.0f,
                 TR("发现 ") + FmtNum(diag_.rulesConflicts) + TR(" 处规则冲突/重复，建议前往规则页检查"),
                 kWarn);
        }
        line(cy + 104.0f,
             TR("限速规则：应用 ") + FmtNum(diag_.limitApp) + TR(" · IP ") + FmtNum(diag_.limitIp) +
                 TR(" · 端口 ") + FmtNum(diag_.limitPort) + TR(" · 累计命中 ") + FmtNum(diag_.limitHits),
             kDim);
        cy += hRules + gap;

        // 6. 历史数据库
        Card(p, x, cy, w, hHistory);
        p.FillCircle(x + pad + 6.0f, cy + 22.0f, 3.6f, diag_.histReady ? kAllow : kDeny);
        p.DrawText(Font::Medium, TR("历史数据库"), x + pad + 20.0f, cy + 14.0f, kText);
        line(cy + 44.0f,
             TR("状态：") + (diag_.histReady ? TR("已就绪") : TR("未就绪")) + TR(" · 文件大小 ") +
                 FmtBytes(diag_.histBytes) + TR(" · 已保存 ") + FmtNum(diag_.histDays) + TR(" 天记录"),
             diag_.histReady ? kDim : kDeny);
        line(cy + 64.0f,
             TR("行数：分钟 ") + FmtNum(diag_.histMinuteRows) + TR(" · 小时 ") + FmtNum(diag_.histHourRows) +
                 TR(" · 应用 ") + FmtNum(diag_.histAppRows) + TR(" · 目标 ") + FmtNum(diag_.histTargetRows) +
                 TR(" · 端口 ") + FmtNum(diag_.histPortRows),
             kDim);
        line(cy + 84.0f, TR("自动压缩：") + (diag_.histAutoCompress ? TR("已开启") : TR("已关闭")), kDim);
        line(cy + 104.0f, TR("文件：") + (diag_.histPath.empty() ? std::string("-") : diag_.histPath), kDim);
        cy += hHistory + gap;

        // 7. 数据与审计路径
        Card(p, x, cy, w, hPaths);
        p.DrawText(Font::Medium, TR("数据与审计路径"), x + pad, cy + 14.0f, kText);
        line(cy + 44.0f,
             TR("数据目录：") + (diag_.pathRoot.empty() ? std::string("-") : diag_.pathRoot), kDim);
        line(cy + 64.0f,
             TR("配置文件：") + (diag_.pathConfig.empty() ? std::string("-") : diag_.pathConfig), kDim);
        line(cy + 84.0f,
             TR("规则文件：") + (diag_.pathRules.empty() ? std::string("-") : diag_.pathRules), kDim);
        line(cy + 104.0f,
             TR("审计日志：") + (diag_.auditPath.empty() ? std::string("-") : diag_.auditPath) + "（" +
                 FmtBytes(diag_.auditBytes) + "）",
             kDim);
        cy += hPaths + gap;
    }

    p.PopClip();
    Scrollbar(p, x + wOut - 9.0f, y, h, total, h, diagScroll_);
}

// ================= 统计页（重设计：一屏概览 + 图表 + 排行） =================

void App::RenderStatsV2(Painter& p, float x, float y, float w, float h) {
    const float cw = w - 16.0f;
    const float pad = 18.0f;
    const float gap = 14.0f;
    const float barH = 44.0f;
    const bool narrow = cw < 820.0f;
    const float colW = narrow ? cw : (cw - gap) * 0.5f;
    const float cardH = 98.0f;
    const float cardW = narrow ? (cw - gap) * 0.5f : (cw - gap * 3.0f) / 4.0f;
    const float trendH = 232.0f;
    const float cmpW = narrow ? cw : (cw - gap) * 0.5f;
    const float protoH = 206.0f;
    const float rankH = 254.0f;
    const float portH = 214.0f;
    const float sessionH = 150.0f;
    const float cmpCardH = narrow ? protoH : (protoH + gap + rankH);
    const float cardsH = narrow ? cardH * 2.0f + gap : cardH;
    const float total = barH + cardsH + gap + trendH + gap + cmpCardH + gap + (narrow ? (protoH + gap) : 0.0f) +
                        (narrow ? (rankH * 2.0f + gap) : 0.0f) + (narrow ? (portH * 2.0f + gap) : portH) +
                        gap + sessionH + 16.0f;

    if (Hover(x, y, w, h)) statsScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (statsScroll_ < 0.0f) statsScroll_ = 0.0f;
    if (statsScroll_ > maxScroll) statsScroll_ = maxScroll;

    p.PushClip(x - 4.0f, y, w + 4.0f, h);
    float cy = y - statsScroll_;
    const float chipW = PeriodChip(p, x, cy + 4.0f);
    p.DrawText(Font::Small, PeriodSumText(), x + chipW + 12.0f, cy + 11.0f, kFaint);
    if (Button(p, 4100, x + cw - 96.0f, cy, 96.0f, 32.0f, TR("清空统计"), kDeny, kDeny, true)) DoReset();
    cy += barH;

    // ---- 概览卡片 ----
    const std::uint64_t periodTotal = model_.periodRx + model_.periodTx;
    const std::uint64_t todayTotal = model_.todayRx + model_.todayTx;
    const std::uint64_t rate = model_.rxRate + model_.txRate;
    auto drawCard = [&](int idx, const char* label, const std::string& value, const std::string& sub, Color c) {
        float cx;
        float ry;
        if (narrow) {
            cx = x + static_cast<float>(idx % 2) * (cardW + gap);
            ry = cy + static_cast<float>(idx / 2) * (cardH + gap);
        } else {
            cx = x + static_cast<float>(idx) * (cardW + gap);
            ry = cy;
        }
        StatCard(p, cx, ry, cardW, cardH, TR(label), value, sub, c);
    };
    drawCard(0, "当前周期流量", FmtBytes(periodTotal),
             std::string(TR("下载 ")) + FmtBytes(model_.periodRx) + TR(" · 上传 ") + FmtBytes(model_.periodTx),
             kAccent);
    drawCard(1, "今日流量", FmtBytes(todayTotal),
             std::string(TR("下载 ")) + FmtBytes(model_.todayRx) + TR(" · 上传 ") + FmtBytes(model_.todayTx),
             kTeal);
    drawCard(2, "实时速率", rate > 0 ? FmtRate(rate) : std::string("-"),
             std::string(TR("下载 ")) + FmtRate(model_.rxRate) + TR(" · 上传 ") + FmtRate(model_.txRate),
             kAllow);
    drawCard(3, "连接判决", FmtNum(model_.allowed) + " / " + FmtNum(model_.denied),
             std::string(TR("放行 / 拒绝 · 活动 ")) + FmtNum(model_.activeConns), kWarn);
    cy += cardsH + gap;

    // ---- 30 天趋势 ----
    Card(p, x, cy, cw, trendH);
    p.DrawText(Font::Medium, TR("近 30 天流量趋势"), x + pad, cy + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("每日下载 / 上传"), x + cw - pad, cy + 16.0f, kFaint);
    {
        const int hn = static_cast<int>(std::min(model_.histDailyRx.size(), model_.histDailyTx.size()));
        const float gx = x + pad, gy = cy + 48.0f, gw = cw - pad * 2.0f, gh = trendH - 48.0f - 26.0f;
        if (hn <= 0 || (model_.histTotalRx + model_.histTotalTx == 0)) {
            p.DrawTextCenter(Font::Small, TR("正在积累历史数据…"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f,
                             kFaint);
        } else {
            std::vector<float> rx, tx;
            float peak = 0.0f;
            for (int i = 0; i < hn; ++i) {
                rx.push_back(static_cast<float>(model_.histDailyRx[static_cast<std::size_t>(i)]));
                tx.push_back(static_cast<float>(model_.histDailyTx[static_cast<std::size_t>(i)]));
                peak = std::max(peak, std::max(rx.back(), tx.back()));
            }
            const float maxV = std::max(1.0f, peak * 1.15f);
            for (int i = 0; i <= 2; ++i) {
                const float ly = gy + gh * static_cast<float>(i) / 2.0f;
                p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, i == 2 ? 190 : 105));
                char mbuf[48];
                FormatBytes(static_cast<std::uint64_t>(maxV * (1.0f - static_cast<float>(i) / 2.0f)), mbuf,
                            sizeof(mbuf));
                p.DrawText(Font::Small, mbuf, gx + 4.0f, ly + 2.0f, kFaint);
            }
            p.AreaChart(gx, gy, gw, gh, rx.data(), tx.data(), hn, maxV, kAccent, kTeal);
            p.DrawText(Font::Small, TR("30 天前"), gx, gy + gh + 4.0f, kFaint);
            p.DrawTextCenter(Font::Small, TR("15 天前"), gx + gw * 0.5f, gy + gh + 4.0f, kFaint);
            p.DrawTextRight(Font::Small, TR("今天"), gx + gw, gy + gh + 4.0f, kFaint);
        }
    }
    cy += trendH + gap;

    // ---- 周期对比 ----
    Card(p, x, cy, cmpW, cmpCardH);
    p.DrawText(Font::Medium, TR("周期对比"), x + pad, cy + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("总流量 = 下载 + 上传 · 自然周以周一为起点"), x + cmpW - pad, cy + 16.0f,
                    kFaint);
    {
        struct CmpRow {
            std::string label;
            std::uint64_t curRx, curTx, prevRx, prevTx;
        };
        const CmpRow rows[3] = {
            { std::string(TR("本周（自然周）")), model_.thisWeekRx, model_.thisWeekTx, model_.lastWeekRx,
              model_.lastWeekTx },
            { std::string(TR("近 7 天")), model_.weekRx, model_.weekTx, model_.prev7Rx, model_.prev7Tx },
            { std::string(TR("近 30 天")), model_.monthRx, model_.monthTx, model_.prev30Rx, model_.prev30Tx },
        };
        const float bx = x + pad;
        const float bw = cmpW - pad * 2.0f;
        std::uint64_t maxTot = 1;
        for (const CmpRow& r : rows) {
            maxTot = std::max(maxTot, r.curRx + r.curTx);
            maxTot = std::max(maxTot, r.prevRx + r.prevTx);
        }
        for (int i = 0; i < 5; ++i) {
            const float ry = cy + 44.0f + static_cast<float>(i) * 30.0f;
            const CmpRow& r = rows[i < 3 ? i : i - 3];
            if (i < 3) {
                p.DrawText(Font::Small, r.label, bx, ry, kDim);
                const std::uint64_t cur = r.curRx + r.curTx;
                const std::uint64_t prev = r.prevRx + r.prevTx;
                p.DrawTextRight(Font::Small,
                                FmtBytes(cur) + TR(" · 上期 ") + FmtBytes(prev) +
                                    (prev > 0 ? "  " + PctStr(static_cast<double>(cur) - static_cast<double>(prev),
                                                              static_cast<double>(prev))
                                            : std::string()),
                                bx + bw, ry, kText);
                p.FillRoundRect(bx, ry + 19.0f, bw, 7.0f, 3.5f, WithA(kBorder, 170));
                if (cur > 0) {
                    p.FillRoundRect(bx, ry + 19.0f,
                                    std::max(4.0f, bw * static_cast<float>(cur) / static_cast<float>(maxTot)),
                                    7.0f, 3.5f, i == 0 ? kAccent : (i == 1 ? kTeal : kAllow));
                }
            }
        }
        const float fy = narrow ? (cy + cmpCardH - 48.0f) : (cy + protoH + gap + 14.0f);
        p.DrawText(Font::Small, TR("历史总计"), bx, fy, kDim);
        p.DrawTextRight(Font::Small,
                        FmtBytes(model_.histTotalRx + model_.histTotalTx) + TR(" · 拦截 ") +
                            FmtNum(model_.histTotalDenied) + TR(" · 今日拦截 ") + FmtNum(model_.todayDenied),
                        bx + bw, fy, kText);
        p.FillRoundRect(bx, fy + 22.0f, bw, 8.0f, 4.0f, WithA(kBorder, 170));
        const std::uint64_t ht = std::max<std::uint64_t>(1, model_.histTotalRx + model_.histTotalTx);
        const float rxW = bw * static_cast<float>(model_.histTotalRx) / static_cast<float>(ht);
        if (rxW > 0.5f) p.FillRoundRect(bx, fy + 22.0f, std::max(4.0f, rxW), 8.0f, 4.0f, kAccent);
        if (bw - rxW > 0.5f) {
            p.FillRoundRect(bx + rxW, fy + 22.0f, std::max(4.0f, bw - rxW), 8.0f, 4.0f, kTeal);
        }
    }

    // ---- 协议与判决 ----
    const float px2 = narrow ? x : (x + colW + gap);
    const float protoY = narrow ? (cy + cmpCardH + gap) : cy;
    if (narrow) {
        Card(p, x, protoY, cw, protoH);
    } else {
        Card(p, px2, protoY, colW, protoH);
    }
    const float protoX = narrow ? x : px2;
    const float protoW = narrow ? cw : colW;
    p.DrawText(Font::Medium, TR("协议与判决"), protoX + pad, protoY + 13.0f, kText);
    {
        const float bx = protoX + pad;
        const float bw = protoW - pad * 2.0f;
        const std::uint64_t sessTotal = model_.totalRx + model_.totalTx;
        const std::uint64_t tcp = model_.tcpRx + model_.tcpTx;
        const std::uint64_t udp = model_.udpRx + model_.udpTx;
        auto protoRow = [&](float ry, const char* label, std::uint64_t bytes, Color c) {
            p.DrawText(Font::Medium, label, bx, ry, kText);
            p.DrawTextRight(Font::Small,
                            FmtBytes(bytes) + "  " + PctStr(static_cast<double>(bytes), static_cast<double>(sessTotal)),
                            bx + bw, ry + 3.0f, kDim);
            p.FillRoundRect(bx, ry + 22.0f, bw, 8.0f, 4.0f, WithA(kBorder, 170));
            if (sessTotal > 0 && bytes > 0) {
                p.FillRoundRect(bx, ry + 22.0f,
                                std::max(4.0f, bw * static_cast<float>(bytes) / static_cast<float>(sessTotal)),
                                8.0f, 4.0f, c);
            }
        };
        protoRow(protoY + 44.0f, "TCP", tcp, kAccent);
        protoRow(protoY + 84.0f, "UDP", udp, kTeal);
        p.FillRect(bx, protoY + 124.0f, bw, 1.0f, WithA(kBorder, 170));
        p.DrawText(Font::Small, TR("连接判决"), bx, protoY + 134.0f, kDim);
        const std::uint64_t allow = model_.allowed;
        const std::uint64_t deny = model_.denied;
        const std::uint64_t jtot = allow + deny;
        p.DrawTextRight(Font::Small, TR("允许 ") + FmtNum(allow) + TR(" · 拒绝 ") + FmtNum(deny), bx + bw,
                        protoY + 134.0f, kFaint);
        p.FillRoundRect(bx, protoY + 156.0f, bw, 9.0f, 4.5f, WithA(kBorder, 170));
        if (jtot > 0) {
            const float allowW = bw * static_cast<float>(allow) / static_cast<float>(jtot);
            if (allowW > 0.5f) p.FillRoundRect(bx, protoY + 156.0f, std::max(4.0f, allowW), 9.0f, 4.5f, kAllow);
            if (bw - allowW > 0.5f) {
                p.FillRoundRect(bx + allowW, protoY + 156.0f, std::max(4.0f, bw - allowW), 9.0f, 4.5f, kDeny);
            }
        }
        p.DrawText(Font::Small,
                   std::string(TR("待处理 ")) + FmtNum(model_.pending) + TR(" · 已解析域名 ") +
                       FmtNum(model_.dnsHosts),
                   bx, protoY + 180.0f, kFaint);
    }

    // ---- 排行：热门应用 / 热门目标 ----
    const float rankY = narrow ? (protoY + protoH + gap) : (cy + protoH + gap);
    auto drawListCard = [&](float lx, float ly, float lw, const char* title, const char* sub,
                            const std::vector<std::pair<std::string, std::uint64_t>>& items, Color c) {
        Card(p, lx, ly, lw, rankH);
        p.DrawText(Font::Medium, TR(title), lx + pad, ly + 13.0f, kText);
        p.DrawTextRight(Font::Small, TR(sub), lx + lw - pad, ly + 16.0f, kFaint);
        if (items.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无流量数据"), lx + lw * 0.5f, ly + rankH * 0.52f, kFaint);
            return;
        }
        const std::uint64_t maxB = std::max<std::uint64_t>(1, items.front().second);
        const int n = std::min<int>(8, static_cast<int>(items.size()));
        const float bx = lx + pad;
        const float nameW = std::min(180.0f, lw * 0.38f);
        const float barX = bx + nameW + 26.0f;
        const float barW = std::max(50.0f, lw - pad * 2.0f - nameW - 26.0f - 86.0f);
        for (int i = 0; i < n; ++i) {
            const float ry = ly + 46.0f + static_cast<float>(i) * 25.0f;
            p.DrawText(Font::Small, std::to_string(i + 1), bx, ry + 5.0f, i < 3 ? kAccent : kFaint);
            p.DrawText(Font::Body, p.Fit(Font::Body, items[static_cast<std::size_t>(i)].first, nameW), bx + 20.0f,
                       ry + 2.0f, kText);
            p.FillRoundRect(barX, ry + 8.0f, barW, 7.0f, 3.5f, WithA(kBorder, 160));
            const float bw = barW * static_cast<float>(items[static_cast<std::size_t>(i)].second) /
                             static_cast<float>(maxB);
            if (bw > 0.5f) p.FillRoundRect(barX, ry + 8.0f, std::max(4.0f, bw), 7.0f, 3.5f, c);
            p.DrawTextRight(Font::Small, FmtBytes(items[static_cast<std::size_t>(i)].second), lx + lw - pad,
                            ry + 4.0f, kText);
        }
    };
    std::vector<std::pair<std::string, std::uint64_t>> apps, ips;
    for (const AppRow& a : model_.apps) apps.push_back({ a.name.empty() ? a.path : a.name, a.rx + a.tx });
    for (const IpRow& a : model_.ips) ips.push_back({ a.host.empty() ? a.ip : a.host, a.rx + a.tx });
    auto byBytes = [](const std::pair<std::string, std::uint64_t>& a,
                      const std::pair<std::string, std::uint64_t>& b) { return a.second > b.second; };
    std::sort(apps.begin(), apps.end(), byBytes);
    std::sort(ips.begin(), ips.end(), byBytes);
    drawListCard(x, rankY, narrow ? cw : colW, "热门应用", "按当前周期", apps, kAccent);
    if (narrow) {
        drawListCard(x, rankY + rankH + gap, cw, "热门目标", "按当前周期", ips, kTeal);
    } else {
        drawListCard(x + colW + gap, rankY, colW, "热门目标", "按当前周期", ips, kTeal);
    }

    // ---- 热门端口 / 活跃时段 ----
    const float portY = narrow ? (rankY + rankH * 2.0f + gap * 2.0f) : (rankY + rankH + gap);
    auto drawPortCard = [&](float lx, float ly, float lw) {
        Card(p, lx, ly, lw, portH);
        p.DrawText(Font::Medium, TR("热门端口"), lx + pad, ly + 13.0f, kText);
        p.DrawTextRight(Font::Small, std::string(TR("按端口 · ")) + PeriodLabel(period_), lx + lw - pad,
                        ly + 16.0f, kFaint);
        if (model_.ports.empty()) {
            p.DrawTextCenter(Font::Small, TR("暂无端口数据"), lx + lw * 0.5f, ly + portH * 0.52f, kFaint);
            return;
        }
        const std::uint64_t maxB = std::max<std::uint64_t>(1, model_.ports[0].tx + model_.ports[0].rx);
        const int n = std::min<int>(5, static_cast<int>(model_.ports.size()));
        const float bx = lx + pad;
        const float barX = bx + 126.0f;
        const float barW = std::max(54.0f, lw - pad * 2.0f - 126.0f - 88.0f);
        for (int i = 0; i < n; ++i) {
            const PortRow& r = model_.ports[static_cast<std::size_t>(i)];
            const float ry = ly + 44.0f + static_cast<float>(i) * 28.0f;
            p.DrawText(Font::Medium, std::to_string(r.port), bx, ry, kText);
            const char* svc = PortService(r.port);
            if (svc && *svc) p.DrawText(Font::Small, p.Fit(Font::Small, svc, 70.0f), bx + 42.0f, ry + 3.0f, kFaint);
            p.FillRoundRect(barX, ry + 6.0f, barW, 7.0f, 3.5f, WithA(kBorder, 170));
            const std::uint64_t bytes = r.tx + r.rx;
            const float frac = static_cast<float>(bytes) / static_cast<float>(maxB);
            if (frac > 0.0f) {
                p.FillRoundRect(barX, ry + 6.0f, std::max(5.0f, barW * frac), 7.0f, 3.5f,
                                r.udpBytes > r.tcpBytes ? kTeal : kAccent);
            }
            p.DrawTextRight(Font::Small, FmtBytes(bytes), lx + lw - pad, ry + 3.0f, kText);
        }
    };
    auto drawHourCard = [&](float lx, float ly, float lw) {
        Card(p, lx, ly, lw, portH);
        p.DrawText(Font::Medium, TR("活跃时段"), lx + pad, ly + 13.0f, kText);
        p.DrawTextRight(Font::Small, std::string(TR("按小时 · ")) + PeriodLabel(period_), lx + lw - pad,
                        ly + 16.0f, kFaint);
        std::uint64_t peak = 0;
        for (int hr = 0; hr < 24; ++hr) {
            const std::uint64_t rx = hr < static_cast<int>(model_.hourRx.size()) ? model_.hourRx[static_cast<std::size_t>(hr)] : 0;
            const std::uint64_t tx = hr < static_cast<int>(model_.hourTx.size()) ? model_.hourTx[static_cast<std::size_t>(hr)] : 0;
            peak = std::max(peak, rx + tx);
        }
        const float gx = lx + pad, gy = ly + 46.0f, gw = lw - pad * 2.0f, gh = portH - 46.0f - 30.0f;
        if (peak == 0) {
            p.DrawTextCenter(Font::Small, TR("暂无小时数据"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
            return;
        }
        char mbuf[48];
        FormatBytes(peak, mbuf, sizeof(mbuf));
        p.DrawText(Font::Small, mbuf, gx, gy - 8.0f, kFaint);
        p.FillRect(gx, gy + gh * 0.5f, gw, 1.0f, WithA(kBorder, 100));
        const float slot = gw / 24.0f;
        const float bw2 = std::max(3.0f, slot - 2.5f);
        int hoverH = -1;
        if (Hover(gx, gy, gw, gh)) {
            hoverH = static_cast<int>((in_.mx - gx) / slot);
            if (hoverH < 0) hoverH = 0;
            if (hoverH > 23) hoverH = 23;
        }
        for (int hr = 0; hr < 24; ++hr) {
            const std::uint64_t rx = hr < static_cast<int>(model_.hourRx.size()) ? model_.hourRx[static_cast<std::size_t>(hr)] : 0;
            const std::uint64_t tx = hr < static_cast<int>(model_.hourTx.size()) ? model_.hourTx[static_cast<std::size_t>(hr)] : 0;
            const std::uint64_t tot = rx + tx;
            const float bh2 = tot == 0 ? 0.0f : std::max(2.0f, gh * static_cast<float>(tot) / static_cast<float>(peak));
            const float bx = gx + static_cast<float>(hr) * slot;
            p.FillRoundRect(bx, gy + gh - bh2, bw2, bh2, 2.0f,
                            hr == hoverH ? kWarn : (tot == 0 ? WithA(kBorder, 120) : kAccent));
        }
        p.FillRect(gx, gy + gh, gw, 1.0f, WithA(kBorder, 160));
        for (int hr = 0; hr < 24; hr += 6) {
            char lab[8];
            std::snprintf(lab, sizeof(lab), "%d", hr);
            p.DrawText(Font::Small, lab, gx + static_cast<float>(hr) * slot, gy + gh + 5.0f, kFaint);
        }
        p.DrawTextRight(Font::Small, "23", gx + gw, gy + gh + 5.0f, kFaint);
    };
    if (narrow) {
        drawPortCard(x, portY, cw);
        drawHourCard(x, portY + portH + gap, cw);
    } else {
        drawPortCard(x, portY, colW);
        drawHourCard(x + colW + gap, portY, colW);
    }

    // ---- 会话实时 ----
    const float sessY = narrow ? (portY + portH * 2.0f + gap * 2.0f) : (portY + portH + gap);
    Card(p, x, sessY, cw, sessionH);
    p.DrawText(Font::Medium, TR("会话实时"), x + pad, sessY + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("本次运行"), x + cw - pad, sessY + 16.0f, kFaint);
    {
        double sumRx = 0.0, sumTx = 0.0;
        const int hn = static_cast<int>(std::min(model_.histRx.size(), model_.histTx.size()));
        for (int i = 0; i < hn; ++i) {
            sumRx += model_.histRx[static_cast<std::size_t>(i)];
            sumTx += model_.histTx[static_cast<std::size_t>(i)];
        }
        const std::uint64_t avgRx = hn > 0 ? static_cast<std::uint64_t>(sumRx / hn) : 0;
        const std::uint64_t avgTx = hn > 0 ? static_cast<std::uint64_t>(sumTx / hn) : 0;
        const std::uint64_t peakAll = std::max(model_.peakRx, model_.peakTx);
        const float cw4 = (cw - pad * 2.0f - gap * 3.0f) / 4.0f;
        const char* labels[4] = { "实时下载", "实时上传", "平均速率", "峰值速率" };
        const std::string vals[4] = { FmtRate(model_.rxRate), FmtRate(model_.txRate), RateStr(avgRx + avgTx),
                                      RateStr(peakAll) };
        const Color cols[4] = { kAccent, kTeal, kText, kWarn };
        for (int i = 0; i < 4; ++i) {
            const float cx = x + pad + static_cast<float>(i) * (cw4 + gap);
            p.DrawText(Font::Small, TR(labels[i]), cx, sessY + 48.0f, kDim);
            p.DrawText(Font::Hero, p.Fit(Font::Hero, vals[i], cw4), cx, sessY + 68.0f, cols[i]);
            p.FillRect(cx, sessY + 118.0f, cw4, 1.0f, WithA(kBorder, 150));
            p.DrawText(Font::Small,
                       i == 0 ? std::string(TR("累计 ")) + FmtBytes(model_.totalRx)
                              : (i == 1 ? std::string(TR("累计 ")) + FmtBytes(model_.totalTx)
                                        : (i == 2 ? std::string(TR("待处理 ")) + FmtNum(model_.pending)
                                                  : std::string(TR("活动连接 ")) + FmtNum(model_.activeConns))),
                       cx, sessY + 124.0f, kFaint);
        }
    }
    p.PopClip();
    Scrollbar(p, x + w - 9.0f, y, h, total, h, statsScroll_);
}

// ================= 联网控制 =================

void App::RenderNetControl(Painter& p, float x, float y, float w, float h) {
    const float cw = w - 16.0f;
    const float pad = 18.0f;
    // 顶部工具栏（单行）：搜索 | 筛选分段 | 统计 | 刷新
    const float tbH = 34.0f;
    static const char* const kFilter[4] = { "全部", "运行中", "已自定义", "已阻止" };
    float filterW[4];
    float filtersTotal = 0.0f;
    for (int i = 0; i < 4; ++i) {
        filterW[i] = p.TextWidth(Font::Small, TR(kFilter[i])) + 26.0f;
        filtersTotal += filterW[i] + (i ? 8.0f : 0.0f);
    }
    const float rbW = 92.0f;
    const float gap = 10.0f;
    const bool showSum = (cw >= 780.0f);
    const float sumW = showSum ? 200.0f : 0.0f;
    float fieldW = cw - filtersTotal - rbW - sumW - gap * 3.0f;
    fieldW = std::min(320.0f, std::max(150.0f, fieldW));
    TextField(p, ui::kIdNetSearch, x, y, fieldW, tbH, &netSearch_, TR("搜索程序名或路径"), true);
    float fx = x + fieldW + gap;
    for (int i = 0; i < 4; ++i) {
        const float fw = filterW[i];
        const float fy = y + (tbH - 30.0f) * 0.5f;
        const bool sel = (netFilter_ == i);
        const bool hit = Hover(fx, fy, fw, 30.0f);
        if (hit) hand_ = true;
        if (Clickable(ui::kIdNetFilter + i, fx, fy, fw, 30.0f)) netFilter_ = i;
        p.FillRoundRect(fx, fy, fw, 30.0f, 8.0f, sel ? kAccent : (hit ? kSurface2 : kCard));
        if (!sel) p.StrokeRoundRect(fx, fy, fw, 30.0f, 8.0f, 1.0f, hit ? kBorderHi : kBorder);
        p.DrawTextCenter(Font::Small, TR(kFilter[i]), fx + fw * 0.5f,
                         fy + (30.0f - p.TextHeight(Font::Small)) * 0.5f, sel ? kOnAccent : kDim);
        fx += fw + 8.0f;
    }
    if (Button(p, ui::kIdNetRefresh, x + cw - rbW, y, rbW, tbH, TR("刷新列表"), kSurface2, kText)) {
        netAppsTick_ = 0;
        netPoliciesTick_ = 0;
        netAppsLoaded_ = false;
        DoGetNetApps();
        DoGetNetPolicies();
        Toast(TR("正在刷新程序列表"));
    }
    if (showSum) {
        const std::string sum = std::to_string(netApps_.size()) + TR(" 个程序 · ") +
                                std::to_string(netPolicies_.size()) + TR(" 条联网策略");
        p.DrawTextRight(Font::Small, p.Fit(Font::Small, sum, sumW - 4.0f), x + cw - rbW - gap,
                        y + (tbH - p.TextHeight(Font::Small)) * 0.5f, kFaint);
    }

    // 合并「已安装/运行程序」与「已有策略」（未安装但有策略的程序也要显示）
    struct Row {
        std::string name, path, publisher;
        bool running = false;
        bool hasPolicy = false;
        bool enabled = true, allowLan = true, allowInternet = true;
        std::vector<NetIpRow> ips;
    };
    std::vector<Row> rows;
    rows.reserve(netApps_.size() + netPolicies_.size());
    auto lowerKey = [](std::string s) {
        for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return s;
    };
    std::unordered_map<std::string, const NetPolicyRow*> polByPath;
    for (const NetPolicyRow& pr : netPolicies_) polByPath[lowerKey(pr.path)] = &pr;
    for (const NetAppRow& a : netApps_) {
        Row r;
        r.name = a.name;
        r.path = a.path;
        r.publisher = a.publisher;
        r.running = a.running;
        auto it = polByPath.find(lowerKey(a.path));
        if (it != polByPath.end()) {
            r.hasPolicy = true;
            r.enabled = it->second->enabled;
            r.allowLan = it->second->allowLan;
            r.allowInternet = it->second->allowInternet;
            r.ips = it->second->ips;
            polByPath.erase(it);
        }
        rows.push_back(std::move(r));
    }
    for (const auto& kv : polByPath) {
        const NetPolicyRow& pr = *kv.second;
        Row r;
        const std::size_t sl = pr.path.find_last_of("\\/");
        r.name = sl == std::string::npos ? pr.path : pr.path.substr(sl + 1);
        r.path = pr.path;
        r.hasPolicy = true;
        r.enabled = pr.enabled;
        r.allowLan = pr.allowLan;
        r.allowInternet = pr.allowInternet;
        r.ips = pr.ips;
        rows.push_back(std::move(r));
    }
    auto blockedRow = [](const Row& r) {
        if (!r.enabled || !r.allowInternet || !r.allowLan) return true;
        for (const NetIpRow& ip : r.ips)
            if (!ip.allow) return true;
        return false;
    };
    std::vector<const Row*> view;
    view.reserve(rows.size());
    for (const Row& r : rows) {
        if (!netSearch_.empty() && !Contains(r.name, netSearch_) && !Contains(r.path, netSearch_)) continue;
        if (netFilter_ == 1 && !r.running) continue;
        if (netFilter_ == 2 && !r.hasPolicy) continue;
        if (netFilter_ == 3 && !blockedRow(r)) continue;
        view.push_back(&r);
    }
    std::sort(view.begin(), view.end(), [&](const Row* a, const Row* b) {
        if (a->running != b->running) return a->running > b->running;
        const bool ca = a->hasPolicy || blockedRow(*a) || !a->ips.empty();
        const bool cb = b->hasPolicy || blockedRow(*b) || !b->ips.empty();
        if (ca != cb) return ca > cb;
        return Lower(a->name) < Lower(b->name);
    });

    const float hdrH = 32.0f;
    const float rowH = 46.0f;
    const float listTop = y + 48.0f;
    const float contentH = hdrH + static_cast<float>(view.size()) * rowH + 14.0f;
    const float viewH = std::max(80.0f, h - 48.0f);
    const float maxScroll = std::max(0.0f, contentH - viewH);
    if (Hover(x, listTop, cw, viewH)) netScroll_ -= in_.wheel * 52.0f;
    if (netScroll_ < 0.0f) netScroll_ = 0.0f;
    if (netScroll_ > maxScroll) netScroll_ = maxScroll;

    p.PushClip(x - 4.0f, listTop, cw + 8.0f, viewH);
    Card(p, x, listTop, cw, contentH);
    // 列布局：状态 | 应用 | 路径 | 总开关 | 局域网 | 互联网 | 特定 IP
    const float padX = 18.0f;
    const float inner = cw - padX * 2.0f;
    const float stateW = 74.0f;
    float appW = std::min(230.0f, std::max(120.0f, inner * 0.22f));
    float toggleW = 78.0f;
    float pathW = inner - stateW - appW - toggleW * 4.0f;
    if (pathW < 120.0f) {
        const float k = std::max(0.35f, (inner - stateW - 120.0f) / (appW + toggleW * 4.0f));
        appW *= k;
        toggleW *= k;
        pathW = std::max(80.0f, inner - stateW - appW - toggleW * 4.0f);
    }
    const float stateX = x + padX;
    const float appX = stateX + stateW;
    const float pathX = appX + appW;
    float togX[4];
    for (int i = 0; i < 4; ++i) togX[i] = pathX + pathW + toggleW * static_cast<float>(i);
    const float hy = listTop - netScroll_ + 10.0f;
    p.DrawText(Font::Small, TR("状态"), stateX, hy, kFaint);
    p.DrawText(Font::Small, TR("应用"), appX, hy, kFaint);
    p.DrawText(Font::Small, TR("路径"), pathX, hy, kFaint);
    p.DrawTextCenter(Font::Small, TR("总开关"), togX[0] + toggleW * 0.5f, hy, kFaint);
    p.DrawTextCenter(Font::Small, TR("局域网"), togX[1] + toggleW * 0.5f, hy, kFaint);
    p.DrawTextCenter(Font::Small, TR("互联网"), togX[2] + toggleW * 0.5f, hy, kFaint);
    p.DrawTextCenter(Font::Small, TR("特定 IP"), togX[3] + toggleW * 0.5f, hy, kFaint);
    p.FillRect(x + padX, listTop + hdrH - 1.0f, inner, 1.0f, WithA(kBorder, 180));

    if (!netAppsLoaded_ && netApps_.empty()) {
        p.DrawTextCenter(Font::Small, TR("正在加载已安装程序…"), x + cw * 0.5f, listTop + 120.0f, kFaint);
    } else if (view.empty()) {
        p.DrawTextCenter(Font::Small,
                         netSearch_.empty() && netFilter_ == 0 ? TR("没有可显示的程序") : TR("没有匹配的程序"),
                         x + cw * 0.5f, listTop + 120.0f, kFaint);
    }
    for (std::size_t i = 0; i < view.size(); ++i) {
        const Row& r = *view[i];
        const float ry = listTop + hdrH + static_cast<float>(i) * rowH - netScroll_;
        if (ry + rowH < listTop || ry > listTop + viewH) continue;
        const bool hit = Hover(x + 6.0f, ry, cw - 12.0f, rowH - 2.0f);
        const bool customPolicy = r.hasPolicy || !r.enabled || !r.allowLan || !r.allowInternet || !r.ips.empty();
        if (customPolicy) p.FillRoundRect(x + 6.0f, ry + 6.0f, 3.0f, rowH - 14.0f, 1.5f,
                                         r.enabled ? kAccent : kDeny);
        if (hit || (i % 2 == 1)) p.FillRoundRect(x + 6.0f, ry, cw - 12.0f, rowH - 2.0f, 8.0f,
                                                 hit ? kCardHover : WithA(kSurface2, 70));
        const int idBase = ui::kIdNetRow + static_cast<int>(i) * 8;
        const float midY = ry + rowH * 0.5f - 1.0f;
        DrawStateCell(p, stateX, midY, r.running, "运行中", "未运行");
        DrawAppIcon(p, appX, ry + (rowH - 28.0f) * 0.5f - 1.0f, r.path, r.name, 28.0f);
        p.DrawText(Font::Medium, p.Fit(Font::Medium, r.name, std::max(40.0f, appW - 38.0f)), appX + 34.0f,
                   ry + (rowH - p.TextHeight(Font::Medium)) * 0.5f - 1.0f, kText);
        p.DrawText(Font::Small, p.Fit(Font::Small, r.path, std::max(40.0f, pathW - 12.0f)), pathX,
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, kFaint);

        const float th = 22.0f;
        const float cellY = ry + (rowH - th) * 0.5f;
        const float tw = 40.0f;
        auto doToggle = [&](int offset, bool value, const char* msgKey) {
            const float tx = togX[offset] + (toggleW - tw) * 0.5f;
            bool chg = false;
            NetSwitch(p, idBase + offset, tx, cellY, value, &chg);
            if (chg) {
                bool en = r.enabled, lan = r.allowLan, inet = r.allowInternet;
                if (offset == 0) en = !value;
                else if (offset == 1) lan = !value;
                else if (offset == 2) inet = !value;
                DoSetNetPolicy(r.path, en, lan, inet, r.ips);
                Toast(TR(msgKey));
            }
        };
        doToggle(0, r.enabled, "已更新总开关");
        doToggle(1, r.allowLan, "已更新局域网权限");
        doToggle(2, r.allowInternet, "已更新互联网权限");

        const float ipW = std::max(48.0f, std::min(84.0f, toggleW + 6.0f));
        const float ipX = togX[3] + (toggleW - ipW) * 0.5f;
        const std::string ipLabel = r.hasPolicy ? (std::to_string(r.ips.size()) + TR(" 条")) : TR("设置");
        if (Button(p, idBase + 3, ipX, ry + (rowH - 28.0f) * 0.5f - 1.0f, ipW, 28.0f, ipLabel,
                   r.ips.empty() ? kSurface2 : WithA(kAccent, 46),
                   r.ips.empty() ? kText : kAccent)) {
            OpenNetIpDialog(r.path, r.name, r.enabled, r.allowLan, r.allowInternet, r.ips);
        }
    }
    p.PopClip();
    Scrollbar(p, x + cw - 5.0f, listTop, viewH, contentH, viewH, netScroll_);
}

void App::RenderNetModal(Painter& p, float w, float h) {
    if (!netModalOpen_) return;
    const int ipCount = static_cast<int>(netIps_.size());
    const float pw = std::min(560.0f, std::max(320.0f, w - 40.0f));
    const float ipListH = static_cast<float>(ipCount) * 34.0f;
    const float listH = std::min(180.0f, 34.0f + ipListH);
    const float ph = std::min(h - 16.0f, 390.0f + listH);
    const float x = (w - pw) * 0.5f;
    const float y = std::max(8.0f, (h - ph) * 0.5f - 8.0f);
    if (in_.pressed && !Hover(x, y, pw, ph)) {
        netModalOpen_ = false;
        focusId_ = 0;
        return;
    }
    p.FillRect(0, 0, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, pw, ph, 16.0f, kShadow);
    p.FillRoundRect(x, y, pw, ph, 16.0f, kCard);
    p.StrokeRoundRect(x, y, pw, ph, 16.0f, 1.0f, kBorderHi);
    const float px = x + 24.0f;
    const float fw = pw - 48.0f;
    float cy = y + 18.0f;
    // 标题行：强调色竖条 + 标题 + 右上角关闭按钮
    p.FillRoundRect(px, cy + 2.0f, 4.0f, 18.0f, 2.0f, kAccent);
    p.DrawText(Font::Medium, TR("特定 IP 权限"), px + 12.0f, cy, kText);
    {
        const float cbw = 28.0f, cbh = 28.0f;
        const float cbx = x + pw - 24.0f - cbw, cby = y + 12.0f;
        const bool chov = Hover(cbx, cby, cbw, cbh);
        if (chov) {
            hand_ = true;
            hoverId_ = ui::kIdNetModalClose;
            p.FillRoundRect(cbx, cby, cbw, cbh, 8.0f, kSurface2);
        }
        const float cxm = cbx + cbw * 0.5f, cym = cby + cbh * 0.5f;
        p.Line(cxm - 5.0f, cym - 5.0f, cxm + 5.0f, cym + 5.0f, 1.6f, chov ? kText : kDim);
        p.Line(cxm - 5.0f, cym + 5.0f, cxm + 5.0f, cym - 5.0f, 1.6f, chov ? kText : kDim);
        if (Clickable(ui::kIdNetModalClose, cbx, cby, cbw, cbh)) {
            netModalOpen_ = false;
            focusId_ = 0;
            return;
        }
    }
    cy += 25.0f;
    p.DrawText(Font::Small, p.Fit(Font::Small, netModalName_.empty() ? netModalPath_ : netModalName_, fw),
               px, cy, kFaint);
    cy += 22.0f;
    p.DrawText(Font::Small, p.Fit(Font::Small, netModalPath_, fw), px, cy, kFaint);
    cy += 30.0f;

    auto chip = [&](int id, float bx, float by, float bw, const char* label, bool sel) {
        const bool hit = Hover(bx, by, bw, 28.0f);
        if (hit) hand_ = true;
        const bool clicked = Clickable(id, bx, by, bw, 28.0f);
        p.FillRoundRect(bx, by, bw, 28.0f, 8.0f, sel ? kAccent : (hit ? kSurface2 : kCard));
        if (!sel) p.StrokeRoundRect(bx, by, bw, 28.0f, 8.0f, 1.0f, kBorder);
        p.DrawTextCenter(Font::Small, TR(label), bx + bw * 0.5f, by + (28.0f - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? kOnAccent : kDim);
        return clicked;
    };
    // 联网开关：三项权限各带一个权限开关（与列表页样式一致）
    {
        struct Item {
            int id;
            const char* label;
            bool* val;
        };
        const Item items[3] = {
            { ui::kIdNetModalMaster, "总开关", &netModalEnabled_ },
            { ui::kIdNetModalLan, "局域网", &netModalAllowLan_ },
            { ui::kIdNetModalInet, "互联网", &netModalAllowInternet_ },
        };
        p.DrawText(Font::Small, TR("联网开关"), px, cy + 4.0f, kDim);
        float gx = px + 84.0f;
        for (const Item& it : items) {
            const float lw = p.TextWidth(Font::Small, TR(it.label));
            p.DrawText(Font::Small, TR(it.label), gx, cy + 4.0f, kText);
            bool chg = false;
            NetSwitch(p, it.id, gx + lw + 8.0f, cy, *it.val, &chg);
            if (chg) *it.val = !*it.val;
            gx += lw + 8.0f + 40.0f + 22.0f;
        }
    }
    cy += 42.0f;

    p.DrawText(Font::Small, TR("添加特定 IP / 网段（如 1.2.3.4 或 10.0.0.0/8）"), px, cy, kDim);
    cy += 20.0f;
    const float addW = 78.0f;
    TextField(p, ui::kIdNetIpInput, px, cy, std::max(120.0f, fw - addW - 92.0f), 32.0f, &netIpInput_,
              TR("IP 或 CIDR"), false);
    const float chipX = px + std::max(120.0f, fw - addW - 92.0f) + 8.0f;
    if (chip(ui::kIdNetIpAllow + 0, chipX, cy + 2.0f, 74.0f, "拒绝", !netIpAllow_)) netIpAllow_ = false;
    if (chip(ui::kIdNetIpAllow + 1, chipX + 80.0f, cy + 2.0f, 74.0f, "放行", netIpAllow_)) netIpAllow_ = true;
    if (Button(p, ui::kIdNetIpAdd, px + fw - addW, cy, addW, 32.0f, TR("添加"), kAccent, kOnAccent)) {
        const std::string ipText = TrimStr(netIpInput_);
        PolicyAddr a;
        if (ipText.empty() || !ParsePolicyAddr(ipText, &a)) {
            Toast(TR("IP 或网段格式非法"));
        } else {
            bool updated = false;
            for (NetIpRow& r : netIps_) {
                if (r.ip == ipText) {
                    r.allow = netIpAllow_;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                if (netIps_.size() >= kMaxPolicyIps) Toast(TR("特定 IP 规则已满（最多 32 条）"));
                else {
                    netIps_.push_back({ ipText, netIpAllow_ });
                    netIpScroll_ = 1000000.0f;
                }
            }
            netIpInput_.clear();
            focusId_ = ui::kIdNetIpInput;
        }
    }
    cy += 42.0f;
    p.FillRect(px, cy - 6.0f, fw, 1.0f, WithA(kBorder, 170));
    const float listTop = cy;
    const float ipMaxScroll = std::max(0.0f, ipListH - listH);
    if (Hover(px, listTop, fw, listH)) netIpScroll_ -= in_.wheel * 52.0f;
    if (netIpScroll_ < 0.0f) netIpScroll_ = 0.0f;
    if (netIpScroll_ > ipMaxScroll) netIpScroll_ = ipMaxScroll;
    p.PushClip(px - 2.0f, listTop, fw + 4.0f, listH);
    if (netIps_.empty()) {
        p.DrawTextCenter(Font::Small, TR("暂无特定 IP 例外"), px + fw * 0.5f, listTop + 22.0f, kFaint);
    }
    for (std::size_t i = 0; i < netIps_.size(); ++i) {
        NetIpRow& r = netIps_[i];
        const float ry = listTop + static_cast<float>(i) * 34.0f - netIpScroll_;
        // 只绘制并注册完整落在裁剪区内的行，避免半截行的按钮在可视区外仍可点击。
        if (ry < listTop || ry + 34.0f > listTop + listH) continue;
        p.DrawText(Font::Body, p.Fit(Font::Body, r.ip, fw - 190.0f), px + 4.0f, ry + 5.0f, kText);
        const float bx = px + fw - 178.0f;
        {
            // 放行 = 绿、拒绝 = 红，语义色一眼可辨；点击切换。
            const int cid = ui::kIdNetIpRow + static_cast<int>(i) * 2;
            const bool hov = Hover(bx, ry + 1.0f, 74.0f, 28.0f);
            if (hov) hand_ = true;
            const Color base = r.allow ? kAllow : kDeny;
            p.FillRoundRect(bx, ry + 1.0f, 74.0f, 28.0f, 8.0f, WithA(base, hov ? 255 : 210));
            p.DrawTextCenter(Font::Small, TR(r.allow ? "放行" : "拒绝"), bx + 37.0f,
                             ry + 1.0f + (28.0f - p.TextHeight(Font::Small)) * 0.5f, kOnAccent);
            if (Clickable(cid, bx, ry + 1.0f, 74.0f, 28.0f)) r.allow = !r.allow;
        }
        if (Button(p, ui::kIdNetIpRow + static_cast<int>(i) * 2 + 1, bx + 84.0f, ry + 1.0f, 86.0f, 28.0f,
                   TR("移除"), kDeny, kDeny, true)) {
            netIps_.erase(netIps_.begin() + static_cast<std::ptrdiff_t>(i));
            break;
        }
    }
    p.PopClip();
    Scrollbar(p, px + fw + 4.0f, listTop, listH, ipListH, listH, netIpScroll_);
    cy = listTop + listH + 16.0f;
    const float bwid = (fw - 16.0f) / 3.0f;
    if (Button(p, ui::kIdNetSave, px, cy, bwid, 34.0f, TR("保存策略"), kAccent, kOnAccent)) {
        DoSetNetPolicy(netModalPath_, netModalEnabled_, netModalAllowLan_, netModalAllowInternet_, netIps_);
        netModalOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdNetDefault, px + bwid + 8.0f, cy, bwid, 34.0f, TR("恢复默认"), kDeny, kDeny, true)) {
        DoRemoveNetPolicy(netModalPath_);
        netModalOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdNetCancel, px + (bwid + 8.0f) * 2.0f, cy, bwid, 34.0f, TR("取消"), kSurface2, kText)) {
        netModalOpen_ = false;
        focusId_ = 0;
        return;
    }
}

// ================= 历史数据 =================

void App::RenderHistory(Painter& p, float x, float y, float w, float h) {
    const float cw = w - 16.0f;
    const float pad = 18.0f;
    const float gap = 14.0f;
    const float cardH = 92.0f;
    const float cardW = (cw - gap * 3.0f) / 4.0f;
    const float trendH = 226.0f;
    const float dailyH = 68.0f + 30.0f * 30.0f + 14.0f;
    const float rankH = 54.0f + 8.0f * 30.0f + 14.0f;
    const float dbH = 164.0f;
    const float total = cardH + gap + trendH + gap + rankH + gap + dailyH + gap + dbH + 10.0f;

    if (Hover(x, y, w, h)) historyScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (historyScroll_ < 0.0f) historyScroll_ = 0.0f;
    if (historyScroll_ > maxScroll) historyScroll_ = maxScroll;

    p.PushClip(x - 4.0f, y, w + 4.0f, h);
    const float ty = y - historyScroll_;
    StatCard(p, x, ty, cardW, cardH, TR("历史总流量"), FmtBytes(model_.histTotalRx + model_.histTotalTx),
             std::string(TR("下载 ")) + FmtBytes(model_.histTotalRx) + TR(" · 上传 ") +
                 FmtBytes(model_.histTotalTx),
             kAccent);
    StatCard(p, x + (cardW + gap), ty, cardW, cardH, TR("今日流量"),
             FmtBytes(model_.todayRx + model_.todayTx),
             std::string(TR("下载 ")) + FmtBytes(model_.todayRx) + TR(" · 上传 ") + FmtBytes(model_.todayTx),
             kTeal);
    StatCard(p, x + (cardW + gap) * 2.0f, ty, cardW, cardH, TR("本周流量"),
             FmtBytes(model_.weekRx + model_.weekTx),
             std::string(TR("下载 ")) + FmtBytes(model_.weekRx) + TR(" · 上传 ") + FmtBytes(model_.weekTx),
             kAllow);
    StatCard(p, x + (cardW + gap) * 3.0f, ty, cardW, cardH, TR("本月流量"),
             FmtBytes(model_.monthRx + model_.monthTx),
             std::string(TR("下载 ")) + FmtBytes(model_.monthRx) + TR(" · 上传 ") + FmtBytes(model_.monthTx),
             kWarn);

    // 30 天趋势
    const float yTrend = ty + cardH + gap;
    Card(p, x, yTrend, cw, trendH);
    p.DrawText(Font::Medium, TR("近 30 天流量趋势"), x + pad, yTrend + 13.0f, kText);
    p.DrawTextRight(Font::Small,
                    TR("历史天数 ") + FmtNum(model_.histDays) + TR(" · 数据库 ") + FmtBytes(model_.histDbBytes),
                    x + cw - pad, yTrend + 16.0f, kFaint);
    {
        const int hn = static_cast<int>(std::min(model_.histDailyRx.size(), model_.histDailyTx.size()));
        const float axisW = 70.0f;
        const float gx = x + pad + axisW, gy = yTrend + 48.0f;
        const float gw = cw - pad * 2.0f - axisW, gh = trendH - 48.0f - 30.0f;
        if (hn <= 0 || (model_.histTotalRx + model_.histTotalTx == 0)) {
            p.DrawTextCenter(Font::Small, TR("正在积累历史数据…"), gx + gw * 0.5f, gy + gh * 0.5f - 8.0f, kFaint);
        } else {
            std::vector<float> rx, tx;
            float peak = 0.0f;
            for (int i = 0; i < hn; ++i) {
                rx.push_back(static_cast<float>(model_.histDailyRx[static_cast<std::size_t>(i)]));
                tx.push_back(static_cast<float>(model_.histDailyTx[static_cast<std::size_t>(i)]));
                peak = std::max(peak, std::max(rx.back(), tx.back()));
            }
            const float maxV = std::max(1.0f, peak * 1.15f);
            for (int i = 0; i <= 3; ++i) {
                const float ly = gy + gh * static_cast<float>(i) / 3.0f;
                p.FillRect(gx, ly, gw, 1.0f, WithA(kBorder, i == 3 ? 190 : 100));
                char mbuf[48];
                FormatBytes(static_cast<std::uint64_t>(maxV * (1.0f - static_cast<float>(i) / 3.0f)), mbuf,
                            sizeof(mbuf));
                p.DrawTextRight(Font::Small, mbuf, gx - 8.0f, ly - 7.0f, kFaint);
            }
            p.AreaChart(gx, gy, gw, gh, rx.data(), tx.data(), hn, maxV, kAccent, kTeal);
            p.DrawText(Font::Small, TR("30 天前"), gx, gy + gh + 8.0f, kFaint);
            p.DrawTextCenter(Font::Small, TR("15 天前"), gx + gw * 0.5f, gy + gh + 8.0f, kFaint);
            p.DrawTextRight(Font::Small, TR("今天"), gx + gw, gy + gh + 8.0f, kFaint);
        }
    }

    // 排行（应用 / 目标 / 端口）
    const float yRank = yTrend + trendH + gap;
    Card(p, x, yRank, cw, rankH);
    p.DrawText(Font::Medium, TR("历史排行"), x + pad, yRank + 13.0f, kText);
    p.DrawTextRight(Font::Small, std::string(TR("按当前周期 · ")) + PeriodLabel(period_), x + cw - pad,
                    yRank + 16.0f, kFaint);
    {
        const float colW = (cw - pad * 2.0f - gap * 2.0f) / 3.0f;
        auto drawRank = [&](float cx, const char* title, const std::vector<std::pair<std::string, std::uint64_t>>& items) {
            p.DrawText(Font::Small, TR(title), cx, yRank + 42.0f, kFaint);
            if (items.empty()) {
                p.DrawText(Font::Small, TR("暂无数据"), cx, yRank + 68.0f, kFaint);
                return;
            }
            const std::uint64_t maxB = std::max<std::uint64_t>(1, items.front().second);
            const int n = std::min<int>(8, static_cast<int>(items.size()));
            const float numW = 20.0f;
            const float valW = 72.0f;
            const float nameW = std::max(56.0f, (colW - numW - valW - 16.0f) * 0.52f);
            const float barX = cx + numW + nameW + 8.0f;
            const float barW = std::max(24.0f, colW - numW - nameW - 8.0f - valW - 4.0f);
            for (int i = 0; i < n; ++i) {
                const float ry = yRank + 62.0f + static_cast<float>(i) * 30.0f;
                p.DrawText(Font::Small, std::to_string(i + 1), cx, ry + 5.0f, i < 3 ? kAccent : kFaint);
                p.DrawText(Font::Small, p.Fit(Font::Small, items[static_cast<std::size_t>(i)].first, nameW),
                           cx + numW, ry + 5.0f, kText);
                p.FillRoundRect(barX, ry + 11.0f, barW, 6.0f, 3.0f, WithA(kBorder, 150));
                const float bw = std::max(3.0f, barW * static_cast<float>(items[static_cast<std::size_t>(i)].second) /
                                                    static_cast<float>(maxB));
                p.FillRoundRect(barX, ry + 11.0f, bw, 6.0f, 3.0f, i < 3 ? kAccent : WithA(kAccent, 120));
                p.DrawTextRight(Font::Small, FmtBytes(items[static_cast<std::size_t>(i)].second), cx + colW,
                                ry + 5.0f, kDim);
            }
        };
        std::vector<std::pair<std::string, std::uint64_t>> apps, ips, ports;
        for (const AppRow& a : model_.apps) apps.push_back({ a.name.empty() ? a.path : a.name, a.rx + a.tx });
        for (const IpRow& a : model_.ips) ips.push_back({ a.host.empty() ? a.ip : a.host, a.rx + a.tx });
        for (const PortRow& a : model_.ports) {
            const char* svc = PortService(a.port);
            ports.push_back({ std::to_string(a.port) + (svc && *svc ? std::string(" · ") + svc : std::string()),
                              a.rx + a.tx });
        }
        auto byBytes = [](const std::pair<std::string, std::uint64_t>& a,
                          const std::pair<std::string, std::uint64_t>& b) { return a.second > b.second; };
        std::sort(apps.begin(), apps.end(), byBytes);
        std::sort(ips.begin(), ips.end(), byBytes);
        std::sort(ports.begin(), ports.end(), byBytes);
        drawRank(x + pad, "热门应用", apps);
        drawRank(x + pad + colW + gap, "热门目标", ips);
        drawRank(x + pad + (colW + gap) * 2.0f, "热门端口", ports);
    }

    // 每日明细
    const float yDaily = yRank + rankH + gap;
    Card(p, x, yDaily, cw, dailyH);
    p.DrawText(Font::Medium, TR("每日明细（最近 30 天）"), x + pad, yDaily + 13.0f, kText);
    p.DrawTextRight(Font::Small, TR("下载 / 上传 / 合计"), x + cw - pad, yDaily + 16.0f, kFaint);
    {
        const int n = static_cast<int>(std::min(model_.histDailyRx.size(), model_.histDailyTx.size()));
        const std::size_t shown = std::min<std::size_t>(30, static_cast<std::size_t>(n));
        const float hy2 = yDaily + 42.0f;
        const float dateW = std::max(150.0f, cw * 36.0f / 100.0f);
        const float colStep = std::max(120.0f, (cw - pad * 2.0f - dateW) / 3.0f);
        const float cx2 = x + pad + dateW + colStep;
        const float cx3 = cx2 + colStep;
        const float cx4 = cx3 + colStep;
        p.DrawText(Font::Small, TR("日期"), x + pad, hy2, kFaint);
        p.DrawTextRight(Font::Small, TR("下载"), cx2, hy2, kFaint);
        p.DrawTextRight(Font::Small, TR("上传"), cx3, hy2, kFaint);
        p.DrawTextRight(Font::Small, TR("合计"), cx4, hy2, kFaint);
        p.FillRect(x + pad, hy2 + 18.0f, cw - pad * 2.0f, 1.0f, WithA(kBorder, 150));
        if (shown == 0) {
            p.DrawTextCenter(Font::Small, TR("暂无每日历史"), x + cw * 0.5f, yDaily + dailyH * 0.5f + 20.0f,
                             kFaint);
        } else {
            const std::time_t nowT = std::time(nullptr);
            std::tm todayTm{};
#ifdef _WIN32
            localtime_s(&todayTm, &nowT);
#else
            localtime_r(&nowT, &todayTm);
#endif
            const int todayYmd = (todayTm.tm_year + 1900) * 10000 + (todayTm.tm_mon + 1) * 100 + todayTm.tm_mday;
            for (int i = 0; i < static_cast<int>(shown); ++i) {
                const std::size_t idx = static_cast<std::size_t>(n - 1 - i);
                const std::uint64_t rx = model_.histDailyRx[idx];
                const std::uint64_t tx = model_.histDailyTx[idx];
                const float ry = hy2 + 26.0f + static_cast<float>(i) * 30.0f;
                // 使用历史库真实日期键，避免按索引倒推导致跨天/缺日标注错误。
                const std::time_t dayT = idx < model_.histDailyDay.size() && model_.histDailyDay[idx] > 0
                                              ? static_cast<std::time_t>(model_.histDailyDay[idx])
                                              : nowT - static_cast<std::time_t>(i) * 86400;
                std::tm tm{};
#ifdef _WIN32
                localtime_s(&tm, &dayT);
#else
                localtime_r(&dayT, &tm);
#endif
                const int ymd = (tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
                char dbuf[48];
                if (ymd == todayYmd) std::snprintf(dbuf, sizeof(dbuf), "%04d-%02d-%02d · 今天", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
                else std::snprintf(dbuf, sizeof(dbuf), "%04d-%02d-%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
                if (i % 2 == 1) p.FillRect(x + pad, ry - 2.0f, cw - pad * 2.0f, 28.0f, WithA(kSurface2, 70));
                p.DrawText(Font::Body, p.Fit(Font::Body, dbuf, dateW - 12.0f), x + pad, ry, kText);
                p.DrawTextRight(Font::Small, FmtBytes(rx), cx2, ry + 3.0f, kAccent);
                p.DrawTextRight(Font::Small, FmtBytes(tx), cx3, ry + 3.0f, kTeal);
                p.DrawTextRight(Font::Body, FmtBytes(rx + tx), cx4, ry, kText);
            }
        }
    }

    // 数据库治理
    const float yDb = yDaily + dailyH + gap;
    Card(p, x, yDb, cw, dbH);
    p.DrawText(Font::Medium, TR("历史数据库"), x + pad, yDb + 13.0f, kText);
    p.DrawTextRight(Font::Small, model_.histReady ? TR("已就绪") : TR("未就绪"),
                    x + cw - pad, yDb + 16.0f, model_.histReady ? kAllow : kDeny);
    const std::string rowsTxt =
        std::string(TR("行数：分钟 ")) + FmtNum(model_.histMinuteRows) + TR(" · 小时 ") +
        FmtNum(model_.histHourRows) + TR(" · 应用 ") + FmtNum(model_.histAppRows) + TR(" · 目标 ") +
        FmtNum(model_.histTargetRows) + TR(" · 端口 ") + FmtNum(model_.histPortRows);
    p.DrawText(Font::Small, p.Fit(Font::Small, rowsTxt, cw - pad * 2.0f), x + pad, yDb + 42.0f, kDim);
    p.DrawText(Font::Small,
               std::string(TR("数据库大小 ")) + FmtBytes(model_.histDbBytes) + TR(" · 自动压缩：") +
                   (model_.dbAutoCompress ? TR("已开启") : TR("已关闭")),
               x + pad, yDb + 64.0f, kDim);
    p.DrawText(Font::Small,
               std::string(TR("历史跨度：")) + FmtNum(model_.histDays) + TR(" 天 · 历史拦截 ") +
                   FmtNum(model_.histTotalDenied) + TR(" · 今日拦截 ") + FmtNum(model_.todayDenied),
               x + pad, yDb + 86.0f, kDim);
    if (Button(p, ui::kIdHistCompact, x + pad, yDb + dbH - 46.0f, 132.0f, 32.0f, TR("压缩数据库"), kAccent,
               kOnAccent)) {
        DoCompactDb();
    }
    if (Button(p, ui::kIdHistExport, x + pad + 144.0f, yDb + dbH - 46.0f, 132.0f, 32.0f, TR("导出历史 CSV"),
               kSurface2, kText)) {
        DoExportHistory();
    }
    p.PopClip();
    Scrollbar(p, x + w - 9.0f, y, h, total, h, historyScroll_);
}

}  // namespace ssn
