// 六个页面的绘制（App 的成员实现，与 app.cpp 共享状态）。
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "app.h"
#include "conntab.h"
#include "log.h"
#include "store.h"
#include "style.h"
#include "transfer.h"
#include "win_autostart.h"

namespace ssn {
namespace {

const Color kIconPalette[8] = {
    Hex(0x4F7DF0), Hex(0x2BAE9E), Hex(0xD97B4A), Hex(0x8B6FE8),
    Hex(0xC85D8A), Hex(0xB08A3E), Hex(0x4E9E5F), Hex(0x5B7A99),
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

void AppIcon(Painter& p, float x, float y, const std::string& name) {
    const std::uint32_t h = NameHash(name);
    const Color c = kIconPalette[h % 8];
    p.FillRoundRect(x, y, 28.0f, 28.0f, 8.0f, WithA(c, 210));
    const std::string g = FirstGlyph(name);
    const float th = p.TextHeight(Font::Medium);
    p.DrawTextCenter(Font::Medium, g, x + 14.0f, y + (28.0f - th) * 0.5f, Rgba(255, 255, 255));
}

const char* TcpStateText(std::uint8_t s) { return TcpStateName(s); }

}  // namespace

// ================= 概览 =================

void App::RenderOverview(Painter& p, float x, float y, float w, float h) {
    const float gap = 14.0f;
    const float cardW = (w - gap * 3.0f) / 4.0f;
    const float cardH = 98.0f;
    StatCard(p, x, y, cardW, cardH, "下行速率", FmtRate(model_.rxRate), "接收 · 实时", ui::kAccent);
    StatCard(p, x + (cardW + gap), y, cardW, cardH, "上行速率", FmtRate(model_.txRate), "发送 · 实时",
             ui::kTeal);
    StatCard(p, x + (cardW + gap) * 2.0f, y, cardW, cardH, "累计流量",
             FmtBytes(model_.totalRx + model_.totalTx),
             "接 " + FmtBytes(model_.totalRx) + " · 发 " + FmtBytes(model_.totalTx), ui::kAllow);
    StatCard(p, x + (cardW + gap) * 3.0f, y, cardW, cardH, "已拦截", FmtNum(model_.denied), "规则 / 黑名单",
             ui::kDeny);

    const float chartY = y + cardH + gap;
    const float rankMin = 176.0f;
    float chartH = h - cardH - gap - rankMin - gap;
    if (chartH < 200.0f) chartH = 200.0f;
    Card(p, x, chartY, w, chartH);
    p.DrawText(Font::Medium, "实时流量", x + 18.0f, chartY + 14.0f, ui::kText);
    p.DrawText(Font::Small, "最近 120 秒 · 字节/秒", x + 92.0f, chartY + 17.0f, ui::kFaint);

    float lx = x + w - 18.0f;
    auto legend = [&](const char* label, const std::string& val, Color c) {
        lx -= p.TextWidth(Font::Small, val);
        p.DrawText(Font::Small, val, lx, chartY + 17.0f, c);
        lx -= 12.0f;
        p.FillCircle(lx, chartY + 25.0f, 3.2f, c);
        lx -= 8.0f;
        lx -= p.TextWidth(Font::Small, label);
        p.DrawText(Font::Small, label, lx, chartY + 17.0f, ui::kDim);
        lx -= 22.0f;
    };
    legend("上行", FmtRate(model_.txRate), ui::kTeal);
    legend("下行", FmtRate(model_.rxRate), ui::kAccent);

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
        p.FillRect(gx, ly, gw, 1.0f, WithA(ui::kBorder, i == 3 ? 200 : 120));
    }
    if (hasData) {
        char mbuf[48];
        FormatBytes(static_cast<std::uint64_t>(peakV), mbuf, sizeof(mbuf));
        p.DrawText(Font::Small, std::string(mbuf) + "/s", gx + 6.0f, gy - 16.0f, ui::kFaint);
    }
    p.DrawText(Font::Small, "-120 秒", gx, gy + gh + 7.0f, ui::kFaint);
    p.DrawTextRight(Font::Small, "现在", gx + gw, gy + gh + 7.0f, ui::kFaint);
    if (n >= 2) {
        p.AreaChart(gx, gy, gw, gh, model_.histRx.data(), model_.histTx.data(), n, maxV, ui::kAccent,
                    ui::kTeal);
        if (!hasData) {
            p.DrawTextCenter(Font::Body, "暂无流量数据", gx + gw * 0.5f, gy + gh * 0.5f - 9.0f, ui::kFaint);
        }
    } else {
        p.DrawTextCenter(Font::Body, "采样中…", gx + gw * 0.5f, gy + gh * 0.5f - 9.0f, ui::kFaint);
    }

    // 排行卡片
    const float rankY = chartY + chartH + gap;
    const float rankH = y + h - rankY;
    if (rankH < 90.0f) return;
    const float rw = (w - gap) * 0.5f;

    // 应用排行
    Card(p, x, rankY, rw, rankH);
    p.DrawText(Font::Medium, "应用流量排行", x + 18.0f, rankY + 13.0f, ui::kText);
    p.DrawTextRight(Font::Small, "会话累计", x + rw - 18.0f, rankY + 16.0f, ui::kFaint);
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
            p.DrawText(Font::Small, p.Fit(Font::Small, a.name, 118.0f), x + 18.0f, ry + 4.0f, ui::kDim);
            const float bx = x + 142.0f, bw = rw - 142.0f - 86.0f;
            p.FillRoundRect(bx, ry + 8.0f, bw, 6.0f, 3.0f, WithA(ui::kBorder, 160));
            const float frac = static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
            if (frac > 0.0f) p.FillRoundRect(bx, ry + 8.0f, std::max(6.0f, bw * frac), 6.0f, 3.0f, ui::kAccent);
            p.DrawTextRight(Font::Small, FmtBytes(a.rx + a.tx), x + rw - 18.0f, ry + 4.0f, ui::kText);
        }
        if (top.empty()) {
            p.DrawTextCenter(Font::Small, "暂无流量数据", x + rw * 0.5f, rankY + rankH * 0.5f, ui::kFaint);
        }
    }

    // 目标排行
    const float rx0 = x + rw + gap;
    Card(p, rx0, rankY, rw, rankH);
    p.DrawText(Font::Medium, "目标流量排行", rx0 + 18.0f, rankY + 13.0f, ui::kText);
    p.DrawTextRight(Font::Small, "IP / 域名", rx0 + rw - 18.0f, rankY + 16.0f, ui::kFaint);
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
            p.DrawText(Font::Small, p.Fit(Font::Small, lab, 118.0f), rx0 + 18.0f, ry + 4.0f, ui::kDim);
            const float bx = rx0 + 142.0f, bw = rw - 142.0f - 86.0f;
            p.FillRoundRect(bx, ry + 8.0f, bw, 6.0f, 3.0f, WithA(ui::kBorder, 160));
            const float frac = static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
            if (frac > 0.0f) p.FillRoundRect(bx, ry + 8.0f, std::max(6.0f, bw * frac), 6.0f, 3.0f, ui::kTeal);
            p.DrawTextRight(Font::Small, FmtBytes(a.rx + a.tx), rx0 + rw - 18.0f, ry + 4.0f, ui::kText);
        }
        if (top.empty()) {
            p.DrawTextCenter(Font::Small, "暂无流量数据", rx0 + rw * 0.5f, rankY + rankH * 0.5f, ui::kFaint);
        }
    }
}

// ================= 应用 =================

void App::RenderApps(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchApps, x, y, fieldW, fieldH, &searchApps_, "搜索程序名或路径");
    std::size_t shown = 0;
    for (const AppRow& a : model_.apps) {
        if (Contains(a.name, searchApps_) || Contains(a.path, searchApps_)) ++shown;
    }
    p.DrawTextRight(Font::Small, std::to_string(shown) + " 个程序", x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float colW[7] = { 0.0f, 104.0f, 104.0f, 96.0f, 96.0f, 68.0f, 84.0f };
    float fixed = 0.0f;
    for (int i = 1; i < 7; ++i) fixed += colW[i];
    const float nameW = w - padX * 2.0f - fixed;
    const float cw[7] = { nameW, colW[1], colW[2], colW[3], colW[4], colW[5], colW[6] };
    float colX[8];
    colX[0] = x + padX;
    for (int i = 0; i < 7; ++i) colX[i + 1] = colX[i] + cw[i];

    static const char* const kHead[7] = { "程序", "下行速率", "上行速率", "接收", "发送", "拒绝", "最近" };
    const int keyOf[7] = { 0, 1, 2, 3, 4, 5, 6 };
    const bool rightCol[7] = { false, true, true, true, true, true, true };
    const float headerH = 38.0f;
    for (int i = 0; i < 7; ++i) {
        if (Clickable(ui::kIdAppHdr + i, colX[i], ty + 4.0f, cw[i], headerH - 8.0f)) {
            if (appsSortCol_ == keyOf[i]) appsSortDesc_ = !appsSortDesc_;
            else {
                appsSortCol_ = keyOf[i];
                appsSortDesc_ = (keyOf[i] != 0);
            }
            SortModel();
        }
        const bool active = (appsSortCol_ == keyOf[i]);
        std::string lab = kHead[i];
        if (active) lab += appsSortDesc_ ? " ↓" : " ↑";
        const Color c = active ? ui::kText : ui::kDim;
        if (rightCol[i]) p.DrawTextRight(Font::Small, lab, colX[i + 1] - 10.0f, ty + 12.0f, c);
        else p.DrawText(Font::Small, lab, colX[i], ty + 12.0f, c);
    }
    p.FillRect(x + padX, ty + headerH, w - padX * 2.0f, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 44.0f;

    // 过滤后的索引
    std::vector<const AppRow*> rows;
    rows.reserve(model_.apps.size());
    for (const AppRow& a : model_.apps) {
        if (Contains(a.name, searchApps_) || Contains(a.path, searchApps_)) rows.push_back(&a);
    }
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) appsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (appsScroll_ < 0.0f) appsScroll_ = 0.0f;
    if (appsScroll_ > maxScroll) appsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, "暂无流量数据", x + w * 0.5f, ry0 + rh * 0.36f, ui::kDim);
        p.DrawTextCenter(Font::Small, "需要管理员权限或已安装后台服务，流量统计才可用", x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, ui::kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 4.0f, rh);
        const int first = static_cast<int>(appsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const AppRow& a = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - appsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 9.0f, ui::kCardHover);
            AppIcon(p, colX[0], ry + 8.0f, a.name);
            p.DrawText(Font::Medium, p.Fit(Font::Medium, a.name, nameW - 46.0f), colX[0] + 38.0f, ry + 4.0f,
                       ui::kText);
            if (!a.path.empty()) {
                p.DrawText(Font::Small, p.Fit(Font::Small, a.path, nameW - 46.0f), colX[0] + 38.0f, ry + 24.0f,
                           ui::kFaint);
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            // 下行速率
            if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), colX[2] - 10.0f, nty, ui::kAccent);
            else p.DrawTextRight(Font::Body, "-", colX[2] - 10.0f, nty, ui::kFaint);
            // 上行速率
            if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), colX[3] - 10.0f, nty, ui::kTeal);
            else p.DrawTextRight(Font::Body, "-", colX[3] - 10.0f, nty, ui::kFaint);
            p.DrawTextRight(Font::Body, FmtBytes(a.rx), colX[4] - 10.0f, nty, ui::kText);
            p.DrawTextRight(Font::Body, FmtBytes(a.tx), colX[5] - 10.0f, nty, ui::kText);
            if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), colX[6] - 10.0f, nty, ui::kDeny);
            else p.DrawTextRight(Font::Body, "-", colX[6] - 10.0f, nty, ui::kFaint);
            p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), colX[7] - 10.0f, ry + 14.0f, ui::kDim);
        }
        p.PopClip();
        Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, appsScroll_);
    }
}

// ================= 目标 =================

void App::RenderTargets(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchIps, x, y, fieldW, fieldH, &searchIps_, "搜索域名或 IP");
    std::size_t shown = 0;
    for (const IpRow& a : model_.ips) {
        if (Contains(a.host, searchIps_) || Contains(a.ip, searchIps_)) ++shown;
    }
    p.DrawTextRight(Font::Small, std::to_string(shown) + " 个目标", x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float fixedW[8] = { 0.0f, 132.0f, 100.0f, 100.0f, 92.0f, 92.0f, 52.0f, 80.0f };
    float fixed = 0.0f;
    for (int i = 1; i < 8; ++i) fixed += fixedW[i];
    const float nameW = w - padX * 2.0f - fixed;
    const float cw[8] = { nameW, fixedW[1], fixedW[2], fixedW[3], fixedW[4], fixedW[5], fixedW[6], fixedW[7] };
    float colX[9];
    colX[0] = x + padX;
    for (int i = 0; i < 8; ++i) colX[i + 1] = colX[i] + cw[i];

    static const char* const kHead[8] = { "目标", "IP", "下行速率", "上行速率", "接收", "发送", "应用", "最近" };
    const int keyOf[8] = { 0, 1, 2, 3, 2, 3, 4, 6 };
    const bool rightCol[8] = { false, false, true, true, true, true, true, true };
    const float headerH = 38.0f;
    for (int i = 0; i < 8; ++i) {
        if (Clickable(ui::kIdIpHdr + i, colX[i], ty + 4.0f, cw[i], headerH - 8.0f)) {
            if (ipsSortCol_ == keyOf[i]) ipsSortDesc_ = !ipsSortDesc_;
            else {
                ipsSortCol_ = keyOf[i];
                ipsSortDesc_ = (keyOf[i] != 0 && keyOf[i] != 1);
            }
            SortModel();
        }
        const bool active = (ipsSortCol_ == keyOf[i]);
        std::string lab = kHead[i];
        if (active) lab += ipsSortDesc_ ? " ↓" : " ↑";
        const Color c = active ? ui::kText : ui::kDim;
        if (rightCol[i]) p.DrawTextRight(Font::Small, lab, colX[i + 1] - 10.0f, ty + 12.0f, c);
        else p.DrawText(Font::Small, lab, colX[i], ty + 12.0f, c);
    }
    p.FillRect(x + padX, ty + headerH, w - padX * 2.0f, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 42.0f;
    std::vector<const IpRow*> rows;
    rows.reserve(model_.ips.size());
    for (const IpRow& a : model_.ips) {
        if (Contains(a.host, searchIps_) || Contains(a.ip, searchIps_)) rows.push_back(&a);
    }
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) ipsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (ipsScroll_ < 0.0f) ipsScroll_ = 0.0f;
    if (ipsScroll_ > maxScroll) ipsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, "暂无目标数据", x + w * 0.5f, ry0 + rh * 0.36f, ui::kDim);
        p.DrawTextCenter(Font::Small, "流量采集可用后，这里会按 IP / 域名统计收发流量", x + w * 0.5f,
                         ry0 + rh * 0.36f + 28.0f, ui::kFaint);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 4.0f, rh);
        const int first = static_cast<int>(ipsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const IpRow& a = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - ipsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 9.0f, ui::kCardHover);
            const Color dot = kIconPalette[NameHash(a.ip) % 8];
            p.FillCircle(colX[0] + 8.0f, ry + rowH * 0.5f - 1.0f, 4.0f, dot);
            const std::string main = a.host.empty() ? a.ip : a.host;
            p.DrawText(Font::Medium, p.Fit(Font::Medium, main, nameW - 30.0f), colX[0] + 22.0f, ry + 3.0f,
                       ui::kText);
            if (!a.host.empty()) {
                p.DrawText(Font::Small, p.Fit(Font::Small, a.ip, nameW - 30.0f), colX[0] + 22.0f, ry + 23.0f,
                           ui::kFaint);
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            p.DrawText(Font::Body, p.Fit(Font::Body, a.ip, cw[1] - 16.0f), colX[1], nty, ui::kDim);
            if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), colX[3] - 10.0f, nty, ui::kAccent);
            else p.DrawTextRight(Font::Body, "-", colX[3] - 10.0f, nty, ui::kFaint);
            if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), colX[4] - 10.0f, nty, ui::kTeal);
            else p.DrawTextRight(Font::Body, "-", colX[4] - 10.0f, nty, ui::kFaint);
            p.DrawTextRight(Font::Body, FmtBytes(a.rx), colX[5] - 10.0f, nty, ui::kText);
            p.DrawTextRight(Font::Body, FmtBytes(a.tx), colX[6] - 10.0f, nty, ui::kText);
            p.DrawTextRight(Font::Body, std::to_string(a.apps), colX[7] - 10.0f, nty, ui::kDim);
            p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), colX[8] - 10.0f, ry + 13.0f, ui::kDim);
        }
        p.PopClip();
        Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, ipsScroll_);
    }
}

// ================= 连接 =================

void App::RenderConnections(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchConns, x, y, fieldW, fieldH, &searchConns_, "搜索程序或远程地址");
    std::size_t shown = 0;
    for (const ConnItem& c : model_.conns) {
        if (Contains(c.name, searchConns_) || Contains(c.raddr, searchConns_)) ++shown;
    }
    p.DrawTextRight(Font::Small, std::to_string(shown) + " 条活动连接（每秒刷新）", x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float fixedW[4] = { 76.0f, 190.0f, 92.0f, 96.0f };
    float fixed = 0.0f;
    for (int i = 0; i < 4; ++i) fixed += fixedW[i];
    const float nameW = w - padX * 2.0f - fixed;
    const float cw[5] = { nameW, fixedW[0], fixedW[1], fixedW[2], fixedW[3] };
    float colX[6];
    colX[0] = x + padX;
    for (int i = 0; i < 5; ++i) colX[i + 1] = colX[i] + cw[i];

    static const char* const kHead[5] = { "程序", "PID", "远程地址", "本地端口", "状态" };
    const float headerH = 38.0f;
    for (int i = 0; i < 5; ++i) p.DrawText(Font::Small, kHead[i], colX[i], ty + 12.0f, ui::kDim);
    p.FillRect(x + padX, ty + headerH, w - padX * 2.0f, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 38.0f;
    std::vector<const ConnItem*> rows;
    rows.reserve(model_.conns.size());
    for (const ConnItem& c : model_.conns) {
        if (Contains(c.name, searchConns_) || Contains(c.raddr, searchConns_)) rows.push_back(&c);
    }
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) connsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (connsScroll_ < 0.0f) connsScroll_ = 0.0f;
    if (connsScroll_ > maxScroll) connsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, "没有活动连接", x + w * 0.5f, ry0 + rh * 0.4f, ui::kDim);
    } else {
        p.PushClip(x + 2.0f, ry0, w - 4.0f, rh);
        const int first = static_cast<int>(connsScroll_ / rowH);
        const int last = std::min(static_cast<int>(rows.size()) - 1,
                                  first + static_cast<int>(rh / rowH) + 1);
        for (int i = first; i <= last; ++i) {
            const ConnItem& c = *rows[static_cast<std::size_t>(i)];
            const float ry = ry0 + static_cast<float>(i) * rowH - connsScroll_;
            const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
            if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 9.0f, ui::kCardHover);
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            const std::string nm = c.name.empty() ? ("pid " + std::to_string(c.pid)) : c.name;
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, nameW - 12.0f), colX[0], nty, ui::kText);
            p.DrawText(Font::Body, std::to_string(c.pid), colX[1], nty, ui::kDim);
            p.DrawText(Font::Body, c.raddr + ":" + std::to_string(c.rport), colX[2], nty, ui::kText);
            p.DrawText(Font::Body, std::to_string(c.lport), colX[3], nty, ui::kDim);
            const bool est = (c.state == 5u);
            const Color sc = est ? ui::kAllow : ui::kWarn;
            p.FillCircle(colX[4] + 4.0f, ry + rowH * 0.5f - 1.0f, 3.0f, sc);
            p.DrawText(Font::Small, TcpStateText(c.state), colX[4] + 14.0f, ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f,
                       sc);
        }
        p.PopClip();
        Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, connsScroll_);
    }
}

// ================= 规则 =================

void App::RenderRules(Painter& p, float x, float y, float w, float h) {
    if (!rulesSynced_) {
        Card(p, x, y, w, h);
        p.DrawTextCenter(Font::Medium, "正在同步规则…", x + w * 0.5f, y + h * 0.45f, ui::kDim);
        return;
    }
    // 工具条
    p.DrawText(Font::Small, "默认动作", x, y + 8.0f, ui::kDim);
    static const char* const kAct[3] = { "询问", "允许", "拒绝" };
    const Color actCol[3] = { ui::kWarn, ui::kAllow, ui::kDeny };
    const int def = static_cast<int>(uiRules_.DefaultFilter());
    float bx = x + 64.0f;
    for (int i = 0; i < 3; ++i) {
        const float bw = 54.0f;
        const bool sel = (def == i);
        if (Clickable(3000 + i, bx, y, bw, 30.0f)) {
            if (def != i) {
                uiRules_.SetDefaultFilter(static_cast<FilterAction>(i));
                PushRules();
            }
        }
        const bool hit = Hover(bx, y, bw, 30.0f);
        p.FillRoundRect(bx, y, bw, 30.0f, 8.0f, sel ? WithA(actCol[i], 42) : (hit ? ui::kSurface2 : ui::kCard));
        if (sel) p.StrokeRoundRect(bx, y, bw, 30.0f, 8.0f, 1.0f, WithA(actCol[i], 200));
        p.DrawTextCenter(Font::Small, kAct[i], bx + bw * 0.5f, y + (30.0f - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? ui::kText : ui::kDim);
        bx += bw + 6.0f;
    }
    bool ob = uiRules_.ObserveOnly();
    const float ox = x + 260.0f;
    Toggle(p, 3010, ox, y + 6.0f, ob, &ob);
    p.DrawText(Font::Small, "只观察（拒绝降级为放行）", ox + 44.0f, y + 8.0f, ui::kDim);
    if (Button(p, 3011, x + w - 92.0f, y, 92.0f, 30.0f, "新增规则", ui::kAccent, Rgba(255, 255, 255))) {
        Rule r;
        r.name = "新规则";
        r.filter = uiRules_.DefaultFilter();
        uiRules_.AddRule(r);
        PushRules();
    }

    const float ty = y + 44.0f;
    const float th = h - 44.0f;
    Card(p, x, ty, w, th);
    const float padX = 18.0f;
    const float fixedW[6] = { 60.0f, 76.0f, 0.0f, 0.0f, 60.0f, 60.0f };
    (void)fixedW;
    const float colEn = 56.0f, colAct = 76.0f, colProto = 58.0f, colHit = 58.0f, colOps = 108.0f;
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

    static const char* const kHead[7] = { "启用", "动作", "名称", "目标", "协议", "命中", "操作" };
    const float headerH = 38.0f;
    for (int i = 0; i < 7; ++i) {
        if (i == 1) p.DrawText(Font::Small, kHead[i], colX[i], ty + 12.0f, ui::kDim);
        else if (i == 0) p.DrawText(Font::Small, kHead[i], colX[i], ty + 12.0f, ui::kDim);
        else p.DrawText(Font::Small, kHead[i], colX[i], ty + 12.0f, ui::kDim);
    }
    p.FillRect(x + padX, ty + headerH, w - padX * 2.0f, 1.0f, WithA(ui::kBorder, 180));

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
        p.DrawTextCenter(Font::Medium, "暂无规则", x + w * 0.5f, ry0 + rh * 0.38f, ui::kDim);
        p.DrawTextCenter(Font::Small, "点击右上角「新增规则」，或在弹窗里选择「永久」自动生成",
                         x + w * 0.5f, ry0 + rh * 0.38f + 26.0f, ui::kFaint);
        return;
    }

    std::uint64_t delId = SSN_INVALID_ID, upId = SSN_INVALID_ID, dnId = SSN_INVALID_ID;
    bool changed = false;
    p.PushClip(x + 2.0f, ry0, w - 4.0f, rh);
    const int first = static_cast<int>(rulesScroll_ / rowH);
    const int last = std::min(static_cast<int>(rules.size()) - 1,
                              first + static_cast<int>(rh / rowH) + 1);
    for (int i = first; i <= last; ++i) {
        Rule& r = rules[static_cast<std::size_t>(i)];
        const float ry = ry0 + static_cast<float>(i) * rowH - rulesScroll_;
        const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
        if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 9.0f, ui::kCardHover);
        const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
        // 启用
        bool en = r.enabled;
        bool enChanged = false;
        Toggle(p, 3100 + i * 8 + 0, colX[0] + 4.0f, ry + 11.0f, en, &enChanged);
        if (enChanged) {
            r.enabled = !en;
            changed = true;
        }
        // 动作 chip（点击循环）
        const int act = static_cast<int>(r.filter);
        const Color ac = actCol[act % 3];
        const float chipW = 44.0f;
        if (Clickable(3100 + i * 8 + 1, colX[1], ry + 9.0f, chipW, 24.0f)) {
            r.filter = static_cast<FilterAction>((act + 1) % 3);
            changed = true;
        }
        const bool chit = Hover(colX[1], ry + 9.0f, chipW, 24.0f);
        p.FillRoundRect(colX[1], ry + 9.0f, chipW, 24.0f, 12.0f, WithA(ac, chit ? 64 : 38));
        p.DrawTextCenter(Font::Small, kAct[act % 3], colX[1] + chipW * 0.5f,
                         ry + 9.0f + (24.0f - p.TextHeight(Font::Small)) * 0.5f, ac);
        // 名称
        p.DrawText(Font::Body, p.Fit(Font::Body, r.name.empty() ? "(未命名)" : r.name, colName - 14.0f),
                   colX[2], nty, ui::kText);
        // 目标
        const std::string target = !r.spec.netValue.empty()
            ? std::string(ToString(r.spec.netKind)) + ":" + r.spec.netValue
            : (r.spec.procPattern.empty() ? "*" : r.spec.procPattern);
        p.DrawText(Font::Small, p.Fit(Font::Small, target, colTarget - 14.0f), colX[3],
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, ui::kDim);
        p.DrawText(Font::Small, ToString(r.spec.proto), colX[4],
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, ui::kDim);
        p.DrawText(Font::Small, FmtNum(r.stats.hits), colX[5],
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, ui::kDim);
        // 操作按钮
        const float obx = colX[6];
        auto opBtn = [&](int id, float bx0, const char* lab, Color col) -> bool {
            const bool oh = Hover(bx0, ry + 9.0f, 28.0f, 24.0f);
            if (oh) hand_ = true;
            const bool oc = Clickable(id, bx0, ry + 9.0f, 28.0f, 24.0f);
            p.FillRoundRect(bx0, ry + 9.0f, 28.0f, 24.0f, 6.0f, oh ? ui::kSurface2 : WithA(ui::kSurface2, 0));
            p.DrawTextCenter(Font::Small, lab, bx0 + 14.0f, ry + 9.0f + (24.0f - p.TextHeight(Font::Small)) * 0.5f, col);
            return oc;
        };
        if (opBtn(3100 + i * 8 + 2, obx, "↑", ui::kDim)) upId = r.id;
        if (opBtn(3100 + i * 8 + 3, obx + 30.0f, "↓", ui::kDim)) dnId = r.id;
        if (opBtn(3100 + i * 8 + 4, obx + 60.0f, "×", ui::kDeny)) delId = r.id;
    }
    p.PopClip();
    Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, rulesScroll_);

    if (delId != SSN_INVALID_ID) {
        if (uiRules_.RemoveRule(delId)) changed = true;
    }
    if (upId != SSN_INVALID_ID) {
        if (uiRules_.MoveRule(upId, -1)) changed = true;
    }
    if (dnId != SSN_INVALID_ID) {
        if (uiRules_.MoveRule(dnId, 1)) changed = true;
    }
    if (changed) PushRules();
}

// ================= 设置 =================

void App::RenderSettings(Painter& p, float x, float y, float w, float h) {
    const float pad = 20.0f;
    const float innerW = w - pad * 2.0f;
    float cy = y - setScroll_;

    // 计算总高度用于滚动
    const float h1 = 158.0f, h2 = 118.0f, h3 = 124.0f, h4 = 104.0f, gap = 14.0f;
    const float total = h1 + h2 + h3 + h4 + gap * 3.0f;
    if (Hover(x, y, w, h)) setScroll_ -= in_.wheel * 52.0f;
    const float maxScroll = std::max(0.0f, total - h);
    if (setScroll_ < 0.0f) setScroll_ = 0.0f;
    if (setScroll_ > maxScroll) setScroll_ = maxScroll;
    cy = y - setScroll_;

    p.PushClip(x, y, w, h);

    // 1. 后台服务
    Card(p, x, cy, w, h1);
    p.DrawText(Font::Medium, "后台服务", x + pad, cy + 16.0f, ui::kText);
    {
        const bool on = remote_;
        const char* st = on ? "已连接" : "未连接";
        const Color sc = on ? ui::kAllow : ui::kWarn;
        const float sw = p.TextWidth(Font::Small, st) + 32.0f;
        p.FillRoundRect(x + w - pad - sw, cy + 14.0f, sw, 24.0f, 12.0f, WithA(sc, 30));
        p.FillCircle(x + w - pad - sw + 13.0f, cy + 26.0f, 3.0f, sc);
        p.DrawText(Font::Small, st, x + w - pad - sw + 22.0f, cy + 19.0f, sc);
    }
    p.DrawText(Font::Small, "方案 A：后台服务以 SYSTEM 运行（WFP 拦截 + ETW 流量采集），界面普通权限连接，日常不再弹 UAC。",
               x + pad, cy + 46.0f, ui::kDim);
    p.DrawText(Font::Small, "服务数据目录：C:\\ProgramData\\SimpleSnitch", x + pad, cy + 66.0f, ui::kFaint);
    if (Button(p, 4001, x + pad, cy + 92.0f, 140.0f, 32.0f, "安装并启动服务", ui::kAccent, Rgba(255, 255, 255))) {
        LaunchElevated(L"--install-service");
    }
    if (Button(p, 4002, x + pad + 150.0f, cy + 92.0f, 88.0f, 32.0f, "卸载服务", ui::kDeny, ui::kDeny, true)) {
        LaunchElevated(L"--uninstall-service");
    }
    if (!model_.elevated) {
        if (Button(p, 4003, x + pad + 248.0f, cy + 92.0f, 132.0f, 32.0f, "以管理员重启", ui::kText, ui::kDim, true)) {
            std::string err;
            if (RelaunchElevated(&err)) quit_ = true;
            else Toast(err.empty() ? "取消" : err);
        }
    }
    if (!setMsg_.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, setMsg_, innerW - 20.0f), x + pad, cy + 132.0f, ui::kDim);
    }
    cy += h1 + gap;

    // 2. 启动与行为
    Card(p, x, cy, w, h2);
    p.DrawText(Font::Medium, "启动与行为", x + pad, cy + 16.0f, ui::kText);
    p.DrawText(Font::Body, "开机自启（最小化到托盘）", x + pad, cy + 48.0f, ui::kText);
    bool aon = autoOn_;
    bool achg = false;
    Toggle(p, 4010, x + w - pad - 38.0f, cy + 48.0f, aon, &achg);
    if (achg) {
        std::string err;
        if (!SetAutostart(!aon, &err)) {
            Toast("开机自启设置失败：" + err);
            autoTick_ = 0;
        } else {
            autoOn_ = !aon;
            autoTick_ = 0;
            Toast(!aon ? "已开启开机自启" : "已关闭开机自启");
        }
    }
    p.DrawText(Font::Small, "快捷键   F8 暂停 / 继续      F9 静默      F10 应急放行 30 秒", x + pad, cy + 82.0f,
               ui::kFaint);
    cy += h2 + gap;

    // 3. 规则导入导出
    Card(p, x, cy, w, h3);
    p.DrawText(Font::Medium, "规则导入导出", x + pad, cy + 16.0f, ui::kText);
    TextField(p, ui::kIdIoPath, x + pad, cy + 48.0f, innerW - 160.0f, 34.0f, &ioPath_, "JSON 文件路径，例如 C:\\rules.json");
    if (Button(p, 4020, x + w - pad - 74.0f, cy + 48.0f, 74.0f, 34.0f, "导出", ui::kSurface2, ui::kText)) {
        if (ioPath_.empty()) Toast("请先填写文件路径");
        else {
            std::string err;
            if (Transfer::ExportRules(uiRules_, ioPath_, &err)) Toast("已导出到 " + ioPath_);
            else Toast("导出失败：" + err);
        }
    }
    if (Button(p, 4021, x + w - pad - 74.0f - 80.0f, cy + 48.0f, 74.0f, 34.0f, "导入", ui::kSurface2, ui::kText)) {
        if (ioPath_.empty()) Toast("请先填写文件路径");
        else {
            const ImportStat st = Transfer::ImportRules(&uiRules_, ioPath_, false);
            if (st.ok) {
                PushRules();
                Toast("导入 +" + std::to_string(st.added) + " 条，跳过重复 " + std::to_string(st.skippedDup));
            } else {
                Toast("导入失败：" + st.error);
            }
        }
    }
    p.DrawText(Font::Small, "导出为 JSON；导入按「同名同目标」合并，不会覆盖现有规则。", x + pad, cy + 92.0f, ui::kFaint);
    cy += h3 + gap;

    // 4. 关于
    Card(p, x, cy, w, h4);
    p.DrawText(Font::Medium, "关于", x + pad, cy + 16.0f, ui::kText);
    p.DrawText(Font::Small, "SimpleSnitch 0.2 · 纯 SDL3 自绘界面 · WFP 拦截 + ETW 流量统计", x + pad, cy + 46.0f, ui::kDim);
    p.DrawText(Font::Small, "数据目录：" + uiPaths_.root, x + pad, cy + 66.0f, ui::kFaint);
    p.DrawText(Font::Small, "依赖：SDL3 + SDL3_ttf + nlohmann-json", x + pad, cy + 84.0f, ui::kFaint);

    p.PopClip();
    Scrollbar(p, x + w - 6.0f, y, h, total, h, setScroll_);
}

}  // namespace ssn
