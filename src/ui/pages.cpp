// 七个页面的绘制（App 的成员实现，与 app.cpp 共享状态）。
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

// 表格列描述：宽度、是否右对齐、排序键。
struct ColDef {
    const char* title;
    float w;
    bool right;
    int key;
};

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

// ================= 统计 =================

void App::RenderStats(Painter& p, float x, float y, float w, float h) {
    const float gap = 14.0f;
    const float cardH = 92.0f;
    const float cardW = (w - gap * 3.0f) / 4.0f;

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

    StatCard(p, x, y, cardW, cardH, "会话总流量", FmtBytes(model_.totalRx + model_.totalTx),
             "接 " + FmtBytes(model_.totalRx) + " · 发 " + FmtBytes(model_.totalTx), ui::kAllow);
    StatCard(p, x + (cardW + gap), y, cardW, cardH, "平均速率", RateStr(avgRx + avgTx),
             "下行 " + RateStr(avgRx) + " · 上行 " + RateStr(avgTx), ui::kAccent);
    StatCard(p, x + (cardW + gap) * 2.0f, y, cardW, cardH, "峰值速率", RateStr(peakAll),
             "下行 " + RateStr(model_.peakRx) + " · 上行 " + RateStr(model_.peakTx), ui::kWarn);
    StatCard(p, x + (cardW + gap) * 3.0f, y, cardW, cardH, "拦截流", FmtNum(model_.denied),
             "放行 " + FmtNum(model_.allowed) + " · 待处理 " + FmtNum(model_.pending), ui::kDeny);

    const float y2 = y + cardH + gap;
    const float h2 = 190.0f;
    const float w2 = (w - gap) * 0.5f;

    // ---- 协议与判决 ----
    Card(p, x, y2, w2, h2);
    p.DrawText(Font::Medium, "协议与判决", x + 18.0f, y2 + 13.0f, ui::kText);
    p.DrawTextRight(Font::Small, "流量源 " + p.Fit(Font::Small, model_.trafficName.empty() ? "-" : model_.trafficName, 130.0f),
                    x + w2 - 18.0f, y2 + 16.0f, ui::kFaint);
    {
        const std::uint64_t total = model_.totalRx + model_.totalTx;
        const std::uint64_t tcp = model_.tcpRx + model_.tcpTx;
        const std::uint64_t udp = model_.udpRx + model_.udpTx;
        const float bx = x + 18.0f, bw = w2 - 36.0f;
        auto protoRow = [&](float ry, const char* label, std::uint64_t bytes, Color c) {
            p.DrawText(Font::Medium, label, bx, ry, ui::kText);
            const std::string right = FmtBytes(bytes) + "  " + PctStr(static_cast<double>(bytes), static_cast<double>(total));
            p.DrawTextRight(Font::Small, right, bx + bw, ry + 3.0f, ui::kDim);
            p.FillRoundRect(bx, ry + 21.0f, bw, 8.0f, 4.0f, WithA(ui::kBorder, 170));
            if (total > 0 && bytes > 0) {
                const float frac = static_cast<float>(bytes) / static_cast<float>(total);
                p.FillRoundRect(bx, ry + 21.0f, std::max(4.0f, bw * frac), 8.0f, 4.0f, c);
            }
        };
        protoRow(y2 + 42.0f, "TCP", tcp, ui::kAccent);
        protoRow(y2 + 80.0f, "UDP", udp, ui::kTeal);
        p.FillRect(bx, y2 + 124.0f, bw, 1.0f, WithA(ui::kBorder, 170));

        const std::uint64_t allow = model_.allowed;
        const std::uint64_t deny = model_.denied;
        const std::uint64_t jtot = allow + deny;
        p.DrawText(Font::Small, "连接判决", bx, y2 + 134.0f, ui::kDim);
        p.DrawTextRight(Font::Small, "允许 " + FmtNum(allow) + " · 拒绝 " + FmtNum(deny), bx + bw, y2 + 134.0f,
                        ui::kFaint);
        p.FillRoundRect(bx, y2 + 155.0f, bw, 8.0f, 4.0f, WithA(ui::kBorder, 170));
        if (jtot > 0) {
            const float allowW = bw * static_cast<float>(allow) / static_cast<float>(jtot);
            if (allowW > 0.5f) p.FillRoundRect(bx, y2 + 155.0f, std::max(4.0f, allowW - 1.0f), 8.0f, 4.0f, ui::kAllow);
            if (bw - allowW > 0.5f) {
                const float denyW = std::max(4.0f, bw - allowW);
                p.FillRoundRect(bx + bw - denyW, y2 + 155.0f, denyW, 8.0f, 4.0f, ui::kDeny);
            }
        }
        std::string foot = "待处理 " + FmtNum(model_.pending) + " · 活动连接 " + FmtNum(model_.activeConns) +
                           " · 已解析域名 " + FmtNum(model_.dnsHosts) + " 个";
        if (model_.trafficDropped > 0) foot += " · 采集丢弃 " + FmtNum(model_.trafficDropped);
        p.DrawText(Font::Small, p.Fit(Font::Small, foot, bw), bx, y2 + 170.0f, ui::kFaint);
    }

    // ---- 热门端口 ----
    const float px0 = x + w2 + gap;
    Card(p, px0, y2, w2, h2);
    p.DrawText(Font::Medium, "热门端口", px0 + 18.0f, y2 + 13.0f, ui::kText);
    p.DrawTextRight(Font::Small, "按远端端口 · 会话累计", px0 + w2 - 18.0f, y2 + 16.0f, ui::kFaint);
    if (model_.ports.empty()) {
        p.DrawTextCenter(Font::Small, "暂无端口数据", px0 + w2 * 0.5f, y2 + h2 * 0.52f, ui::kFaint);
    } else {
        const std::uint64_t total = model_.totalRx + model_.totalTx;
        const std::uint64_t maxB = std::max<std::uint64_t>(1, model_.ports[0].tx + model_.ports[0].rx);
        const float bx = px0 + 18.0f;
        const float barX = bx + 132.0f, barW = w2 - 18.0f - 132.0f - 92.0f;
        const int rows = std::min<int>(5, static_cast<int>(model_.ports.size()));
        for (int i = 0; i < rows; ++i) {
            const PortRow& r = model_.ports[static_cast<std::size_t>(i)];
            const float ry = y2 + 44.0f + static_cast<float>(i) * 27.0f;
            const std::string portS = std::to_string(r.port);
            p.DrawText(Font::Medium, portS, bx, ry, ui::kText);
            const char* svc = PortService(r.port);
            if (svc && *svc) p.DrawText(Font::Small, p.Fit(Font::Small, svc, 72.0f), bx + 42.0f, ry + 3.0f, ui::kFaint);
            p.FillRoundRect(barX, ry + 6.0f, barW, 7.0f, 3.5f, WithA(ui::kBorder, 170));
            const std::uint64_t bytes = r.tx + r.rx;
            const float frac = static_cast<float>(bytes) / static_cast<float>(maxB);
            if (frac > 0.0f) {
                const Color c = (r.udpBytes > r.tcpBytes) ? ui::kTeal : ui::kAccent;
                p.FillRoundRect(barX, ry + 6.0f, std::max(5.0f, barW * frac), 7.0f, 3.5f, c);
            }
            p.DrawTextRight(Font::Small, FmtBytes(bytes), px0 + w2 - 18.0f, ry + 3.0f, ui::kText);
        }
        (void)total;
    }

    // ---- 应用流量构成 ----
    const float y3 = y2 + h2 + gap;
    const float h3 = y + h - y3;
    if (h3 < 90.0f) return;
    Card(p, x, y3, w, h3);
    p.DrawText(Font::Medium, "应用流量构成", x + 18.0f, y3 + 13.0f, ui::kText);
    p.DrawTextRight(Font::Small, "会话累计 · 前 8 名", x + w - 118.0f, y3 + 16.0f, ui::kFaint);
    if (Button(p, 4100, x + w - 104.0f, y3 + 8.0f, 86.0f, 28.0f, "清空统计", ui::kDeny, ui::kDeny, true)) {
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
        p.DrawTextCenter(Font::Body, "暂无流量数据", x + w * 0.5f, y3 + h3 * 0.55f, ui::kFaint);
        return;
    }
    const std::uint64_t totalAll = model_.totalRx + model_.totalTx;
    const std::uint64_t maxB = std::max<std::uint64_t>(1, top[0]->rx + top[0]->tx);
    const int maxRows = std::min<int>(8, static_cast<int>((h3 - 44.0f) / 32.0f));
    const int rows = std::min<int>(maxRows, static_cast<int>(top.size()));
    const float barX = x + 206.0f, barW = std::max(80.0f, w - 206.0f - 176.0f);
    for (int i = 0; i < rows; ++i) {
        const AppRow& a = *top[static_cast<std::size_t>(i)];
        const float ry = y3 + 46.0f + static_cast<float>(i) * 32.0f;
        char rk[8];
        std::snprintf(rk, sizeof(rk), "%d", i + 1);
        p.DrawText(Font::Small, rk, x + 18.0f, ry + 7.0f, i < 3 ? ui::kAccent : ui::kFaint);
        p.DrawText(Font::Medium, p.Fit(Font::Medium, a.name, 152.0f), x + 40.0f, ry + 4.0f, ui::kText);
        p.FillRoundRect(barX, ry + 11.0f, barW, 8.0f, 4.0f, WithA(ui::kBorder, 150));
        const float totW = barW * static_cast<float>(a.rx + a.tx) / static_cast<float>(maxB);
        if (totW > 0.5f) {
            const float rxW = totW * static_cast<float>(a.rx) / static_cast<float>(a.rx + a.tx);
            const float txW = totW - rxW;
            if (txW > 0.5f) {
                p.FillRoundRect(barX + std::max(0.0f, rxW - 1.0f), ry + 11.0f, std::max(2.0f, txW + 1.0f), 8.0f,
                                4.0f, ui::kTeal);
            }
            if (rxW > 0.5f) p.FillRoundRect(barX, ry + 11.0f, std::max(2.0f, rxW), 8.0f, 4.0f, ui::kAccent);
        }
        p.DrawTextRight(Font::Body, FmtBytes(a.rx + a.tx), x + w - 62.0f, ry + 4.0f, ui::kText);
        p.DrawTextRight(Font::Small, PctStr(static_cast<double>(a.rx + a.tx), static_cast<double>(totalAll)),
                        x + w - 18.0f, ry + 7.0f, ui::kFaint);
    }
}

// ================= 应用 =================

void App::RenderApps(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchApps, x, y, fieldW, fieldH, &searchApps_, "搜索程序名、路径或端口");
    std::size_t shown = 0;
    std::uint64_t liveSum = 0;
    for (const AppRow& a : model_.apps) {
        if (Contains(a.name, searchApps_) || Contains(a.path, searchApps_) ||
            Contains(PortsLabel(a.topPort, a.topPort2), searchApps_)) {
            ++shown;
            liveSum += a.live;
        }
    }
    p.DrawTextRight(Font::Small,
                    std::to_string(shown) + " 个程序 · 活动连接 " + FmtNum(liveSum) + " · 目标 " +
                        FmtNum(model_.ips.size()),
                    x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const ColDef core[5] = {
        { "下行速率", 88.0f, true, 4 }, { "上行速率", 88.0f, true, 5 }, { "接收", 82.0f, true, 6 },
        { "发送", 82.0f, true, 7 },     { "最近", 72.0f, true, 9 },
    };
    const ColDef opt[4] = {
        { "连接", 48.0f, true, 1 }, { "目标", 48.0f, true, 2 },
        { "拒绝", 52.0f, true, 8 }, { "端口", 70.0f, true, 3 },
    };
    float fixed = 0.0f;
    for (const ColDef& c : core) fixed += c.w;
    bool inc[4] = { false, false, false, false };
    const float kMinName = 165.0f;
    for (int i = 0; i < 4; ++i) {
        if (inner - (fixed + opt[i].w) >= kMinName) {
            inc[i] = true;
            fixed += opt[i].w;
        }
    }
    ColDef cols[10];
    int nc = 0;
    if (inc[0]) cols[nc++] = opt[0];
    if (inc[1]) cols[nc++] = opt[1];
    if (inc[3]) cols[nc++] = opt[3];
    for (int i = 0; i < 5; ++i) {
        if (core[i].key == 9 && inc[2]) cols[nc++] = opt[2];
        cols[nc++] = core[i];
    }
    const float nameW = inner - fixed;
    float cw[11];
    float colX[12];
    cw[0] = nameW;
    for (int i = 0; i < nc; ++i) cw[i + 1] = cols[i].w;
    colX[0] = x + padX;
    for (int i = 0; i <= nc; ++i) colX[i + 1] = colX[i] + cw[i];

    const float headerH = 38.0f;
    // 表头：程序列 + 动态列
    {
        const bool active = (appsSortCol_ == 0);
        std::string lab = "程序";
        if (active) lab += appsSortDesc_ ? " ↓" : " ↑";
        if (Clickable(ui::kIdAppHdr, colX[0], ty + 4.0f, cw[0], headerH - 8.0f)) {
            if (appsSortCol_ == 0) appsSortDesc_ = !appsSortDesc_;
            else {
                appsSortCol_ = 0;
                appsSortDesc_ = false;
            }
            SortModel();
        }
        p.DrawText(Font::Small, lab, colX[0], ty + 12.0f, active ? ui::kText : ui::kDim);
    }
    for (int i = 0; i < nc; ++i) {
        if (Clickable(ui::kIdAppHdr + 1 + i, colX[i + 1], ty + 4.0f, cols[i].w, headerH - 8.0f)) {
            if (appsSortCol_ == cols[i].key) appsSortDesc_ = !appsSortDesc_;
            else {
                appsSortCol_ = cols[i].key;
                appsSortDesc_ = true;
            }
            SortModel();
        }
        const bool active = (appsSortCol_ == cols[i].key);
        std::string lab = cols[i].title;
        if (active) lab += appsSortDesc_ ? " ↓" : " ↑";
        const Color c = active ? ui::kText : ui::kDim;
        if (cols[i].right) p.DrawTextRight(Font::Small, lab, colX[i + 2] - 10.0f, ty + 12.0f, c);
        else p.DrawText(Font::Small, lab, colX[i + 1], ty + 12.0f, c);
    }
    p.FillRect(x + padX, ty + headerH, inner, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 46.0f;

    std::vector<const AppRow*> rows;
    rows.reserve(model_.apps.size());
    for (const AppRow& a : model_.apps) {
        if (Contains(a.name, searchApps_) || Contains(a.path, searchApps_) ||
            Contains(PortsLabel(a.topPort, a.topPort2), searchApps_)) {
            rows.push_back(&a);
        }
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
            AppIcon(p, colX[0], ry + 9.0f, a.name);
            p.DrawText(Font::Medium, p.Fit(Font::Medium, a.name, nameW - 46.0f), colX[0] + 38.0f, ry + 4.0f,
                       ui::kText);
            std::string sub = "PID " + std::to_string(a.pid);
            if (!a.path.empty()) sub += " · " + a.path;
            p.DrawText(Font::Small, p.Fit(Font::Small, sub, nameW - 46.0f), colX[0] + 38.0f, ry + 25.0f,
                       ui::kFaint);
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            for (int c = 0; c < nc; ++c) {
                const float rx = colX[c + 2] - 10.0f;
                const Color dim = ui::kDim;
                switch (cols[c].key) {
                case 1:
                    if (a.live > 0) p.DrawTextRight(Font::Body, std::to_string(a.live), rx, nty, ui::kAllow);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 2:
                    if (a.ips > 0) p.DrawTextRight(Font::Body, std::to_string(a.ips), rx, nty, dim);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 3:
                    p.DrawTextRight(Font::Small, PortsLabel(a.topPort, a.topPort2), rx, ry + 15.0f,
                                    a.topPort ? dim : ui::kFaint);
                    break;
                case 4:
                    if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), rx, nty, ui::kAccent);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 5:
                    if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), rx, nty, ui::kTeal);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 6: p.DrawTextRight(Font::Body, FmtBytes(a.rx), rx, nty, ui::kText); break;
                case 7: p.DrawTextRight(Font::Body, FmtBytes(a.tx), rx, nty, ui::kText); break;
                case 8:
                    if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), rx, nty, ui::kDeny);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                default:
                    p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), rx, ry + 15.0f, dim);
                    break;
                }
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, appsScroll_);
    }
}

// ================= 目标 =================

void App::RenderTargets(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchIps, x, y, fieldW, fieldH, &searchIps_, "搜索域名、IP 或端口");
    std::size_t shown = 0;
    std::size_t resolved = 0;
    for (const IpRow& a : model_.ips) {
        if (Contains(a.host, searchIps_) || Contains(a.ip, searchIps_) ||
            Contains(PortsLabel(a.topPort, a.topPort2), searchIps_)) {
            ++shown;
            if (!a.host.empty()) ++resolved;
        }
    }
    std::string summary = std::to_string(shown) + " 个目标";
    if (model_.resolveHostnames) summary += " · 已解析域名 " + std::to_string(resolved);
    else summary += " · 域名解析已关闭";
    p.DrawTextRight(Font::Small, summary, x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const ColDef core[5] = {
        { "下行速率", 88.0f, true, 4 }, { "上行速率", 88.0f, true, 5 }, { "接收", 82.0f, true, 6 },
        { "发送", 82.0f, true, 7 },     { "最近", 72.0f, true, 9 },
    };
    const ColDef opt[3] = {
        { "端口", 70.0f, true, 2 }, { "应用", 48.0f, true, 3 }, { "拒绝", 52.0f, true, 8 },
    };
    float fixed = 0.0f;
    for (const ColDef& c : core) fixed += c.w;
    bool inc[3] = { false, false, false };
    const float kMinName = 165.0f;
    for (int i = 0; i < 3; ++i) {
        if (inner - (fixed + opt[i].w) >= kMinName) {
            inc[i] = true;
            fixed += opt[i].w;
        }
    }
    ColDef cols[9];
    int nc = 0;
    if (inc[0]) cols[nc++] = opt[0];
    if (inc[1]) cols[nc++] = opt[1];
    for (int i = 0; i < 5; ++i) {
        if (core[i].key == 9 && inc[2]) cols[nc++] = opt[2];
        cols[nc++] = core[i];
    }
    const float nameW = inner - fixed;
    float cw[10];
    float colX[11];
    cw[0] = nameW;
    for (int i = 0; i < nc; ++i) cw[i + 1] = cols[i].w;
    colX[0] = x + padX;
    for (int i = 0; i <= nc; ++i) colX[i + 1] = colX[i] + cw[i];

    const float headerH = 38.0f;
    {
        const bool active = (ipsSortCol_ == 0);
        std::string lab = "目标";
        if (active) lab += ipsSortDesc_ ? " ↓" : " ↑";
        if (Clickable(ui::kIdIpHdr, colX[0], ty + 4.0f, cw[0], headerH - 8.0f)) {
            if (ipsSortCol_ == 0) ipsSortDesc_ = !ipsSortDesc_;
            else {
                ipsSortCol_ = 0;
                ipsSortDesc_ = false;
            }
            SortModel();
        }
        p.DrawText(Font::Small, lab, colX[0], ty + 12.0f, active ? ui::kText : ui::kDim);
    }
    for (int i = 0; i < nc; ++i) {
        if (Clickable(ui::kIdIpHdr + 1 + i, colX[i + 1], ty + 4.0f, cols[i].w, headerH - 8.0f)) {
            if (ipsSortCol_ == cols[i].key) ipsSortDesc_ = !ipsSortDesc_;
            else {
                ipsSortCol_ = cols[i].key;
                ipsSortDesc_ = true;
            }
            SortModel();
        }
        const bool active = (ipsSortCol_ == cols[i].key);
        std::string lab = cols[i].title;
        if (active) lab += ipsSortDesc_ ? " ↓" : " ↑";
        const Color c = active ? ui::kText : ui::kDim;
        if (cols[i].right) p.DrawTextRight(Font::Small, lab, colX[i + 2] - 10.0f, ty + 12.0f, c);
        else p.DrawText(Font::Small, lab, colX[i + 1], ty + 12.0f, c);
    }
    p.FillRect(x + padX, ty + headerH, inner, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 44.0f;
    std::vector<const IpRow*> rows;
    rows.reserve(model_.ips.size());
    for (const IpRow& a : model_.ips) {
        if (Contains(a.host, searchIps_) || Contains(a.ip, searchIps_) ||
            Contains(PortsLabel(a.topPort, a.topPort2), searchIps_)) {
            rows.push_back(&a);
        }
    }
    const float contentH = static_cast<float>(rows.size()) * rowH;
    if (Hover(x, ty, w, th)) ipsScroll_ -= in_.wheel * 48.0f;
    const float maxScroll = std::max(0.0f, contentH - rh);
    if (ipsScroll_ < 0.0f) ipsScroll_ = 0.0f;
    if (ipsScroll_ > maxScroll) ipsScroll_ = maxScroll;

    if (rows.empty()) {
        p.DrawTextCenter(Font::Medium, "暂无目标数据", x + w * 0.5f, ry0 + rh * 0.36f, ui::kDim);
        p.DrawTextCenter(Font::Small, "流量采集可用后，这里会按 IP / 域名统计收发流量与端口", x + w * 0.5f,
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
            p.DrawText(Font::Medium, p.Fit(Font::Medium, main, nameW - 30.0f), colX[0] + 22.0f, ry + 4.0f,
                       ui::kText);
            const std::string sub = a.host.empty() ? (model_.resolveHostnames ? "未解析域名" : "") : a.ip;
            if (!sub.empty()) {
                p.DrawText(Font::Small, p.Fit(Font::Small, sub, nameW - 30.0f), colX[0] + 22.0f, ry + 24.0f,
                           ui::kFaint);
            }
            const float nty = ry + (rowH - p.TextHeight(Font::Body)) * 0.5f - 1.0f;
            for (int c = 0; c < nc; ++c) {
                const float rx = colX[c + 2] - 10.0f;
                switch (cols[c].key) {
                case 2:
                    p.DrawTextRight(Font::Small, PortsLabel(a.topPort, a.topPort2), rx, ry + 14.0f,
                                    a.topPort ? ui::kDim : ui::kFaint);
                    break;
                case 3:
                    if (a.apps > 0) p.DrawTextRight(Font::Body, std::to_string(a.apps), rx, nty, ui::kDim);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 4:
                    if (a.rxRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.rxRate), rx, nty, ui::kAccent);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 5:
                    if (a.txRate > 0) p.DrawTextRight(Font::Body, FmtRate(a.txRate), rx, nty, ui::kTeal);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                case 6: p.DrawTextRight(Font::Body, FmtBytes(a.rx), rx, nty, ui::kText); break;
                case 7: p.DrawTextRight(Font::Body, FmtBytes(a.tx), rx, nty, ui::kText); break;
                case 8:
                    if (a.denied > 0) p.DrawTextRight(Font::Body, FmtNum(a.denied), rx, nty, ui::kDeny);
                    else p.DrawTextRight(Font::Body, "-", rx, nty, ui::kFaint);
                    break;
                default:
                    p.DrawTextRight(Font::Small, FmtAgo(a.lastTick, now_), rx, ry + 14.0f, ui::kDim);
                    break;
                }
            }
        }
        p.PopClip();
        Scrollbar(p, x + w - 10.0f, ry0, rh, contentH, rh, ipsScroll_);
    }
}

// ================= 连接 =================

void App::RenderConnections(Painter& p, float x, float y, float w, float h) {
    const float fieldW = 280.0f, fieldH = 36.0f;
    TextField(p, ui::kIdSearchConns, x, y, fieldW, fieldH, &searchConns_, "搜索程序、地址或端口");
    std::size_t shown = 0, est = 0;
    for (const ConnItem& c : model_.conns) {
        const bool hit = Contains(c.name, searchConns_) || Contains(c.raddr, searchConns_) ||
                         Contains(c.laddr, searchConns_) || Contains(std::to_string(c.rport), searchConns_);
        if (hit) {
            ++shown;
            if (c.state == 5u) ++est;
        }
    }
    p.DrawTextRight(Font::Small,
                    std::to_string(shown) + " 条活动连接 · 已建立 " + std::to_string(est) + " · 每秒刷新",
                    x + w, y + 10.0f, ui::kFaint);

    const float ty = y + fieldH + 12.0f;
    const float th = h - fieldH - 12.0f;
    Card(p, x, ty, w, th);

    const float padX = 18.0f;
    const float inner = w - padX * 2.0f;
    const float fixedW = 56.0f + 46.0f + 66.0f + 66.0f + 82.0f;
    const float rem = std::max(220.0f, inner - fixedW);
    const float nameW = rem * 0.42f;
    const float raddrW = rem - nameW;
    const float cw[7] = { nameW, 56.0f, 46.0f, raddrW, 66.0f, 66.0f, 82.0f };
    float colX[8];
    colX[0] = x + padX;
    for (int i = 0; i < 7; ++i) colX[i + 1] = colX[i] + cw[i];

    static const char* const kHead[7] = { "程序", "PID", "协议", "远程地址", "远程端口", "本地端口", "状态" };
    const float headerH = 38.0f;
    for (int i = 0; i < 7; ++i) {
        if (Clickable(3030 + i, colX[i], ty + 4.0f, cw[i], headerH - 8.0f)) {
            if (connsSortCol_ == i) connsSortDesc_ = !connsSortDesc_;
            else {
                connsSortCol_ = i;
                connsSortDesc_ = (i == 1 || i == 4 || i == 5);
            }
            SortModel();
        }
        const bool active = (connsSortCol_ == i);
        std::string lab = kHead[i];
        if (active) lab += connsSortDesc_ ? " ↓" : " ↑";
        p.DrawText(Font::Small, lab, colX[i], ty + 12.0f, active ? ui::kText : ui::kDim);
    }
    p.FillRect(x + padX, ty + headerH, inner, 1.0f, WithA(ui::kBorder, 180));

    const float ry0 = ty + headerH + 2.0f;
    const float rh = th - headerH - 6.0f;
    const float rowH = 42.0f;
    std::vector<const ConnItem*> rows;
    rows.reserve(model_.conns.size());
    for (const ConnItem& c : model_.conns) {
        if (Contains(c.name, searchConns_) || Contains(c.raddr, searchConns_) ||
            Contains(c.laddr, searchConns_) || Contains(std::to_string(c.rport), searchConns_)) {
            rows.push_back(&c);
        }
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
            const std::string nm = c.name.empty()
                                       ? (c.pid == 0 ? std::string("系统") : ("pid " + std::to_string(c.pid)))
                                       : c.name;
            const Color dot = kIconPalette[NameHash(nm) % 8];
            p.FillCircle(colX[0] + 6.0f, ry + rowH * 0.5f - 1.0f, 3.6f, dot);
            p.DrawText(Font::Body, p.Fit(Font::Body, nm, nameW - 22.0f), colX[0] + 16.0f, nty, ui::kText);
            p.DrawText(Font::Body, std::to_string(c.pid), colX[1], nty, ui::kDim);
            p.DrawText(Font::Body, c.proto == 17 ? "UDP" : "TCP", colX[2], nty, ui::kDim);
            std::string host;
            auto it = model_.ipHost.find(c.raddr);
            if (it != model_.ipHost.end()) host = it->second;
            if (!host.empty()) {
                p.DrawText(Font::Body, p.Fit(Font::Body, host, raddrW - 12.0f), colX[3], ry + 3.0f, ui::kText);
                p.DrawText(Font::Small, c.raddr, colX[3], ry + 22.0f, ui::kFaint);
            } else {
                p.DrawText(Font::Body, p.Fit(Font::Body, c.raddr, raddrW - 12.0f), colX[3], nty, ui::kText);
            }
            p.DrawText(Font::Body, std::to_string(c.rport), colX[4], nty, ui::kText);
            p.DrawText(Font::Body, std::to_string(c.lport), colX[5], nty, ui::kDim);
            const bool isEst = (c.state == 5u);
            const Color sc = isEst ? ui::kAllow : ui::kWarn;
            p.FillCircle(colX[6] + 4.0f, ry + rowH * 0.5f - 1.0f, 3.0f, sc);
            p.DrawText(Font::Small, TcpStateText(c.state), colX[6] + 14.0f,
                       ry + (rowH - p.TextHeight(Font::Small)) * 0.5f - 1.0f, sc);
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
        p.DrawText(Font::Small, kHead[i], colX[i], ty + 12.0f, ui::kDim);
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
    const float h1 = 158.0f, h2 = 118.0f, h5 = 118.0f, h3 = 124.0f, h4 = 104.0f, gap = 14.0f;
    const float total = h1 + h2 + h5 + h3 + h4 + gap * 4.0f;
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

    // 3. 流量与解析
    Card(p, x, cy, w, h5);
    p.DrawText(Font::Medium, "流量统计与域名解析", x + pad, cy + 16.0f, ui::kText);
    p.DrawText(Font::Body, "解析 IP 域名（读取系统 DNS 缓存）", x + pad, cy + 48.0f, ui::kText);
    bool ron = model_.resolveHostnames;
    bool rchg = false;
    Toggle(p, 4011, x + w - pad - 38.0f, cy + 48.0f, ron, &rchg);
    if (rchg) DoSetResolve(!ron);
    p.DrawText(Font::Small,
               p.Fit(Font::Small,
                     "开启后目标与连接页显示域名；关闭后只显示 IP 并停止轮询 DNS 缓存，占用更低。",
                     innerW),
               x + pad, cy + 78.0f, ui::kDim);
    {
        std::string info = "流量源 " + (model_.trafficName.empty() ? std::string("-") : model_.trafficName) +
                           " · 已解析域名 " + FmtNum(model_.dnsHosts) + " 个";
        if (model_.trafficDropped > 0) info += " · 采集丢弃 " + FmtNum(model_.trafficDropped);
        p.DrawText(Font::Small, p.Fit(Font::Small, info, innerW), x + pad, cy + 96.0f, ui::kFaint);
    }
    cy += h5 + gap;

    // 4. 规则导入导出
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

    // 5. 关于
    Card(p, x, cy, w, h4);
    p.DrawText(Font::Medium, "关于", x + pad, cy + 16.0f, ui::kText);
    p.DrawText(Font::Small, "SimpleSnitch 0.3 · 纯 SDL3 自绘界面 · WFP 拦截 + ETW 流量统计", x + pad, cy + 46.0f, ui::kDim);
    p.DrawText(Font::Small, "数据目录：" + uiPaths_.root, x + pad, cy + 66.0f, ui::kFaint);
    p.DrawText(Font::Small, "依赖：SDL3 + SDL3_ttf + nlohmann-json", x + pad, cy + 84.0f, ui::kFaint);

    p.PopClip();
    Scrollbar(p, x + w - 6.0f, y, h, total, h, setScroll_);
}

}  // namespace ssn
