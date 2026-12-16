#include "gfx.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <utility>

namespace ssn {
namespace {

constexpr float kBasePx[6] = { 11.0f, 13.0f, 14.0f, 16.0f, 20.0f, 28.0f };
constexpr float kPi = 3.14159265358979323846f;
constexpr int kRR = 5;                       // 圆角每段细分数
constexpr int kRRPts = 4 * (kRR + 1);        // 圆角矩形周长点数

inline SDL_FColor FC(Color c) {
    return SDL_FColor{ c.r / 255.0f, c.g / 255.0f, c.b / 255.0f, c.a / 255.0f };
}

struct Pt {
    float x, y;
};

// 从无序缓存里按任意顺序淘汰 n 项（不拷贝 key、不做全表排序），
// 用于宽度 / 截断结果这类无纹理缓存的增量清理，避免一次性 clear() 造成的重算尖峰。
template <typename M>
void EvictSome(M& m, std::size_t n) {
    auto it = m.begin();
    while (n > 0 && it != m.end()) {
        it = m.erase(it);
        --n;
    }
}

// 淘汰节流间隔（按绘制调用数计，一帧大约几百次）：全表扫描 + 批量销毁纹理开销大，
// 改成隔一段时间才执行一次；超过硬上限时无条件执行，保证内存有界。
constexpr std::uint64_t kEvictGap = 4096;
constexpr std::size_t kTexCacheSoft = 3000;
constexpr std::size_t kTexCacheHard = 6000;
constexpr std::size_t kTexEvictBatch = 320;

// 生成圆角矩形周长点（顺时针，从右上角弧起点开始），写入固定长度数组 out[kRRPts]。
void RoundRectPerimeter(float x, float y, float w, float h, float r, Pt* out) {
    if (r > w * 0.5f) r = w * 0.5f;
    if (r > h * 0.5f) r = h * 0.5f;
    if (r < 0.0f) r = 0.0f;
    const float cx[4] = { x + w - r, x + w - r, x + r, x + r };
    const float cy[4] = { y + r, y + h - r, y + h - r, y + r };
    const float a0[4] = { -90.0f, 0.0f, 90.0f, 180.0f };
    int k = 0;
    for (int c = 0; c < 4; ++c) {
        for (int i = 0; i <= kRR; ++i) {
            const float a = (a0[c] + 90.0f * static_cast<float>(i) / static_cast<float>(kRR)) * kPi / 180.0f;
            out[k].x = cx[c] + r * std::cos(a);
            out[k].y = cy[c] + r * std::sin(a);
            ++k;
        }
    }
}

}  // namespace

bool Painter::Init(SDL_Renderer* r, float dpi, std::string* err) {
    r_ = r;
    dpi_ = dpi > 0.25f ? dpi : 1.0f;
    if (!TTF_Init()) {
        if (err) *err = std::string("TTF_Init: ") + SDL_GetError();
        return false;
    }
    SDL_SetRenderDrawBlendMode(r_, SDL_BLENDMODE_BLEND);
    const char* const candidates[] = {
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
    };
    const char* picked = nullptr;
    for (const char* path : candidates) {
        TTF_Font* probe = TTF_OpenFont(path, 14.0f);
        if (probe != nullptr) {
            TTF_CloseFont(probe);
            picked = path;
            break;
        }
    }
    if (!picked) {
        if (err) *err = "找不到中文字体（msyh.ttc / simhei.ttf）";
        return false;
    }
    // 字号取整到物理像素：FreeType 在整数像素尺寸下才能把笔画对齐到像素网格，
    // 分数尺寸（如 13.75px）会导致小字号发虚。
    fontPath_ = picked;
    for (int i = 0; i < 6; ++i) {
        const int px = std::max(8, static_cast<int>(std::lround(kBasePx[i] * dpi_)));
        fonts_[i] = TTF_OpenFont(picked, static_cast<float>(px));
        if (!fonts_[i]) {
            if (err) *err = std::string("TTF_OpenFont: ") + SDL_GetError();
            return false;
        }
        TTF_SetFontHinting(fonts_[i], TTF_HINTING_NORMAL);
        TTF_SetFontKerning(fonts_[i], true);
    }
    cache_.reserve(4096);
    widthCache_.reserve(8192);
    fitCache_.reserve(2048);
    return true;
}

void Painter::SetDpi(float dpi) {
    if (dpi < 0.25f) return;
    if (std::fabs(dpi - dpi_) < 0.001f) return;
    for (auto& kv : cache_) {
        if (kv.second.tex) SDL_DestroyTexture(kv.second.tex);
    }
    cache_.clear();
    widthCache_.clear();
    fitCache_.clear();
    for (int i = 0; i < 6; ++i) {
        if (fonts_[i]) TTF_CloseFont(fonts_[i]);
        fonts_[i] = nullptr;
    }
    dpi_ = dpi;
    if (fontPath_.empty()) return;
    for (int i = 0; i < 6; ++i) {
        const int px = std::max(8, static_cast<int>(std::lround(kBasePx[i] * dpi_)));
        fonts_[i] = TTF_OpenFont(fontPath_.c_str(), static_cast<float>(px));
        if (fonts_[i]) {
            TTF_SetFontHinting(fonts_[i], TTF_HINTING_NORMAL);
            TTF_SetFontKerning(fonts_[i], true);
        }
    }
}

void Painter::Shutdown() {
    for (auto& kv : cache_) {
        if (kv.second.tex) SDL_DestroyTexture(kv.second.tex);
    }
    cache_.clear();
    widthCache_.clear();
    fitCache_.clear();
    for (int i = 0; i < 6; ++i) {
        if (fonts_[i]) TTF_CloseFont(fonts_[i]);
        fonts_[i] = nullptr;
    }
    TTF_Quit();
    r_ = nullptr;
}

void Painter::Clear(Color c) {
    SDL_SetRenderDrawColor(r_, c.r, c.g, c.b, c.a);
    SDL_RenderClear(r_);
}

void Painter::FillRect(float x, float y, float w, float h, Color c) {
    if (w <= 0.0f || h <= 0.0f) return;
    SDL_SetRenderDrawColor(r_, c.r, c.g, c.b, c.a);
    const SDL_FRect rc{ x, y, w, h };
    SDL_RenderFillRect(r_, &rc);
}

void Painter::DrawTriangles(std::vector<SDL_Vertex>& verts, std::vector<int>& idx) {
    if (verts.empty() || idx.empty()) return;
    SDL_RenderGeometry(r_, nullptr, verts.data(), static_cast<int>(verts.size()), idx.data(),
                       static_cast<int>(idx.size()));
}

void Painter::FillRoundRect(float x, float y, float w, float h, float r, Color c) {
    if (w <= 0.0f || h <= 0.0f) return;
    if (r <= 0.5f) {
        FillRect(x, y, w, h, c);
        return;
    }
    Pt pts[kRRPts];
    RoundRectPerimeter(x, y, w, h, r, pts);
    SDL_Vertex v[kRRPts + 1];
    int idx[kRRPts * 3];
    const SDL_FColor fc = FC(c);
    v[0].position = { x + w * 0.5f, y + h * 0.5f };
    v[0].color = fc;
    v[0].tex_coord = { 0, 0 };
    for (int i = 0; i < kRRPts; ++i) {
        v[i + 1].position = { pts[i].x, pts[i].y };
        v[i + 1].color = fc;
        v[i + 1].tex_coord = { 0, 0 };
    }
    for (int i = 0; i < kRRPts; ++i) {
        idx[i * 3 + 0] = 0;
        idx[i * 3 + 1] = i + 1;
        idx[i * 3 + 2] = ((i + 1) % kRRPts) + 1;
    }
    SDL_RenderGeometry(r_, nullptr, v, kRRPts + 1, idx, kRRPts * 3);
}

void Painter::StrokeRoundRect(float x, float y, float w, float h, float r, float t, Color c) {
    if (w <= 0.0f || h <= 0.0f || t <= 0.0f) return;
    if (r < t) r = t;
    Pt outer[kRRPts], inner[kRRPts];
    RoundRectPerimeter(x, y, w, h, r, outer);
    RoundRectPerimeter(x + t, y + t, w - 2.0f * t, h - 2.0f * t, r - t, inner);
    SDL_Vertex v[kRRPts * 2];
    int idx[kRRPts * 6];
    const SDL_FColor fc = FC(c);
    for (int i = 0; i < kRRPts; ++i) {
        v[i * 2].position = { outer[i].x, outer[i].y };
        v[i * 2 + 1].position = { inner[i].x, inner[i].y };
        v[i * 2].color = fc;
        v[i * 2 + 1].color = fc;
        v[i * 2].tex_coord = { 0, 0 };
        v[i * 2 + 1].tex_coord = { 0, 0 };
    }
    for (int i = 0; i < kRRPts; ++i) {
        const int a = i * 2, b = i * 2 + 1;
        const int a2 = ((i + 1) % kRRPts) * 2, b2 = ((i + 1) % kRRPts) * 2 + 1;
        idx[i * 6 + 0] = a;
        idx[i * 6 + 1] = b;
        idx[i * 6 + 2] = a2;
        idx[i * 6 + 3] = a2;
        idx[i * 6 + 4] = b;
        idx[i * 6 + 5] = b2;
    }
    SDL_RenderGeometry(r_, nullptr, v, kRRPts * 2, idx, kRRPts * 6);
}

void Painter::FillCircle(float cx, float cy, float r, Color c) {
    if (r <= 0.0f) return;
    constexpr int seg = 28;
    SDL_Vertex v[seg + 1];
    int idx[seg * 3];
    const SDL_FColor fc = FC(c);
    v[0].position = { cx, cy };
    v[0].color = fc;
    v[0].tex_coord = { 0, 0 };
    for (int i = 0; i < seg; ++i) {
        const float a = 2.0f * kPi * static_cast<float>(i) / static_cast<float>(seg);
        v[i + 1].position = { cx + r * std::cos(a), cy + r * std::sin(a) };
        v[i + 1].color = fc;
        v[i + 1].tex_coord = { 0, 0 };
    }
    for (int i = 0; i < seg; ++i) {
        idx[i * 3 + 0] = 0;
        idx[i * 3 + 1] = i + 1;
        idx[i * 3 + 2] = ((i + 1) % seg) + 1;
    }
    SDL_RenderGeometry(r_, nullptr, v, seg + 1, idx, seg * 3);
}

void Painter::Ring(float cx, float cy, float r, float t, Color c) {
    if (r <= 0.0f || t <= 0.0f) return;
    constexpr int seg = 28;
    const float ri = r - t > 0.0f ? r - t : 0.0f;
    SDL_Vertex v[(seg + 1) * 2];
    int idx[seg * 6];
    const SDL_FColor fc = FC(c);
    for (int i = 0; i <= seg; ++i) {
        const float a = 2.0f * kPi * static_cast<float>(i) / static_cast<float>(seg);
        v[i * 2].position = { cx + r * std::cos(a), cy + r * std::sin(a) };
        v[i * 2 + 1].position = { cx + ri * std::cos(a), cy + ri * std::sin(a) };
        v[i * 2].color = fc;
        v[i * 2 + 1].color = fc;
        v[i * 2].tex_coord = { 0, 0 };
        v[i * 2 + 1].tex_coord = { 0, 0 };
    }
    for (int i = 0; i < seg; ++i) {
        const int a = i * 2, b = i * 2 + 1, a2 = (i + 1) * 2, b2 = (i + 1) * 2 + 1;
        idx[i * 6 + 0] = a;
        idx[i * 6 + 1] = b;
        idx[i * 6 + 2] = a2;
        idx[i * 6 + 3] = a2;
        idx[i * 6 + 4] = b;
        idx[i * 6 + 5] = b2;
    }
    SDL_RenderGeometry(r_, nullptr, v, (seg + 1) * 2, idx, seg * 6);
}

void Painter::Line(float x1, float y1, float x2, float y2, float t, Color c) {
    const float dx = x2 - x1, dy = y2 - y1;
    const float len = std::sqrt(dx * dx + dy * dy);
    if (len < 0.0001f) return;
    const float nx = -dy / len * (t * 0.5f), ny = dx / len * (t * 0.5f);
    SDL_Vertex v[4];
    const SDL_FColor fc = FC(c);
    v[0].position = { x1 + nx, y1 + ny };
    v[1].position = { x1 - nx, y1 - ny };
    v[2].position = { x2 + nx, y2 + ny };
    v[3].position = { x2 - nx, y2 - ny };
    for (auto& x : v) {
        x.color = fc;
        x.tex_coord = { 0, 0 };
    }
    const int idx[6] = { 0, 1, 2, 2, 1, 3 };
    SDL_RenderGeometry(r_, nullptr, v, 4, idx, 6);
}

void Painter::FillPolygon(const std::vector<SDL_FPoint>& pts, Color c) {
    if (pts.size() < 3) return;
    std::vector<SDL_Vertex> v(pts.size());
    std::vector<int> idx;
    idx.reserve((pts.size() - 2) * 3);
    const SDL_FColor fc = FC(c);
    for (std::size_t i = 0; i < pts.size(); ++i) {
        v[i].position = pts[i];
        v[i].color = fc;
        v[i].tex_coord = { 0, 0 };
    }
    for (std::size_t i = 1; i + 1 < pts.size(); ++i) {
        idx.push_back(0);
        idx.push_back(static_cast<int>(i));
        idx.push_back(static_cast<int>(i + 1));
    }
    DrawTriangles(v, idx);
}

void Painter::DrawArea(const float* v, int n, float x, float y, float w, float h, float maxV, Color c) {
    if (n < 2 || maxV <= 0.0f) return;
    const float dx = w / static_cast<float>(n - 1);
    std::vector<SDL_Vertex> verts;
    verts.reserve(static_cast<std::size_t>(n) * 2);
    std::vector<int> idx;
    idx.reserve(static_cast<std::size_t>(n - 1) * 6);
    // 折线用一个几何批次画完（每段 4 顶点 6 索引），避免每段一次 draw call。
    std::vector<SDL_Vertex> lv;
    lv.reserve(static_cast<std::size_t>(n - 1) * 4);
    std::vector<int> li;
    li.reserve(static_cast<std::size_t>(n - 1) * 6);
    const SDL_FColor topC = FC(WithA(c, 110));
    const SDL_FColor botC = FC(WithA(c, 0));
    const SDL_FColor lineC = FC(WithA(c, 255));
    const float halfT = 0.85f;
    float prevX = 0.0f, prevY = 0.0f;
    for (int i = 0; i < n; ++i) {
        float val = v[i] / maxV;
        if (val < 0.0f) val = 0.0f;
        if (val > 1.0f) val = 1.0f;
        const float px = x + dx * static_cast<float>(i);
        const float py = y + h - val * h;
        SDL_Vertex top;
        top.position = { px, py };
        top.color = topC;
        top.tex_coord = { 0, 0 };
        SDL_Vertex bot;
        bot.position = { px, y + h };
        bot.color = botC;
        bot.tex_coord = { 0, 0 };
        verts.push_back(top);
        verts.push_back(bot);
        if (i > 0) {
            const int a = (i - 1) * 2, b = a + 1, c2 = i * 2, d = c2 + 1;
            idx.push_back(a);
            idx.push_back(b);
            idx.push_back(c2);
            idx.push_back(c2);
            idx.push_back(b);
            idx.push_back(d);
            const float sx = px - prevX, sy = py - prevY;
            const float len = std::sqrt(sx * sx + sy * sy);
            if (len > 0.0001f) {
                const float nx = -sy / len * halfT, ny = sx / len * halfT;
                const int base = static_cast<int>(lv.size());
                SDL_Vertex p0, p1, p2, p3;
                p0.position = { prevX + nx, prevY + ny };
                p1.position = { prevX - nx, prevY - ny };
                p2.position = { px + nx, py + ny };
                p3.position = { px - nx, py - ny };
                p0.color = p1.color = p2.color = p3.color = lineC;
                p0.tex_coord = p1.tex_coord = p2.tex_coord = p3.tex_coord = { 0, 0 };
                lv.push_back(p0);
                lv.push_back(p1);
                lv.push_back(p2);
                lv.push_back(p3);
                const int seg[6] = { base, base + 1, base + 2, base + 2, base + 1, base + 3 };
                for (int k = 0; k < 6; ++k) li.push_back(seg[k]);
            }
        }
        prevX = px;
        prevY = py;
    }
    DrawTriangles(verts, idx);
    if (!lv.empty()) {
        SDL_RenderGeometry(r_, nullptr, lv.data(), static_cast<int>(lv.size()), li.data(),
                           static_cast<int>(li.size()));
    }
}

void Painter::AreaChart(float x, float y, float w, float h, const float* rx, const float* tx, int n,
                        float maxV, Color cRx, Color cTx) {
    if (n < 2 || maxV <= 0.0f) return;
    DrawArea(tx, n, x, y, w, h, maxV, cTx);
    DrawArea(rx, n, x, y, w, h, maxV, cRx);
}

void Painter::Sparkline(float x, float y, float w, float h, const float* v, int n, Color c) {
    if (n < 2) return;
    float mx = 0.0f;
    for (int i = 0; i < n; ++i) {
        if (v[i] > mx) mx = v[i];
    }
    if (mx <= 0.0f) mx = 1.0f;
    const float dx = w / static_cast<float>(n - 1);
    for (int i = 0; i + 1 < n; ++i) {
        const float y0 = y + h - (v[i] / mx) * h;
        const float y1 = y + h - (v[i + 1] / mx) * h;
        Line(x + dx * i, y0, x + dx * (i + 1), y1, 1.4f, c);
    }
}

void Painter::PushClip(float x, float y, float w, float h) {
    ClipState prev;
    prev.enabled = SDL_RenderClipEnabled(r_);
    if (prev.enabled) SDL_GetRenderClipRect(r_, &prev.rect);
    clipStack_.push_back(prev);
    SDL_Rect next{ static_cast<int>(std::floor(x)), static_cast<int>(std::floor(y)),
                   static_cast<int>(std::ceil(w)), static_cast<int>(std::ceil(h)) };
    if (next.w < 0) next.w = 0;
    if (next.h < 0) next.h = 0;
    if (!prev.enabled) {
        SDL_SetRenderClipRect(r_, &next);
    } else {
        SDL_Rect inter;
        SDL_GetRectIntersection(&prev.rect, &next, &inter);
        SDL_SetRenderClipRect(r_, &inter);
    }
}

void Painter::PopClip() {
    if (clipStack_.empty()) return;
    const ClipState prev = clipStack_.back();
    clipStack_.pop_back();
    if (prev.enabled) SDL_SetRenderClipRect(r_, &prev.rect);
    else SDL_SetRenderClipRect(r_, nullptr);  // 关闭裁剪，而不是设置成空矩形
}

SDL_Texture* Painter::GetTextTex(Font f, const std::string& s, Color c, TexEnt** out) {
    const int fi = static_cast<int>(f);
    // 键复用成员缓冲区：查询不再每次拼一个新 std::string（每帧数百次堆分配）。
    keyBuf_.clear();
    keyBuf_.push_back(static_cast<char>('0' + fi));
    keyBuf_.push_back(static_cast<char>(c.r));
    keyBuf_.push_back(static_cast<char>(c.g));
    keyBuf_.push_back(static_cast<char>(c.b));
    keyBuf_.push_back(static_cast<char>(c.a));
    keyBuf_.append(s);
    auto it = cache_.find(keyBuf_);
    if (it != cache_.end()) {
        it->second.lastUse = frame_;
        if (out) *out = &it->second;
        return it->second.tex;
    }
    TTF_Font* font = fonts_[fi];
    if (!font) return nullptr;
    SDL_Color fg{ c.r, c.g, c.b, 255 };
    SDL_Surface* surf = TTF_RenderText_Blended(font, s.c_str(), s.size(), fg);
    if (!surf) return nullptr;
    SDL_Texture* tex = SDL_CreateTextureFromSurface(r_, surf);
    const int tw = surf->w, th = surf->h;
    SDL_DestroySurface(surf);
    if (!tex) return nullptr;
    SDL_SetTextureBlendMode(tex, SDL_BLENDMODE_BLEND);
    // 文本纹理按 1:1 物理像素贴到对齐后的整数坐标，用最近邻避免任何重采样发虚。
    SDL_SetTextureScaleMode(tex, SDL_SCALEMODE_NEAREST);
    TexEnt e;
    e.tex = tex;
    e.wPx = tw;
    e.hPx = th;
    e.lastUse = frame_;
    auto ins = cache_.emplace(keyBuf_, e);  // 仅未命中时拷贝一次键
    if (out) *out = &ins.first->second;
    if (cache_.size() > kTexCacheSoft &&
        (frame_ - texEvictFrame_ >= kEvictGap || cache_.size() > kTexCacheHard)) {
        texEvictFrame_ = frame_;
        // 增量淘汰：只清理最久未用的一批，且只收集迭代器（不拷贝 key）。
        // 原实现每超过阈值就全表扫描 + nth_element + 销毁一批纹理，容易造成明显卡顿。
        std::vector<std::pair<std::uint64_t, decltype(cache_)::iterator>> order;
        order.reserve(cache_.size());
        for (auto it2 = cache_.begin(); it2 != cache_.end(); ++it2) {
            order.emplace_back(it2->second.lastUse, it2);
        }
        const std::size_t cut = order.size() < kTexEvictBatch ? order.size() : kTexEvictBatch;
        std::nth_element(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(cut), order.end(),
                         [](const std::pair<std::uint64_t, decltype(cache_)::iterator>& a,
                            const std::pair<std::uint64_t, decltype(cache_)::iterator>& b) {
                             return a.first < b.first;
                         });
        for (std::size_t i = 0; i < cut; ++i) {
            auto victim = order[i].second;
            if (out && *out == &victim->second) *out = nullptr;
            if (victim->second.tex) SDL_DestroyTexture(victim->second.tex);
            cache_.erase(victim);
        }
    }
    return tex;
}

int Painter::RawTextWidthPx(Font f, const char* p, std::size_t n) {
    TTF_Font* font = fonts_[static_cast<int>(f)];
    if (!font || !p || n == 0) return 0;
    int w = 0, h = 0;
    if (!TTF_GetStringSize(font, p, n, &w, &h)) return 0;
    return w;
}

int Painter::TextWidthPx(Font f, const std::string& s) {
    if (s.empty()) return 0;
    keyBuf_.clear();
    keyBuf_.push_back(static_cast<char>('0' + static_cast<int>(f)));
    keyBuf_.append(s);
    auto it = widthCache_.find(keyBuf_);
    if (it != widthCache_.end()) return static_cast<int>(it->second);
    const int w = RawTextWidthPx(f, s.data(), s.size());
    // 超限时按节流增量淘汰一批（不再一次性 clear()，避免整屏文本重新量宽的尖峰）。
    if (widthCache_.size() > 8000 &&
        (frame_ - widthEvictFrame_ >= kEvictGap || widthCache_.size() > 16000)) {
        widthEvictFrame_ = frame_;
        EvictSome(widthCache_, 2000);
    }
    widthCache_.emplace(keyBuf_, static_cast<float>(w));
    return w;
}

SDL_Texture* Painter::CreateImage(const std::uint8_t* rgba, int w, int h) {
    if (r_ == nullptr || rgba == nullptr || w <= 0 || h <= 0) return nullptr;
    SDL_Texture* tex = SDL_CreateTexture(r_, SDL_PIXELFORMAT_RGBA32, SDL_TEXTUREACCESS_STATIC, w, h);
    if (tex == nullptr) return nullptr;
    if (!SDL_UpdateTexture(tex, nullptr, rgba, w * 4)) {
        SDL_DestroyTexture(tex);
        return nullptr;
    }
    SDL_SetTextureBlendMode(tex, SDL_BLENDMODE_BLEND);
    SDL_SetTextureScaleMode(tex, SDL_SCALEMODE_LINEAR);
    return tex;
}

void Painter::DrawImage(SDL_Texture* tex, float x, float y, float w, float h, int alpha) {
    if (r_ == nullptr || tex == nullptr || w <= 0.0f || h <= 0.0f) return;
    SDL_SetTextureAlphaMod(tex, static_cast<Uint8>(alpha < 0 ? 0 : (alpha > 255 ? 255 : alpha)));
    const SDL_FRect dst{ x, y, w, h };
    SDL_RenderTexture(r_, tex, nullptr, &dst);
}

void Painter::DestroyImage(SDL_Texture* tex) {
    if (tex != nullptr) SDL_DestroyTexture(tex);
}

void Painter::DrawTexPx(const TexEnt& e, int xPx, int yPx) {
    if (!e.tex) return;
    const SDL_FRect dst{ static_cast<float>(xPx) / dpi_, static_cast<float>(yPx) / dpi_,
                         static_cast<float>(e.wPx) / dpi_, static_cast<float>(e.hPx) / dpi_ };
    SDL_RenderTexture(r_, e.tex, nullptr, &dst);
}

float Painter::TextWidth(Font f, const std::string& s) {
    return static_cast<float>(TextWidthPx(f, s)) / dpi_;
}

float Painter::TextHeight(Font f) const {
    TTF_Font* font = fonts_[static_cast<int>(f)];
    if (!font) return 0.0f;
    return static_cast<float>(TTF_GetFontHeight(font)) / dpi_;
}

float Painter::DrawText(Font f, const std::string& s, float x, float y, Color c) {
    if (s.empty()) return 0.0f;
    ++frame_;
    TexEnt* e = nullptr;
    if (!GetTextTex(f, s, c, &e) || !e) return 0.0f;
    // 对齐到物理像素网格：与 1:1 纹理贴图配合，笔画落在整像素上才清晰。
    const int xPx = static_cast<int>(std::lround(x * dpi_));
    const int yPx = static_cast<int>(std::lround(y * dpi_));
    DrawTexPx(*e, xPx, yPx);
    return static_cast<float>(e->wPx) / dpi_;
}

float Painter::DrawTextRight(Font f, const std::string& s, float rightX, float y, Color c) {
    if (s.empty()) return 0.0f;
    ++frame_;
    TexEnt* e = nullptr;
    if (!GetTextTex(f, s, c, &e) || !e) return 0.0f;
    const int rightPx = static_cast<int>(std::lround(rightX * dpi_));
    const int yPx = static_cast<int>(std::lround(y * dpi_));
    DrawTexPx(*e, rightPx - e->wPx, yPx);
    return static_cast<float>(e->wPx) / dpi_;
}

float Painter::DrawTextCenter(Font f, const std::string& s, float cx, float y, Color c) {
    if (s.empty()) return 0.0f;
    ++frame_;
    TexEnt* e = nullptr;
    if (!GetTextTex(f, s, c, &e) || !e) return 0.0f;
    const int xPx = static_cast<int>(std::lround(cx * dpi_ - static_cast<float>(e->wPx) * 0.5f));
    const int yPx = static_cast<int>(std::lround(y * dpi_));
    DrawTexPx(*e, xPx, yPx);
    return static_cast<float>(e->wPx) / dpi_;
}

std::string Painter::Fit(Font f, const std::string& s, float maxW) {
    if (s.empty() || TextWidth(f, s) <= maxW) return s;
    // 同一串文本每帧都会被调用：缓存截断结果（字体/DPI 变化时缓存已清空）。
    // 键写入独立缓冲区（Fit 会调用 TextWidthPx，后者复用 keyBuf_）。
    const int mw = static_cast<int>(std::lround(maxW * 4.0f));  // 1/4 逻辑像素量化
    char tail[4];
    std::memcpy(tail, &mw, 4);
    fitKeyBuf_.clear();
    fitKeyBuf_.push_back(static_cast<char>('0' + static_cast<int>(f)));
    fitKeyBuf_.append(tail, 4);
    fitKeyBuf_.append(s);
    auto cit = fitCache_.find(fitKeyBuf_);
    if (cit != fitCache_.end()) return cit->second;
    const std::string ell = "…";
    const float ew = TextWidth(f, ell);
    std::string result;
    if (maxW <= ew) {
        result = ell;
    } else {
        // 裸指针 + 长度量宽（TTF_GetStringSize）：不再 substr 分配，也不把前缀写进宽度缓存。
        std::size_t lo = 0, hi = s.size();
        while (lo < hi) {
            const std::size_t mid = (lo + hi + 1) / 2;
            std::size_t cut = mid;
            while (cut > 0 && cut < s.size() && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
            const float w = static_cast<float>(RawTextWidthPx(f, s.data(), cut)) / dpi_;
            if (w + ew <= maxW) lo = mid;
            else hi = mid - 1;
        }
        std::size_t cut = lo;
        while (cut > 0 && cut < s.size() && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
        result.assign(s.data(), cut);
        result += ell;
    }
    if (fitCache_.size() > 4096 && (frame_ - fitEvictFrame_ >= kEvictGap || fitCache_.size() > 8192)) {
        fitEvictFrame_ = frame_;
        EvictSome(fitCache_, 1024);
    }
    fitCache_.emplace(fitKeyBuf_, result);
    return result;
}

}  // namespace ssn
