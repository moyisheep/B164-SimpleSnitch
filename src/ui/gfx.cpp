#include "gfx.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace ssn {
namespace {

constexpr float kBasePx[6] = { 11.0f, 13.0f, 14.0f, 16.0f, 20.0f, 28.0f };
constexpr float kPi = 3.14159265358979323846f;

inline SDL_FColor FC(Color c) {
    return SDL_FColor{ c.r / 255.0f, c.g / 255.0f, c.b / 255.0f, c.a / 255.0f };
}

struct Pt {
    float x, y;
};

// 生成圆角矩形周长点（顺时针，从右上角弧起点开始）。
void RoundRectPerimeter(float x, float y, float w, float h, float r, int seg, std::vector<Pt>* out) {
    out->clear();
    if (r > w * 0.5f) r = w * 0.5f;
    if (r > h * 0.5f) r = h * 0.5f;
    if (r < 0.0f) r = 0.0f;
    const float cx[4] = { x + w - r, x + w - r, x + r, x + r };
    const float cy[4] = { y + r, y + h - r, y + h - r, y + r };
    const float a0[4] = { -90.0f, 0.0f, 90.0f, 180.0f };
    for (int k = 0; k < 4; ++k) {
        for (int i = 0; i <= seg; ++i) {
            const float a = (a0[k] + 90.0f * static_cast<float>(i) / static_cast<float>(seg)) *
                            kPi / 180.0f;
            out->push_back(Pt{ cx[k] + r * std::cos(a), cy[k] + r * std::sin(a) });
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
        TTF_Font* probe = TTF_OpenFont(path, 13.0f * dpi_);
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
    for (int i = 0; i < 6; ++i) {
        fonts_[i] = TTF_OpenFont(picked, kBasePx[i] * dpi_);
        if (!fonts_[i]) {
            if (err) *err = std::string("TTF_OpenFont: ") + SDL_GetError();
            return false;
        }
    }
    return true;
}

void Painter::Shutdown() {
    for (auto& kv : cache_) {
        if (kv.second.tex) SDL_DestroyTexture(kv.second.tex);
    }
    cache_.clear();
    for (int i = 0; i < 6; ++i) {
        if (fonts_[i]) TTF_CloseFont(fonts_[i]);
        fonts_[i] = nullptr;
    }
    TTF_Quit();
    r_ = nullptr;
}

void Painter::SetDpi(float dpi) {
    if (dpi <= 0.25f) return;
    if (std::fabs(dpi - dpi_) < 0.01f) return;
    dpi_ = dpi;
    // 字号固定按首次 Init 的 dpi 渲染；中途跨屏 DPI 变化只影响几何缩放，不重建字体。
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
    std::vector<Pt> pts;
    RoundRectPerimeter(x, y, w, h, r, 5, &pts);
    std::vector<SDL_Vertex> v(pts.size() + 1);
    std::vector<int> idx;
    idx.reserve(pts.size() * 3);
    const SDL_FColor fc = FC(c);
    v[0].position = { x + w * 0.5f, y + h * 0.5f };
    v[0].color = fc;
    v[0].tex_coord = { 0, 0 };
    for (std::size_t i = 0; i < pts.size(); ++i) {
        v[i + 1].position = { pts[i].x, pts[i].y };
        v[i + 1].color = fc;
        v[i + 1].tex_coord = { 0, 0 };
    }
    const int n = static_cast<int>(pts.size());
    for (int i = 0; i < n; ++i) {
        idx.push_back(0);
        idx.push_back(i + 1);
        idx.push_back((i + 1) % n + 1);
    }
    DrawTriangles(v, idx);
}

void Painter::StrokeRoundRect(float x, float y, float w, float h, float r, float t, Color c) {
    if (w <= 0.0f || h <= 0.0f || t <= 0.0f) return;
    if (r < t) r = t;
    std::vector<Pt> outer, inner;
    RoundRectPerimeter(x, y, w, h, r, 5, &outer);
    RoundRectPerimeter(x + t, y + t, w - 2.0f * t, h - 2.0f * t, r - t, 5, &inner);
    const int n = static_cast<int>(outer.size());
    if (n != static_cast<int>(inner.size())) return;
    std::vector<SDL_Vertex> v(static_cast<std::size_t>(n) * 2);
    std::vector<int> idx;
    idx.reserve(static_cast<std::size_t>(n) * 6);
    const SDL_FColor fc = FC(c);
    for (int i = 0; i < n; ++i) {
        v[i * 2].position = { outer[i].x, outer[i].y };
        v[i * 2 + 1].position = { inner[i].x, inner[i].y };
        v[i * 2].color = fc;
        v[i * 2 + 1].color = fc;
        v[i * 2].tex_coord = { 0, 0 };
        v[i * 2 + 1].tex_coord = { 0, 0 };
    }
    for (int i = 0; i < n; ++i) {
        const int a = i * 2, b = i * 2 + 1;
        const int a2 = ((i + 1) % n) * 2, b2 = ((i + 1) % n) * 2 + 1;
        idx.push_back(a);
        idx.push_back(b);
        idx.push_back(a2);
        idx.push_back(a2);
        idx.push_back(b);
        idx.push_back(b2);
    }
    DrawTriangles(v, idx);
}

void Painter::FillCircle(float cx, float cy, float r, Color c) {
    if (r <= 0.0f) return;
    const int seg = 28;
    std::vector<SDL_Vertex> v(seg + 1);
    std::vector<int> idx;
    idx.reserve(seg * 3);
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
        idx.push_back(0);
        idx.push_back(i + 1);
        idx.push_back((i + 1) % seg + 1);
    }
    DrawTriangles(v, idx);
}

void Painter::Ring(float cx, float cy, float r, float t, Color c) {
    if (r <= 0.0f || t <= 0.0f) return;
    const int seg = 28;
    const float ri = r - t > 0.0f ? r - t : 0.0f;
    std::vector<SDL_Vertex> v(static_cast<std::size_t>(seg + 1) * 2);
    std::vector<int> idx;
    idx.reserve(static_cast<std::size_t>(seg) * 6);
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
        idx.push_back(a);
        idx.push_back(b);
        idx.push_back(a2);
        idx.push_back(a2);
        idx.push_back(b);
        idx.push_back(b2);
    }
    DrawTriangles(v, idx);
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
    const SDL_FColor topC = FC(WithA(c, 110));
    const SDL_FColor botC = FC(WithA(c, 0));
    float prevX = x, prevY = y + h;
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
            Line(prevX, prevY, px, py, 1.7f, WithA(c, 255));
        }
        prevX = px;
        prevY = py;
    }
    DrawTriangles(verts, idx);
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

SDL_Texture* Painter::GetTextTex(Font f, const std::string& s, Color c, float* w, float* h) {
    const int fi = static_cast<int>(f);
    char hdr[6] = { static_cast<char>('0' + fi), static_cast<char>(c.r), static_cast<char>(c.g),
                    static_cast<char>(c.b), static_cast<char>(c.a), '\0' };
    std::string key(hdr, 5);
    key += s;
    auto it = cache_.find(key);
    if (it != cache_.end()) {
        it->second.lastUse = frame_;
        if (w) *w = it->second.w;
        if (h) *h = it->second.h;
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
    TexEnt e;
    e.tex = tex;
    e.w = static_cast<float>(tw) / dpi_;
    e.h = static_cast<float>(th) / dpi_;
    e.lastUse = frame_;
    cache_.emplace(std::move(key), e);
    if (w) *w = e.w;
    if (h) *h = e.h;
    if (cache_.size() > 3000) {
        // 淘汰最久未用的 1/3，避免动态数值字符串无限堆积。
        std::vector<std::pair<std::uint64_t, std::string>> order;
        order.reserve(cache_.size());
        for (const auto& kv : cache_) order.emplace_back(kv.second.lastUse, kv.first);
        const std::size_t cut = cache_.size() / 3;
        std::nth_element(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(cut), order.end());
        for (std::size_t i = 0; i < cut; ++i) {
            auto victim = cache_.find(order[i].second);
            if (victim == cache_.end()) continue;
            if (victim->second.tex) SDL_DestroyTexture(victim->second.tex);
            cache_.erase(victim);
        }
    }
    return tex;
}

float Painter::TextWidth(Font f, const std::string& s) {
    TTF_Font* font = fonts_[static_cast<int>(f)];
    if (!font || s.empty()) return 0.0f;
    int w = 0, h = 0;
    if (!TTF_GetStringSize(font, s.c_str(), s.size(), &w, &h)) return 0.0f;
    return static_cast<float>(w) / dpi_;
}

float Painter::TextHeight(Font f) const {
    TTF_Font* font = fonts_[static_cast<int>(f)];
    if (!font) return 0.0f;
    return static_cast<float>(TTF_GetFontHeight(font)) / dpi_;
}

float Painter::DrawText(Font f, const std::string& s, float x, float y, Color c) {
    if (s.empty()) return 0.0f;
    ++frame_;
    float w = 0.0f, h = 0.0f;
    SDL_Texture* tex = GetTextTex(f, s, c, &w, &h);
    if (!tex) return 0.0f;
    const SDL_FRect dst{ x, y, w, h };
    SDL_RenderTexture(r_, tex, nullptr, &dst);
    return w;
}

float Painter::DrawTextRight(Font f, const std::string& s, float rightX, float y, Color c) {
    const float w = TextWidth(f, s);
    DrawText(f, s, rightX - w, y, c);
    return w;
}

float Painter::DrawTextCenter(Font f, const std::string& s, float cx, float y, Color c) {
    const float w = TextWidth(f, s);
    DrawText(f, s, cx - w * 0.5f, y, c);
    return w;
}

std::string Painter::Fit(Font f, const std::string& s, float maxW) {
    if (s.empty() || TextWidth(f, s) <= maxW) return s;
    const std::string ell = "…";
    const float ew = TextWidth(f, ell);
    if (maxW <= ew) return ell;
    std::size_t lo = 0, hi = s.size();
    while (lo < hi) {
        const std::size_t mid = (lo + hi + 1) / 2;
        // 退到 UTF-8 字符边界
        std::size_t cut = mid;
        while (cut > 0 && cut < s.size() && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
        if (TextWidth(f, s.substr(0, cut)) + ew <= maxW) lo = mid;
        else hi = mid - 1;
    }
    std::size_t cut = lo;
    while (cut > 0 && cut < s.size() && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
    return s.substr(0, cut) + ell;
}

}  // namespace ssn
