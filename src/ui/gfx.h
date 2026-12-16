#pragma once

// 纯 SDL3 绘制层：SDL_Renderer 几何绘制（圆角/圆/线/面积图）+ SDL3_ttf 文本纹理缓存。
// 不依赖 ImGui；逻辑坐标绘制，物理像素由 SDL_SetRenderScale 处理。
#include <SDL3/SDL.h>
#include <SDL3_ttf/SDL_ttf.h>

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ssn {

struct Color {
    std::uint8_t r = 0, g = 0, b = 0, a = 255;
};

inline Color Rgba(int r, int g, int b, int a = 255) {
    return Color{ static_cast<std::uint8_t>(r), static_cast<std::uint8_t>(g),
                  static_cast<std::uint8_t>(b), static_cast<std::uint8_t>(a) };
}
inline Color Hex(std::uint32_t rgb, int a = 255) {
    return Color{ static_cast<std::uint8_t>((rgb >> 16) & 0xFF), static_cast<std::uint8_t>((rgb >> 8) & 0xFF),
                  static_cast<std::uint8_t>(rgb & 0xFF), static_cast<std::uint8_t>(a) };
}
inline Color WithA(Color c, int a) {
    return Color{ c.r, c.g, c.b, static_cast<std::uint8_t>(a < 0 ? 0 : (a > 255 ? 255 : a)) };
}
inline Color Mix(Color a, Color b, float t) {
    if (t < 0.0f) t = 0.0f;
    if (t > 1.0f) t = 1.0f;
    auto L = [t](int x, int y) { return static_cast<std::uint8_t>(x + (y - x) * t + 0.5f); };
    return Color{ L(a.r, b.r), L(a.g, b.g), L(a.b, b.b), L(a.a, b.a) };
}

enum class Font { Small = 0, Body, Medium, Large, Title, Hero };

struct UiInput {
    float mx = 0.0f, my = 0.0f;
    bool mouseDown = false;
    bool pressed = false;   // 本帧按下
    bool released = false;  // 本帧抬起
    float wheel = 0.0f;
    bool backspace = false;
    bool enter = false;
    bool esc = false;
    bool ctrl = false;
    std::string text;  // UTF-8 输入
};

class Painter {
public:
    bool Init(SDL_Renderer* r, float dpi, std::string* err);
    void Shutdown();
    // 运行时切换界面缩放：按新 dpi 重新加载字体并清空文本缓存。
    void SetDpi(float dpi);

    void Clear(Color c);
    void FillRect(float x, float y, float w, float h, Color c);
    void FillRoundRect(float x, float y, float w, float h, float r, Color c);
    void StrokeRoundRect(float x, float y, float w, float h, float r, float t, Color c);
    void FillCircle(float cx, float cy, float r, Color c);
    void Ring(float cx, float cy, float r, float t, Color c);
    void Line(float x1, float y1, float x2, float y2, float t, Color c);
    void FillPolygon(const std::vector<SDL_FPoint>& pts, Color c);
    // 双序列面积图：rx 在下、tx 在上；各自顶部 95 alpha 渐变到底部 0。
    void AreaChart(float x, float y, float w, float h, const float* rx, const float* tx, int n,
                   float maxV, Color cRx, Color cTx);
    void Sparkline(float x, float y, float w, float h, const float* v, int n, Color c);

    // 外部图片纹理（程序图标等）：纹理由调用方持有，须在渲染器销毁前用 DestroyImage 释放。
    SDL_Texture* CreateImage(const std::uint8_t* rgba, int w, int h);
    void DrawImage(SDL_Texture* tex, float x, float y, float w, float h, int alpha = 255);
    void DestroyImage(SDL_Texture* tex);

    void PushClip(float x, float y, float w, float h);
    void PopClip();

    float TextWidth(Font f, const std::string& s);
    float TextHeight(Font f) const;
    float DrawText(Font f, const std::string& s, float x, float y, Color c);
    float DrawTextRight(Font f, const std::string& s, float rightX, float y, Color c);
    float DrawTextCenter(Font f, const std::string& s, float cx, float y, Color c);
    std::string Fit(Font f, const std::string& s, float maxW);

private:
    struct TexEnt {
        SDL_Texture* tex = nullptr;
        int wPx = 0, hPx = 0;
        std::uint64_t lastUse = 0;
    };
    SDL_Texture* GetTextTex(Font f, const std::string& s, Color c, TexEnt** out);
    int TextWidthPx(Font f, const std::string& s);
    // 不查/不写缓存的裸量宽（Fit 二分时对前缀使用，避免污染宽度缓存）。
    int RawTextWidthPx(Font f, const char* p, std::size_t n);
    void DrawTexPx(const TexEnt& e, int xPx, int yPx);
    TTF_Font* F(Font f) const { return fonts_[static_cast<int>(f)]; }
    void DrawTriangles(std::vector<SDL_Vertex>& verts, std::vector<int>& idx);
    void DrawArea(const float* v, int n, float x, float y, float w, float h, float maxV, Color c);

    SDL_Renderer* r_ = nullptr;
    float dpi_ = 1.0f;
    std::string fontPath_;
    TTF_Font* fonts_[6] = { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    std::unordered_map<std::string, TexEnt> cache_;
    std::unordered_map<std::string, float> widthCache_;
    std::unordered_map<std::string, std::string> fitCache_;  // Fit() 结果缓存（每帧大量重复调用）
    // 缓存键复用缓冲区：每帧数百次查询不再各自拼一个新 std::string（省掉同等次数的堆分配）。
    // 两个独立缓冲：Fit() 会在持有自己的键期间调用 TextWidthPx()。
    std::string keyBuf_;
    std::string fitKeyBuf_;
    // 淘汰节流：全表扫描 + 批量销毁纹理开销大，改成隔一段时间（按绘制调用数计）才执行一次。
    std::uint64_t texEvictFrame_ = 0;
    std::uint64_t widthEvictFrame_ = 0;
    std::uint64_t fitEvictFrame_ = 0;
    std::uint64_t frame_ = 0;
    struct ClipState {
        bool enabled = false;
        SDL_Rect rect{ 0, 0, 0, 0 };
    };
    std::vector<ClipState> clipStack_;
};

}  // namespace ssn
