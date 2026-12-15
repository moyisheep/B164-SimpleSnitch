#include "app_icon.h"

#include <cmath>
#include <cstdint>
#include <cstring>

namespace ssn {
namespace {

float ClampByte(float v) {
    if (v < 0.0f) return 0.0f;
    if (v > 255.0f) return 255.0f;
    return v;
}

float SegDist(float px, float py, float ax, float ay, float bx, float by) {
    const float vx = bx - ax, vy = by - ay;
    const float wx = px - ax, wy = py - ay;
    const float len2 = vx * vx + vy * vy;
    float t = 0.0f;
    if (len2 > 1e-6f) t = (wx * vx + wy * vy) / len2;
    if (t < 0.0f) t = 0.0f;
    if (t > 1.0f) t = 1.0f;
    const float dx = px - (ax + vx * t);
    const float dy = py - (ay + vy * t);
    return std::sqrt(dx * dx + dy * dy);
}

bool InRoundedRect(float x, float y, float s, float r) {
    if (x < 0.0f || y < 0.0f || x > s || y > s) return false;
    const float cx = (x < r) ? r : ((x > s - r) ? s - r : x);
    const float cy = (y < r) ? r : ((y > s - r) ? s - r : y);
    const float dx = x - cx, dy = y - cy;
    return dx * dx + dy * dy <= r * r + 0.0001f;
}

// 在逻辑坐标（0..s）上采样图标颜色，输出预乘 RGBA（0..1）。
// 设计：深灰圆角方块（与界面卡片同色系）+ 强调蓝盾牌 + 白色流量脉冲线，简洁且有辨识度。
void SampleIcon(float x, float y, float s, float* pr, float* pg, float* pb, float* pa) {
    *pr = *pg = *pb = *pa = 0.0f;
    const float radius = s * 0.235f;
    if (!InRoundedRect(x, y, s, radius)) return;
    // 背景：中性深灰竖向渐变（#2B3038 -> #191C21）
    const float t = y / s;
    float r = 0x2B + (0x19 - 0x2B) * t;
    float g = 0x30 + (0x1C - 0x30) * t;
    float b = 0x38 + (0x21 - 0x38) * t;
    // 细描边：贴近边缘的一圈提亮，与界面卡片边框一致
    const float edge = s * 0.032f;
    if (!InRoundedRect(x + edge, y + edge, s - edge * 2.0f, radius - edge * 0.8f)) {
        r = 0x45;
        g = 0x4D;
        b = 0x5B;
    }
    *pr = r / 255.0f;
    *pg = g / 255.0f;
    *pb = b / 255.0f;
    *pa = 1.0f;

    // 蓝色盾牌（强调色渐变 #6AA5FF -> #3D7BE6）
    const float cx = s * 0.5f;
    const float top = s * 0.19f;
    const float shoulder = s * 0.55f;
    const float bottom = s * 0.83f;
    const float half = s * 0.25f;
    bool inShield = false;
    if (y >= top && y <= bottom) {
        float hw = half;
        if (y > shoulder) {
            const float u = (y - shoulder) / (bottom - shoulder);
            hw = half * (1.0f - u * 0.96f);
        }
        inShield = std::fabs(x - cx) <= hw;
    }
    if (!inShield) return;
    {
        const float st = (y - top) / (bottom - top);
        *pr = (0x6A + (0x3D - 0x6A) * st) / 255.0f;
        *pg = (0xA5 + (0x7B - 0xA5) * st) / 255.0f;
        *pb = (0xFF + (0xE6 - 0xFF) * st) / 255.0f;
        *pa = 1.0f;
    }

    // 白色流量脉冲线（折线胶囊）
    const float th = s * 0.062f;
    static const float kPts[][2] = {
        { 0.310f, 0.525f }, { 0.405f, 0.525f }, { 0.458f, 0.395f }, { 0.522f, 0.645f },
        { 0.575f, 0.525f }, { 0.690f, 0.525f },
    };
    const int n = static_cast<int>(sizeof(kPts) / sizeof(kPts[0]));
    float best = 1e9f;
    for (int i = 0; i + 1 < n; ++i) {
        const float d = SegDist(x, y, kPts[i][0] * s, kPts[i][1] * s, kPts[i + 1][0] * s,
                                kPts[i + 1][1] * s);
        if (d < best) best = d;
    }
    if (best <= th * 0.5f) {
        *pr = *pg = *pb = 1.0f;
        *pa = 1.0f;
    }
}

}  // namespace

bool BuildAppIconRgba(int size, std::vector<unsigned char>* out) {
    if (size <= 0 || size > 512 || out == nullptr) return false;
    out->assign(static_cast<std::size_t>(size) * static_cast<std::size_t>(size) * 4u, 0);
    const int kSS = 4;
    const float s = static_cast<float>(size);
    for (int py = 0; py < size; ++py) {
        for (int px = 0; px < size; ++px) {
            float ar = 0.0f, ag = 0.0f, ab = 0.0f, aa = 0.0f;
            for (int sy = 0; sy < kSS; ++sy) {
                for (int sx = 0; sx < kSS; ++sx) {
                    const float x = static_cast<float>(px) + (static_cast<float>(sx) + 0.5f) / kSS;
                    const float y = static_cast<float>(py) + (static_cast<float>(sy) + 0.5f) / kSS;
                    float r = 0.0f, g = 0.0f, b = 0.0f, a = 0.0f;
                    SampleIcon(x, y, s, &r, &g, &b, &a);
                    ar += r * a;
                    ag += g * a;
                    ab += b * a;
                    aa += a;
                }
            }
            unsigned char R = 0, G = 0, B = 0, A = 0;
            if (aa > 0.0f) {
                R = static_cast<unsigned char>(ClampByte(ar / aa * 255.0f + 0.5f));
                G = static_cast<unsigned char>(ClampByte(ag / aa * 255.0f + 0.5f));
                B = static_cast<unsigned char>(ClampByte(ab / aa * 255.0f + 0.5f));
                A = static_cast<unsigned char>(ClampByte(aa / static_cast<float>(kSS * kSS) * 255.0f + 0.5f));
            }
            const std::size_t o = (static_cast<std::size_t>(py) * static_cast<std::size_t>(size) +
                                   static_cast<std::size_t>(px)) * 4u;
            (*out)[o + 0] = R;
            (*out)[o + 1] = G;
            (*out)[o + 2] = B;
            (*out)[o + 3] = A;
        }
    }
    return true;
}

#ifdef _WIN32
HICON CreateAppIconHIcon(int size) {
    if (size <= 0) size = 32;
    std::vector<unsigned char> rgba;
    if (!BuildAppIconRgba(size, &rgba)) return nullptr;
    BITMAPV5HEADER bi;
    std::memset(&bi, 0, sizeof(bi));
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = size;
    bi.bV5Height = -size;  // 顶向下
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000u;
    bi.bV5GreenMask = 0x0000FF00u;
    bi.bV5BlueMask = 0x000000FFu;
    bi.bV5AlphaMask = 0xFF000000u;
    void* bits = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color || !bits) {
        if (color) DeleteObject(color);
        return nullptr;
    }
    auto* dst = static_cast<unsigned char*>(bits);
    for (int i = 0; i < size * size; ++i) {
        dst[i * 4 + 0] = rgba[static_cast<std::size_t>(i) * 4 + 2];  // B
        dst[i * 4 + 1] = rgba[static_cast<std::size_t>(i) * 4 + 1];  // G
        dst[i * 4 + 2] = rgba[static_cast<std::size_t>(i) * 4 + 0];  // R
        dst[i * 4 + 3] = rgba[static_cast<std::size_t>(i) * 4 + 3];  // A
    }
    HBITMAP mask = CreateBitmap(size, size, 1, 1, nullptr);
    ICONINFO ii;
    std::memset(&ii, 0, sizeof(ii));
    ii.fIcon = TRUE;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color);
    if (mask) DeleteObject(mask);
    return icon;
}
#endif

}  // namespace ssn
