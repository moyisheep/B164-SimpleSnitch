#include "app_icon.h"

#include <cmath>
#include <cstdint>
#include <cstring>

namespace ssn {
namespace {

constexpr float kPi = 3.14159265358979f;

float ClampByte(float v) {
    if (v < 0.0f) return 0.0f;
    if (v > 255.0f) return 255.0f;
    return v;
}

bool InRoundedRect(float x, float y, float s, float r) {
    if (x < 0.0f || y < 0.0f || x > s || y > s) return false;
    const float cx = (x < r) ? r : ((x > s - r) ? s - r : x);
    const float cy = (y < r) ? r : ((y > s - r) ? s - r : y);
    const float dx = x - cx, dy = y - cy;
    return dx * dx + dy * dy <= r * r + 0.0001f;
}

// 点到圆弧中心线的距离；角度为弧度，按「数学约定 + 屏幕 y 向下」：
// P(a) = (cx + R cos a, cy - R sin a)。要求 a1 > a0 且 a1 - a0 < 2π。
// 落在弧外时取到两端点的距离（配合圆头端点即为标准胶囊形描边）。
// tOut 返回沿弧的归一化位置（0=起点 1=终点），用于沿线渐变。
float ArcDist(float px, float py, float cx, float cy, float R, float a0, float a1, float* tOut) {
    const float dx = px - cx, dy = py - cy;
    const float twoPi = 2.0f * kPi;
    float rel = std::fmod(std::atan2(-dy, dx) - a0, twoPi);
    if (rel < 0.0f) rel += twoPi;
    const float span = a1 - a0;
    if (rel <= span) {
        if (tOut) *tOut = rel / span;
        return std::fabs(std::sqrt(dx * dx + dy * dy) - R);
    }
    const float e0x = cx + R * std::cos(a0), e0y = cy - R * std::sin(a0);
    const float e1x = cx + R * std::cos(a1), e1y = cy - R * std::sin(a1);
    const float d0x = px - e0x, d0y = py - e0y;
    const float d1x = px - e1x, d1y = py - e1y;
    const float d0 = std::sqrt(d0x * d0x + d0y * d0y);
    const float d1 = std::sqrt(d1x * d1x + d1y * d1y);
    if (tOut) *tOut = (d0 <= d1) ? 0.0f : 1.0f;
    return (d0 <= d1) ? d0 : d1;
}

void Mix(float* out, float a, float b, float t) { *out = a + (b - a) * t; }

// 在逻辑坐标（0..s）上采样图标颜色，输出预乘 RGBA（0..1）。
//
// 设计：「S 形脉冲」——两个相切的圆弧（上弧开口向右、下弧开口向左）拼成字母 S，
// 中间断开处嵌一颗白点。隐喻：
//   · S = SimpleSnitch / Snitch 的首字母；
//   · 上弧用强调蓝（界面里 = 下行）、下弧用青色（界面里 = 上行），两段弧即一条上下游走的流量曲线；
//   · 中间的白点 = 被监视的那个连接 / 数据包；两段弧像眼睑一样合围它，形成「注视」的负空间，
//     但不画眼镜、不画盾牌，纯粹由几何构成。
// 配色全部取自深色主题：底 kSurface2(#25272B)→#141518，描边 kBorderHi(#36393F)，
// 蓝 kAccent(#4C8DF6)，青 kTeal(#2FB3A3)，白 kText(#ECEDEF)。
void SampleIcon(float x, float y, float s, float* pr, float* pg, float* pb, float* pa) {
    *pr = *pg = *pb = *pa = 0.0f;
    const float radius = s * 0.235f;
    if (!InRoundedRect(x, y, s, radius)) return;

    // 背景：kSurface2 竖向渐变到接近 bg(#0D0E10) 的深色，中性无色相，与界面卡片一致。
    const float ty = y / s;
    float r = 0x25 + (0x14 - 0x25) * ty;
    float g = 0x27 + (0x15 - 0x27) * ty;
    float b = 0x2B + (0x18 - 0x2B) * ty;
    // 中心极淡的强调色辉光，让 S 从底上「浮」起来（小尺寸下不可见，256 下增加层次）。
    {
        const float gx = x / s - 0.5f, gy = y / s - 0.5f;
        float gl = 1.0f - std::sqrt(gx * gx + gy * gy) / 0.52f;
        if (gl > 0.0f) {
            r += 9.0f * gl;
            g += 15.0f * gl;
            b += 26.0f * gl;
        }
    }
    // 细描边：贴近边缘的一圈提亮（kBorderHi）。
    const float edge = s * 0.032f;
    if (!InRoundedRect(x + edge, y + edge, s - edge * 2.0f, radius - edge * 0.8f)) {
        r = 0x36;
        g = 0x39;
        b = 0x3F;
    }
    *pr = r / 255.0f;
    *pg = g / 255.0f;
    *pb = b / 255.0f;
    *pa = 1.0f;

    // ---- S 形：两段圆弧在图标中心相接，构成一个连贯的 S ----
    // 角度约定：P(a) = (cx + R cos a, cy - R sin a)，即 0°=右 90°=上 180°=左 270°=下。
    // 上弧：右上端子 → 绕顶 → 左侧 → 270°（上圆最低点 = 图标中心）。
    // 下弧：把上弧绕图标中心旋转 180°，即左下端子 → 绕底 → 右侧 → 90°（下圆最高点 = 图标中心）。
    // 两弧都收在中心，S 的中段斜向穿越中心，笔画连贯不断开。
    const float mid = s * 0.5f;
    const float R = s * 0.185f;   // 中心线半径
    const float hw = s * 0.052f;  // 半线宽（16px 时整线宽 ≈ 1.7px，仍可辨）
    const float cTop = mid - R;   // 上圆圆心
    const float cBot = mid + R;   // 下圆圆心（与上圆相切于中心）
    const float a0 = 28.0f * kPi / 180.0f;   // 端子角度：留出右上/左下的开口
    const float a1 = 270.0f * kPi / 180.0f;  // 收到中心
    float tt = 0.0f;
    const float dTop = ArcDist(x, y, mid, cTop, R, a0, a1, &tt);
    if (dTop <= hw) {
        // 上弧 = 下行：kAccent 亮端 #7DB0FF → #4C8DF6
        float cr, cg, cb;
        Mix(&cr, 0x7D, 0x4C, tt);
        Mix(&cg, 0xB0, 0x8D, tt);
        Mix(&cb, 0xFF, 0xF6, tt);
        *pr = cr / 255.0f;
        *pg = cg / 255.0f;
        *pb = cb / 255.0f;
        *pa = 1.0f;
    } else {
        float tb = 0.0f;
        const float dBot = ArcDist(x, y, mid, cBot, R, a0 + kPi, a1 + kPi, &tb);
        if (dBot <= hw) {
            // 下弧 = 上行：kTeal 亮端 #58D6C3 → #2FB3A3
            float cr, cg, cb;
            Mix(&cr, 0x58, 0x2F, tb);
            Mix(&cg, 0xD6, 0xB3, tb);
            Mix(&cb, 0xC3, 0xA3, tb);
            *pr = cr / 255.0f;
            *pg = cg / 255.0f;
            *pb = cb / 255.0f;
            *pa = 1.0f;
        }
    }

    // ---- 中心白点：被监视的那个连接 ----
    // 画在两弧交汇处之上（覆盖蓝/青接缝），既是「节点」也是视觉上的关节。
    const float pdx = x - mid, pdy = y - mid;
    const float dotR = hw * 1.45f;
    if (pdx * pdx + pdy * pdy <= dotR * dotR) {
        *pr = 0xEC / 255.0f;
        *pg = 0xED / 255.0f;
        *pb = 0xEF / 255.0f;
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
