#include "win_appicon.h"

#include <shellapi.h>

namespace ssn {
namespace {

std::wstring Widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

// 取位图的 32bpp 自上而下像素（BGRA）。失败返回 false。
bool BitmapPixels32(HBITMAP bmp, int w, int h, std::vector<std::uint8_t>* out) {
    out->assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u, 0);
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;  // 负高度 = 自上而下
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    HDC dc = CreateCompatibleDC(nullptr);
    if (dc == nullptr) return false;
    const int got = GetDIBits(dc, bmp, 0, static_cast<UINT>(h), out->data(), &bi, DIB_RGB_COLORS);
    DeleteDC(dc);
    return got == h;
}

// SHDefExtractIconW 能按任意尺寸抽取，但头文件里的声明受 SDK 版本宏限制，
// 这里直接从 shell32.dll 取地址（XP 起一直存在），取不到时回退系统默认大图标。
using PfnShDefExtractIconW = HRESULT(WINAPI*)(LPCWSTR, int, UINT, HICON*, HICON*, UINT);

PfnShDefExtractIconW LoadShDefExtractIcon() {
    static PfnShDefExtractIconW fn = []() -> PfnShDefExtractIconW {
        HMODULE mod = GetModuleHandleW(L"shell32.dll");
        if (mod == nullptr) mod = LoadLibraryW(L"shell32.dll");
        if (mod == nullptr) return nullptr;
        return reinterpret_cast<PfnShDefExtractIconW>(
            reinterpret_cast<void*>(GetProcAddress(mod, "SHDefExtractIconW")));
    }();
    return fn;
}

// HICON → RGBA。老式图标没有 alpha 通道（全 0），此时用 AND 掩码补透明度。
bool IconToRgba(HICON icon, std::vector<std::uint8_t>* rgba, int* outW, int* outH) {
    ICONINFO ii{};
    if (!GetIconInfo(icon, &ii)) return false;
    bool ok = false;
    BITMAP bm{};
    if (ii.hbmColor != nullptr && GetObjectW(ii.hbmColor, sizeof(bm), &bm) != 0 && bm.bmWidth > 0 &&
        bm.bmHeight > 0) {
        const int w = bm.bmWidth;
        const int h = bm.bmHeight;
        std::vector<std::uint8_t> color;
        if (BitmapPixels32(ii.hbmColor, w, h, &color)) {
            bool hasAlpha = false;
            for (std::size_t i = 3; i < color.size(); i += 4) {
                if (color[i] != 0) {
                    hasAlpha = true;
                    break;
                }
            }
            std::vector<std::uint8_t> mask;
            if (!hasAlpha && ii.hbmMask != nullptr) BitmapPixels32(ii.hbmMask, w, h, &mask);
            rgba->resize(color.size());
            for (std::size_t i = 0; i < color.size(); i += 4) {
                (*rgba)[i] = color[i + 2];
                (*rgba)[i + 1] = color[i + 1];
                (*rgba)[i + 2] = color[i];
                (*rgba)[i + 3] = hasAlpha ? color[i + 3] : (mask.empty() || mask[i] == 0 ? 255 : 0);
            }
            *outW = w;
            *outH = h;
            ok = true;
        }
    }
    if (ii.hbmColor != nullptr) DeleteObject(ii.hbmColor);
    if (ii.hbmMask != nullptr) DeleteObject(ii.hbmMask);
    return ok;
}

}  // namespace

bool ExtractAppIconRgba(const std::string& pathUtf8, int size, std::vector<std::uint8_t>* rgba, int* w,
                        int* h) {
    if (pathUtf8.empty() || size < 8 || rgba == nullptr || w == nullptr || h == nullptr) return false;
    const std::wstring wp = Widen(pathUtf8);
    if (wp.empty()) return false;
    HICON icon = nullptr;
    // 首选按期望尺寸抽取（高分屏下更清晰）；失败时回退系统默认大图标。
    const PfnShDefExtractIconW extract = LoadShDefExtractIcon();
    if (extract == nullptr ||
        FAILED(extract(wp.c_str(), 0, 0, &icon, nullptr, static_cast<UINT>(size))) || icon == nullptr) {
        SHFILEINFOW fi{};
        if (SHGetFileInfoW(wp.c_str(), 0, &fi, sizeof(fi), SHGFI_ICON | SHGFI_LARGEICON) == 0 ||
            fi.hIcon == nullptr) {
            return false;
        }
        icon = fi.hIcon;
    }
    const bool ok = IconToRgba(icon, rgba, w, h);
    DestroyIcon(icon);
    return ok;
}

}  // namespace ssn
