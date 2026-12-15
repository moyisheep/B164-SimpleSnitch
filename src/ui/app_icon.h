#pragma once

// 程序图标：不依赖资源文件，代码生成圆角蓝底 + 白色盾牌/对勾图案。
// 同时用于窗口图标（WM_SETICON / SDL_SetWindowIcon）与托盘图标（CreateIconIndirect）。
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace ssn {

// 生成 size x size 的 RGBA8 像素（行优先，每像素 4 字节）。
bool BuildAppIconRgba(int size, std::vector<unsigned char>* out);

#ifdef _WIN32
// 生成指定尺寸的 HICON（调用方负责 DestroyIcon）。
HICON CreateAppIconHIcon(int size);
#endif

}  // namespace ssn
