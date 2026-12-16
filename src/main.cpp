// SimpleSnitch 入口：纯 SDL3（SDL_Renderer + SDL3_ttf 自绘界面），不再使用 ImGui。
// 用法：
//   SimpleSnitch.exe [--home <数据目录>] [--minimized] [--demo] [--log <文件>]
//   SimpleSnitch.exe --service            控制台调试跑后台服务（需管理员）
//   SimpleSnitch.exe --svc                Windows 服务入口（SCM 调用）
//   SimpleSnitch.exe --install-service    安装并启动后台服务（需管理员）
//   SimpleSnitch.exe --uninstall-service  停止并卸载后台服务（需管理员）
// 日常使用：安装后台服务一次（SYSTEM 运行 WFP+ETW），界面以普通权限连接命名管道。
#include <SDL3/SDL.h>

#ifdef _WIN32
#include <dbghelp.h>
#include <windows.h>
#include <shlobj.h>
#include <dwmapi.h>
#include <shellapi.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <exception>
#include <string>
#include <vector>

#include "app.h"
#include "app_icon.h"
#include "backup.h"
#include "config.h"
#include "gfx.h"
#include "log.h"
#include "runtime.h"
#include "service.h"
#include "style.h"
#include "win_autostart.h"
#include "win_netenv.h"

namespace {

// ---- 崩溃转储：UI 主循环/渲染中未处理的 SEH 异常与 terminate 都落到数据目录 crash\*.dmp ----
#ifdef _WIN32
std::wstring g_crashDir;
std::atomic<bool> g_crashing{ false };

std::wstring WidePath(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::wstring NextCrashDumpPath() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t name[96];
    std::swprintf(name, 96, L"crash_%04u%02u%02u_%02u%02u%02u.dmp", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
    std::wstring dir = g_crashDir;
    if (dir.empty()) {
        wchar_t tmp[MAX_PATH];
        const DWORD n = GetTempPathW(MAX_PATH, tmp);
        if (n > 0) dir.assign(tmp, n);
        if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir += L'\\';
        dir += L"simple-snitch-crash";
        CreateDirectoryW(dir.c_str(), nullptr);
    } else if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        // 数据目录尚不存在（初始化早期崩溃）或不可写：退回临时目录，保证仍能留下转储。
        wchar_t tmp[MAX_PATH];
        const DWORD n = GetTempPathW(MAX_PATH, tmp);
        if (n > 0) dir.assign(tmp, n);
        if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir += L'\\';
        dir += L"simple-snitch-crash";
        CreateDirectoryW(dir.c_str(), nullptr);
    }
    if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir += L'\\';
    return dir + name;
}

void WriteCrashDump(EXCEPTION_POINTERS* ep) {
    if (g_crashing.exchange(true)) return;
    const std::wstring path = NextCrashDumpPath();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        MINIDUMP_EXCEPTION_INFORMATION mei{};
        mei.ThreadId = GetCurrentThreadId();
        mei.ExceptionPointers = ep;
        mei.ClientPointers = FALSE;
        MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), h, MiniDumpNormal,
                          ep ? &mei : nullptr, nullptr, nullptr);
        CloseHandle(h);
        // 转储落在用户数据目录 crash\ 下，继承数据目录 ACL（仅本人/SYSTEM/Administrators）。
    }
}

LONG WINAPI CrashUnhandledFilter(EXCEPTION_POINTERS* ep) {
    WriteCrashDump(ep);
    return EXCEPTION_EXECUTE_HANDLER;
}

void CrashOnTerminate() {
    WriteCrashDump(nullptr);
    TerminateProcess(GetCurrentProcess(), 3);
}
#endif

std::string AppDataDir() {
#ifdef _WIN32
    wchar_t* raw = nullptr;
    std::string out;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &raw)) && raw) {
        char buf[512];
        buf[0] = '\0';
        WideCharToMultiByte(CP_UTF8, 0, raw, -1, buf, sizeof(buf), nullptr, nullptr);
        CoTaskMemFree(raw);
        out = buf;
    }
    if (!out.empty()) return out + "\\simple-snitch";
#endif
    return std::string();
}

std::wstring Wide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

void ShowBox(const std::string& text, bool err) {
#ifdef _WIN32
    MessageBoxW(nullptr, Wide(text).c_str(), L"SimpleSnitch",
                MB_OK | (err ? MB_ICONERROR : MB_ICONINFORMATION));
#else
    std::fprintf(stderr, "%s\n", text.c_str());
#endif
}

constexpr wchar_t kSingleCls[] = L"SimpleSnitchSingleWnd";
constexpr UINT kMsgActivate = WM_APP + 0x5352;
std::atomic<bool> g_activateReq{ false };

LRESULT CALLBACK SingleWndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == kMsgActivate) {
        g_activateReq.store(true);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// 每个数据目录一个互斥量：同一份数据只允许一个界面实例（不同 --home 的演示实例可并行）。
std::wstring SingleMutexName(const std::string& root) {
    std::uint64_t h = 1469598103934665603ull;
    for (unsigned char c : root) {
        h ^= c;
        h *= 1099511628211ull;
    }
    wchar_t buf[80];
    std::swprintf(buf, 80, L"Local\\SimpleSnitch_UI_%016llX", static_cast<unsigned long long>(h));
    return std::wstring(buf);
}

void DarkTitleBar(SDL_Window* win) {
#ifdef _WIN32
    HWND hwnd = static_cast<HWND>(
        SDL_GetPointerProperty(SDL_GetWindowProperties(win), SDL_PROP_WINDOW_WIN32_HWND_POINTER, nullptr));
    if (hwnd == nullptr) return;
    const ssn::ui::Palette& pal = ssn::ui::Pal();
    BOOL dark = pal.dark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    auto cref = [](ssn::Color c) -> COLORREF {
        return static_cast<COLORREF>(c.r) | (static_cast<COLORREF>(c.g) << 8) |
               (static_cast<COLORREF>(c.b) << 16);
    };
    const COLORREF caption = cref(pal.caption);
    const COLORREF border = cref(pal.captionBorder);
    DwmSetWindowAttribute(hwnd, 35 /* DWMWA_CAPTION_COLOR */, &caption, sizeof(caption));
    DwmSetWindowAttribute(hwnd, 34 /* DWMWA_BORDER_COLOR */, &border, sizeof(border));
#else
    (void)win;
#endif
}

}  // namespace

int main(int argc, char** argv) {
    std::string home;
    std::string logPath;
    bool minimized = false;
    bool demo = false;
    bool svcConsole = false;
    bool demoPrompt = false;
    std::string backupFile;
    std::string restoreFile;
    int startPage = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--home" && i + 1 < argc) home = argv[++i];
        else if (a == "--log" && i + 1 < argc) logPath = argv[++i];
        else if (a == "--minimized") minimized = true;
        else if (a == "--demo") demo = true;
        else if (a == "--page" && i + 1 < argc) startPage = std::clamp(std::atoi(argv[++i]), 0, 11);
        else if (a == "--demo-prompt") demoPrompt = true;
        else if (a == "--backup" && i + 1 < argc) backupFile = argv[++i];
        else if (a == "--restore" && i + 1 < argc) restoreFile = argv[++i];
        else if (a == "--svc") {
            return ssn::RunServiceHost(false);
        } else if (a == "--service") {
            svcConsole = true;
        } else if (a == "--install-service") {
            std::string err;
            if (ssn::InstallService(&err)) {
                ShowBox("后台服务已安装并启动。界面现在可以普通权限运行。", false);
                return 0;
            }
            ShowBox("安装失败：" + err, true);
            return 1;
        } else if (a == "--uninstall-service") {
            std::string err;
            if (ssn::UninstallService(&err)) {
                ShowBox("后台服务已停止并卸载。", false);
                return 0;
            }
            ShowBox("卸载失败：" + err, true);
            return 1;
        }
    }
    if (!logPath.empty()) ssn::Log::Get().SetFile(logPath.c_str());
    // 网络环境探测（定时/条件模式用）：进程级默认探针，界面内装配的 Runtime 构造时自动拾取。
    ssn::Runtime::SetDefaultNetEnvProbe([]() -> std::uint32_t { return ssn::DetectNetEnv(); });
    if (svcConsole) {
        return ssn::RunServiceHost(true, home);
    }
    if (demo) {
        if (home.empty()) home = "simple-snitch-demo";
    } else if (home.empty()) {
        home = AppDataDir();
    }

    // 命令行备份/恢复：不启动界面，直接操作数据目录（恢复前请先停止后台服务）。
    if (!backupFile.empty() || !restoreFile.empty()) {
        std::string dataHome = home;
        const std::string ptr = ssn::ReadDataDirPointer(dataHome);
        if (!ptr.empty()) dataHome = ptr;
        const ssn::Paths paths = ssn::BuildPaths(dataHome);
        std::string err;
        ssn::EnsureRootDirs(paths, &err);
        if (!backupFile.empty()) {
            if (ssn::Backup::Create(paths, backupFile, std::string(), &err)) {
                ShowBox("备份完成：" + backupFile, false);
                return 0;
            }
            ShowBox("备份失败：" + err, true);
            return 1;
        }
        if (ssn::Backup::Restore(paths, restoreFile, &err)) {
            ShowBox("恢复完成，请重新启动 SimpleSnitch（如已安装后台服务请重启服务）。", false);
            return 0;
        }
        ShowBox("恢复失败：" + err, true);
        return 1;
    }

    // 单实例：按实际数据目录区分，重复启动时激活已有窗口后直接退出。
    std::string effectiveHome = home;
    {
        const std::string ptr = ssn::ReadDataDirPointer(effectiveHome);
        if (!ptr.empty()) effectiveHome = ptr;
    }
    // 崩溃转储写到数据目录 crash\ 下，先于窗口/渲染/主循环安装处理器。
    g_crashDir = WidePath(effectiveHome) + L"\\crash";
    SetUnhandledExceptionFilter(CrashUnhandledFilter);
    std::set_terminate(CrashOnTerminate);
    const std::wstring mutexName = SingleMutexName(effectiveHome);
    HANDLE singleMutex = CreateMutexW(nullptr, TRUE, mutexName.c_str());
    if (singleMutex != nullptr && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND prev = nullptr;
        for (int i = 0; i < 40 && prev == nullptr; ++i) {
            prev = FindWindowW(kSingleCls, mutexName.c_str());
            if (prev == nullptr) Sleep(50);
        }
        if (prev != nullptr) {
            DWORD pid = 0;
            GetWindowThreadProcessId(prev, &pid);
            if (pid != 0) AllowSetForegroundWindow(pid);
            PostMessageW(prev, kMsgActivate, 0, 0);
        }
        CloseHandle(singleMutex);
        return 0;
    }
    HWND singleWnd = nullptr;
    {
        WNDCLASSEXW wc;
        std::memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = SingleWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = kSingleCls;
        RegisterClassExW(&wc);
        singleWnd = CreateWindowExW(0, kSingleCls, mutexName.c_str(), WS_OVERLAPPED, 0, 0, 0, 0, nullptr,
                                    nullptr, GetModuleHandleW(nullptr), nullptr);
    }

    ssn::App app;
    if (!app.Init(home, demo, minimized)) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "SimpleSnitch", "初始化失败，请查看日志", nullptr);
        return 1;
    }
    app.SetStartPage(startPage);
    app.SetDemoPrompt(demoPrompt);
    if (!SDL_Init(SDL_INIT_VIDEO)) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "SimpleSnitch", SDL_GetError(), nullptr);
        return 1;
    }
    SDL_SetHint(SDL_HINT_QUIT_ON_LAST_WINDOW_CLOSE, "0");
    int winW = 1180, winH = 780;
    float sysScale = 1.0f;
    {
        const SDL_DisplayID disp = SDL_GetPrimaryDisplay();
        sysScale = SDL_GetDisplayContentScale(disp);
        if (sysScale < 1.0f || sysScale > 4.0f) sysScale = 1.0f;
    }
    auto effectiveScale = [&]() -> float {
        const int pref = app.ScalePref();
        float s = (pref > 0) ? static_cast<float>(pref) / 100.0f : sysScale;
        if (s < 0.5f) s = 0.5f;
        if (s > 4.0f) s = 4.0f;
        return s;
    };
    float scale = effectiveScale();
    {
        const SDL_DisplayID disp = SDL_GetPrimaryDisplay();
        SDL_Rect ub;
        if (SDL_GetDisplayUsableBounds(disp, &ub) && ub.w > 200 && ub.h > 200) {
            const int lw = static_cast<int>(static_cast<float>(ub.w) / scale);
            const int lh = static_cast<int>(static_cast<float>(ub.h) / scale);
            if (winW > lw - 30) winW = lw - 30;
            if (winH > lh - 90) winH = lh - 90;
            if (winW < 960) winW = lw > 960 ? 960 : lw;
            if (winH < 620) winH = lh > 620 ? 620 : lh;
        }
    }
    const int pixW = static_cast<int>(static_cast<float>(winW) * scale + 0.5f);
    const int pixH = static_cast<int>(static_cast<float>(winH) * scale + 0.5f);
    const SDL_WindowFlags flags =
        SDL_WINDOW_RESIZABLE | (minimized ? SDL_WINDOW_HIDDEN : static_cast<SDL_WindowFlags>(0));
    SDL_Window* win = SDL_CreateWindow("SimpleSnitch", pixW, pixH, flags);
    if (!win) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "SimpleSnitch", SDL_GetError(), nullptr);
        SDL_Quit();
        return 1;
    }
    SDL_SetWindowMinimumSize(win, static_cast<int>(960 * scale), static_cast<int>(620 * scale));
    // SDL3 默认不派发文本输入事件：不显式开启的话所有输入框都收不到字符。
    SDL_StartTextInput(win);
    HICON bigIcon = nullptr, smallIcon = nullptr;
    {
        int bigSz = GetSystemMetrics(SM_CXICON);
        if (bigSz < 32) bigSz = 32;
        int smallSz = GetSystemMetrics(SM_CXSMICON);
        if (smallSz < 16) smallSz = 16;
        bigIcon = ssn::CreateAppIconHIcon(bigSz);
        smallIcon = ssn::CreateAppIconHIcon(smallSz);
        HWND hwnd = static_cast<HWND>(SDL_GetPointerProperty(SDL_GetWindowProperties(win),
                                                             SDL_PROP_WINDOW_WIN32_HWND_POINTER, nullptr));
        if (hwnd != nullptr) {
            if (bigIcon) SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(bigIcon));
            if (smallIcon) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(smallIcon));
        }
        std::vector<unsigned char> rgba;
        if (ssn::BuildAppIconRgba(64, &rgba)) {
            SDL_Surface* surf = SDL_CreateSurfaceFrom(64, 64, SDL_PIXELFORMAT_RGBA32, rgba.data(), 64 * 4);
            if (surf != nullptr) {
                SDL_SetWindowIcon(win, surf);
                SDL_DestroySurface(surf);
            }
        }
    }
    SDL_Renderer* ren = SDL_CreateRenderer(win, nullptr);
    if (!ren) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "SimpleSnitch", SDL_GetError(), nullptr);
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 1;
    }
    SDL_SetRenderVSync(ren, 0);
    DarkTitleBar(win);

    auto updateScale = [&]() {
        // 逻辑坐标 = 物理像素 / 界面缩放；字体按同一缩放加载，保证高分屏清晰。
        SDL_SetRenderScale(ren, scale, scale);
    };
    updateScale();
    const float dpi = scale;

    ssn::Painter painter;
    std::string perr;
    if (!painter.Init(ren, dpi, &perr)) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "SimpleSnitch", perr.c_str(), nullptr);
        SDL_DestroyRenderer(ren);
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 1;
    }
    {
        int ww = 0, wh = 0, pw = 0, ph = 0;
        SDL_GetWindowSize(win, &ww, &wh);
        SDL_GetWindowSizeInPixels(win, &pw, &ph);
        ssn::Log::Get().Write(ssn::LogLevel::Info, "window pixels=%dx%d logical=%dx%d scale=%.2f", pw, ph,
                              static_cast<int>(pw / scale), static_cast<int>(ph / scale), dpi);
    }
    SDL_Cursor* curArrow = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_DEFAULT);
    SDL_Cursor* curHand = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_POINTER);
    SDL_Cursor* curResize = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_EW_RESIZE);

    bool running = true;
    bool dirty = true;
    Uint64 lastInputMs = SDL_GetTicks();
    Uint64 lastTickMs = 0;
    Uint64 lastDrawMs = 0;
    SDL_Event ev;

    auto handleEvent = [&](const SDL_Event& e) {
        switch (e.type) {
        case SDL_EVENT_QUIT:
            running = false;
            break;
        case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
            if (e.window.windowID == SDL_GetWindowID(win)) app.OnWindowClose();
            break;
        case SDL_EVENT_MOUSE_MOTION:
            app.OnMouseMove(e.motion.x / scale, e.motion.y / scale);
            lastInputMs = SDL_GetTicks();
            dirty = true;
            break;
        case SDL_EVENT_MOUSE_BUTTON_DOWN:
            if (e.button.button == SDL_BUTTON_LEFT) {
                app.OnMouseDown(e.button.x / scale, e.button.y / scale);
                lastInputMs = SDL_GetTicks();
                dirty = true;
            } else if (e.button.button == SDL_BUTTON_RIGHT) {
                app.OnMouseMove(e.button.x / scale, e.button.y / scale);
                app.OnRightClick(e.button.x / scale, e.button.y / scale);
                lastInputMs = SDL_GetTicks();
                dirty = true;
            }
            break;
        case SDL_EVENT_MOUSE_BUTTON_UP:
            if (e.button.button == SDL_BUTTON_LEFT) {
                app.OnMouseUp(e.button.x / scale, e.button.y / scale);
                lastInputMs = SDL_GetTicks();
                dirty = true;
            }
            break;
        case SDL_EVENT_MOUSE_WHEEL:
            app.OnWheel(e.wheel.y);
            lastInputMs = SDL_GetTicks();
            dirty = true;
            break;
        case SDL_EVENT_TEXT_INPUT:
            app.OnText(e.text.text);
            dirty = true;
            break;
        case SDL_EVENT_KEY_DOWN:
            // 首次引导打开时屏蔽全局快捷键，统一交给 App::OnKey 处理（Esc 跳过、方向键翻步）。
            if (!app.OnboardingOpen()) {
                if (e.key.key == SDLK_F8) app.TogglePause();
                else if (e.key.key == SDLK_F9) app.ToggleSilent();
                else if (e.key.key == SDLK_F10) app.Emergency();
                else app.OnKey(e.key.key, (e.key.mod & SDL_KMOD_CTRL) != 0,
                               (e.key.mod & SDL_KMOD_SHIFT) != 0);
            } else {
                app.OnKey(e.key.key, false, false);
            }
            lastInputMs = SDL_GetTicks();
            dirty = true;
            break;
        case SDL_EVENT_WINDOW_RESIZED:
        case SDL_EVENT_WINDOW_RESTORED:
        case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED:
            updateScale();
            dirty = true;
            break;
        case SDL_EVENT_WINDOW_EXPOSED:
            dirty = true;
            break;
        default:
            break;
        }
    };

    while (running) {
        while (SDL_PollEvent(&ev)) handleEvent(ev);

        const Uint64 nowT = SDL_GetTicks();
        if (nowT - lastTickMs >= 30ull) {
            lastTickMs = nowT;
            app.Tick();
            if (app.TakeThemeChanged()) {
                DarkTitleBar(win);
                dirty = true;
            }
            if (app.TakeScaleChanged()) {
                scale = effectiveScale();
                SDL_SetWindowMinimumSize(win, static_cast<int>(960 * scale), static_cast<int>(620 * scale));
                painter.SetDpi(scale);
                SDL_SetRenderScale(ren, scale, scale);
                dirty = true;
            }
            const bool visibleNow =
                (SDL_GetWindowFlags(win) & (SDL_WINDOW_HIDDEN | SDL_WINDOW_MINIMIZED)) == 0;
            // 空闲时最多 4 FPS 重绘（快照 0.5s 一次、光标/倒计时 0.25s 粒度足够），
            // 鼠标/键盘输入会立即标脏，交互仍然跟手。
            if (visibleNow && (app.HasPendingPrompt() || nowT - lastDrawMs >= 250ull)) dirty = true;
        }
        if (app.TakeAttention()) {
            SDL_ShowWindow(win);
            SDL_RaiseWindow(win);
            lastInputMs = SDL_GetTicks();
            dirty = true;
        }
        if (g_activateReq.exchange(false)) {
            SDL_ShowWindow(win);
            if ((SDL_GetWindowFlags(win) & SDL_WINDOW_MINIMIZED) != 0) SDL_RestoreWindow(win);
            SDL_RaiseWindow(win);
            lastInputMs = SDL_GetTicks();
            dirty = true;
        }
        if (app.TakeRestoreRequest()) {
            SDL_ShowWindow(win);
            if ((SDL_GetWindowFlags(win) & SDL_WINDOW_MINIMIZED) != 0) SDL_RestoreWindow(win);
            SDL_RaiseWindow(win);
            lastInputMs = SDL_GetTicks();
            dirty = true;
        }
        if (app.TakeHideRequest()) {
            SDL_HideWindow(win);
            dirty = false;
        }
        if (app.ShouldQuit()) break;

        const bool hidden = (SDL_GetWindowFlags(win) & (SDL_WINDOW_HIDDEN | SDL_WINDOW_MINIMIZED)) != 0;
        if (!hidden && dirty) {
            int pw = 0, ph = 0;
            SDL_GetWindowSizeInPixels(win, &pw, &ph);
            const float lw = static_cast<float>(pw) / scale;
            const float lh = static_cast<float>(ph) / scale;
            if (lw > 10.0f && lh > 10.0f) {
                app.Render(&painter, lw, lh);
                SDL_RenderPresent(ren);
                SDL_SetCursor(app.ResizeCursor() ? curResize : (app.HandCursor() ? curHand : curArrow));
                lastDrawMs = SDL_GetTicks();
                dirty = false;
            }
        }

        const Uint64 activeNow = SDL_GetTicks();
        const bool active = (activeNow - lastInputMs) < 600ull || app.HasPendingPrompt();
        const int waitMs = hidden ? 120 : (active ? 8 : 42);
        if (SDL_WaitEventTimeout(&ev, waitMs)) handleEvent(ev);
    }

    app.Shutdown();
    painter.Shutdown();
    if (curArrow) SDL_DestroyCursor(curArrow);
    if (curHand) SDL_DestroyCursor(curHand);
    if (curResize) SDL_DestroyCursor(curResize);
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(win);
    if (bigIcon) DestroyIcon(bigIcon);
    if (smallIcon) DestroyIcon(smallIcon);
    if (singleWnd) DestroyWindow(singleWnd);
    if (singleMutex) CloseHandle(singleMutex);
    SDL_Quit();
    return 0;
}
