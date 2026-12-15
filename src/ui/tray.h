#pragma once

#include <windows.h>

#include <string>

namespace ssn {

// 极简托盘：隐藏顶层窗口 + Shell_NotifyIconW + 右键菜单（显示/静默/退出）。
// WndProc 在消息线程同步派发；SDL 的 PeekMessage 会把本窗口的消息一并泵出来。
// 必须用普通隐藏窗口：HWND_MESSAGE 窗口收不到自定义消息。
class TrayIcon {
public:
    enum Action { None = 0, Show = 1, ToggleSilent = 2, Quit = 3, TogglePause = 4, Emergency = 5, OpenStats = 6 };

    bool Create(HINSTANCE hinst, const char* tipUtf8, std::string* err);
    void Destroy();

    // 取走菜单产生的待处理动作（主循环每帧在 Draw 后调一次）。
    Action Take();

    void SetSilent(bool on) { silent_ = on; }
    void SetPaused(bool on) { paused_ = on; }
    void SetTip(const std::string& tipUtf8);
    // 气泡通知（NIM_MODIFY + NIF_INFO）。节流由调用方负责，此处只做长度截断与 Win32 调用。
    void Notify(const std::string& titleUtf8, const std::string& textUtf8, bool warning);

private:
    static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l);
    void Handle(UINT m, LPARAM l);
    void ShowMenu();

    HWND wnd_ = nullptr;
    HICON icon_ = nullptr;
    UINT uid_ = 0;
    bool silent_ = false;
    bool paused_ = false;
    Action pending_ = None;
};

}  // namespace ssn
