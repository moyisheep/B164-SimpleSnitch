#include "tray.h"

#include <shellapi.h>

#include <cstring>
#include <string.h>  // _TRUNCATE

#include "log.h"

namespace ssn {
namespace {

constexpr UINT kTrayMsg = WM_APP + 0x5351;
constexpr UINT kIdShow = 101;
constexpr UINT kIdSilent = 102;
constexpr UINT kIdQuit = 103;
constexpr UINT kUid = 1;

std::wstring W(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((std::size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

TrayIcon* g_tray = nullptr;  // 创建期单例：同一进程只有一个托盘宿主窗口

}  // namespace

bool TrayIcon::Create(HINSTANCE hinst, const char* tipUtf8, std::string* err) {
    wnd_ = nullptr;
    uid_ = 0;
    silent_ = false;
    pending_ = None;
    const wchar_t* const cls = L"SimpleSnitchTrayWnd";
    WNDCLASSEXW wc;
    std::memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &TrayIcon::WndProc;
    wc.hInstance = hinst;
    wc.lpszClassName = cls;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        if (err) *err = "RegisterClassExW 失败";
        return false;
    }
    HWND h = CreateWindowExW(0, cls, L"SimpleSnitchTray", WS_OVERLAPPED, 0, 0, 0, 0, nullptr,
                             nullptr, hinst, nullptr);
    if (!h) {
        if (err) *err = "CreateWindowExW 失败";
        return false;
    }
    g_tray = this;
    wnd_ = h;

    NOTIFYICONDATAW nid;
    std::memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = h;
    nid.uID = kUid;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = kTrayMsg;
    // 不依赖资源项：IDI_SHIELD 语义贴防火墙，托盘小尺寸下仍清晰。
    nid.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32517));
    const std::wstring tip = W(tipUtf8 && *tipUtf8 ? tipUtf8 : "SimpleSnitch");
    wcsncpy_s(nid.szTip, 128, tip.c_str(), _TRUNCATE);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        if (err) *err = "Shell_NotifyIcon NIM_ADD 失败";
        return false;  // 窗口留着，装配层照常跑，只是没有托盘图标
    }
    uid_ = kUid;
    SSN_LOGI("tray created");
    return true;
}

void TrayIcon::Destroy() {
    if (wnd_ == nullptr) return;
    if (uid_ != 0) {
        NOTIFYICONDATAW nid;
        std::memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = wnd_;
        nid.uID = uid_;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        uid_ = 0;
    }
    DestroyWindow(wnd_);
    wnd_ = nullptr;
    if (g_tray == this) g_tray = nullptr;
}

void TrayIcon::SetTip(const std::string& tipUtf8) {
    if (wnd_ == nullptr || uid_ == 0) return;
    NOTIFYICONDATAW nid;
    std::memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = wnd_;
    nid.uID = uid_;
    nid.uFlags = NIF_TIP;
    const std::wstring tip = W(tipUtf8);
    wcsncpy_s(nid.szTip, 128, tip.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

TrayIcon::Action TrayIcon::Take() {
    const Action a = pending_;
    pending_ = None;
    return a;
}

LRESULT CALLBACK TrayIcon::WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (g_tray != nullptr) g_tray->Handle(m, l);
    return DefWindowProcW(h, m, w, l);
}

void TrayIcon::Handle(UINT m, LPARAM l) {
    if (m != kTrayMsg) return;
    const unsigned ev = static_cast<unsigned>(l & 0xFFFFu);
    if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU) {
        SetForegroundWindow(wnd_);  // 否则菜单点屏幕其它位置不消失
        ShowMenu();
    } else if (ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP) {
        pending_ = Show;
    }
}

void TrayIcon::ShowMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, kIdShow, L"显示主界面");
    AppendMenuW(menu, MF_STRING | (silent_ ? MF_CHECKED : 0), kIdSilent, L"静默（不弹窗）");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kIdQuit, L"退出");
    POINT pt;
    GetCursorPos(&pt);
    const int cmd = static_cast<int>(
        TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, wnd_, nullptr));
    DestroyMenu(menu);
    if (cmd == static_cast<int>(kIdShow)) pending_ = Show;
    else if (cmd == static_cast<int>(kIdSilent)) pending_ = ToggleSilent;
    else if (cmd == static_cast<int>(kIdQuit)) pending_ = Quit;
}

}  // namespace ssn
