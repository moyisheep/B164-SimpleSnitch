#include "tray.h"

#include <shellapi.h>

#include <cstring>
#include <string.h>  // _TRUNCATE

#include "log.h"
#include "app_icon.h"
#include "i18n.h"

namespace ssn {
namespace {

constexpr UINT kTrayMsg = WM_APP + 0x5351;
constexpr UINT kIdShow = 101;
constexpr UINT kIdSilent = 102;
constexpr UINT kIdQuit = 103;
constexpr UINT kIdPause = 104;
constexpr UINT kIdEmergency = 105;
constexpr UINT kIdStats = 106;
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
HANDLE g_trayMutex = nullptr;  // 全局单托盘互斥：避免多实例/异常退出留下多个托盘图标

void ReleaseTrayMutex() {
    if (g_trayMutex != nullptr) {
        ReleaseMutex(g_trayMutex);
        CloseHandle(g_trayMutex);
        g_trayMutex = nullptr;
    }
}

}  // namespace

bool TrayIcon::Create(HINSTANCE hinst, const char* tipUtf8, std::string* err) {
    if (g_trayMutex == nullptr) {
        g_trayMutex = CreateMutexW(nullptr, TRUE, L"Local\\SimpleSnitch_TrayIcon");
        if (g_trayMutex != nullptr && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(g_trayMutex);
            g_trayMutex = nullptr;
            if (err) *err = "已有托盘实例在运行";
            return false;
        }
    }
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
        ReleaseTrayMutex();
        return false;
    }
    HWND h = CreateWindowExW(0, cls, L"SimpleSnitchTray", WS_OVERLAPPED, 0, 0, 0, 0, nullptr,
                             nullptr, hinst, nullptr);
    if (!h) {
        if (err) *err = "CreateWindowExW 失败";
        ReleaseTrayMutex();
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
    // 程序自绘图标：圆角蓝底 + 白色盾牌/对勾，托盘 16px 与窗口图标一致，不再显示空图标。
    int isz = GetSystemMetrics(SM_CXSMICON);
    if (isz < 16) isz = 16;
    if (isz > 48) isz = 48;
    icon_ = CreateAppIconHIcon(isz);
    nid.hIcon = icon_ ? icon_ : LoadIconW(nullptr, MAKEINTRESOURCEW(32517));
    const std::wstring tip = W(tipUtf8 && *tipUtf8 ? tipUtf8 : "SimpleSnitch");
    wcsncpy_s(nid.szTip, 128, tip.c_str(), _TRUNCATE);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        if (err) *err = "Shell_NotifyIcon NIM_ADD 失败";
        DestroyWindow(wnd_);
        wnd_ = nullptr;
        if (icon_) {
            DestroyIcon(icon_);
            icon_ = nullptr;
        }
        if (g_tray == this) g_tray = nullptr;
        ReleaseTrayMutex();
        return false;
    }
    uid_ = kUid;
    SSN_LOGI("tray created");
    return true;
}

void TrayIcon::Destroy() {
    if (wnd_ != nullptr) {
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
    }
    if (icon_) {
        DestroyIcon(icon_);
        icon_ = nullptr;
    }
    if (g_tray == this) g_tray = nullptr;
    ReleaseTrayMutex();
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

void TrayIcon::Notify(const std::string& titleUtf8, const std::string& textUtf8, bool warning) {
    if (wnd_ == nullptr || uid_ == 0) return;
    NOTIFYICONDATAW nid;
    std::memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = wnd_;
    nid.uID = uid_;
    nid.uFlags = NIF_INFO;
    // 先转 UTF-16 再截断，避免按字节截断切坏多字节字符；wcsncpy_s 会自动补 '\0'。
    const std::wstring title = W(titleUtf8);
    const std::wstring text = W(textUtf8);
    wcsncpy_s(nid.szInfoTitle, 64, title.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, 256, text.c_str(), _TRUNCATE);
    nid.dwInfoFlags = warning ? NIIF_WARNING : NIIF_INFO;
// uTimeout 与 uVersion 共用联合；winnt.h 在 NONAMELESSUNION / 禁用 MS 扩展时给它起名 u。
#if defined(NONAMELESSUNION) || (defined(_MSC_VER) && !defined(_MSC_EXTENSIONS))
    nid.u.uTimeout = 5000;
#else
    nid.uTimeout = 5000;
#endif
    if (!Shell_NotifyIconW(NIM_MODIFY, &nid)) SSN_LOGW("tray balloon notify failed");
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
    const std::wstring show = W(TR("显示主界面"));
    const std::wstring stats = W(TR("打开统计"));
    const std::wstring silent = W(TR("静默（不弹窗）"));
    const std::wstring pause = W(paused_ ? TR("继续防护") : TR("暂停防护"));
    const std::wstring emergency = W(TR("应急放行 30 秒"));
    const std::wstring quit = W(TR("退出"));
    AppendMenuW(menu, MF_STRING, kIdShow, show.c_str());
    AppendMenuW(menu, MF_STRING, kIdStats, stats.c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING | (silent_ ? MF_CHECKED : 0), kIdSilent, silent.c_str());
    AppendMenuW(menu, MF_STRING | (paused_ ? MF_CHECKED : 0), kIdPause, pause.c_str());
    AppendMenuW(menu, MF_STRING, kIdEmergency, emergency.c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kIdQuit, quit.c_str());
    POINT pt;
    GetCursorPos(&pt);
    const int cmd = static_cast<int>(
        TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, wnd_, nullptr));
    DestroyMenu(menu);
    if (cmd == static_cast<int>(kIdShow)) pending_ = Show;
    else if (cmd == static_cast<int>(kIdStats)) pending_ = OpenStats;
    else if (cmd == static_cast<int>(kIdSilent)) pending_ = ToggleSilent;
    else if (cmd == static_cast<int>(kIdPause)) pending_ = TogglePause;
    else if (cmd == static_cast<int>(kIdEmergency)) pending_ = Emergency;
    else if (cmd == static_cast<int>(kIdQuit)) pending_ = Quit;
}

}  // namespace ssn
