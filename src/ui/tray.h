#pragma once

#include <windows.h>

#include <string>

namespace ssn {

// æç®æçï¼éèé¡¶å±çªå£ + Shell_NotifyIconW + å³é®èåï¼æ¾ç¤º/éé»/éåºï¼ã
// WndProc å¨æ¶æ¯çº¿ç¨åæ­¥æ´¾åï¼SDL ç PeekMessage ä¼ææ¬çªå£çæ¶æ¯ä¸å¹¶æ³µåºæ¥ã
// å¿é¡»ç¨æ®ééèçªå£ï¼HWND_MESSAGE çªå£æ¶ä¸å°èªå®ä¹æ¶æ¯ã
class TrayIcon {
public:
    enum Action { None = 0, Show = 1, ToggleSilent = 2, Quit = 3 };

    bool Create(HINSTANCE hinst, const char* tipUtf8, std::string* err);
    void Destroy();

    // åèµ°èåäº§ççå¾å¤çå¨ä½ï¼ä¸»å¾ªç¯æ¯å¸§å¨ Draw åè°ä¸æ¬¡ï¼ã
    Action Take();

    void SetSilent(bool on) { silent_ = on; }
    void SetTip(const std::string& tipUtf8);

private:
    static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l);
    void Handle(UINT m, LPARAM l);
    void ShowMenu();

    HWND wnd_ = nullptr;
    UINT uid_ = 0;
    bool silent_ = false;
    Action pending_ = None;
};

}  // namespace ssn
