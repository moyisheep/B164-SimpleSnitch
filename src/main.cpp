// SimpleSnitch 入口：SDL3 + Dear ImGui(OpenGL3) 装配，主循环只跑 UI 线程。
// 用法: simple-snitch [--home <数据目录>] [--minimized]
// 缺省数据目录 %APPDATA%\simple-snitch；--minimized 启动即进托盘（自启项会带上）。
// 需要管理员权限才能拦截；无权限时 App::Init 内部降级为观察模式，UI 顶部红条提示。
// 全局快捷键：F8 暂停引擎、F9 静默、F10 紧急放行 30s（ImGui 输入框聚焦时不响应）。
#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#include <GL/gl.h>
#endif
#include <cstdio>
#include <string>

#include "imgui.h"
#include "imgui_impl_sdl3.h"
#include "imgui_impl_opengl3.h"
#include <SDL3/SDL.h>

#include "app.h"
#include "config.h"
#include "log.h"

namespace {

// 取 %APPDATA%，失败返回空串（core 的 DefaultPaths 会退回 cwd）。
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

// 中文字体：微软雅黑（ttc 用 0 号字面），失败则回退 ImGui 内置字体会显示乱码但不崩。
void LoadChineseFont() {
    ImGuiIO& io = ImGui::GetIO();
    ImFontConfig cfg;
    cfg.SizePixels = 15.0f;
    const char* const candidates[] = {
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\simhei.ttf",
    };
    for (int i = 0; i < 3; ++i) {
        ImFont* f = io.Fonts->AddFontFromFileTTF(
            candidates[i], 15.0f, &cfg, io.Fonts->GetGlyphRangesChineseFull());
        if (f) { io.FontDefault = f; return; }
    }
    SSN_LOGW("no chinese font found, fallback to default");
}

}  // namespace

int main(int argc, char** argv) {
    std::string home;
    std::string logPath;
    bool minimized = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--home" && i + 1 < argc) home = argv[++i];
        else if (a == "--log" && i + 1 < argc) logPath = argv[++i];
        else if (a == "--minimized") minimized = true;
    }
    if (!logPath.empty()) ssn::Log::Get().SetFile(logPath.c_str());
    if (home.empty()) home = AppDataDir();

    ssn::App app;
    app.SetStartMinimized(minimized);
    if (!app.Init(home)) {
        SDL_Log("init failed, see log");
        return 1;
    }

    if (!SDL_Init(SDL_INIT_VIDEO)) {
        SDL_Log("SDL_Init: %s", SDL_GetError());
        return 1;
    }
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
    const SDL_WindowFlags startFlags = app.StartMinimized()
        ? (SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_HIDDEN)
        : (SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE);
    SDL_Window* win = SDL_CreateWindow("SimpleSnitch", 1200, 760, startFlags);
    if (!win) {
        SDL_Log("CreateWindow: %s", SDL_GetError());
        SDL_Quit();
        return 1;
    }
    SDL_GLContext gl = SDL_GL_CreateContext(win);
    if (!gl) {
        SDL_Log("GL context: %s", SDL_GetError());
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 1;
    }
    SDL_GL_MakeCurrent(win, gl);
    SDL_GL_SetSwapInterval(1);  // 垂直同步；隐藏窗口下 swap 由驱动节流，CPU 占用可接受

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ImGui::StyleColorsDark();
    LoadChineseFont();
    ImGui_ImplSDL3_InitForOpenGL(win, gl);
    ImGui_ImplOpenGL3_Init("#version 130");

    bool running = true;
    while (running) {
        SDL_Event ev;
        while (SDL_PollEvent(&ev)) {
            ImGui_ImplSDL3_ProcessEvent(&ev);
            if (ev.type == SDL_EVENT_QUIT) running = false;
            if (ev.type == SDL_EVENT_WINDOW_CLOSE_REQUESTED &&
                ev.window.windowID == SDL_GetWindowID(win))
                app.OnWindowClose();  // 有托盘→隐藏；无托盘→内部置退出
            // F8/F9/F10：文本框聚焦时 ImGui 吃掉按键，这里不重复响应。
            if (ev.type == SDL_EVENT_KEY_DOWN && !io.WantCaptureKeyboard) {
                if (ev.key.key == SDLK_F8) app.TogglePause();
                else if (ev.key.key == SDLK_F9) app.ToggleSilent();
                else if (ev.key.key == SDLK_F10) app.EmergencyAllow();
            }
        }
        if (app.ShouldQuit()) running = false;

        app.Tick();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL3_NewFrame();
        ImGui::NewFrame();
        app.Draw();  // 末尾消费托盘动作（显示/静默/退出）
        ImGui::Render();
        int fbW = 0, fbH = 0;
        SDL_GetWindowSizeInPixels(win, &fbW, &fbH);
        glViewport(0, 0, fbW, fbH);
        glClearColor(0.08f, 0.09f, 0.11f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        SDL_GL_SwapWindow(win);

        if (app.TakeHideRequest()) SDL_HideWindow(win);
        if (app.TakeRestoreRequest()) {
            // SDL3 没有 SDL_SetWindowFocus，RaiseWindow 已足以把窗口带回前台。
            SDL_ShowWindow(win);
            SDL_RaiseWindow(win);
        }
        if (app.ShouldQuit()) running = false;
    }

    app.Shutdown();
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplSDL3_Shutdown();
    ImGui::DestroyContext();
    SDL_GL_DestroyContext(gl);
    SDL_DestroyWindow(win);
    SDL_Quit();
    return 0;
}
