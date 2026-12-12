// SimpleSnitch 入口：SDL3 + Dear ImGui(OpenGL3) 装配，主循环只跑 UI 线程。
// 用法: simple-snitch [--home <数据目录>]；缺省 %APPDATA%\simple-snitch。
// 需要管理员权限才能拦截；无权限时 App::Init 内部降级为观察模式，UI 顶部红条提示。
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
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--home") home = argv[i + 1];
    }
    if (home.empty()) home = AppDataDir();

    ssn::App app;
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
    SDL_Window* win = SDL_CreateWindow("SimpleSnitch", 1200, 760,
                                       SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE);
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
    SDL_GL_SetSwapInterval(1);  // 垂直同步，主循环不需要额外 sleep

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
                ev.window.windowID == SDL_GetWindowID(win)) running = false;
        }
        if (app.ShouldQuit()) running = false;

        app.Tick();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL3_NewFrame();
        ImGui::NewFrame();
        app.Draw();
        ImGui::Render();
        int fbW = 0, fbH = 0;
        SDL_GetWindowSizeInPixels(win, &fbW, &fbH);
        glViewport(0, 0, fbW, fbH);
        glClearColor(0.08f, 0.09f, 0.11f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        SDL_GL_SwapWindow(win);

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
