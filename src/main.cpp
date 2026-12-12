// SimpleSnitch å¥å£ï¼SDL3 + Dear ImGui(OpenGL3) è£éï¼ä¸»å¾ªç¯åªè· UI çº¿ç¨ã
// ç¨æ³: simple-snitch [--home <æ°æ®ç®å½>] [--minimized]
// ç¼ºçæ°æ®ç®å½ %APPDATA%\simple-snitchï¼--minimized å¯å¨å³è¿æçï¼èªå¯é¡¹ä¼å¸¦ä¸ï¼ã
// éè¦ç®¡çåæéæè½æ¦æªï¼æ æéæ¶ App::Init åé¨éçº§ä¸ºè§å¯æ¨¡å¼ï¼UI é¡¶é¨çº¢æ¡æç¤ºã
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

// å %APPDATA%ï¼å¤±è´¥è¿åç©ºä¸²ï¼core ç DefaultPaths ä¼éå cwdï¼ã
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

// ä¸­æå­ä½ï¼å¾®è½¯éé»ï¼ttc ç¨ 0 å·å­é¢ï¼ï¼å¤±è´¥ååé ImGui åç½®å­ä½ä¼æ¾ç¤ºä¹±ç ä½ä¸å´©ã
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
    bool minimized = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--home" && i + 1 < argc) home = argv[++i];
        else if (a == "--minimized") minimized = true;
    }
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
    SDL_GL_SetSwapInterval(1);  // åç´åæ­¥ï¼éèçªå£ä¸ swap ç±é©±å¨èæµï¼CPU å ç¨å¯æ¥å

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
                app.OnWindowClose();  // ææçâéèï¼æ æçâåé¨ç½®éåº
        }
        if (app.ShouldQuit()) running = false;

        app.Tick();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL3_NewFrame();
        ImGui::NewFrame();
        app.Draw();  // æ«å°¾æ¶è´¹æçå¨ä½ï¼æ¾ç¤º/éé»/éåºï¼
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
