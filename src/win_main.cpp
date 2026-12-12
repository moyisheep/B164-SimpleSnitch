// WIN32 子系统入口：把 wWinMain 转发到 meoo 生成的 main()。
// 这里不用 CRT 的 __argc/__argv（在 wWinMain 路径下不保证已填充），
// 直接用 CommandLineToArgvW 构造 argv，再转成 UTF-8 传给 main。
#include <windows.h>
#include <shellapi.h>

#include <string>
#include <vector>

extern int main(int argc, char** argv);

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);

    std::vector<std::string> storage;
    std::vector<char*> argv;
    storage.reserve(static_cast<std::size_t>(wargc > 0 ? wargc : 1));
    for (int i = 0; i < wargc; ++i) {
        const int need = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s(need > 0 ? static_cast<std::size_t>(need - 1) : 0, '\0');
        if (need > 1) WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), need, nullptr, nullptr);
        storage.push_back(std::move(s));
    }
    if (wargv) LocalFree(wargv);
    for (auto& s : storage) argv.push_back(s.data());
    if (argv.empty()) argv.push_back(const_cast<char*>("SimpleSnitch"));

    return main(static_cast<int>(argv.size()), argv.data());
}