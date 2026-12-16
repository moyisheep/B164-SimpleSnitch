// PE 导入表解析与依赖判定：安装后台服务前用它确认 bin 目录依赖齐全。
// 回归背景：服务 exe 只复制自身时缺 SDL3/sqlite3 等 DLL，进程加载失败，SCM 报 7009 超时。
#include <windows.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "win_pe.h"

using namespace ssn;

namespace {
int g_fail = 0;
void Check(bool cond, const char* what) {
    std::printf("%s %s\n", cond ? "[PASS]" : "[FAIL]", what);
    if (!cond) ++g_fail;
}

bool HasDep(const std::vector<std::wstring>& deps, const wchar_t* name) {
    for (const std::wstring& d : deps) {
        if (_wcsicmp(d.c_str(), name) == 0) return true;
    }
    return false;
}
}  // namespace

int main() {
    wchar_t self[MAX_PATH] = { 0 };
    const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
    Check(n > 0, "L1: 取到自身 exe 路径");

    const std::vector<std::wstring> deps = PeImportDlls(self);
    Check(!deps.empty(), "L2: 自身 exe 导入表解析非空");
    Check(HasDep(deps, L"KERNEL32.dll"), "L3: 导入表包含 KERNEL32.dll");
    Check(PeImportDlls(L"C:\\ssn-definitely-missing-file.exe").empty(), "L4: 不存在的路径返回空");

    // 非 PE 文件必须安全返回空，而不是越界读取。
    const std::filesystem::path tmp = std::filesystem::temp_directory_path() / "ssn_pe_test.txt";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        f << "not a portable executable, just plain text padding......................................";
    }
    Check(PeImportDlls(tmp.wstring()).empty(), "L5: 非 PE 文本文件返回空");
    // 过短的文件（< 0x200）同样必须安全失败。
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        f << "MZ";
    }
    Check(PeImportDlls(tmp.wstring()).empty(), "L6: 截断文件返回空");
    std::error_code ec;
    std::filesystem::remove(tmp, ec);

    // API 集虚拟名在磁盘上没有文件，不能按「文件是否存在」判缺失。
    Check(IsApiSetName(L"api-ms-win-crt-runtime-l1-1-0.dll"), "L7: api-ms-win-* 识别为 API 集");
    Check(IsApiSetName(L"EXT-MS-WIN-X-1.DLL"), "L8: ext-ms-win-* 大小写不敏感");
    Check(!IsApiSetName(L"SDL3.dll"), "L9: 普通 DLL 不被判为 API 集");
    Check(!IsApiSetName(L"myapi-ms-win-fake.dll"), "L10: 仅前缀匹配，不误判中间出现");

    Check(SystemDllExists(L"kernel32.dll"), "L11: System32 存在 kernel32");
    Check(!SystemDllExists(L"ssn-definitely-missing-dll.dll"), "L12: 不存在的系统 DLL 返回 false");

    std::printf(g_fail == 0 ? "ALL PASS (pe)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
