// 进程详情查询冒烟：父进程名、命令行（ProcessCommandLineInformation）与发布者字段降级。
#include <windows.h>

#include <cstdio>
#include <string>

#include "win_procinfo.h"

using namespace ssn;

namespace {
int g_fail = 0;
void Check(bool cond, const char* what) {
    std::printf("%s %s\n", cond ? "[PASS]" : "[FAIL]", what);
    if (!cond) ++g_fail;
}
}  // namespace

int main() {
    const std::uint32_t pid = GetCurrentProcessId();
    ProcDetail d;
    const bool ok = QueryProcDetail(pid, &d);
    Check(ok, "P: QueryProcDetail(当前进程) 返回 ok");
    Check(!d.parentName.empty(), "P: 父进程名非空（Toolhelp 快照）");
    Check(d.cmdline.find("test_procinfo") != std::string::npos,
          "P: 命令行包含自身 exe 名（NtQueryInformationProcess 可用）");
    Check(d.sigState >= 0 && d.sigState <= 2, "P: sigState 取值合法");

    // 无效 PID 必须安全失败，不崩溃。
    ProcDetail bad;
    Check(!QueryProcDetail(0, &bad), "P: PID 0 返回 false");
    Check(!QueryProcDetail(0xFFFFFFFAu, &bad), "P: 不存在 PID 返回 false");
    Check(QueryPublisherForFile("C:\\definitely-missing-file.exe", nullptr).empty(),
          "P: 不存在的文件发布者为空");

    // ---- 程序友好名（PE 版本资源） ----
    Check(QueryFriendlyNameForFile("").empty(), "F: 空路径友好名为空");
    Check(QueryFriendlyNameForFile("C:\\definitely-missing-file.exe").empty(),
          "F: 不存在文件的友好名为空");
    {
        // 当前测试 exe 由 CMake 生成，通常没有版本资源；这里只验证「不崩溃 + 结果稳定」。
        char self[MAX_PATH] = { 0 };
        const DWORD n = GetModuleFileNameA(nullptr, self, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            const std::string a = QueryFriendlyNameForFile(self);
            const std::string b = QueryFriendlyNameForFile(self);
            Check(a == b, "F: 友好名二次查询结果一致（缓存生效）");
            Check(a.size() < 256, "F: 友好名长度合理");
            Check(!IsPathRunning("C:\\definitely-missing-file.exe"), "F: 不存在路径判定为未运行");
            Check(IsPathRunning(self), "F: 自身 exe 路径判定为运行中");
        } else {
            Check(false, "F: GetModuleFileNameA 应成功");
        }
    }

    // ---- 进程存活检测 ----
    Check(IsProcessAlive(GetCurrentProcessId()), "A: 当前进程判定为存活");
    Check(!IsProcessAlive(0), "A: PID 0 判定为不存活");
    Check(!IsProcessAlive(0xFFFFFFFAu), "A: 不存在 PID 判定为不存活");
    Check(!IsPathRunning(""), "A: 空路径判定为未运行");

    std::printf(g_fail == 0 ? "ALL PASS (procinfo)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
