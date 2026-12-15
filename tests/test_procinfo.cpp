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

    std::printf(g_fail == 0 ? "ALL PASS (procinfo)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
