#pragma once

// 已安装程序与运行中进程枚举（供「联网控制」页选择程序）。
// 只读注册表与进程快照，不修改系统状态，不抛异常。

#include <string>
#include <vector>

namespace ssn {

struct InstalledApp {
    std::string name;       // 显示名称（注册表 DisplayName 或进程友好名/文件名）
    std::string path;       // 可执行文件完整路径（用于 WFP appId / 联网策略）
    std::string publisher;  // 发布者（可空）
    bool running = false;   // 当前是否有进程在运行
};

// 枚举已安装程序（HKLM/HKCU 的 Uninstall 项）与正在运行的进程，按路径小写去重。
std::vector<InstalledApp> EnumerateApps();

// 仅枚举当前运行中的进程可执行路径（保留原始大小写，去重）。
std::vector<std::string> EnumerateRunningProcessPaths();

}  // namespace ssn
