#pragma once

#include <string>

namespace ssn {

// HKCU Run 自启开关 + 提权检测 + 以管理员重启。全部 Win32，只在 platform/装配层用。
// 注册表值名固定 SimpleSnitch，数据为 "<exe>" --minimized。

bool IsElevated();

// exe 全路径（UTF-8），失败返回空串。
std::string ExePathUtf8();

// HKCU\...\Run 下是否已有本程序的自启项。
bool AutostartEnabled();

bool SetAutostart(bool on, std::string* err);

// ShellExecuteExW runas 拉起新实例（沿用当前命令行参数）；用户在 UAC 里点否会失败。
bool RelaunchElevated(std::string* err);

}  // namespace ssn
