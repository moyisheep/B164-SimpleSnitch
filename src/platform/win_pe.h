#pragma once

// PE 导入表解析：用于安装后台服务前校验运行期依赖是否齐全。
// 背景：服务 exe 被复制到 C:\ProgramData\SimpleSnitch\bin 后，若缺少 SDL3/sqlite3 等 DLL，
// 服务进程会在加载阶段直接失败，SCM 只能报「等待服务连接超时」(事件 7009)，
// 安装看起来成功但服务永远处于已停止状态。
#include <string>
#include <vector>

namespace ssn {

// 读取 PE 导入表里引用的 DLL 名（保持导入表中的原始大小写）。解析失败返回空列表。
std::vector<std::wstring> PeImportDlls(const std::wstring& path);

// 系统目录（System32）里是否已有该 DLL：kernel32、VC 运行库等不需要随程序复制。
bool SystemDllExists(const std::wstring& name);

// api-ms-win-* / ext-ms-win-* 是 API 集虚拟名，由加载器按 apisetschema 解析，
// 磁盘上（含 System32）没有对应文件，不能按「文件是否存在」判定缺失。
bool IsApiSetName(const std::wstring& name);

}  // namespace ssn
