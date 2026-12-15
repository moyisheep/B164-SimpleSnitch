#pragma once

#include <string>

namespace ssn {

// 收紧文件 ACL：仅 SYSTEM / Administrators / 文件所有者完全控制，禁止继承其他 ACE。
// 用于导出 CSV、备份包等可能含隐私/历史数据的文件；路径为 UTF-8。失败返回 false。
bool HardenFileAcl(const std::string& utf8Path);

// 收紧目录 ACL：SYSTEM / Administrators 完全控制，Users 只读+执行，禁止继承写入。
// 路径为 UTF-8。失败返回 false。
bool HardenDirAcl(const std::string& utf8Path);

}  // namespace ssn
