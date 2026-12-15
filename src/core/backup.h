#pragma once

// 数据备份 / 恢复：把配置、规则、Profile、拒绝日志与长期历史（SQLite 一致性快照）
// 打包成单个自校验归档（SSNBK01），可拷贝到其他机器或离线保存。
#include <string>

#include "config.h"

namespace ssn {

class Backup {
public:
    // dbSnapshotFile 非空时用该文件作为归档内的 history.db；为空则尝试在线快照 <root>/history.db。
    static bool Create(const Paths& paths, const std::string& outFile,
                       const std::string& dbSnapshotFile, std::string* err);
    // 校验并解包覆盖到数据目录；调用前应确保历史库已关闭（Runtime::RestoreFrom 会处理）。
    static bool Restore(const Paths& paths, const std::string& inFile, std::string* err);
    static const char* Extension() { return ".ssnbak"; }
};

}  // namespace ssn
