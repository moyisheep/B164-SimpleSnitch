#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "config.h"
#include "rules.h"

namespace ssn {

// 交换格式 v2：在 store 的落盘格式外套一层自描述头（app/kind/format/时间/校验和），
// 防止把 config.json 或别的软件 JSON 误当规则导入。落盘 rules.json 仍是 v1 结构。
constexpr const char* kTransferApp = "simple-snitch";
constexpr const char* kTransferKind = "rules";
constexpr int kTransferFormat = 2;
constexpr std::size_t SSN_MAX_IMPORT_RULES = 20000;

struct ImportStat {
    std::size_t added = 0;
    std::size_t skippedDup = 0;
    std::size_t groupsAdded = 0;
    std::uint32_t profileApplied = kProfileAny;
    bool ok = true;
    std::string error;

    void Fail(const std::string& msg) {
        ok = false;
        error = msg;
    }
};

// 导入/导出 + Profile 快照。全部基于 Store 的 JSON 序列化，不新造格式。
class Transfer {
public:
    static bool ExportRules(const RuleSet& set, const std::string& file, std::string* err);
    // merge：跳过与现有规则"同名同目标"的条目；replace：先 ClearRules 再全量导入。
    // 注意：RuleSet 没有清组接口，replace 只清规则，旧组保留（组 id 随导出保真）。
    static ImportStat ImportRules(RuleSet* set, const std::string& file, bool replace);

    static std::string BuildExportJson(const RuleSet& set);
    static ImportStat ParseImportJson(const std::string& text, RuleSet* set, bool replace);

    // Profile = <root>/profiles/<name>.json 的一份导出快照；名字限 [A-Za-z0-9._-] ≤64。
    static bool ValidProfileName(const std::string& name);
    static bool SaveProfile(const RuleSet& set, const Paths& paths, const std::string& name,
                            std::string* err);
    static bool ListProfiles(const Paths& paths, std::vector<std::string>* names, std::string* err);
    static ImportStat LoadProfile(RuleSet* set, const Paths& paths, const std::string& name);
    static bool DeleteProfile(const Paths& paths, const std::string& name, std::string* err);

    static std::string ProfileFile(const Paths& paths, const std::string& name);

private:
    static std::uint64_t Fnv1a(const std::string& s);
};

}  // namespace ssn
