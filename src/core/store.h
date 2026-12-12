#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "config.h"
#include "rules.h"
#include "types.h"

namespace ssn {

struct LoadReport {
    bool ok = true;
    bool notFound = false;  // 文件不存在不算失败
    std::size_t rulesLoaded = 0;
    std::size_t rulesSkipped = 0;
    std::size_t groupsLoaded = 0;
    std::uint64_t nextRuleId = 0;
    std::string error;

    void Fail(const std::string& msg) {
        ok = false;
        error = msg;
    }
};

// JSON 落盘。nlohmann-json 只在 store.cpp 内可见，头文件不暴露第三方类型。
//
// 约束：LoadRules 采用追加语义（RuleSet 未提供清空分组的接口），
// 只允许在进程启动时、RuleSet 为空的情况下调用一次。
class Store {
public:
    static bool SaveRules(const RuleSet& set, const Paths& paths, std::string* err);
    static LoadReport LoadRules(RuleSet* set, const Paths& paths);

    static bool SaveConfig(const Config& c, const Paths& paths, std::string* err);
    static bool LoadConfig(Config* c, const Paths& paths, std::string* err);

    // 追加一行到 deny.log；失败静默返回 false，调用方不应因此中断。
    static bool AppendDenyLog(const Paths& paths, const std::string& line, std::string* err);

    // 先写 <file>.tmp 再替换，避免崩溃留下半截 JSON。
    static bool AtomicWrite(const std::string& file, const std::string& text, std::string* err);
    static bool ReadText(const std::string& file, std::string* out, std::string* err);

    static std::string RulesJson(const RuleSet& set);
    static LoadReport RulesFromJson(const std::string& text, RuleSet* set);
    static std::string ConfigJson(const Config& c);
    static bool ConfigFromJson(const std::string& text, Config* c, std::string* err);
};

}  // namespace ssn
