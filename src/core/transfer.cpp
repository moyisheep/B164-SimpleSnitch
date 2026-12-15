#include "transfer.h"

#include <cstdio>
#include <filesystem>
#include <set>

#include <nlohmann/json.hpp>

#include "log.h"
#include "ring.h"
#include "store.h"

namespace ssn {
namespace {

using nlohmann::json;

// 去重键：名称 + 目标 + 进程 + 协议。导入合并时按它跳过重复。
std::string DupKey(const Rule& r) {
    std::string k = r.name;
    k += '|'; k += ToString(r.spec.netKind); k += ':'; k += r.spec.netValue;
    k += '|'; k += r.spec.procPattern;
    k += '|'; k += ToString(r.spec.proto);
    return k;
}

}  // namespace

std::uint64_t Transfer::Fnv1a(const std::string& s) {
    std::uint64_t h = 1469598103934665603ull;
    for (std::size_t i = 0; i < s.size(); ++i) {
        h ^= static_cast<unsigned char>(s[i]);
        h *= 1099511628211ull;
    }
    return h;
}

std::string Transfer::BuildExportJson(const RuleSet& set) {
    json head;
    head["app"] = kTransferApp;
    head["kind"] = kTransferKind;
    head["format"] = kTransferFormat;
    head["exportedMs"] = NowMs();
    // 载荷直接复用落盘格式，版本演进时只需保证 store 解析兼容。
    json payload = json::parse(Store::RulesJson(set));
    // 校验和对 payload 的紧凑重序列化计算（nlohmann 键序稳定），导入端同法复算可比对。
    char sum[24];
    std::snprintf(sum, sizeof(sum), "%016llx",
                  static_cast<unsigned long long>(Fnv1a(payload.dump())));
    head["checksum"] = sum;
    json root = head;
    root["payload"] = payload;
    return root.dump(2);
}

bool Transfer::ExportRules(const RuleSet& set, const std::string& file, std::string* err) {
    std::string text;
    try {
        text = BuildExportJson(set);
    } catch (const std::exception& e) {
        if (err) *err = std::string("dump: ") + e.what();
        return false;
    }
    return Store::AtomicWrite(file, text, err);
}

ImportStat Transfer::ParseImportJson(const std::string& text, RuleSet* set, bool replace) {
    ImportStat st;
    if (!set) { st.Fail("null ruleset"); return st; }
    json root;
    try {
        root = json::parse(text);
    } catch (const std::exception& e) {
        st.Fail(std::string("json parse: ") + e.what());
        return st;
    }
    if (!root.is_object()) { st.Fail("root is not an object"); return st; }
    if (!root.contains("app") || !root["app"].is_string() ||
        root["app"].get<std::string>() != kTransferApp) {
        st.Fail("不是 simple-snitch 导出文件"); return st;
    }
    if (!root.contains("kind") || !root["kind"].is_string() ||
        root["kind"].get<std::string>() != kTransferKind) {
        st.Fail("文件类型不是 rules"); return st;
    }
    int fmt = 0;
    if (root.contains("format")) {
        if (!root["format"].is_number_integer()) { st.Fail("格式版本无效"); return st; }
        fmt = root["format"].get<int>();
    }
    if (fmt < 1 || fmt > kTransferFormat) {
        st.Fail("格式版本不支持: " + std::to_string(fmt)); return st;
    }
    if (!root.contains("payload") || !root["payload"].is_object()) {
        st.Fail("缺少 payload"); return st;
    }
    std::string payloadText;
    try {
        payloadText = root["payload"].dump();
    } catch (const std::exception& e) {
        st.Fail(std::string("payload dump: ") + e.what()); return st;
    }
    const json& payload = root["payload"];
    const std::size_t ruleCount =
        (payload.contains("rules") && payload.at("rules").is_array())
            ? payload.at("rules").size() : 0;
    if (ruleCount > SSN_MAX_IMPORT_RULES) {
        st.Fail("规则条数超上限 " + std::to_string(SSN_MAX_IMPORT_RULES)); return st;
    }
    if (payload.contains("format")) {
        if (!payload["format"].is_number_integer()) { st.Fail("内层格式版本无效"); return st; }
        const int inner = payload["format"].get<int>();
        if (inner < 1 || inner > 1) { st.Fail("内层格式版本不支持"); return st; }
    }
    if (root.contains("checksum") && root["checksum"].is_string()) {
        // 与导出端同法：对 payload 紧凑重序列化后 FNV-1a。手改过文件会在此拦下。
        char sum[24];
        std::snprintf(sum, sizeof(sum), "%016llx",
                      static_cast<unsigned long long>(Fnv1a(payloadText)));
        if (root["checksum"].get<std::string>() != std::string(sum)) {
            st.Fail("校验和不匹配：文件可能被手工改动过"); return st;
        }
    }

    std::set<std::string> existing;
    std::size_t oldCount = 0;
    if (!replace) {
        const std::vector<Rule>& cur = set->Rules();
        oldCount = cur.size();
        for (std::size_t i = 0; i < cur.size(); ++i) existing.insert(DupKey(cur[i]));
    } else {
        set->ClearRules();  // 组没有清空接口：旧组保留，见头文件注释
    }

    LoadReport rep = Store::RulesFromJson(payloadText, set);
    if (!rep.ok) { st.Fail(rep.error); return st; }
    st.groupsAdded = rep.groupsLoaded;
    st.profileApplied = set->Profile();

    if (!replace && !existing.empty()) {
        // RulesFromJson 是追加语义：新条目都在旧长度之后，按 DupKey 回删。
        const std::size_t total = set->Rules().size();
        std::vector<std::uint64_t> drop;
        // RulesFromJson 是追加语义：只检查新增区间，否则旧规则也会命中 existing 而被全删。
        for (std::size_t i = oldCount; i < total; ++i) {
            const std::string k = DupKey(set->Rules()[i]);
            if (existing.count(k)) drop.push_back(set->Rules()[i].id);
            else existing.insert(k);  // 导入文件内部自身的重复也只保留第一条
        }
        for (std::size_t i = 0; i < drop.size(); ++i) {
            if (set->RemoveRule(drop[i])) ++st.skippedDup;
        }
    }
    st.added = rep.rulesLoaded > st.skippedDup ? rep.rulesLoaded - st.skippedDup : 0;
    SSN_LOGI("import added=%zu dup=%zu groups=%zu replace=%d", st.added, st.skippedDup,
             st.groupsAdded, replace ? 1 : 0);
    return st;
}

ImportStat Transfer::ImportRules(RuleSet* set, const std::string& file, bool replace) {
    ImportStat st;
    std::string text, err;
    if (!Store::ReadText(file, &text, &err)) { st.Fail(err); return st; }
    return ParseImportJson(text, set, replace);
}

}  // namespace ssn
