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

bool SafeName(const std::string& n) {
    if (n.empty() || n.size() > 64) return false;
    for (std::size_t i = 0; i < n.size(); ++i) {
        const char c = n[i];
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return n != "." && n != ".." && n.find("..") == std::string::npos;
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
    const int fmt = root.contains("format") ? root["format"].get<int>() : 0;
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
    if (!replace) {
        const std::vector<Rule>& cur = set->Rules();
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
        for (std::size_t i = 0; i < total; ++i) {
            const std::string k = DupKey(set->Rules()[i]);
            if (existing.count(k)) drop.push_back(set->Rules()[i].id);
            else existing.insert(k);
        }
        for (std::size_t i = 0; i < drop.size(); ++i) {
            if (set->RemoveRule(drop[i])) ++st.skippedDup;
        }
    }
    st.added = rep.rulesLoaded - st.skippedDup;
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

std::string Transfer::ProfileFile(const Paths& paths, const std::string& name) {
    std::filesystem::path p(paths.profilesDir);
    p /= (name + ".json");
    return p.string();
}

bool Transfer::ValidProfileName(const std::string& name) { return SafeName(name); }

bool Transfer::SaveProfile(const RuleSet& set, const Paths& paths, const std::string& name,
                           std::string* err) {
    if (!SafeName(name)) { if (err) *err = "Profile 名称只允许字母数字 . _ -，≤64"; return false; }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(paths.profilesDir), ec);
    if (ec) { if (err) *err = "创建 profiles 目录失败: " + ec.message(); return false; }
    return ExportRules(set, ProfileFile(paths, name), err);
}

bool Transfer::ListProfiles(const Paths& paths, std::vector<std::string>* names,
                            std::string* err) {
    if (!names) return false;
    names->clear();
    std::error_code ec;
    if (!std::filesystem::exists(std::filesystem::path(paths.profilesDir), ec)) return true;
    for (std::filesystem::directory_iterator it(paths.profilesDir, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        const std::filesystem::path f = it->path();
        if (f.extension().string() != ".json") continue;
        const std::string stem = f.stem().string();
        if (SafeName(stem)) names->push_back(stem);
    }
    return true;
}

ImportStat Transfer::LoadProfile(RuleSet* set, const Paths& paths, const std::string& name) {
    if (!SafeName(name)) {
        ImportStat st;
        st.Fail("Profile 名称非法");
        return st;
    }
    // 快照=整体状态：先清规则+组+计数器，再按合并语义灌入（此时集为空，无去重损耗）。
    set->ResetAll();
    return ImportRules(set, ProfileFile(paths, name), false);
}

bool Transfer::DeleteProfile(const Paths& paths, const std::string& name, std::string* err) {
    if (!SafeName(name)) { if (err) *err = "Profile 名称非法"; return false; }
    std::error_code ec;
    std::filesystem::remove(std::filesystem::path(ProfileFile(paths, name)), ec);
    if (ec) { if (err) *err = ec.message(); return false; }
    return true;
}

}  // namespace ssn
