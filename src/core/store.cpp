#include "store.h"

#include <cstdio>
#include <filesystem>
#include <system_error>

#include <nlohmann/json.hpp>

#include "log.h"

namespace ssn {
namespace {

using nlohmann::json;

// 反向匹配 types.h 的 ToString 表；count 必须等于该枚举的真实成员数，
// 因为部分 ToString 用 %/%& 取模，越界下标会回绕成合法字符串。
template <typename T>
T ParseEnum(const std::string& s, T dflt, int count) {
    for (int i = 0; i < count; ++i) { const T v = static_cast<T>(i); if (s == ToString(v)) return v; }
    return dflt;
}

template <typename T>
T JGet(const json& j, const char* key, const T& dflt) {
    if (!j.is_object() || !j.contains(key)) return dflt;
    const json& v = j.at(key);
    if (v.is_null()) return dflt;
    try { return v.get<T>(); } catch (...) { return dflt; }
}

std::string JStr(const json& j, const char* key) { return JGet<std::string>(j, key, std::string()); }

json RuleToJson(const Rule& r) {
    const MatchSpec& s = r.spec;
    json j;
    j["id"] = r.id; j["name"] = r.name; j["groupId"] = r.groupId; j["enabled"] = r.enabled;
    j["priority"] = r.priorityHint; j["profileTag"] = s.profileTag;
    j["filter"] = ToString(r.filter); j["privacy"] = ToString(r.privacy);
    j["notify"] = ToString(r.notify); j["source"] = ToString(r.source);
    j["direction"] = ToString(s.direction); j["proto"] = ToString(s.proto);
    j["proc"] = s.procPattern; j["signature"] = s.signature;
    j["useSignature"] = s.useSignature; j["ownerSid"] = s.ownerSid;
    j["netKind"] = ToString(s.netKind); j["netValue"] = s.netValue;
    // Ipv4 按主机字节序存整数（192.168.1.7 -> 0xC0A80107），避免点分解析歧义。
    j["netAddr"] = s.net.addr; j["netPrefix"] = PrefixBits(s.net.mask);
    // IPv6 网络：16 字节按大端十六进制字符串存（32 字符），避免 JSON 数组冗长。
    {
        static const char* const kHex = "0123456789abcdef";
        std::string h;
        h.reserve(32);
        for (int i = 0; i < 16; ++i) {
            h += kHex[(s.net6[i] >> 4) & 0x0F];
            h += kHex[s.net6[i] & 0x0F];
        }
        j["net6Addr"] = h;
        j["net6Prefix"] = s.net6Prefix;
    }
    j["hits"] = r.stats.hits;
    j["lastUsedTick"] = r.stats.lastUsedTick;
    json pt = json::array();
    for (std::size_t i = 0; i < s.ports.size(); ++i)
        pt.push_back(json({ { "lo", s.ports[i].lo }, { "hi", s.ports[i].hi } }));
    j["ports"] = pt;
    return j;
}

Rule RuleFromJson(const json& j) {
    Rule r;
    MatchSpec& s = r.spec;
    r.id = JGet<std::uint64_t>(j, "id", SSN_INVALID_ID);
    r.name = JStr(j, "name"); r.groupId = JGet<std::uint32_t>(j, "groupId", 0u);
    r.enabled = JGet<bool>(j, "enabled", true); r.priorityHint = JGet<std::int32_t>(j, "priority", 0);
    r.filter = ParseEnum(j.is_object() ? JStr(j, "filter") : "", FilterAction::Ask, 3);
    r.privacy = ParseEnum(j.is_object() ? JStr(j, "privacy") : "", PrivacyAction::Record, 2);
    r.notify = ParseEnum(j.is_object() ? JStr(j, "notify") : "", NotifyAction::None, 3);
    r.source = ParseEnum(j.is_object() ? JStr(j, "source") : "", RuleSource::User, 4);
    s.direction = ParseEnum(j.is_object() ? JStr(j, "direction") : "", Direction::Out, 3);
    s.proto = ParseEnum(j.is_object() ? JStr(j, "proto") : "", Protocol::Any, 4);
    s.netKind = ParseEnum(j.is_object() ? JStr(j, "netKind") : "", NetKind::Any, 7);
    s.procPattern = JStr(j, "proc"); s.signature = JStr(j, "signature");
    s.useSignature = JGet<bool>(j, "useSignature", false); s.ownerSid = JStr(j, "ownerSid");
    s.netValue = JStr(j, "netValue");
    s.net.addr = JGet<Ipv4>(j, "netAddr", 0);
    s.net.mask = MaskFromPrefix(JGet<int>(j, "netPrefix", 32));
    s.net6Prefix = JGet<int>(j, "net6Prefix", 128);
    if (s.net6Prefix < 0) s.net6Prefix = 0;
    if (s.net6Prefix > 128) s.net6Prefix = 128;
    {
        const std::string h = JStr(j, "net6Addr");
        if (h.size() == 32) {
            auto hv = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            bool ok = true;
            for (int i = 0; i < 16; ++i) {
                const int hi = hv(h[i * 2]);
                const int lo = hv(h[i * 2 + 1]);
                if (hi < 0 || lo < 0) { ok = false; break; }
                s.net6[i] = static_cast<std::uint8_t>((hi << 4) | lo);
            }
            if (!ok) std::memset(s.net6, 0, sizeof(s.net6));
        }
    }
    s.profileTag = JGet<std::uint32_t>(j, "profileTag", kProfileAny);
    r.stats.hits = JGet<std::uint64_t>(j, "hits", 0ull);
    r.stats.lastUsedTick = JGet<std::uint64_t>(j, "lastUsedTick", 0ull);
    if (j.is_object() && j.contains("ports") && j.at("ports").is_array()) {
        for (const json& q : j.at("ports")) {
            if (s.ports.size() >= SSN_MAX_PORTS) break;
            PortRange pr;
            pr.lo = static_cast<std::uint16_t>(JGet<int>(q, "lo", 0));
            pr.hi = static_cast<std::uint16_t>(JGet<int>(q, "hi", 0));
            if (pr.hi < pr.lo) pr.hi = pr.lo;
            s.ports.push_back(pr);
        }
    }
    return r;
}

}  // namespace

std::string Store::RulesJson(const RuleSet& set) {
    json root;
    root["format"] = 1; root["nextRuleId"] = set.NextRuleId();
    root["defaultFilter"] = ToString(set.DefaultFilter());
    root["observeOnly"] = set.ObserveOnly(); root["profileTag"] = set.Profile();
    json rs = json::array();
    for (std::size_t i = 0; i < set.Rules().size(); ++i) rs.push_back(RuleToJson(set.Rules()[i]));
    root["rules"] = rs;
    json gs = json::array();
    for (std::size_t i = 0; i < set.Groups().size(); ++i) {
        const Group& g = set.Groups()[i];
        // 组 id 必须落盘：规则的 groupId 引用它，丢了导入后规则会挂错组。
        gs.push_back(json({ { "id", g.id }, { "name", g.name }, { "enabled", g.enabled },
                            { "subscribeUrl", g.subscribeUrl } }));
    }
    root["groups"] = gs;
    root["nextGroupId"] = set.NextGroupId();
    return root.dump(2);
}

LoadReport Store::RulesFromJson(const std::string& text, RuleSet* set) {
    LoadReport rep;
    if (!set) { rep.Fail("null ruleset"); return rep; }
    json root;
    try {
        root = json::parse(text);
    } catch (const std::exception& e) {
        rep.Fail(std::string("json parse: ") + e.what());
        return rep;
    }
    if (!root.is_object()) { rep.Fail("root is not an object"); return rep; }

    const std::uint64_t declared = JGet<std::uint64_t>(root, "nextRuleId", 1);
    set->SetDefaultFilter(ParseEnum(JStr(root, "defaultFilter"), FilterAction::Ask, 3));
    set->SetObserveOnly(JGet<bool>(root, "observeOnly", false));
    set->SetProfile(JGet<std::uint32_t>(root, "profileTag", kProfileAny));

    std::uint64_t maxId = 0;
    if (root.contains("groups") && root.at("groups").is_array()) {
        for (const json& gj : root.at("groups")) {
            Group g;
            g.id = JGet<std::uint32_t>(gj, "id", 0u);  // 保真：规则按 groupId 引用
            g.name = JStr(gj, "name"); g.enabled = JGet<bool>(gj, "enabled", true);
            g.subscribeUrl = JStr(gj, "subscribeUrl");
            // 订阅地址只允许 https 且限制长度，防止明文/超大 URL 被写入规则集。
            if (g.subscribeUrl.size() > 512 || g.subscribeUrl.rfind("https://", 0) != 0) g.subscribeUrl.clear();
            set->AddGroup(g);
            ++rep.groupsLoaded;
        }
    }
    set->SetNextGroupId(JGet<std::uint32_t>(root, "nextGroupId", 0u));
    if (root.contains("rules") && root.at("rules").is_array()) {
        for (const json& rj : root.at("rules")) {
            if (!rj.is_object()) { ++rep.rulesSkipped; continue; }
            const Rule r = RuleFromJson(rj);
            if (r.id > maxId) maxId = r.id;
            set->AddRule(r);
            ++rep.rulesLoaded;
        }
    }
    const std::uint64_t want = declared > maxId + 1ull ? declared : maxId + 1ull;
    if (set->NextRuleId() < want) set->SetNextRuleId(want);
    rep.nextRuleId = set->NextRuleId();
    SSN_LOGI("store rules=%zu skipped=%zu groups=%zu next=%llu", rep.rulesLoaded,
             rep.rulesSkipped, rep.groupsLoaded, static_cast<unsigned long long>(rep.nextRuleId));
    return rep;
}

bool Store::SaveRules(const RuleSet& set, const Paths& paths, std::string* err) {
    std::string text;
    try { text = RulesJson(set); }
    catch (const std::exception& e) { if (err) *err = std::string("dump: ") + e.what(); return false; }
    return AtomicWrite(paths.rulesFile, text, err);
}

LoadReport Store::LoadRules(RuleSet* set, const Paths& paths) {
    LoadReport rep;
    std::string text, err;
    if (!ReadText(paths.rulesFile, &text, &err)) {
        rep.notFound = (err == "not found");
        if (!rep.notFound) rep.Fail(err);
        return rep;
    }
    return RulesFromJson(text, set);
}

std::string Store::ConfigJson(const Config& c) {
    json j;
    j["format"] = 1; j["mode"] = ToString(c.mode);
    j["defaultFilter"] = ToString(c.defaultFilter);
    j["version"] = 2;
    j["observeOnly"] = c.observeOnly; j["autoStartBackend"] = c.autoStartBackend;
    j["perfLog"] = c.perfLog;
    j["resolveHostnames"] = c.resolveHostnames;
    j["askTimeoutMs"] = c.askTimeoutMs; j["cacheTtlSec"] = c.cacheTtlSec;
    j["pendingCap"] = c.pendingCap;
    j["minLogLevel"] = c.minLogLevel;
    json lim = json::array();
    for (const AppLimit& l : c.limits) {
        json x;
        x["path"] = l.path;
        x["rxKBps"] = l.rxKBps;
        x["txKBps"] = l.txKBps;
        lim.push_back(x);
    }
    j["limits"] = lim;
    json tlim = json::array();
    for (const TargetLimit& l : c.targetLimits) {
        json x;
        x["ip"] = l.ip;
        x["rxKBps"] = l.rxKBps;
        x["txKBps"] = l.txKBps;
        tlim.push_back(x);
    }
    j["targetLimits"] = tlim;
    json plim = json::array();
    for (const PortLimit& l : c.portLimits) {
        json x;
        x["port"] = l.port;
        x["rxKBps"] = l.rxKBps;
        x["txKBps"] = l.txKBps;
        plim.push_back(x);
    }
    j["portLimits"] = plim;
    json qs = json::array();
    for (const Quota& q : c.quotas) {
        json x;
        x["kind"] = q.kind;
        x["key"] = q.key;
        x["day"] = q.dayBytes;
        x["month"] = q.monthBytes;
        x["action"] = q.action;
        x["enabled"] = q.enabled;
        qs.push_back(x);
    }
    j["quotas"] = qs;
    json sc = json::array();
    for (const Schedule& s : c.schedules) {
        json x;
        x["name"] = s.name;
        x["enabled"] = s.enabled;
        x["mode"] = s.mode;
        x["days"] = s.daysMask;
        x["start"] = s.startMin;
        x["end"] = s.endMin;
        x["net"] = s.netEnv;
        sc.push_back(x);
    }
    j["schedules"] = sc;
    json np = json::array();
    for (const AppNetPolicy& p : c.netPolicies) {
        json x;
        x["path"] = p.path;
        x["enabled"] = p.enabled;
        x["allowLan"] = p.allowLan;
        x["allowInternet"] = p.allowInternet;
        x["updated"] = p.updated;
        json ips = json::array();
        for (const PolicyIpRule& r : p.ips)
            ips.push_back(json({ { "ip", r.ip }, { "allow", r.allow } }));
        x["ips"] = std::move(ips);
        np.push_back(std::move(x));
    }
    j["netPolicies"] = std::move(np);
    j["dbAutoCompress"] = c.dbAutoCompress;
    return j.dump(2);
}

bool Store::ConfigFromJson(const std::string& text, Config* c, std::string* err) {
    if (!c) return false;
    json j;
    try {
        j = json::parse(text);
    } catch (const std::exception& e) {
        if (err) *err = std::string("json parse: ") + e.what();
        return false;
    }
    if (!j.is_object()) { if (err) *err = "root is not an object"; return false; }
    c->mode = ParseEnum(JStr(j, "mode"), c->mode, 5);
    c->defaultFilter = ParseEnum(JStr(j, "defaultFilter"), c->defaultFilter, 3);
    c->observeOnly = JGet<bool>(j, "observeOnly", c->observeOnly);
    c->perfLog = JGet<bool>(j, "perfLog", c->perfLog);
    c->autoStartBackend = JGet<bool>(j, "autoStartBackend", c->autoStartBackend);
    c->resolveHostnames = JGet<bool>(j, "resolveHostnames", c->resolveHostnames);
    c->dbAutoCompress = JGet<bool>(j, "dbAutoCompress", c->dbAutoCompress);
    c->askTimeoutMs = JGet<std::uint64_t>(j, "askTimeoutMs", c->askTimeoutMs);
    c->cacheTtlSec = JGet<std::uint64_t>(j, "cacheTtlSec", c->cacheTtlSec);
    c->pendingCap = JGet<std::size_t>(j, "pendingCap", c->pendingCap);
    c->minLogLevel = JGet<int>(j, "minLogLevel", c->minLogLevel);
    c->limits.clear();
    if (j.contains("limits") && j["limits"].is_array()) {
        for (const auto& x : j["limits"]) {
            if (!x.is_object()) continue;
            AppLimit l;
            l.path = JStr(x, "path");
            l.rxKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "rxKBps", 0ull));
            l.txKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "txKBps", 0ull));
            if (!l.path.empty() && (l.rxKBps != 0 || l.txKBps != 0)) c->limits.push_back(l);
        }
    }
    c->targetLimits.clear();
    if (j.contains("targetLimits") && j["targetLimits"].is_array()) {
        for (const auto& x : j["targetLimits"]) {
            if (!x.is_object()) continue;
            TargetLimit l;
            l.ip = JStr(x, "ip");
            l.rxKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "rxKBps", 0ull));
            l.txKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "txKBps", 0ull));
            if (!l.ip.empty() && (l.rxKBps != 0 || l.txKBps != 0)) c->targetLimits.push_back(l);
        }
    }
    c->portLimits.clear();
    if (j.contains("portLimits") && j["portLimits"].is_array()) {
        for (const auto& x : j["portLimits"]) {
            if (!x.is_object()) continue;
            PortLimit l;
            const int pv = static_cast<int>(JGet<std::uint64_t>(x, "port", 0ull));
            l.port = (pv > 0 && pv <= 65535) ? static_cast<std::uint16_t>(pv) : 0;
            l.rxKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "rxKBps", 0ull));
            l.txKBps = static_cast<std::uint32_t>(JGet<std::uint64_t>(x, "txKBps", 0ull));
            if (l.port != 0 && (l.rxKBps != 0 || l.txKBps != 0)) c->portLimits.push_back(l);
        }
    }
    // 流量配额 / 定时模式：旧 config.json 缺字段时保持默认空表（向后兼容）。
    c->quotas.clear();
    if (j.contains("quotas") && j["quotas"].is_array()) {
        for (const auto& x : j["quotas"]) {
            if (!x.is_object()) continue;
            if (c->quotas.size() >= kMaxQuotas) break;
            Quota q;
            q.kind = JGet<int>(x, "kind", 0);
            q.key = JStr(x, "key");
            q.dayBytes = JGet<std::uint64_t>(x, "day", 0ull);
            q.monthBytes = JGet<std::uint64_t>(x, "month", 0ull);
            q.action = JGet<int>(x, "action", 0);
            q.enabled = JGet<bool>(x, "enabled", true);
            if (q.key.empty()) continue;
            c->quotas.push_back(q);
        }
    }
    c->schedules.clear();
    if (j.contains("schedules") && j["schedules"].is_array()) {
        for (const auto& x : j["schedules"]) {
            if (!x.is_object()) continue;
            if (c->schedules.size() >= kMaxSchedules) break;
            Schedule s;
            s.name = JStr(x, "name");
            s.enabled = JGet<bool>(x, "enabled", true);
            s.mode = JGet<int>(x, "mode", 1);
            s.daysMask = JGet<std::uint32_t>(x, "days", 0x7Fu);
            const int st = JGet<int>(x, "start", 0);
            const int en = JGet<int>(x, "end", 0);
            s.startMin = static_cast<std::uint16_t>(st < 0 ? 0 : (st > 1439 ? 1439 : st));
            s.endMin = static_cast<std::uint16_t>(en < 0 ? 0 : (en > 1439 ? 1439 : en));
            s.netEnv = JGet<int>(x, "net", 0);
            c->schedules.push_back(s);
        }
    }
    c->netPolicies.clear();
    if (j.contains("netPolicies") && j["netPolicies"].is_array()) {
        for (const auto& x : j["netPolicies"]) {
            if (!x.is_object()) continue;
            if (c->netPolicies.size() >= kMaxNetPolicies) break;
            AppNetPolicy p;
            p.path = JStr(x, "path");
            p.enabled = JGet<bool>(x, "enabled", true);
            p.allowLan = JGet<bool>(x, "allowLan", true);
            p.allowInternet = JGet<bool>(x, "allowInternet", true);
            p.updated = JGet<std::int64_t>(x, "updated", 0);
            if (x.contains("ips") && x["ips"].is_array()) {
                for (const auto& rj : x["ips"]) {
                    if (!rj.is_object()) continue;
                    if (p.ips.size() >= kMaxPolicyIps) break;
                    PolicyIpRule r;
                    r.ip = JStr(rj, "ip");
                    r.allow = JGet<bool>(rj, "allow", true);
                    PolicyAddr a;
                    if (r.ip.empty() || !ParsePolicyAddr(r.ip, &a)) continue;
                    p.ips.push_back(std::move(r));
                }
            }
            if (p.path.empty()) continue;
            if (p.enabled && p.allowLan && p.allowInternet && p.ips.empty()) continue;
            c->netPolicies.push_back(std::move(p));
        }
    }
    c->Clamp();
    return true;
}

bool Store::SaveConfig(const Config& c, const Paths& paths, std::string* err) {
    std::string text;
    try { text = ConfigJson(c); }
    catch (const std::exception& e) { if (err) *err = std::string("dump: ") + e.what(); return false; }
    // 保存前把上一份配置留作 .bak（配置损坏/写坏时可从备份恢复）。
    std::error_code ec;
    if (std::filesystem::exists(paths.configFile, ec)) {
        std::filesystem::copy_file(paths.configFile, paths.configFile + ".bak",
                                   std::filesystem::copy_options::overwrite_existing, ec);
    }
    return AtomicWrite(paths.configFile, text, err);
}

bool Store::LoadConfig(Config* c, const Paths& paths, std::string* err) {
    std::string text, rd;
    if (!ReadText(paths.configFile, &text, &rd)) {
        // 主配置缺失（首次安装、被误删、写入中断）同样回退到 .bak 副本。
        std::string bakText, brd;
        if (ReadText(paths.configFile + ".bak", &bakText, &brd) && ConfigFromJson(bakText, c, &brd)) {
            if (err) *err = "config.json 缺失，已从 config.json.bak 恢复";
            return true;
        }
        if (err && rd != "not found") *err = rd;
        return false;
    }
    std::string perr;
    if (ConfigFromJson(text, c, &perr)) return true;
    // 主配置损坏：回退到 .bak 副本（保留错误提示）。
    std::string bakText, brd;
    if (ReadText(paths.configFile + ".bak", &bakText, &brd) && ConfigFromJson(bakText, c, &brd)) {
        if (err) *err = "config.json 无法解析，已从 config.json.bak 恢复";
        return true;
    }
    if (err) *err = perr;
    return false;
}

bool Store::AtomicWrite(const std::string& file, const std::string& text, std::string* err) {
    namespace fs = std::filesystem;
    if (file.empty()) { if (err) *err = "empty path"; return false; }
    const fs::path target(file), tmp(file + ".tmp");
    std::error_code ec;
    if (target.has_parent_path()) fs::create_directories(target.parent_path(), ec);
    {
        std::FILE* f = std::fopen(tmp.string().c_str(), "wb");
        if (!f) { if (err) *err = "fopen tmp failed: " + file; return false; }
        const std::size_t n = text.size();
        const std::size_t w = n ? std::fwrite(text.data(), 1, n, f) : 0;
        std::fclose(f);
        if (w != n) { fs::remove(tmp, ec); if (err) *err = "short write: " + file; return false; }
    }
    fs::rename(tmp, target, ec);
    if (ec) {
        // Windows 上目标已存在时 std::filesystem::rename 会失败。不要先删目标再重试：
        // 一旦第二次 rename 也失败就会把唯一一份主配置弄丢。改为覆盖式复制，
        // 失败时原文件仍保留。
        std::error_code ec2;
        fs::copy_file(tmp, target, fs::copy_options::overwrite_existing, ec2);
        if (ec2) { if (err) *err = "rename/copy failed: " + file; return false; }
        fs::remove(tmp, ec);
    }
    return true;
}

bool Store::ReadText(const std::string& file, std::string* out, std::string* err) {
    namespace fs = std::filesystem;
    if (!out) return false;
    std::error_code ec;
    if (!fs::exists(fs::path(file), ec)) { if (err) *err = "not found"; return false; }
    std::FILE* f = std::fopen(file.c_str(), "rb");
    if (!f) { if (err) *err = "fopen failed: " + file; return false; }
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 8L * 1024L * 1024L) {
        std::fclose(f); if (err) *err = "bad size"; return false;
    }
    out->assign(static_cast<std::size_t>(sz), '\0');
    const std::size_t rd = sz ? std::fread(&(*out)[0], 1, static_cast<std::size_t>(sz), f) : 0;
    std::fclose(f);
    if (rd != static_cast<std::size_t>(sz)) {
        out->clear(); if (err) *err = "short read"; return false;
    }
    return true;
}

}  // namespace ssn
