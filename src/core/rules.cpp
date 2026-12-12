#include "rules.h"

#include <algorithm>
#include <cstring>

namespace ssn {
namespace {

char LowerA(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'A' && u <= 'Z') ? static_cast<char>(u - 'A' + 'a') : c;
}

bool EqCI(const char* a, std::size_t al, const char* b, std::size_t bl) {
    if (al != bl) return false;
    for (std::size_t i = 0; i < al; ++i)
        if (LowerA(a[i]) != LowerA(b[i])) return false;
    return true;
}

std::size_t TrimDots(const char* s) {
    std::size_t n = std::strlen(s);
    while (n && s[n - 1] == '.') --n;
    return n;
}

bool PathHasWild(const std::string& p) {
    return p.find('*') != std::string::npos || p.find('?') != std::string::npos;
}

bool SamePathChar(char a, char b) {
    if (a == '\\' && b == '/') return true;
    if (a == '/' && b == '\\') return true;
    return LowerA(a) == LowerA(b);
}

}  // namespace

bool HostnameMatch(const char* pattern, const char* host) {
    if (!pattern || !host) return false;
    return EqCI(pattern, TrimDots(pattern), host, TrimDots(host));
}

bool DomainSuffixMatch(const char* pattern, const char* host) {
    if (!pattern || !host) return false;
    const std::size_t pl = TrimDots(pattern);
    const std::size_t hl = TrimDots(host);
    if (pl == 0 || hl < pl) return false;
    if (!EqCI(pattern, pl, host + (hl - pl), pl)) return false;
    return hl == pl || host[hl - pl - 1] == '.';
}

bool PathMatch(const char* pattern, const char* path) {
    if (!pattern || !path) return false;
    const char* p = pattern;
    const char* s = path;
    const char* star = nullptr;
    const char* after = nullptr;
    while (*s) {
        if (*p == '*') { star = p; after = s; ++p; continue; }
        if (*p && SamePathChar(*p, *s)) { ++p; ++s; continue; }
        if (*p == '?' && *s != '\0') { ++p; ++s; continue; }
        if (star) { p = star + 1; s = ++after; continue; }
        return false;
    }
    while (*p == '*') ++p;
    return *p == '\0';
}

int PrefixBits(Ipv4 mask) {
    int n = 0;
    for (int i = 31; i >= 0; --i) {
        if (mask & (1u << i)) ++n;
        else break;
    }
    return n;
}

bool NetMatch(const MatchSpec& s, Ipv4 addr, const char* host) {
    switch (s.netKind) {
    case NetKind::Any: return true;
    case NetKind::Ipv4Exact: return s.net.mask == 0xFFFFFFFFu && s.net.addr == addr;
    case NetKind::Cidr: return s.net.Contains(addr);
    case NetKind::Hostname: return host && HostnameMatch(s.netValue.c_str(), host);
    case NetKind::DomainSuffix: return host && DomainSuffixMatch(s.netValue.c_str(), host);
    default: return false;
    }
}

bool ProcessMatch(const MatchSpec& s, const ProcRef& p) {
    if (!s.HasProcess()) return true;
    if (s.useSignature) {
        if (!p.signature) return false;
        if (s.signature.empty()) return true;
        return PathMatch(s.signature.c_str(), p.signature);
    }
    if (s.procPattern.empty()) return true;
    return p.path && PathMatch(s.procPattern.c_str(), p.path);
}

bool OwnerMatch(const MatchSpec& s, const ProcRef& p) {
    if (s.ownerSid.empty()) return true;
    if (!p.ownerSid) return false;
    return EqCI(s.ownerSid.c_str(), s.ownerSid.size(), p.ownerSid, std::strlen(p.ownerSid));
}

bool DirectionMatch(const MatchSpec& s, Direction d) {
    return s.direction == Direction::Both || s.direction == d;
}

int SpecScore(const MatchSpec& s) {
    int sc = 0;
    if (s.useSignature && !s.signature.empty()) sc += 40;
    else if (!s.procPattern.empty()) sc += PathHasWild(s.procPattern) ? 24 : 34;
    switch (s.netKind) {
    case NetKind::Hostname: sc += 30; break;
    case NetKind::DomainSuffix: sc += 26; break;
    case NetKind::Ipv4Exact: sc += 22; break;
    case NetKind::Cidr: sc += 2 + (PrefixBits(s.net.mask) * 18) / 32; break;
    default: break;
    }
    if (s.ports.size() == 1) sc += (s.ports[0].lo == s.ports[0].hi) ? 10 : 6;
    else if (s.ports.size() > 1) sc += 6;
    if (s.proto != Protocol::Any) sc += 5;
    if (!s.ownerSid.empty()) sc += 10;
    if (s.direction != Direction::Both) sc += 5;
    return sc;
}

void CompiledRules::Add(const Rule& rule, int score, bool groupEnabled, bool netNeedsHost) {
    if (!rule.enabled || !groupEnabled) return;
    CompiledRule cr;
    cr.rule = rule;
    cr.score = score;
    cr.netNeedsHost = netNeedsHost;
    items_.push_back(cr);
}

void CompiledRules::SortByScore() {
    std::stable_sort(items_.begin(), items_.end(),
                     [](const CompiledRule& a, const CompiledRule& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.rule.priorityHint != b.rule.priorityHint)
            return a.rule.priorityHint < b.rule.priorityHint;
        return a.rule.id < b.rule.id;
    });
}

FlowVerdict CompiledRules::Match(const Flow& f, const ProcRef& p, const MatchCtx& ctx) const {
    FlowVerdict v;
    int best[3] = { -1, -1, -1 };
    const char* host = f.host.empty() ? nullptr : f.host.c_str();
    for (const CompiledRule& cr : items_) {
        const MatchSpec& s = cr.rule.spec;
        if (s.profileTag != kProfileAny && s.profileTag != ctx.profileTag) continue;
        if (!DirectionMatch(s, f.direction)) continue;
        if (s.proto != Protocol::Any && s.proto != f.proto) continue;
        if (!s.MatchesPort(f.rport)) continue;
        if (!ProcessMatch(s, p)) continue;
        if (!OwnerMatch(s, p)) continue;
        if (cr.netNeedsHost && !ctx.hasHostName) { v.degraded = true; continue; }
        if (!NetMatch(s, f.raddr, host)) continue;
        if (cr.score > best[0]) { best[0] = cr.score; v.filter = cr.rule.filter; v.filterRuleId = cr.rule.id; }
        if (cr.rule.privacy != PrivacyAction::Record && cr.score > best[1]) {
            best[1] = cr.score; v.privacyRuleId = cr.rule.id;
        }
        if (cr.rule.notify != NotifyAction::None && cr.score > best[2]) {
            best[2] = cr.score; v.notifyRuleId = cr.rule.id;
        }
    }
    v.needsAsk = (v.filter == FilterAction::Ask);
    return v;
}

RuleSet::RuleSet() {
    Group g;
    g.id = kGroupBuiltin;
    g.name = "Local";
    groups_.push_back(g);
}

std::uint64_t RuleSet::AddRule(const Rule& r) {
    Rule copy = r;
    if (copy.id == SSN_INVALID_ID) copy.id = nextRuleId_++;
    else if (copy.id >= nextRuleId_) nextRuleId_ = copy.id + 1;
    rules_.push_back(copy);
    return copy.id;
}

bool RuleSet::RemoveRule(std::uint64_t id) {
    const int i = IndexOf(id);
    if (i < 0) return false;
    rules_.erase(rules_.begin() + i);
    return true;
}

bool RuleSet::UpdateRule(const Rule& r) {
    const int i = IndexOf(r.id);
    if (i < 0) return false;
    Rule copy = r;
    copy.stats = rules_[i].stats;
    rules_[i] = copy;
    return true;
}

bool RuleSet::MoveRule(std::uint64_t id, int delta) {
    const int i = IndexOf(id);
    if (i < 0) return false;
    int j = i + delta;
    if (j < 0) j = 0;
    if (j >= static_cast<int>(rules_.size())) j = static_cast<int>(rules_.size()) - 1;
    if (j == i) return false;
    Rule moved = rules_[i];
    rules_.erase(rules_.begin() + i);
    rules_.insert(rules_.begin() + j, moved);
    return true;
}

int RuleSet::IndexOf(std::uint64_t id) const {
    for (std::size_t i = 0; i < rules_.size(); ++i)
        if (rules_[i].id == id) return static_cast<int>(i);
    return -1;
}

bool RuleSet::Find(std::uint64_t id, Rule* out) const {
    const int i = IndexOf(id);
    if (i < 0) return false;
    if (out) *out = rules_[i];
    return true;
}

std::uint32_t RuleSet::AddGroup(const Group& g) {
    Group copy = g;
    if (copy.id == kGroupBuiltin) copy.id = nextGroupId_++;
    else if (copy.id >= nextGroupId_) nextGroupId_ = copy.id + 1;
    groups_.push_back(copy);
    return copy.id;
}

bool RuleSet::RemoveGroup(std::uint32_t id) {
    if (id == kGroupBuiltin) return false;
    for (std::size_t i = 0; i < groups_.size(); ++i) {
        if (groups_[i].id == id) {
            groups_.erase(groups_.begin() + i);
            return true;
        }
    }
    return false;
}

bool RuleSet::SetGroupEnabled(std::uint32_t id, bool on) {
    for (std::size_t i = 0; i < groups_.size(); ++i)
        if (groups_[i].id == id) { groups_[i].enabled = on; return true; }
    return false;
}

bool RuleSet::GroupIsEnabled(std::uint32_t id) const {
    for (std::size_t i = 0; i < groups_.size(); ++i)
        if (groups_[i].id == id) return groups_[i].enabled;
    return id == kGroupBuiltin;
}

void RuleSet::BumpHit(std::uint64_t id, std::uint64_t tick) {
    const int i = IndexOf(id);
    if (i < 0) return;
    ++rules_[i].stats.hits;
    rules_[i].stats.lastUsedTick = tick;
}

void RuleSet::ResetStats() {
    for (std::size_t i = 0; i < rules_.size(); ++i) rules_[i].stats = RuleStats();
}

CompiledRules RuleSet::Compile() const {
    CompiledRules out;
    for (std::size_t i = 0; i < rules_.size(); ++i) {
        const Rule& r = rules_[i];
        const bool needsHost = (r.spec.netKind == NetKind::Hostname ||
                                r.spec.netKind == NetKind::DomainSuffix);
        out.Add(r, SpecScore(r.spec), GroupIsEnabled(r.groupId), needsHost);
    }
    out.SortByScore();
    return out;
}

Rule RuleSet::MakeFromFlow(const Flow& f, const ProcRef& p, FilterAction a,
                           bool narrowToPort, bool narrowToProto, std::uint64_t id) {
    Rule r;
    r.id = id;
    r.filter = a;
    r.source = RuleSource::Prompt;
    r.enabled = true;
    MatchSpec& s = r.spec;
    s.direction = f.direction;
    if (narrowToProto) s.proto = f.proto;
    if (narrowToPort) {
        PortRange pr;
        pr.lo = f.rport;
        pr.hi = f.rport;
        s.ports.push_back(pr);
    }
    if (p.path) s.procPattern = p.path;
    if (p.signature) { s.signature = p.signature; s.useSignature = true; }
    if (!f.host.empty()) {
        s.netKind = NetKind::DomainSuffix;
        s.netValue = f.host;
    } else {
        s.netKind = NetKind::Ipv4Exact;
        s.net.addr = f.raddr;
        s.net.mask = 0xFFFFFFFFu;
    }
    r.name = s.procPattern.empty() ? "prompt-rule" : s.procPattern;
    return r;
}

RuleTable::RuleTable() : cur_(std::make_shared<const CompiledRules>()) {}

void RuleTable::Publish(std::shared_ptr<const CompiledRules> next) {
    std::lock_guard<std::mutex> lk(mu_);
    cur_ = next ? next : std::make_shared<const CompiledRules>();
    ++version_;
}

std::shared_ptr<const CompiledRules> RuleTable::Read() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cur_;
}

std::uint64_t RuleTable::Version() const {
    std::lock_guard<std::mutex> lk(mu_);
    return version_;
}

std::size_t RuleTable::RuleCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cur_ ? cur_->Size() : 0;
}

}  // namespace ssn
