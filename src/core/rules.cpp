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

bool NetMatch(const MatchSpec& s, const IpAddr& addr, const char* host) {
    switch (s.netKind) {
    case NetKind::Any: return true;
    case NetKind::Ipv4Exact:
        return !addr.v6 && s.net.mask == 0xFFFFFFFFu && s.net.addr == addr.V4();
    case NetKind::Cidr: return !addr.v6 && s.net.Contains(addr.V4());
    case NetKind::Ipv6Exact: return addr.v6 && Ipv6PrefixMatch(s.net6, addr.b, 128);
    case NetKind::Cidr6: return addr.v6 && Ipv6PrefixMatch(s.net6, addr.b, s.net6Prefix);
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
    case NetKind::Ipv6Exact: sc += 22; break;
    case NetKind::Cidr6: sc += 2 + ((s.net6Prefix > 128 ? 128 : s.net6Prefix) * 18) / 128; break;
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
    v.matched = (best[0] >= 0);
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
    } else if (f.raddr.v6) {
        s.netKind = NetKind::Ipv6Exact;
        std::memcpy(s.net6, f.raddr.b, 16);
        s.net6Prefix = 128;
    } else {
        s.netKind = NetKind::Ipv4Exact;
        s.net.addr = f.raddr.V4();
        s.net.mask = 0xFFFFFFFFu;
    }
    r.name = s.procPattern.empty() ? "prompt-rule" : s.procPattern;
    return r;
}

RuleTable::RuleTable() : cur_(std::make_shared<const CompiledRules>()) {}

void RuleTable::Publish(std::shared_ptr<const CompiledRules> next) {
    std::lock_guard<std::mutex> lk(mu_);
    cur_ = next ? next : std::make_shared<const CompiledRules>();
}

std::shared_ptr<const CompiledRules> RuleTable::Read() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cur_;
}

namespace {

bool PortsEqual(const std::vector<PortRange>& a, const std::vector<PortRange>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].lo != b[i].lo || a[i].hi != b[i].hi) return false;
    }
    return true;
}

bool SpecsEqual(const MatchSpec& a, const MatchSpec& b) {
    return a.direction == b.direction && a.proto == b.proto &&
           a.procPattern == b.procPattern && a.useSignature == b.useSignature &&
           a.signature == b.signature && a.ownerSid == b.ownerSid &&
           a.netKind == b.netKind && a.netValue == b.netValue &&
           a.net.addr == b.net.addr && a.net.mask == b.net.mask &&
           std::memcmp(a.net6, b.net6, 16) == 0 && a.net6Prefix == b.net6Prefix &&
           a.profileTag == b.profileTag && PortsEqual(a.ports, b.ports);
}

std::string NormPath(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c == '/') c = '\\';
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool HasWild(const std::string& s) {
    return s.find('*') != std::string::npos || s.find('?') != std::string::npos;
}

// 通配模式交集启发式：空匹配任意；两边都无通配则必须相等；
// 仅一边含通配时用 PathMatch 判断；两边都含通配时比较首个通配符前的字面量前缀，互为前缀即视为可能重叠。
bool WildOverlap(const std::string& rawA, const std::string& rawB) {
    if (rawA.empty() || rawB.empty()) return true;
    const std::string a = NormPath(rawA);
    const std::string b = NormPath(rawB);
    if (a == b) return true;
    const bool wa = HasWild(a);
    const bool wb = HasWild(b);
    if (!wa && !wb) return false;
    if (wa && !wb) return PathMatch(a.c_str(), b.c_str());
    if (!wa && wb) return PathMatch(b.c_str(), a.c_str());
    const std::string pa = a.substr(0, a.find_first_of("*?"));
    const std::string pb = b.substr(0, b.find_first_of("*?"));
    if (pa.size() <= pb.size()) return pb.compare(0, pa.size(), pa) == 0;
    return pa.compare(0, pb.size(), pb) == 0;
}

bool PortsOverlap(const MatchSpec& a, const MatchSpec& b) {
    if (a.ports.empty() || b.ports.empty()) return true;  // 空端口列表匹配任意端口
    for (const PortRange& x : a.ports) {
        for (const PortRange& y : b.ports) {
            if (x.lo <= y.hi && y.lo <= x.hi) return true;
        }
    }
    return false;
}

bool ProcOverlap(const MatchSpec& a, const MatchSpec& b) {
    const std::string& pa = a.useSignature ? a.signature : a.procPattern;
    const std::string& pb = b.useSignature ? b.signature : b.procPattern;
    if (pa.empty() || pb.empty()) return true;         // 空模式匹配任意进程
    if (a.useSignature != b.useSignature) return true;  // 签名与路径可能指向同一程序
    return WildOverlap(pa, pb);
}

bool OwnerOverlap(const MatchSpec& a, const MatchSpec& b) {
    if (a.ownerSid.empty() || b.ownerSid.empty()) return true;
    return EqCI(a.ownerSid.c_str(), a.ownerSid.size(), b.ownerSid.c_str(), b.ownerSid.size());
}

bool IsHostNet(NetKind k) { return k == NetKind::Hostname || k == NetKind::DomainSuffix; }

int V6Prefix(const MatchSpec& s) {
    if (s.netKind == NetKind::Ipv6Exact) return 128;
    int p = s.net6Prefix;
    if (p < 0) p = 0;
    if (p > 128) p = 128;
    return p;
}

bool NetOverlap(const MatchSpec& a, const MatchSpec& b) {
    if (a.netKind == NetKind::Any || b.netKind == NetKind::Any) return true;
    const bool ha = IsHostNet(a.netKind);
    const bool hb = IsHostNet(b.netKind);
    if (ha != hb) return false;  // 主机名/域名 与 IP/CIDR 视为不重叠，避免 CDN 误报
    if (ha) {
        if (a.netKind == NetKind::Hostname && b.netKind == NetKind::Hostname)
            return HostnameMatch(a.netValue.c_str(), b.netValue.c_str());
        if (a.netKind == NetKind::Hostname)
            return DomainSuffixMatch(b.netValue.c_str(), a.netValue.c_str());
        if (b.netKind == NetKind::Hostname)
            return DomainSuffixMatch(a.netValue.c_str(), b.netValue.c_str());
        return DomainSuffixMatch(a.netValue.c_str(), b.netValue.c_str()) ||
               DomainSuffixMatch(b.netValue.c_str(), a.netValue.c_str());
    }
    const bool a4 = (a.netKind == NetKind::Ipv4Exact || a.netKind == NetKind::Cidr);
    const bool b4 = (b.netKind == NetKind::Ipv4Exact || b.netKind == NetKind::Cidr);
    if (a4 != b4) return false;
    if (a4) {
        if (a.netKind == NetKind::Ipv4Exact && b.netKind == NetKind::Ipv4Exact)
            return a.net.addr == b.net.addr;
        if (a.netKind == NetKind::Ipv4Exact) return b.net.Contains(a.net.addr);
        if (b.netKind == NetKind::Ipv4Exact) return a.net.Contains(b.net.addr);
        // 两个 CIDR：共同前缀位上的网络地址一致即视为有交集。
        const Ipv4 common = a.net.mask & b.net.mask;
        return (a.net.addr & common) == (b.net.addr & common);
    }
    if (a.netKind == NetKind::Ipv6Exact && b.netKind == NetKind::Ipv6Exact)
        return std::memcmp(a.net6, b.net6, 16) == 0;
    if (a.netKind == NetKind::Ipv6Exact) return Ipv6PrefixMatch(a.net6, b.net6, V6Prefix(b));
    if (b.netKind == NetKind::Ipv6Exact) return Ipv6PrefixMatch(b.net6, a.net6, V6Prefix(a));
    const int pa = V6Prefix(a);
    const int pb = V6Prefix(b);
    return Ipv6PrefixMatch(a.net6, b.net6, pa < pb ? pa : pb);
}

bool DirOverlap(Direction a, Direction b) {
    return a == b || a == Direction::Both || b == Direction::Both;
}

bool ProtoOverlap(Protocol a, Protocol b) {
    return a == b || a == Protocol::Any || b == Protocol::Any;
}

bool ProfileOverlap(std::uint32_t a, std::uint32_t b) {
    return a == kProfileAny || b == kProfileAny || a == b;
}

bool SpecsOverlap(const MatchSpec& a, const MatchSpec& b) {
    if (!DirOverlap(a.direction, b.direction)) return false;
    if (!ProtoOverlap(a.proto, b.proto)) return false;
    if (!ProfileOverlap(a.profileTag, b.profileTag)) return false;
    if (!PortsOverlap(a, b)) return false;
    if (!ProcOverlap(a, b)) return false;
    if (!OwnerOverlap(a, b)) return false;
    if (!NetOverlap(a, b)) return false;
    return true;
}

const char* ActionZh(FilterAction a) {
    switch (a) {
    case FilterAction::Allow: return "允许";
    case FilterAction::Deny: return "拒绝";
    default: return "询问";
    }
}

const char* ActionEn(FilterAction a) {
    switch (a) {
    case FilterAction::Allow: return "Allow";
    case FilterAction::Deny: return "Deny";
    default: return "Ask";
    }
}

}  // namespace

std::vector<RuleConflict> DetectRuleConflicts(const std::vector<Rule>& rules) {
    std::size_t enabledCount = 0;
    for (const Rule& r : rules)
        if (r.enabled) ++enabledCount;
    if (enabledCount > kRuleConflictScanLimit) return {};  // 规则过多时跳过 O(n²) 扫描

    struct Hit {
        std::uint64_t keyLo = 0;
        std::uint64_t keyHi = 0;
        RuleConflict conflict;
    };
    auto sortKey = [&rules](std::size_t i) -> std::uint64_t {
        return rules[i].id != SSN_INVALID_ID ? rules[i].id : static_cast<std::uint64_t>(i + 1);
    };

    std::vector<Hit> hits;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        if (!rules[i].enabled) continue;
        for (std::size_t j = i + 1; j < rules.size(); ++j) {
            if (!rules[j].enabled) continue;
            const Rule& ra = rules[i];
            const Rule& rb = rules[j];
            const bool sameSpec = SpecsEqual(ra.spec, rb.spec);
            int kind = 0;
            if (sameSpec && ra.filter == rb.filter) kind = 2;
            else if (ra.filter != rb.filter && (sameSpec || SpecsOverlap(ra.spec, rb.spec))) kind = 1;
            if (kind == 0) continue;

            const std::uint64_t ka = sortKey(i);
            const std::uint64_t kb = sortKey(j);
            // ruleA 取排序键较小者；键相等时保持原顺序。
            const bool swap = kb < ka;
            const Rule& first = swap ? rb : ra;
            const Rule& second = swap ? ra : rb;

            Hit h;
            h.keyLo = ka <= kb ? ka : kb;
            h.keyHi = ka <= kb ? kb : ka;
            h.conflict.ruleA = first.id;
            h.conflict.ruleB = second.id;
            h.conflict.kind = kind;
            if (kind == 2) {
                h.conflict.reason = std::string("条件与动作完全相同的重复规则（") +
                                    ActionZh(first.filter) + "）";
            } else {
                h.conflict.reason = std::string(ActionZh(first.filter)) + "与" +
                                    ActionZh(second.filter) + "规则范围重叠（" +
                                    ActionEn(first.filter) + " vs " +
                                    ActionEn(second.filter) + "）";
            }
            hits.push_back(h);
        }
    }

    std::stable_sort(hits.begin(), hits.end(), [](const Hit& x, const Hit& y) {
        if (x.keyLo != y.keyLo) return x.keyLo < y.keyLo;
        return x.keyHi < y.keyHi;
    });

    std::vector<RuleConflict> out;
    out.reserve(hits.size());
    for (const Hit& h : hits) out.push_back(h.conflict);
    return out;
}

}  // namespace ssn
