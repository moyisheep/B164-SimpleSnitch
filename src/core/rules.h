#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

constexpr std::uint32_t kProfileAny = 0;
constexpr std::uint32_t kGroupBuiltin = 0;

struct MatchCtx {
    std::uint32_t profileTag = kProfileAny;
    bool hasHostName = false;
};

struct ProcRef {
    std::uint32_t pid = 0;
    const char* path = nullptr;
    const char* signature = nullptr;
    const char* ownerSid = nullptr;
};

struct Group {
    std::uint32_t id = kGroupBuiltin;
    std::string name;
    bool enabled = true;
    std::string subscribeUrl;
    std::uint64_t lastFetchTick = 0;
    std::uint32_t itemHint = 0;
};

bool PathMatch(const char* pattern, const char* path);
bool HostnameMatch(const char* pattern, const char* host);
bool DomainSuffixMatch(const char* pattern, const char* host);
bool NetMatch(const MatchSpec& s, Ipv4 addr, const char* host);
bool ProcessMatch(const MatchSpec& s, const ProcRef& p);
bool OwnerMatch(const MatchSpec& s, const ProcRef& p);
bool DirectionMatch(const MatchSpec& s, Direction d);
int SpecScore(const MatchSpec& s);
int PrefixBits(Ipv4 mask);

struct CompiledRule {
    Rule rule;
    int score = 0;
    bool netNeedsHost = false;
};

class CompiledRules {
public:
    CompiledRules() = default;

    void Add(const Rule& rule, int score, bool groupEnabled, bool netNeedsHost);
    void SortByScore();

    std::size_t Size() const { return items_.size(); }
    bool Empty() const { return items_.empty(); }
    const std::vector<CompiledRule>& Items() const { return items_; }

    FlowVerdict Match(const Flow& f, const ProcRef& p, const MatchCtx& ctx) const;

private:
    std::vector<CompiledRule> items_;
};

class RuleSet {
public:
    RuleSet();

    std::uint64_t AddRule(const Rule& r);
    bool RemoveRule(std::uint64_t id);
    bool UpdateRule(const Rule& r);
    bool MoveRule(std::uint64_t id, int delta);
    bool Find(std::uint64_t id, Rule* out) const;
    int IndexOf(std::uint64_t id) const;
    void ClearRules() { rules_.clear(); }
    const std::vector<Rule>& Rules() const { return rules_; }
    std::vector<Rule>& RulesMut() { return rules_; }

    std::uint32_t AddGroup(const Group& g);
    bool RemoveGroup(std::uint32_t id);
    bool SetGroupEnabled(std::uint32_t id, bool on);
    bool GroupIsEnabled(std::uint32_t id) const;
    const std::vector<Group>& Groups() const { return groups_; }

    void SetProfile(std::uint32_t tag) { profileTag_ = tag; }
    std::uint32_t Profile() const { return profileTag_; }
    void SetDefaultFilter(FilterAction a) { defaultFilter_ = a; }
    FilterAction DefaultFilter() const { return defaultFilter_; }
    void SetObserveOnly(bool on) { observeOnly_ = on; }
    bool ObserveOnly() const { return observeOnly_; }
    void SetNextRuleId(std::uint64_t v) { nextRuleId_ = v; }
    std::uint64_t NextRuleId() const { return nextRuleId_; }
    void SetNextGroupId(std::uint32_t v) { if (v > nextGroupId_) nextGroupId_ = v; }
    std::uint32_t NextGroupId() const { return nextGroupId_; }
    // Profile 整体替换用：组没有对外清空入口，只能类内做；nextId 一并复位。
    void ResetAll() {
        rules_.clear();
        groups_.clear();
        profileTag_ = kProfileAny;
        nextGroupId_ = 1;
        nextRuleId_ = 1;
    }

    void BumpHit(std::uint64_t id, std::uint64_t tick);
    void ResetStats();

    CompiledRules Compile() const;

    static Rule MakeFromFlow(const Flow& f, const ProcRef& p, FilterAction a,
                             bool narrowToPort, bool narrowToProto, std::uint64_t id);

private:
    std::vector<Rule> rules_;
    std::vector<Group> groups_;
    std::uint32_t profileTag_ = kProfileAny;
    std::uint32_t nextGroupId_ = 1;
    std::uint64_t nextRuleId_ = 1;
    FilterAction defaultFilter_ = FilterAction::Ask;
    bool observeOnly_ = false;
};

// v142 无 std::atomic<std::shared_ptr>，快照切换用互斥保护；读侧只拷一次引用。
class RuleTable {
public:
    RuleTable();

    void Publish(std::shared_ptr<const CompiledRules> next);
    std::shared_ptr<const CompiledRules> Read() const;
    std::uint64_t Version() const;
    std::size_t RuleCount() const;

private:
    mutable std::mutex mu_;
    std::shared_ptr<const CompiledRules> cur_;
    std::uint64_t version_ = 0;
};

}  // namespace ssn
