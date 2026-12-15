#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "backend.h"
#include "ring.h"
#include "types.h"

namespace ssn {

inline std::uint64_t Fnv1aByte(std::uint64_t h, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        h ^= (v & 0xFFull);
        h *= 1099511628211ull;
        v >>= 8;
    }
    return h;
}

inline std::uint64_t FlowKey(const Flow& f) {
    std::uint64_t h = 1469598103934665603ull;
    h = Fnv1aByte(h, f.pid);
    h = Fnv1aByte(h, f.pathHash);
    h = Fnv1aByte(h, f.raddr);
    h = Fnv1aByte(h, (static_cast<std::uint64_t>(f.rport) << 16) |
                     static_cast<std::uint64_t>(f.proto));
    for (const char* p = f.host.c_str(); *p; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        h ^= c;
        h *= 1099511628211ull;
    }
    return h == 0 ? 1ull : h;
}

struct CacheEnt {
    std::uint64_t key = 0;
    std::uint64_t expireTick = 0;
    std::uint64_t ruleId = SSN_INVALID_ID;
    std::uint32_t epoch = 0;
    FilterAction action = FilterAction::Ask;
};

class DecisionCache {
public:
    explicit DecisionCache(int bits = 12);

    bool Lookup(std::uint64_t key, std::uint64_t nowTick, FilterAction* out,
                std::uint64_t* ruleId = nullptr);
    void Insert(std::uint64_t key, FilterAction a, std::uint64_t ruleId,
                std::uint64_t expireTick);
    void Clear();

    std::uint64_t Hits() const { return hits_; }
    std::uint64_t Misses() const { return misses_; }
    void ResetCounters() { hits_ = 0; misses_ = 0; }

private:
    static constexpr std::size_t kProbe = 8;

    std::vector<CacheEnt> tab_;
    std::size_t mask_;
    std::uint32_t epoch_;
    std::uint64_t hits_;
    std::uint64_t misses_;
};

struct EngineHooks {
    std::function<void(const FlowEvent&, const FlowVerdict&)> onVerdict;
    std::function<void(const PromptReq&)> onAsk;
};

class Engine {
public:
    Engine();

    void Attach(RuleSet* set, RuleTable* table, IFirewallBackend* backend,
                Ring<FlowEvent>* flows, Ring<PromptReq>* prompts);
    void SetHooks(const EngineHooks& h) { hooks_ = h; }
    void SetMode(AppMode m) { mode_ = m; }
    AppMode Mode() const { return mode_; }
    void SetAskTimeoutMs(std::uint64_t ms) { askTimeoutMs_ = ms ? ms : 1; }
    void SetCacheTtlSec(std::uint64_t s) { cacheTtlSec_ = s ? s : 1; }
    void SetPendingCap(std::size_t n) { pendingCap_ = n ? n : 1; }
    void InvalidateCache();

    std::uint32_t Pump(std::uint32_t maxEvents, std::uint64_t nowTick);
    std::uint32_t ExpireStuck(std::uint64_t nowTick);
    bool Answer(std::uint64_t token, const Decision& d, std::uint64_t nowTick);
    FlowVerdict Decide(const FlowEvent& ev);

    std::size_t PendingCount() const { return pending_.size(); }
    bool PendingAt(std::size_t i, PromptReq* out) const;
    bool HasPending(std::uint64_t token) const;

    std::uint64_t FlowsSeen() const { return flowsSeen_; }
    std::uint64_t Asked() const { return asked_; }
    std::uint64_t Answered() const { return answered_; }
    std::uint64_t Denied() const { return denied_; }
    std::uint64_t TimedOut() const { return timedOut_; }
    std::uint64_t CacheHits() const { return cache_.Hits(); }
    std::uint64_t CacheMisses() const { return cache_.Misses(); }

private:
    void AutoDecide(FlowVerdict* v);
    void Ask(const FlowEvent& ev, std::uint64_t nowTick);
    void DropOldestPending(std::uint64_t nowTick);

    RuleSet* set_;
    RuleTable* table_;
    IFirewallBackend* backend_;
    Ring<FlowEvent>* flows_;
    Ring<PromptReq>* prompts_;
    DecisionCache cache_;
    std::vector<PromptReq> pending_;
    EngineHooks hooks_;
    AppMode mode_;
    std::uint64_t askTimeoutMs_;
    std::uint64_t cacheTtlSec_;
    std::size_t pendingCap_;
    std::uint64_t nextToken_;
    std::uint64_t flowsSeen_;
    std::uint64_t asked_;
    std::uint64_t answered_;
    std::uint64_t denied_;
    std::uint64_t timedOut_;
};

}  // namespace ssn
