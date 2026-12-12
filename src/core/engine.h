#pragma once

#include <cstdint>
#include <functional>
#include <memory>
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
    explicit DecisionCache(int bits = 12)
        : tab_(static_cast<std::size_t>(1) << bits),
          mask_((static_cast<std::size_t>(1) << bits) - 1) {}

    bool Lookup(std::uint64_t key, std::uint64_t nowTick, FilterAction* out) {
        const std::size_t start = static_cast<std::size_t>(key & mask_);
        for (std::size_t n = 0; n < 8; ++n) {
            CacheEnt& e = tab_[(start + n) & mask_];
            if (e.epoch != epoch_ || e.key == 0) { ++misses_; return false; }
            if (e.key != key) continue;
            if (nowTick > e.expireTick) { e.key = 0; ++misses_; return false; }
            if (out) *out = e.action;
            ++hits_;
            return true;
        }
        ++misses_;
        return false;
    }

    void Insert(std::uint64_t key, FilterAction a, std::uint64_t ruleId,
                std::uint64_t expireTick) {
        const std::size_t start = static_cast<std::size_t>(key & mask_);
        std::size_t victim = start;
        for (std::size_t n = 0; n < 8; ++n) {
            const std::size_t i = (start + n) & mask_;
            CacheEnt& e = tab_[i];
            if (e.epoch != epoch_ || e.key == 0 || e.key == key) { victim = i; break; }
            if (e.expireTick < tab_[victim].expireTick) victim = i;
        }
        CacheEnt& e = tab_[victim];
        e.key = key;
        e.action = a;
        e.ruleId = ruleId;
        e.expireTick = expireTick;
        e.epoch = epoch_;
    }

    void Clear() {
        ++epoch_;
        if (epoch_ == 0) epoch_ = 1;
    }

    std::uint64_t Hits() const { return hits_; }
    std::uint64_t Misses() const { return misses_; }
    void ResetCounters() { hits_ = misses_ = 0; }

private:
    std::vector<CacheEnt> tab_;
    std::size_t mask_;
    std::uint32_t epoch_ = 1;
    std::uint64_t hits_ = 0;
    std::uint64_t misses_ = 0;
};

struct EngineHooks {
    std::function<void(const FlowEvent&, const FlowVerdict&)> onVerdict;
    std::function<void(const PromptReq&)> onAsk;
};

class Engine {
public:
    Engine() : cache_(12) {}

    void Attach(RuleSet* set, RuleTable* table, IFirewallBackend* backend,
                Ring<FlowEvent>* flows, Ring<PromptReq>* prompts) {
        set_ = set;
        table_ = table;
        backend_ = backend;
        flows_ = flows;
        prompts_ = prompts;
    }

    void SetHooks(const EngineHooks& h) { hooks_ = h; }
    void SetMode(AppMode m) { mode_ = m; }
    AppMode Mode() const { return mode_; }
    void SetAskTimeoutMs(std::uint64_t ms) { askTimeoutMs_ = ms ? ms : 1; }
    void SetCacheTtlSec(std::uint64_t s) { cacheTtlSec_ = s ? s : 1; }
    void SetPendingCap(std::size_t n) { pendingCap_ = n ? n : 1; }
    void InvalidateCache() { cache_.Clear(); }
    std::size_t PendingCount() const { return pending_.size(); }
    std::uint64_t FlowsSeen() const { return flowsSeen_; }
    std::uint64_t Asked() const { return asked_; }
    std::uint64_t Answered() const { return answered_; }
    std::uint64_t Denied() const { return denied_; }
    std::uint64_t TimedOut() const { return timedOut_; }
    std::uint64_t CacheHits() const { return cache_.Hits(); }
    std::uint64_t CacheMisses() const { return cache_.Misses(); }

    std::uint32_t Pump(std::uint32_t maxEvents, std::uint64_t nowTick) {
        if (!flows_) return 0;
        std::uint32_t n = 0;
        FlowEvent ev;
        while (n < maxEvents && flows_->TryPop(&ev)) {
            ++n;
            ++flowsSeen_;
            const std::uint64_t key = FlowKey(ev.flow);
            FilterAction cached = FilterAction::Ask;
            if (mode_ == AppMode::Alert && cache_.Lookup(key, nowTick, &cached)) {
                FlowVerdict v;
                v.filter = cached;
                v.needsAsk = false;
                if (hooks_.onVerdict) hooks_.onVerdict(ev, v);
                continue;
            }
            FlowVerdict v = Decide(ev);
            if (v.needsAsk) AutoDecide(&v);
            if (!v.needsAsk) {
                cache_.Insert(key, v.filter, v.filterRuleId, nowTick + cacheTtlSec_ * 1000ull);
                if (v.filter == FilterAction::Deny) ++denied_;
                if (hooks_.onVerdict) hooks_.onVerdict(ev, v);
            } else {
                Ask(ev, nowTick);
            }
        }
        return n;
    }

    std::uint32_t ExpireStuck(std::uint64_t nowTick) {
        std::uint32_t n = 0;
        for (std::size_t i = 0; i < pending_.size();) {
            if (pending_[i].deadlineTick > nowTick) { ++i; continue; }
            PromptReq req = pending_[i];
            pending_.erase(pending_.begin() + static_cast<std::ptrdiff_t>(i));
            if (backend_) backend_->Resolve(req.token, FilterAction::Deny);
            cache_.Insert(FlowKey(req.flow), FilterAction::Deny, SSN_INVALID_ID,
                          nowTick + 60000ull);
            ++timedOut_;
            ++denied_;
            ++n;
        }
        return n;
    }

    bool Answer(std::uint64_t token, const Decision& d, std::uint64_t nowTick) {
        for (std::size_t i = 0; i < pending_.size(); ++i) {
            if (pending_[i].token != token) continue;
            PromptReq req = pending_[i];
            pending_.erase(pending_.begin() + static_cast<std::ptrdiff_t>(i));
            if (backend_) backend_->Resolve(token, d.action);
            ++answered_;
            const std::uint64_t key = FlowKey(req.flow);
            std::uint64_t ruleId = SSN_INVALID_ID;
            if (d.kind == DecisionKind::Permanent && set_ && table_) {
                ProcRef p;
                p.pid = req.flow.pid;
                p.path = req.path.empty() ? nullptr : req.path.c_str();
                Rule r = RuleSet::MakeFromFlow(req.flow, p, d.action,
                                               d.narrowToPort, d.narrowToProto, 0);
                ruleId = set_->AddRule(r);
                table_->Publish(std::make_shared<const CompiledRules>(set_->Compile()));
                cache_.Insert(key, d.action, ruleId, nowTick + 86400000ull);
            } else if (d.kind != DecisionKind::Once) {
                const std::uint64_t ttl = (d.kind == DecisionKind::Temp && d.ttlSeconds)
                                              ? d.ttlSeconds
                                              : cacheTtlSec_;
                cache_.Insert(key, d.action, ruleId, nowTick + ttl * 1000ull);
            }
            FlowVerdict v;
            v.filter = d.action;
            v.filterRuleId = ruleId;
            v.needsAsk = false;
            if (d.action == FilterAction::Deny) ++denied_;
            if (hooks_.onVerdict) {
                FlowEvent ev;
                ev.flow = req.flow;
                ev.path = req.path;
                ev.isNew = false;
                hooks_.onVerdict(ev, v);
            }
            return true;
        }
        return false;
    }

    FlowVerdict Decide(const FlowEvent& ev) {
        FlowVerdict v;
        std::shared_ptr<const CompiledRules> snap = table_ ? table_->Read() : nullptr;
        if (!snap || snap->Empty()) {
            v.filter = set_ ? set_->DefaultFilter() : FilterAction::Ask;
            v.needsAsk = (v.filter == FilterAction::Ask);
            return v;
        }
        ProcRef p;
        p.pid = ev.flow.pid;
        p.path = ev.path.empty() ? nullptr : ev.path.c_str();
        p.signature = ev.signature.empty() ? nullptr : ev.signature.c_str();
        p.ownerSid = ev.ownerSid.empty() ? nullptr : ev.ownerSid.c_str();
        MatchCtx ctx;
        ctx.profileTag = set_ ? set_->Profile() : kProfileAny;
        ctx.hasHostName = !ev.flow.host.empty();
        v = snap->Match(ev.flow, p, ctx);
        if (set_ && set_->ObserveOnly() && v.filter == FilterAction::Deny) {
            v.filter = FilterAction::Allow;
            v.degraded = true;
        }
        return v;
    }

private:
    void AutoDecide(FlowVerdict* v) {
        if (mode_ == AppMode::SilentAllow || mode_ == AppMode::Observe ||
            mode_ == AppMode::Off) v->filter = FilterAction::Allow;
        else if (mode_ == AppMode::SilentDeny) v->filter = FilterAction::Deny;
        else return;
        v->needsAsk = false;
    }

    void Ask(const FlowEvent& ev, std::uint64_t nowTick) {
        if (pending_.size() >= pendingCap_) {
            PromptReq oldest = pending_.front();
            pending_.erase(pending_.begin());
            if (backend_) backend_->Resolve(oldest.token, FilterAction::Deny);
            cache_.Insert(FlowKey(oldest.flow), FilterAction::Deny, SSN_INVALID_ID,
                          nowTick + 60000ull);
            ++timedOut_;
        }
        PromptReq req;
        req.token = nextToken_++;
        req.flow = ev.flow;
        req.path = ev.path;
        req.host = ev.flow.host;
        req.deadlineTick = nowTick + askTimeoutMs_;
        pending_.push_back(req);
        ++asked_;
        if (prompts_) prompts_->TryPush(req);
        if (hooks_.onAsk) hooks_.onAsk(req);
    }

    RuleSet* set_ = nullptr;
    RuleTable* table_ = nullptr;
    IFirewallBackend* backend_ = nullptr;
    Ring<FlowEvent>* flows_ = nullptr;
    Ring<PromptReq>* prompts_ = nullptr;
    DecisionCache cache_;
    std::vector<PromptReq> pending_;
    EngineHooks hooks_;
    AppMode mode_ = AppMode::Alert;
    std::uint64_t askTimeoutMs_ = 20000;
    std::uint64_t cacheTtlSec_ = 300;
    std::size_t pendingCap_ = 128;
    std::uint64_t nextToken_ = 1;
    std::uint64_t flowsSeen_ = 0;
    std::uint64_t asked_ = 0;
    std::uint64_t answered_ = 0;
    std::uint64_t denied_ = 0;
    std::uint64_t timedOut_ = 0;
};

}  // namespace ssn
