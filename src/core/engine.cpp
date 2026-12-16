#include "engine.h"

#include <memory>

#include "log.h"
#include "rules.h"

namespace ssn {
namespace {

constexpr std::uint64_t kDenyCooloffMs = 60000ull;
constexpr std::uint64_t kPermanentMs = 86400000ull;

ProcRef MakeProc(const FlowEvent& ev) {
    ProcRef p;
    p.pid = ev.flow.pid;
    p.path = ev.path.empty() ? nullptr : ev.path.c_str();
    p.signature = ev.signature.empty() ? nullptr : ev.signature.c_str();
    p.ownerSid = ev.ownerSid.empty() ? nullptr : ev.ownerSid.c_str();
    return p;
}

}  // namespace

DecisionCache::DecisionCache(int bits)
    : mask_(static_cast<std::size_t>(1) << (bits > 0 ? bits : 8)),
      epoch_(1) {
    tab_.resize(mask_);
    mask_ -= 1;
}

bool DecisionCache::Lookup(std::uint64_t key, std::uint64_t nowTick, FilterAction* out,
                           std::uint64_t* ruleId) {
    const std::size_t start = static_cast<std::size_t>(key & mask_);
    for (std::size_t n = 0; n < kProbe; ++n) {
        CacheEnt& e = tab_[(start + n) & mask_];
        if (e.epoch != epoch_ || e.key == 0) return false;
        if (e.key != key) continue;
        if (nowTick > e.expireTick) {
            e.key = 0;
            return false;
        }
        if (out) *out = e.action;
        if (ruleId) *ruleId = e.ruleId;
        return true;
    }
    return false;
}

void DecisionCache::Insert(std::uint64_t key, FilterAction a, std::uint64_t ruleId,
                           std::uint64_t expireTick) {
    const std::size_t start = static_cast<std::size_t>(key & mask_);
    std::size_t victim = start;
    for (std::size_t n = 0; n < kProbe; ++n) {
        const std::size_t i = (start + n) & mask_;
        CacheEnt& e = tab_[i];
        if (e.epoch != epoch_ || e.key == 0 || e.key == key) {
            victim = i;
            break;
        }
        if (e.expireTick < tab_[victim].expireTick) victim = i;
    }
    CacheEnt& e = tab_[victim];
    e.key = key;
    e.action = a;
    e.ruleId = ruleId;
    e.expireTick = expireTick;
    e.epoch = epoch_;
}

void DecisionCache::Clear() {
    ++epoch_;
    if (epoch_ == 0) epoch_ = 1;
}

Engine::Engine()
    : set_(nullptr),
      table_(nullptr),
      backend_(nullptr),
      flows_(nullptr),
      prompts_(nullptr),
      cache_(12),
      mode_(AppMode::Alert),
      askTimeoutMs_(20000),
      cacheTtlSec_(300),
      pendingCap_(128),
      nextToken_(1),
      flowsSeen_(0) {}

void Engine::Attach(RuleSet* set, RuleTable* table, IFirewallBackend* backend,
                    Ring<FlowEvent>* flows, Ring<PromptReq>* prompts) {
    set_ = set;
    table_ = table;
    backend_ = backend;
    flows_ = flows;
    prompts_ = prompts;
    SSN_LOGI("engine attach backend=%s", backend ? backend->Name() : "none");
}

void Engine::InvalidateCache() {
    cache_.Clear();
    SSN_LOGI("engine cache invalidated");
}

std::uint32_t Engine::Pump(std::uint32_t maxEvents, std::uint64_t nowTick) {
    if (!flows_) return 0;
    std::uint32_t n = 0;
    FlowEvent ev;
    while (n < maxEvents && flows_->TryPop(&ev)) {
        ++n;
        ++flowsSeen_;
        if (ev.denied) {  // 后端已拦截：只记账，不走规则匹配与弹窗
            FlowVerdict v;
            v.filter = FilterAction::Deny;
            if (hooks_.onVerdict) hooks_.onVerdict(ev, v);
            continue;
        }
        const std::uint64_t key = FlowKey(ev.flow);
        FilterAction cached = FilterAction::Ask;
        std::uint64_t cachedRule = SSN_INVALID_ID;
        if (cache_.Lookup(key, nowTick, &cached, &cachedRule)) {
            if (cachedRule != SSN_INVALID_ID && set_) set_->BumpHit(cachedRule, nowTick);
            FlowVerdict v;
            v.filter = cached;
            v.filterRuleId = cachedRule;
            v.needsAsk = false;
            if (hooks_.onVerdict) hooks_.onVerdict(ev, v);
            continue;
        }
        FlowVerdict v = Decide(ev);
        if (v.filterRuleId != SSN_INVALID_ID && set_) set_->BumpHit(v.filterRuleId, nowTick);
        if (v.needsAsk) AutoDecide(&v);
        if (!v.needsAsk) {
            cache_.Insert(key, v.filter, v.filterRuleId, nowTick + cacheTtlSec_ * 1000ull);
            if (hooks_.onVerdict) hooks_.onVerdict(ev, v);
        } else {
            Ask(ev, nowTick);
        }
    }
    return n;
}

std::uint32_t Engine::ExpireStuck(std::uint64_t nowTick) {
    std::uint32_t n = 0;
    for (std::size_t i = 0; i < pending_.size();) {
        if (pending_[i].deadlineTick > nowTick) {
            ++i;
            continue;
        }
        PromptReq req = pending_[i];
        pending_.erase(pending_.begin() + static_cast<std::ptrdiff_t>(i));
        if (backend_) backend_->Resolve(req.token, FilterAction::Deny);
        cache_.Insert(FlowKey(req.flow), FilterAction::Deny, SSN_INVALID_ID,
                      nowTick + kDenyCooloffMs);
        ++n;
        SSN_LOGW("prompt timeout token=%llu pid=%u rport=%u",
                 static_cast<unsigned long long>(req.token), req.flow.pid,
                 static_cast<unsigned int>(req.flow.rport));
    }
    return n;
}

bool Engine::Answer(std::uint64_t token, const Decision& d, std::uint64_t nowTick) {
    for (std::size_t i = 0; i < pending_.size(); ++i) {
        if (pending_[i].token != token) continue;
        PromptReq req = pending_[i];
        pending_.erase(pending_.begin() + static_cast<std::ptrdiff_t>(i));
        if (backend_) backend_->Resolve(token, d.action);
        const std::uint64_t key = FlowKey(req.flow);
        std::uint64_t ruleId = SSN_INVALID_ID;
        if (d.kind == DecisionKind::Permanent && set_ && table_) {
            ProcRef p;
            p.pid = req.flow.pid;
            p.path = req.path.empty() ? nullptr : req.path.c_str();
            Rule r = RuleSet::MakeFromFlow(req.flow, p, d.action, d.narrowToPort,
                                           d.narrowToProto, 0);
            ruleId = set_->AddRule(r);
            table_->Publish(std::make_shared<const CompiledRules>(set_->Compile()));
            // 永久规则入库后必须通知后端：之前按旧规则被拦下的程序需要重新评估，
            // 新增的拒绝规则也要落成后端 filter（拒绝 filter 的翻译在 Runtime::PushDenyRules）。
            if (backend_) backend_->OnRulesChanged();
            cache_.Insert(key, d.action, ruleId, nowTick + kPermanentMs);
            SSN_LOGI("rule added id=%llu action=%s rules=%zu",
                     static_cast<unsigned long long>(ruleId), ToString(d.action),
                     set_->Rules().size());
        } else if (d.kind != DecisionKind::Once) {
            const std::uint64_t ttl =
                (d.kind == DecisionKind::Temp && d.ttlSeconds) ? d.ttlSeconds : cacheTtlSec_;
            cache_.Insert(key, d.action, ruleId, nowTick + ttl * 1000ull);
        }
        FlowVerdict v;
        v.filter = d.action;
        v.filterRuleId = ruleId;
        v.needsAsk = false;
        if (hooks_.onVerdict) {
            FlowEvent ev;
            ev.flow = req.flow;
            ev.path = req.path;
            ev.isNew = false;
            hooks_.onVerdict(ev, v);
        }
        return true;
    }
    SSN_LOGW("answer miss token=%llu", static_cast<unsigned long long>(token));
    return false;
}

FlowVerdict Engine::Decide(const FlowEvent& ev) {
    FlowVerdict v;
    std::shared_ptr<const CompiledRules> snap = table_ ? table_->Read() : nullptr;
    if (snap && !snap->Empty()) {
        ProcRef p = MakeProc(ev);
        MatchCtx ctx;
        ctx.profileTag = set_ ? set_->Profile() : kProfileAny;
        ctx.hasHostName = !ev.flow.host.empty();
        v = snap->Match(ev.flow, p, ctx);
    }
    if (!v.matched) {
        // 模式只决定“未命中任何规则”的流量默认怎么处理；已命中的规则一律按规则自身的动作执行。
        const FilterAction def = (mode_ == AppMode::Alert)       ? FilterAction::Ask
                                 : (mode_ == AppMode::SilentDeny) ? FilterAction::Deny
                                                                  : FilterAction::Allow;
        v.filter = def;
        v.filterRuleId = SSN_INVALID_ID;
        v.needsAsk = (def == FilterAction::Ask);
    }
    // 只观察 / 关闭：不拦截、不弹窗（拒绝与询问都降级为放行）。
    if (mode_ == AppMode::Observe || mode_ == AppMode::Off) {
        if (v.filter == FilterAction::Deny || v.needsAsk) {
            v.filter = FilterAction::Allow;
            v.needsAsk = false;
            v.degraded = true;
        }
    }
    if (set_ && set_->ObserveOnly() && v.filter == FilterAction::Deny) {
        v.filter = FilterAction::Allow;
        v.degraded = true;
    }
    return v;
}

bool Engine::PendingAt(std::size_t i, PromptReq* out) const {
    if (i >= pending_.size() || !out) return false;
    *out = pending_[i];
    return true;
}

void Engine::AutoDecide(FlowVerdict* v) {
    if (!v || !v->needsAsk) return;
    // 只有只观察/关闭模式会把询问降级为放行；其余模式下询问（无论是规则里的“询问”还是
    // Alert 模式的默认询问）都应弹窗，规则动作优先于模式默认。
    if (mode_ == AppMode::Observe || mode_ == AppMode::Off) {
        v->filter = FilterAction::Allow;
        v->needsAsk = false;
        v->degraded = true;
    }
}

void Engine::Ask(const FlowEvent& ev, std::uint64_t nowTick) {
    if (pending_.size() >= pendingCap_) DropOldestPending(nowTick);
    PromptReq req;
    req.token = nextToken_++;
    req.flow = ev.flow;
    req.path = ev.path;
    req.host = ev.flow.host;
    req.deadlineTick = nowTick + askTimeoutMs_;
    pending_.push_back(req);
    if (prompts_) prompts_->TryPush(req);
    if (hooks_.onAsk) hooks_.onAsk(req);
}

void Engine::DropOldestPending(std::uint64_t nowTick) {
    PromptReq oldest = pending_.front();
    pending_.erase(pending_.begin());
    if (backend_) backend_->Resolve(oldest.token, FilterAction::Deny);
    cache_.Insert(FlowKey(oldest.flow), FilterAction::Deny, SSN_INVALID_ID,
                  nowTick + kDenyCooloffMs);
    SSN_LOGW("pending overflow, forced deny token=%llu cap=%zu",
             static_cast<unsigned long long>(oldest.token), pendingCap_);
}

}  // namespace ssn
