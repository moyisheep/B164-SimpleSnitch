#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

#include "ring.h"
#include "rules.h"
#include "types.h"

namespace ssn {

struct FlowEvent {
    Flow flow;
    std::string path;
    std::string signature;
    std::string ownerSid;
    std::uint64_t bytes = 0;
    std::uint32_t count = 1;  // 本事件代表的连接尝试数（后端按短窗口聚合，避免刷屏时逐条入环查表）
    bool isNew = true;
    bool inbound = false;
    // 后端已拦下的事实（黑名单 BLOCK filter 命中）：引擎只记账，不再匹配规则、不再弹窗。
    bool denied = false;
};

struct PromptReq {
    std::uint64_t token = 0;
    Flow flow;
    std::string path;
    std::string host;
    std::uint64_t deadlineTick = 0;
};

struct BackendInfo {
    BackendState state = BackendState::Stopped;
    BackendCaps caps;
    std::uint64_t pkts = 0;
    std::uint64_t flows = 0;
    std::uint64_t held = 0;
    std::uint64_t dropped = 0;
    std::string error;
};

// 后端只搬运事实，不做决策：决策一律在 core 的 CompiledRules 里完成。
class IFirewallBackend {
public:
    virtual ~IFirewallBackend() = default;

    virtual const char* Name() const = 0;
    virtual BackendCaps Caps() const = 0;
    virtual BackendState State() const = 0;

    // flows/prompts 由 Engine 拥有；后端线程只写不读。
    virtual BackendState Start(const RuleTable* table, Ring<FlowEvent>* flows,
                               Ring<PromptReq>* prompts) = 0;
    virtual void Stop() = 0;

    // token 对应一次 PromptReq；后端据此放行或丢弃被扣住的报文。
    virtual void Resolve(std::uint64_t token, FilterAction action) = 0;
    virtual void SetMode(AppMode mode) = 0;
    virtual void Info(BackendInfo* out) const = 0;

    // 黑名单制后端的规则同步：把当前所有 Deny 规则涉及的程序路径下发。
    // 默认放行的后端（WFP）据此只挂少量 BLOCK filter；扣包后端不关心，空实现。
    virtual void SyncDenies(const std::vector<std::string>& /*paths*/) {}
};

class NullBackend : public IFirewallBackend {
public:
    const char* Name() const override { return "null"; }

    BackendCaps Caps() const override {
        BackendCaps c;
        c.canBlock = false;
        c.hasPidAtDecision = false;
        c.hasRemoteHostname = false;
        c.canPauseFlow = false;
        c.canObserveOnly = true;
        c.needsElevation = false;
        return c;
    }

    BackendState State() const override { return state_.load(std::memory_order_acquire); }

    BackendState Start(const RuleTable*, Ring<FlowEvent>*, Ring<PromptReq>*) override {
        state_.store(BackendState::Ok, std::memory_order_release);
        return BackendState::Ok;
    }

    void Stop() override { state_.store(BackendState::Stopped, std::memory_order_release); }

    void Resolve(std::uint64_t token, FilterAction) override {
        if (token != 0) ++resolved_;
    }

    void SetMode(AppMode mode) override { mode_.store(mode, std::memory_order_relaxed); }

    void Info(BackendInfo* out) const override {
        if (!out) return;
        out->state = State();
        out->caps = Caps();
        out->pkts = pkts_.load(std::memory_order_relaxed);
        out->flows = flows_.load(std::memory_order_relaxed);
        out->held = 0;
        out->dropped = dropped_.load(std::memory_order_relaxed);
        out->error = err_;
    }

    void Fail(const std::string& why, BackendState s) {
        err_ = why;
        state_.store(s, std::memory_order_release);
    }

    // 无驱动降级（例如 ETW 观察）时手动灌计数。
    void Observe(std::uint64_t packets, std::uint64_t flows, std::uint64_t dropped) {
        pkts_.fetch_add(packets, std::memory_order_relaxed);
        flows_.fetch_add(flows, std::memory_order_relaxed);
        dropped_.fetch_add(dropped, std::memory_order_relaxed);
    }

    std::uint64_t Resolved() const { return resolved_.load(std::memory_order_relaxed); }
    AppMode Mode() const { return mode_.load(std::memory_order_relaxed); }

private:
    std::atomic<BackendState> state_{ BackendState::Stopped };
    std::atomic<AppMode> mode_{ AppMode::Observe };
    std::atomic<std::uint64_t> pkts_{ 0 };
    std::atomic<std::uint64_t> flows_{ 0 };
    std::atomic<std::uint64_t> dropped_{ 0 };
    std::atomic<std::uint64_t> resolved_{ 0 };
    std::string err_;
};

inline std::unique_ptr<IFirewallBackend> MakeNullBackend() {
    return std::unique_ptr<IFirewallBackend>(new NullBackend());
}

// 后端不可用时的统一文案，UI 直接显示，不抛异常。
inline const char* BackendStateHint(BackendState s) {
    switch (s) {
    case BackendState::Ok: return "拦截工作中";
    case BackendState::NoPermission: return "需要管理员权限才能拦截，当前仅显示活动连接";
    case BackendState::BackendMissing: return "后端组件缺失（WinDivert 驱动文件或系统 WFP 组件）";
    case BackendState::LoadFailed: return "后端初始化失败，已降级为只观察";
    case BackendState::Unapproved: return "驱动未通过签名策略";
    case BackendState::AlreadyRunning: return "已有实例占用驱动";
    default: return "已停止";
    }
}

}  // namespace ssn
