#pragma once

#include <cstdint>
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

// 限速节流条件：应用（可选）+ 远端端口（可选）+ 远端地址（可选），三者可组合。
struct PaceSpec {
    std::string key;       // 唯一键，如 "app:path" / "ip:1.2.3.4" / "port:443"
    std::string appPath;   // 非空表示限定该程序
    std::uint16_t rport = 0;  // 非 0 表示限定远端端口
    IpAddr raddr;             // 非零表示限定远端地址
};

// 联网控制策略：一条可下发的 WFP 过滤条件（程序 + 可选远端地址/网段）。
// prefix < 0 表示不限定远端地址；priority 越大越优先（放行 > 拒绝 > 开关）。
struct NetPolicyFilter {
    std::string key;
    std::string appPath;
    bool v6 = false;
    std::uint8_t addr[16] = { 0 };
    int prefix = -1;  // <0 任意地址；v4 0..32；v6 0..128
    bool allow = false;
    int priority = 0;  // 0=开关基线 1=特定 IP 拒绝 2=特定 IP 放行
};

// 黑名单模式下的拒绝规则条件：应用（可选）+ 远端地址（可选）+ 远端端口（可选），三者可组合。
// 三者全空表示无条件拒绝（不支持，调用方必须避免下发，否则会变成断网）。
struct DenySpec {
    std::string key;       // 唯一键（规则 id + 条件），用于增量同步
    std::string appPath;   // 非空表示限定该程序（完整路径，用于生成 appId blob）
    IpAddr raddr;          // 非零表示限定远端地址（精确匹配）
    std::uint16_t rport = 0;  // 非 0 表示限定远端端口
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
    // 黑名单制后端：把可落成 filter 的 Deny 规则（程序 / 远端 IP / 远端端口，可组合）下发。
    virtual void SyncDenyFilters(const std::vector<DenySpec>& /*specs*/) {}
    // 兜底拦截（对“未被显式放行”的连接一律先拦，再交给引擎按规则/模式默认决定）。
    virtual void SetDefaultBlock(bool /*on*/) {}
    // 规则集变化后通知后端：之前按旧规则被拒的程序需要被重新评估。
    virtual void OnRulesChanged() {}
    // 限速节流：暂时 BLOCK 指定条件（与黑名单独立，不记账），为空表示全部解除。
    virtual void SyncPacing(const std::vector<PaceSpec>& /*specs*/) {}
    // 联网控制策略：按程序下发放行/拒绝 filter（优先级由 NetPolicyFilter::priority 决定）。
    virtual void SyncNetPolicies(const std::vector<NetPolicyFilter>& /*filters*/) {}
};

// 后端不可用时的统一文案，UI 直接显示，不抛异常。
inline const char* BackendStateHint(BackendState s) {
    switch (s) {
    case BackendState::Ok: return "拦截工作中";
    case BackendState::NoPermission: return "需要管理员权限才能拦截，当前仅显示活动连接";
    case BackendState::BackendMissing: return "后端组件缺失（系统 WFP 组件不可用）";
    case BackendState::LoadFailed: return "后端初始化失败，已降级为只观察";
    case BackendState::Unapproved: return "驱动未通过签名策略";
    case BackendState::AlreadyRunning: return "已有实例占用驱动";
    default: return "已停止";
    }
}

}  // namespace ssn
