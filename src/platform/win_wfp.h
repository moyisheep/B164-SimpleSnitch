#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "backend.h"
#include "ring.h"
#include "types.h"
#include "win_procinfo.h"  // ProcInfoCache 作为成员需要完整类型

// guiddef.h 的标签名，前置声明后本头文件不依赖任何 Windows/FWP SDK 头。
struct _GUID;

namespace ssn {

// API 槽位索引：fwpuclnt.dll 全部入口用 LoadLibraryW+GetProcAddress 动态取，
// 不链接导入库，规避不同 Windows SDK 的声明差异（表见 win_wfp.cpp kFnNames）。
enum WfpFn {
    kFnEngineOpen = 0, kFnEngineClose, kFnProviderAdd, kFnSubLayerAdd, kFnFilterAdd,
    kFnFilterGetById, kFnFilterDelById, kFnFreeMemory, kFnGetAppId,
    kFnEventSub0, kFnEventUnsub0, kFnCount
};

// 固定 GUID（win_wfp.cpp 定义；层/条件用 MS 官方值手抄，避免为 SDK 的
// extern const GUID 去链接 fwpuclnt.lib）。发布后不可更换，否则残留旧版孤儿 filter。
const struct _GUID& WfpProviderGuid();
const struct _GUID& WfpSubLayerGuid();      // PERMIT 专用，weight 0xFFFF
const struct _GUID& WfpBlockSubLayerGuid(); // 兜底 BLOCK 专用，weight 0x8000
const struct _GUID& WfpLayerConnectV4();
const struct _GUID& WfpLayerConnectV6();
const struct _GUID& WfpCondAleAppId();
const struct _GUID& WfpCondIpRemotePort();
const struct _GUID& WfpCondIpRemoteAddress();

// 传给 FwpmNetEventSubscribe0 的回调（win_wfp_event.cpp 定义，转发 HandleEvent）。
// 事件参数抹成 void* 保持头文件不依赖 SDK；win_wfp.cpp 挂订阅时
// reinterpret_cast 回 void (CALLBACK*)(void*, const FWPM_NET_EVENT1*)。
void __stdcall WfpEventCb0(void* context, const void* ev);

// WFP 后端（唯一后端）：不加载任何第三方内核驱动，全部走系统自带
// fwpuclnt.dll / BFE。
//
// 决策模式 = PromptMode::BlockThenAsk。机制（注意与"逐连接扣包"不同，
// WFP 用户态 API 无法暂停单个连接）：
//   1) Alert/SilentDeny 时在 FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6 各挂一条
//      无条件兜底 BLOCK（weight 最低）；
//   2) 未放行程序的连接被兜底块拦下即产生 CLASSIFY_DROP net 事件（带
//      appId/pid/五元组），入环交给引擎做规则匹配与弹窗；
//   3) 弹窗出现时该程序的连接已被拒（应用侧 WSAEACCES/超时），不是扣在半路；
//   4) 允许→按 FWPM_CONDITION_ALE_APP_ID 挂高 weight 的 PERMIT filter 顶掉
//      兜底块，后续连接立即放行；拒绝→不挂 permit，冷却窗口后再问；
//   5) 规则/缓存判定（装配层 hooks.onVerdict → OnVerdict）同样落成 PERMIT
//      filter，否则预存规则永远不生效、开机全被兜底块拦死。
// 没有扣包池（canHoldSyn=false）；engine.cpp 不读 caps，引擎侧零改动。
//
// 会话置 FWPM_SESSION_FLAG_DYNAMIC：即使进程崩溃，filter 随引擎句柄自动清除，
// 不会残留把人断网；Stop() 仍显式逐个删 filter，双保险防泄漏。
// 非管理员 FwpmEngineOpen0 返回 ERROR_ACCESS_DENIED → NoPermission，
// 由 UI 顶部横幅提示降级（订阅同样需要管理员，没有可用的观察通道）。
// 事件缺 appId/路径时只计数不弹窗，绝不因取不到键就误判。
class WfpBackend : public IFirewallBackend {
public:
    WfpBackend();
    ~WfpBackend() override;

    WfpBackend(const WfpBackend&) = delete;
    WfpBackend& operator=(const WfpBackend&) = delete;

    const char* Name() const override { return "wfp"; }
    BackendCaps Caps() const override;
    BackendState State() const override { return state_.load(std::memory_order_acquire); }

    BackendState Start(const RuleTable* table, Ring<FlowEvent>* flows,
                       Ring<PromptReq>* prompts) override;
    void Stop() override;
    void Resolve(std::uint64_t token, FilterAction action) override;
    // Alert/SilentDeny 挂兜底 BLOCK，SilentAllow/Observe/Off 摘除（事件 TU 实现）。
    void SetMode(AppMode mode) override;
    void Info(BackendInfo* out) const override;

    // 弹窗出现时的 token 桥接。WFP 决策粒度是按程序（filter 按 appId），
    // 所以绑 flow.pathHash 对应表项，而不是 WinBackend 的五元组 HeldKeyFromFlow。
    void BindToken(std::uint64_t token, const Flow& flow);
    // 引擎判定回调（装配层 hooks.onVerdict 转发）：把规则/缓存判定落成
    // PERMIT filter。缺了它，预存规则永远不生效——所有连接都会被兜底 BLOCK 拦死。
    void OnVerdict(const FlowEvent& ev, const FlowVerdict& v);
    // 黑名单制：默认放行（不挂兜底块），把可落成 filter 的 Deny 规则（程序/IP/端口，可组合）挂成 BLOCK filter。
    void SyncDenies(const std::vector<std::string>& paths) override;
    void SyncDenyFilters(const std::vector<DenySpec>& specs) override;
    void SetDefaultBlock(bool on) override;
    void OnRulesChanged() override;
    // 应用 / 目标 / 端口限速节流：按条件集合增量挂/摘 BLOCK filter（事件只丢弃不记账）。
    void SyncPacing(const std::vector<PaceSpec>& specs) override;
    void SyncNetPolicies(const std::vector<NetPolicyFilter>& filters) override;
    void ClearPacingLocked();
    void ClearNetPoliciesLocked();
    // 严格模式（Ask/Deny 全拦）才挂无条件兜底块；默认关，否则默认拒绝会直接断网。
    void SetObserveOnly(bool on) { observeOnly_.store(on ? 1 : 0, std::memory_order_relaxed); }
    bool IsAvailable() const { return available_.load(std::memory_order_relaxed); }

    // BFE 回调线程入口：只做 map 查找 + 挂 filter + 入环，绝不阻塞、不做决策。
    // 参数实为 const FWPM_NET_EVENT1*，抹成 void* 使本头不依赖 SDK。
    void HandleEvent(const void* ev);

private:
    // 一个程序一条表项。blob 常驻到表项删除（filter 条件引用它，释放即失效）。
    struct AppEnt {
        std::wstring wpath;
        std::string pathUtf8;
        std::string signature;
        std::string ownerSid;
        std::uint32_t pid = 0;
        void* blob = nullptr;  // FWP_BYTE_BLOB*；blobMalloc=自建副本用 free()，否则 BFE 的用 FwpmFreeMemory
        bool blobMalloc = false;
        std::uint64_t id4 = 0;  // 已挂 PERMIT filter 的 id（v4/v6），0=无
        std::uint64_t id6 = 0;
        int state = 0;          // 0=待决弹窗 1=已放行 2=已拒绝（冷却）
        std::uint64_t token = 0;  // 正在询问的引擎 token，0=无
        std::uint64_t sinceMs = 0;
    };

    void* Fn(int idx) const { return api_[idx]; }
    // 三 TU 分工（FWPM 结构体只出现在 .cpp）：
    // win_wfp.cpp=生命周期/订阅/工厂；win_wfp_filter.cpp=filter/blob CRUD+Resolve；
    // win_wfp_event.cpp=事件解析/SetMode/OnVerdict。
    bool AddFilterLocked(AppEnt& e, bool v4, bool permit, std::uint64_t* idOut);
    // 限速节流专用：PERMIT sublayer + 高权重 BLOCK，可按远端端口/远端地址附加条件。
    bool AddPaceFilterLocked(AppEnt& e, bool v4, std::uint16_t rport, const IpAddr& raddr,
                             std::uint64_t* idOut);
    bool AddPolicyFilterLocked(AppEnt& e, bool v4, int prefix, const std::uint8_t* addr, bool allow,
                               int priority, std::uint64_t* idOut);
    void DelFilterLocked(std::uint64_t id);
    bool InstallDefaultBlockLocked();
    void RemoveDefaultBlockLocked();
    void CopyBlobLocked(AppEnt& e, const void* src);  // src 实为 const FWP_BYTE_BLOB*
    void FreeBlobLocked(AppEnt& e);
    void PurgeFiltersLocked();
    void EvictLocked();
    std::unordered_map<std::string, AppEnt> denies_;  // 黑名单条目（按路径字符串）
    std::unordered_map<std::string, AppEnt> pacing_;  // 限速节流条目（按路径字符串）
    std::unordered_map<std::uint64_t, std::string> paceByFilter_;  // filterId -> 节流程序路径
    std::unordered_map<std::string, AppEnt> netPolicies_;  // 联网控制策略条目（按过滤条件 key）
    std::unordered_map<std::uint64_t, std::string> policyByFilter_;  // filterId -> 策略 key
    // 黑名单 BLOCK filter 的命中记账：此前只认兜底块的 filterId，黑名单模式（默认）下
    // 被拦连接完全不进统计。按 filterId 反查程序路径，短窗口聚合后入环（denied=true）。
    // mutable：Info() 是 const 接口，顺带把聚合窗口内剩余次数补记进统计。
    mutable std::unordered_map<std::uint64_t, std::string> denyByFilter_;  // filterId -> 程序路径
    struct DenyAgg {                                   // 每个 filterId 一个聚合窗口
        std::uint32_t pending = 0;
        std::uint64_t lastMs = 0;
    };
    mutable std::unordered_map<std::uint64_t, DenyAgg> denyAgg_;
    // 返回 true 表示该事件属于黑名单 filter（已记账或已并入聚合窗口）。
    bool PushDenyHitLocked(std::uint64_t filterId, const void* hdr) const;
    void FlushDenyAggLocked(std::uint64_t nowMs) const;  // 流量停下后把窗口内剩余次数补进统计
    bool strict_ = false;                             // 严格模式：挂无条件兜底块
    bool GetAppIdBlob(AppEnt& e);  // 仅事件缺 blob 时按 DOS 路径兜底生成
    // hdr 实为 const FWPM_NET_EVENT_HEADER1*：事件不带 pid，五元组反查补齐。
    void FillProcInfoLocked(AppEnt& e, const void* hdr);
    // hdr 实为 const FWPM_NET_EVENT_HEADER1*，同样抹成 void*。
    void PushEventLocked(AppEnt& e, std::uint64_t key, const void* hdr, bool isNew);
    void Fail(const std::string& why, BackendState s);

    void* api_[kFnCount];
    void* engine_;  // HANDLE
    void* sub0_;    // FwpmNetEventSubscribe0 订阅句柄
    std::uint64_t g4_, g6_;  // 兜底 BLOCK 的 filterId：CLASSIFY_DROP 只认这两个来源
    bool blockOn_;           // 兜底块当前是否在位
    mutable std::mutex mu_;  // 串行化回调线程与 UI 线程对 apps_/engine_ 的访问
    std::unordered_map<std::uint64_t, AppEnt> apps_;  // pathHash -> 表项
    ProcInfoCache procCache_;  // pid -> 签名/SID（拒绝重问窗口用 sinceMs）
    const RuleTable* table_;
    Ring<FlowEvent>* flows_;
    Ring<PromptReq>* prompts_;
    std::atomic<BackendState> state_;
    std::atomic<AppMode> mode_;
    std::atomic<int> observeOnly_;
    std::atomic<bool> available_;
    std::atomic<bool> running_;
    std::atomic<std::uint64_t> eventsSeen_;
    std::atomic<std::uint64_t> blockedApps_;   // 当前待决弹窗的程序数
    std::atomic<std::uint64_t> permittedApps_;
    std::atomic<std::uint64_t> dropApps_;      // 决策为拒绝（保留兜底块）的程序数
    std::atomic<std::uint64_t> lateResolve_;
    std::atomic<std::uint64_t> noBlob_;        // 缺 appId/路径被跳过的事件数
    std::string err_;
};

// 装配层工厂：始终返回 WFP 后端（系统自带，免驱动）。
std::unique_ptr<IFirewallBackend> CreateBackend();

}  // namespace ssn
