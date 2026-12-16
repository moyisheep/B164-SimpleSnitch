// WfpBackend 生命周期：动态加载 fwpuclnt.dll、引擎会话、provider/sublayer、
// 事件订阅、统计快照、工厂。filter/blob CRUD 与 token 释放在 win_wfp_filter.cpp，
// 事件解析与判定落地在 win_wfp_event.cpp（同类三 TU）。
#include "win_wfp.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include <cstdio>
#include <cstring>

#include "log.h"
#include "rules.h"

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10  // rpcndr.h 的值，windows.h 不保证带入
#endif

namespace ssn {
namespace {

// 自建 provider 与两个 sublayer：PERMIT 权重拉满、BLOCK 权重居中，保证
// "已允许"永远压过兜底块，且都先于第三方（含 Defender/火绒）的 sublayer。
// 发布后 GUID 不可更换，否则残留旧版孤儿 filter。
const GUID kProvider = {0x8f3b2c61, 0x2a5e, 0x4f07,
                        {0x9c, 0x14, 0x3d, 0xa8, 0x6b, 0x5f, 0x21, 0x09}};
const GUID kSubLayer = {0x51c7a9d4, 0x7b32, 0x4e8a,
                        {0xb6, 0x0d, 0x27, 0xf1, 0x49, 0x8c, 0x30, 0x62}};
const GUID kBlockSub = {0x2e9d41f8, 0x6c07, 0x4b2a,
                        {0x8f, 0x53, 0x1b, 0x7e, 0xc4, 0x90, 0x3a, 0x65}};
// 层/条件为 MS 官方值手抄（wireguard-windows 与 openvpn 源码交叉验证；
// 初稿曾误抄 ALE_FLOW_ESTABLISHED 与 ALE_USER_ID，本地请再对一遍 SDK）。
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 = c38d57d1-05a7-4c33-904f-7fbceee60e82
const GUID kLayerV4 = {0xc38d57d1, 0x05a7, 0x4c33,
                       {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
// FWPM_LAYER_ALE_AUTH_CONNECT_V6 = 4a72393b-319f-44bc-84c3-ba54dcb3b6b4
const GUID kLayerV6 = {0x4a72393b, 0x319f, 0x44bc,
                       {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
// FWPM_CONDITION_ALE_APP_ID = d78e1e87-8644-4ea5-9437-d809ecefc971
const GUID kCondAppId = {0xd78e1e87, 0x8644, 0x4ea5,
                         {0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}};
// FWPM_CONDITION_IP_REMOTE_PORT = c35a604d-d22b-4e1a-91b4-68f674ee674b
const GUID kCondRemotePort = {0xc35a604d, 0xd22b, 0x4e1a,
                              {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
// FWPM_CONDITION_IP_REMOTE_ADDRESS = b235ae9a-1d64-49b8-a44c-5ff3d9095045
const GUID kCondRemoteAddr = {0xb235ae9a, 0x1d64, 0x49b8,
                              {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};

typedef DWORD (*FnEngineOpen)(HANDLE*, DWORD, PSECURITY_DESCRIPTOR, const FWPM_SESSION0*, HANDLE*);
typedef DWORD (*FnEngineClose)(HANDLE);
typedef DWORD (*FnProviderAdd)(HANDLE, const GUID*, const FWPM_PROVIDER0*, UINT32);
typedef DWORD (*FnSubLayerAdd)(HANDLE, const FWPM_SUBLAYER0*, UINT32);
// 订阅无层选择参数（已对照 MS 文档）：全系统 drop 事件都进回调，
// 由 HandleEvent 按 classifyDrop->filterId 过滤出我们兜底块产生的那些。
typedef DWORD (*FnEventSub)(HANDLE, const FWPM_NET_EVENT_SUBSCRIPTION0*,
                            void (CALLBACK*)(void*, const FWPM_NET_EVENT1*), void*, HANDLE*);
typedef DWORD (*FnEventUnsub)(HANDLE, HANDLE);

// 单个 BFE 调用的 SEH 包装：函数体内不能有需要析构的 C++ 对象（否则 C2712）。
// 安全软件注入（HIPS/沙箱 DLL）可能让 BFE 调用内部抛 AV，兜住后按失败处理即可。
DWORD SafeProviderAdd(void* fn, HANDLE eng, const GUID* key, const FWPM_PROVIDER0* p) {
    DWORD rc = ERROR_UNHANDLED_EXCEPTION;
    __try {
        rc = reinterpret_cast<FnProviderAdd>(fn)(eng, key, p, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        rc = ERROR_UNHANDLED_EXCEPTION;
    }
    return rc;
}

DWORD SafeSubLayerAdd(void* fn, HANDLE eng, const FWPM_SUBLAYER0* s) {
    DWORD rc = ERROR_UNHANDLED_EXCEPTION;
    __try {
        rc = reinterpret_cast<FnSubLayerAdd>(fn)(eng, s, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        rc = ERROR_UNHANDLED_EXCEPTION;
    }
    return rc;
}

DWORD SafeEngineClose(void* fn, HANDLE eng) {
    DWORD rc = ERROR_UNHANDLED_EXCEPTION;
    __try {
        rc = reinterpret_cast<FnEngineClose>(fn)(eng);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        rc = ERROR_UNHANDLED_EXCEPTION;
    }
    return rc;
}

const char* const kFnNames[kFnCount] = {
    "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmProviderAdd0", "FwpmSubLayerAdd0",
    "FwpmFilterAdd0", "FwpmFilterGetById0", "FwpmFilterDeleteById0", "FwpmFreeMemory0",
    "FwpmGetAppIdFromFileName0", "FwpmNetEventSubscribe0", "FwpmNetEventUnsubscribe0"};

DWORD SafeEventSub(void* fn, HANDLE eng, const FWPM_NET_EVENT_SUBSCRIPTION0* sub, void* ctx,
                   HANDLE* out) {
    DWORD rc = ERROR_UNHANDLED_EXCEPTION;
    __try {
        rc = reinterpret_cast<FnEventSub>(fn)(
            eng, sub,
            reinterpret_cast<void (CALLBACK*)(void*, const FWPM_NET_EVENT1*)>(&WfpEventCb0), ctx,
            out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        rc = ERROR_UNHANDLED_EXCEPTION;
        if (out) *out = nullptr;
    }
    return rc;
}

// 任一入口缺失即整体判不可用：半残的函数表比干净的失败更难排查。
bool LoadWfpApi(void** slots, const char** missOut) {
    HMODULE m = LoadLibraryW(L"fwpuclnt.dll");
    if (m == nullptr) {
        if (missOut) *missOut = "fwpuclnt.dll";
        return false;
    }
    for (int i = 0; i < kFnCount; ++i) {
        slots[i] = reinterpret_cast<void*>(::GetProcAddress(m, kFnNames[i]));
        if (slots[i] == nullptr) {
            if (missOut) *missOut = kFnNames[i];
            return false;
        }
    }
    return true;  // 故意不 FreeLibrary：回调线程可能仍在 fwpuclnt 内
}

}  // namespace

const _GUID& WfpProviderGuid() { return kProvider; }
const _GUID& WfpSubLayerGuid() { return kSubLayer; }
const _GUID& WfpBlockSubLayerGuid() { return kBlockSub; }
const _GUID& WfpLayerConnectV4() { return kLayerV4; }
const _GUID& WfpLayerConnectV6() { return kLayerV6; }
const _GUID& WfpCondAleAppId() { return kCondAppId; }
const _GUID& WfpCondIpRemotePort() { return kCondRemotePort; }
const _GUID& WfpCondIpRemoteAddress() { return kCondRemoteAddr; }

WfpBackend::WfpBackend()
    : engine_(nullptr),
      sub0_(nullptr),
      g4_(0),
      g6_(0),
      blockOn_(false),
      table_(nullptr),
      flows_(nullptr),
      prompts_(nullptr),
      state_(BackendState::Stopped),
      mode_(AppMode::Alert),
      observeOnly_(0),
      available_(false),
      running_(false),
      eventsSeen_(0),
      blockedApps_(0),
      permittedApps_(0),
      dropApps_(0),
      lateResolve_(0),
      noBlob_(0) {
    std::memset(api_, 0, sizeof(api_));
}

WfpBackend::~WfpBackend() { Stop(); }

BackendCaps WfpBackend::Caps() const {
    BackendCaps c;
    c.canBlock = available_.load(std::memory_order_relaxed);
    c.canHoldSyn = false;  // 无扣包池：弹窗时连接已被兜底块拒绝
    c.promptMode = PromptMode::BlockThenAsk;
    c.hasPidAtDecision = available_.load(std::memory_order_relaxed);
    c.hasRemoteHostname = false;  // 事件只有 IP，靠 DNS 嗅探表补 flow.host
    c.canPauseFlow = false;
    // 兜底块摘掉后连 CLASSIFY_DROP 都没有，WFP 构建没有纯观察通道。
    c.canObserveOnly = false;
    c.needsElevation = true;
    return c;
}

void WfpBackend::Fail(const std::string& why, BackendState s) {
    std::lock_guard<std::mutex> lk(mu_);
    err_ = why;
    state_.store(s, std::memory_order_release);
    available_.store(false, std::memory_order_release);
}

BackendState WfpBackend::Start(const RuleTable* table, Ring<FlowEvent>* flows,
                               Ring<PromptReq>* prompts) {
    if (!table || !flows) return BackendState::LoadFailed;
    if (running_.load(std::memory_order_acquire)) return state_.load(std::memory_order_acquire);
    const char* miss = nullptr;
    if (!LoadWfpApi(api_, &miss)) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "fwpuclnt 入口缺失: %s", miss ? miss : "?");
        Fail(buf, BackendState::BackendMissing);
        SSN_LOGE("wfp api missing: %s", buf);
        return BackendState::BackendMissing;
    }
    FWPM_SESSION0 session;
    std::memset(&session, 0, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;  // 进程退出（含崩溃）自动清 filter
    FnEngineOpen engOpen = reinterpret_cast<FnEngineOpen>(Fn(kFnEngineOpen));
    HANDLE eng = nullptr;
    DWORD rc = engOpen(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &eng);
    if (rc != ERROR_SUCCESS) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "FwpmEngineOpen0 rc=%lu（需要管理员权限）",
                      static_cast<unsigned long>(rc));
        const BackendState s = (rc == ERROR_ACCESS_DENIED) ? BackendState::NoPermission
                                                           : BackendState::LoadFailed;
        Fail(buf, s);
        SSN_LOGE("wfp degraded: %s", buf);
        return s;
    }
    engine_ = eng;
    // provider/sublayer 失败只记日志：filter 仍可挂，只是归属显示与优先级保证变弱。
    FnProviderAdd provAdd = reinterpret_cast<FnProviderAdd>(Fn(kFnProviderAdd));
    FWPM_PROVIDER0 prov;
    std::memset(&prov, 0, sizeof(prov));
    prov.providerKey = kProvider;
    prov.displayData.name = const_cast<LPWSTR>(L"SimpleSnitch");
    // 安全软件注入（如 aiep/hips）会在 BFE 调用内部触发 AV；这些注册步骤是可选的，
    // 统一用 SEH 兜住，避免一次异常把整个后端拖挂。
    const DWORD prc = SafeProviderAdd(reinterpret_cast<void*>(provAdd), eng, &kProvider, &prov);
    if (prc != ERROR_SUCCESS) SSN_LOGW("FwpmProviderAdd0 rc=%lu（可选步骤，忽略）", static_cast<unsigned long>(prc));

    FnSubLayerAdd subAdd = reinterpret_cast<FnSubLayerAdd>(Fn(kFnSubLayerAdd));
    FWPM_SUBLAYER0 sl;
    std::memset(&sl, 0, sizeof(sl));
    sl.subLayerKey = kSubLayer;
    sl.displayData.name = const_cast<LPWSTR>(L"SimpleSnitch");
    sl.weight = 0xFFFF;  // PERMIT 层：压过一切 block
    const DWORD slRc = SafeSubLayerAdd(reinterpret_cast<void*>(subAdd), eng, &sl);
    if (slRc != ERROR_SUCCESS) SSN_LOGW("FwpmSubLayerAdd0 rc=%lu", static_cast<unsigned long>(slRc));
    FWPM_SUBLAYER0 slB = sl;  // BLOCK 层：低于 PERMIT，兜底块永远可被顶掉
    slB.subLayerKey = kBlockSub;
    slB.weight = 0x8000;
    SafeSubLayerAdd(reinterpret_cast<void*>(subAdd), eng, &slB);
    // 订阅失败 = 完全没有事件来源，直接判不可用（不做假启动）。
    FnEventSub evSub = reinterpret_cast<FnEventSub>(Fn(kFnEventSub0));
    FWPM_NET_EVENT_SUBSCRIPTION0 sub;
    std::memset(&sub, 0, sizeof(sub));
    HANDLE sh = nullptr;
    rc = SafeEventSub(reinterpret_cast<void*>(evSub), eng, &sub, this, &sh);
    if (rc != ERROR_SUCCESS || sh == nullptr) {
        // 非管理员：EngineOpen 可能成功，但加子层/订阅事件会被拒（rc=5）。
        // 归为"无权限"而不是笼统的"加载失败"，界面才能给出正确指引。
        const BackendState s = (rc == ERROR_ACCESS_DENIED) ? BackendState::NoPermission
                                                           : BackendState::LoadFailed;
        char buf[128];
        std::snprintf(buf, sizeof(buf), "FwpmNetEventSubscribe0 rc=%lu%s",
                      static_cast<unsigned long>(rc),
                      (s == BackendState::NoPermission) ? "（需要管理员权限）" : "");
        reinterpret_cast<FnEngineClose>(Fn(kFnEngineClose))(eng);
        engine_ = nullptr;
        Fail(buf, s);
        SSN_LOGE("wfp subscribe failed: %s", buf);
        return s;
    }
    sub0_ = sh;
    table_ = table;
    flows_ = flows;
    prompts_ = prompts;
    bool bOn = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        apps_.clear();
        netPolicies_.clear();
        policyByFilter_.clear();
        procCache_.Clear();
        err_.clear();
        g4_ = g6_ = 0;
        blockOn_ = false;
        // 黑名单制：默认不挂兜底块（否则等于断网），只有 strict 模式才全拦。
        bOn = blockOn_;
    }
    eventsSeen_.store(0, std::memory_order_relaxed);
    blockedApps_.store(0, std::memory_order_relaxed);
    permittedApps_.store(0, std::memory_order_relaxed);
    dropApps_.store(0, std::memory_order_relaxed);
    lateResolve_.store(0, std::memory_order_relaxed);
    noBlob_.store(0, std::memory_order_relaxed);
    available_.store(true, std::memory_order_release);
    state_.store(BackendState::Ok, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    SSN_LOGI("wfp started dynamicSession=1 defaultBlock=%d", bOn ? 1 : 0);
    return BackendState::Ok;
}

void WfpBackend::Stop() {
    running_.store(false, std::memory_order_release);
    // 先退订再拿锁：FwpmNetEventUnsubscribe0 会等待在途回调返回，
    // 若持锁调用会与回调线程的 lock 互等成死锁。
    if (engine_ != nullptr && sub0_ != nullptr) {
        FnEventUnsub evUnsub = reinterpret_cast<FnEventUnsub>(Fn(kFnEventUnsub0));
        evUnsub(static_cast<HANDLE>(engine_), static_cast<HANDLE>(sub0_));
        sub0_ = nullptr;
    }
    std::lock_guard<std::mutex> lk(mu_);
    if (engine_ != nullptr) {
        PurgeFiltersLocked();  // 删兜底块 + 逐程序 filter、释放 blob，双保险防泄漏
        ClearPacingLocked();
        ClearNetPoliciesLocked();
        FnEngineClose engClose = reinterpret_cast<FnEngineClose>(Fn(kFnEngineClose));
        engClose(static_cast<HANDLE>(engine_));
        engine_ = nullptr;
    }
    apps_.clear();  // Purge 已清；双保险（Start 失败半途退出时也保证空表）
    g4_ = g6_ = 0;
    blockOn_ = false;
    available_.store(false, std::memory_order_release);
    blockedApps_.store(0, std::memory_order_relaxed);
    state_.store(BackendState::Stopped, std::memory_order_release);
}

void WfpBackend::Info(BackendInfo* out) const {
    if (!out) return;
    out->state = state_.load(std::memory_order_acquire);
    out->caps = Caps();
    out->pkts = eventsSeen_.load(std::memory_order_relaxed);
    out->flows = eventsSeen_.load(std::memory_order_relaxed);
    out->held = blockedApps_.load(std::memory_order_relaxed);  // UI 语义：已阻断待决策
    out->dropped = dropApps_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(mu_);
    out->error = err_;
    // UI 每 500ms 取一次快照，顺带把聚合窗口里剩余的拦截次数补进统计。
    FlushDenyAggLocked(NowMs());
}

std::unique_ptr<IFirewallBackend> CreateBackend() {
    return std::unique_ptr<IFirewallBackend>(new WfpBackend());
}

}  // namespace ssn
