// WfpBackend 的 filter/blob 增删与 token 释放（与 win_wfp.cpp、win_wfp_event.cpp
// 属同一个类）。FWPM 结构体只出现在 .cpp：头文件里全部抹成 void*。
// 字段名已对照 mingw fwpmtypes.h：FWPM_FILTER0.action 是 FWPM_ACTION0（含 .type），
// FWP_BYTE_BLOB 是 Size/Data（大写），weight 用 FWP_EMPTY 交给 sublayer 排序。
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

#include <cstdlib>
#include <cstring>

#include "log.h"
#include "rules.h"

namespace ssn {
namespace {

constexpr std::size_t kMaxApps = 4096;          // apps_ 表项上限，超出按冷却逐出
constexpr std::uint64_t kAskCooloffMs = 60000;  // 拒绝后重问窗口，对齐 engine kDenyCooloffMs

typedef DWORD (*FnFilterAdd)(HANDLE, const FWPM_FILTER0*, PSECURITY_DESCRIPTOR, UINT64*);
typedef DWORD (*FnFilterDel)(HANDLE, UINT64);
typedef void (*FnFreeMemory)(void**);
typedef DWORD (*FnGetAppId)(LPCWSTR, FWP_BYTE_BLOB**);

}  // namespace

// permit=false 且 e.blob==nullptr 即无条件兜底块（挂 BLOCK sublayer）。
// AUDIT|LOGGING 标志让 BLOCK 命中产生 CLASSIFY_DROP 事件——这是唯一事件源。
bool WfpBackend::AddFilterLocked(AppEnt& e, bool v4, bool permit, std::uint64_t* idOut) {
    if (engine_ == nullptr) return false;
    FnFilterAdd add = reinterpret_cast<FnFilterAdd>(Fn(kFnFilterAdd));
    FWPM_FILTER0 f;
    std::memset(&f, 0, sizeof(f));
    f.layerKey = v4 ? WfpLayerConnectV4() : WfpLayerConnectV6();
    f.subLayerKey = (e.blob == nullptr) ? WfpBlockSubLayerGuid() : WfpSubLayerGuid();
    f.action.type = permit
                        ? FWP_ACTION_PERMIT
                        : static_cast<FWP_ACTION_TYPE>(FWP_ACTION_BLOCK);
    f.weight.type = FWP_EMPTY;  // sublayer 已决定优先级，filter 不排序
    // BFE 要求 filter 必须有显示名，否则返回 FWP_E_NULL_DISPLAY_NAME(0x80320023)。
    f.displayData.name = const_cast<LPWSTR>(permit ? L"SimpleSnitch allow" : L"SimpleSnitch block");
    FWPM_FILTER_CONDITION0 cond;
    if (e.blob != nullptr) {
        std::memset(&cond, 0, sizeof(cond));
        cond.fieldKey = WfpCondAleAppId();
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        cond.conditionValue.byteBlob = static_cast<FWP_BYTE_BLOB*>(e.blob);  // 常驻，随表项释放
        f.numFilterConditions = 1;
        f.filterCondition = &cond;
    }
    UINT64 id = 0;
    const DWORD rc = add(static_cast<HANDLE>(engine_), &f, nullptr, &id);
    if (rc != ERROR_SUCCESS || id == 0) {
        SSN_LOGW("FwpmFilterAdd0 rc=%lu permit=%d v%d", static_cast<unsigned long>(rc),
                 permit ? 1 : 0, v4 ? 4 : 6);
        return false;
    }
    if (idOut) *idOut = id;
    return true;
}

// 限速节流专用 filter：挂在 PERMIT sublayer 但使用高权重 BLOCK，确保压过同层的
// PERMIT filter；条件可组合 应用（可选）+ 远端端口（可选）+ 远端地址（可选）。
bool WfpBackend::AddPaceFilterLocked(AppEnt& e, bool v4, std::uint16_t rport, const IpAddr& raddr,
                                     std::uint64_t* idOut) {
    if (engine_ == nullptr) return false;
    if (!raddr.IsZero() && (v4 == (raddr.v6 != 0))) return false;
    FnFilterAdd add = reinterpret_cast<FnFilterAdd>(Fn(kFnFilterAdd));
    FWPM_FILTER0 f;
    std::memset(&f, 0, sizeof(f));
    f.layerKey = v4 ? WfpLayerConnectV4() : WfpLayerConnectV6();
    f.subLayerKey = WfpSubLayerGuid();
    f.action.type = static_cast<FWP_ACTION_TYPE>(FWP_ACTION_BLOCK);
    UINT64 weight = 0xFFFFFFFFFFull;
    f.weight.type = FWP_UINT64;
    f.weight.uint64 = &weight;
    f.displayData.name = const_cast<LPWSTR>(L"SimpleSnitch pace");
    FWPM_FILTER_CONDITION0 conds[3];
    std::memset(conds, 0, sizeof(conds));
    int n = 0;
    if (e.blob != nullptr) {
        conds[n].fieldKey = WfpCondAleAppId();
        conds[n].matchType = FWP_MATCH_EQUAL;
        conds[n].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conds[n].conditionValue.byteBlob = static_cast<FWP_BYTE_BLOB*>(e.blob);
        ++n;
    }
    if (rport != 0) {
        conds[n].fieldKey = WfpCondIpRemotePort();
        conds[n].matchType = FWP_MATCH_EQUAL;
        conds[n].conditionValue.type = FWP_UINT16;
        conds[n].conditionValue.uint16 = rport;
        ++n;
    }
    FWP_BYTE_ARRAY16 addr16;
    std::memset(&addr16, 0, sizeof(addr16));
    if (!raddr.IsZero()) {
        conds[n].fieldKey = WfpCondIpRemoteAddress();
        conds[n].matchType = FWP_MATCH_EQUAL;
        if (v4) {
            std::uint32_t v = 0;
            std::memcpy(&v, raddr.b, 4);  // 网络序字节直接作为 FWP_UINT32
            conds[n].conditionValue.type = FWP_UINT32;
            conds[n].conditionValue.uint32 = v;
        } else {
            std::memcpy(addr16.byteArray16, raddr.b, 16);
            conds[n].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            conds[n].conditionValue.byteArray16 = &addr16;
        }
        ++n;
    }
    f.numFilterConditions = static_cast<UINT32>(n);
    f.filterCondition = n > 0 ? conds : nullptr;
    UINT64 id = 0;
    const DWORD rc = add(static_cast<HANDLE>(engine_), &f, nullptr, &id);
    if (rc != ERROR_SUCCESS || id == 0) {
        SSN_LOGW("FwpmFilterAdd0 pace rc=%lu v%d rport=%u", static_cast<unsigned long>(rc),
                 v4 ? 4 : 6, static_cast<unsigned>(rport));
        return false;
    }
    if (idOut) *idOut = id;
    return true;
}

bool WfpBackend::AddPolicyFilterLocked(AppEnt& e, bool v4, int prefix, const std::uint8_t* addr,
                                        bool allow, int priority, std::uint64_t* idOut) {
    if (engine_ == nullptr) return false;
    FnFilterAdd add = reinterpret_cast<FnFilterAdd>(Fn(kFnFilterAdd));
    FWPM_FILTER0 f;
    std::memset(&f, 0, sizeof(f));
    f.layerKey = v4 ? WfpLayerConnectV4() : WfpLayerConnectV6();
    f.subLayerKey = WfpSubLayerGuid();
    f.action.type = allow ? FWP_ACTION_PERMIT : static_cast<FWP_ACTION_TYPE>(FWP_ACTION_BLOCK);
    // 同 sublayer 内按显式权重仲裁：开关基线 < 特定 IP 拒绝 < 特定 IP 放行 < 限速节流。
    std::uint64_t weight = 0x10000ull + static_cast<std::uint64_t>(priority < 0 ? 0 : priority) * 0x10000ull;
    f.weight.type = FWP_UINT64;
    f.weight.uint64 = &weight;
    f.displayData.name = const_cast<LPWSTR>(allow ? L"SimpleSnitch policy allow"
                                                  : L"SimpleSnitch policy block");
    FWPM_FILTER_CONDITION0 conds[2];
    std::memset(conds, 0, sizeof(conds));
    int n = 0;
    if (e.blob != nullptr) {
        conds[n].fieldKey = WfpCondAleAppId();
        conds[n].matchType = FWP_MATCH_EQUAL;
        conds[n].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conds[n].conditionValue.byteBlob = static_cast<FWP_BYTE_BLOB*>(e.blob);
        ++n;
    }
    FWP_V4_ADDR_AND_MASK am4;
    FWP_V6_ADDR_AND_MASK am6;
    std::memset(&am4, 0, sizeof(am4));
    std::memset(&am6, 0, sizeof(am6));
    if (prefix >= 0 && addr != nullptr) {
        conds[n].fieldKey = WfpCondIpRemoteAddress();
        conds[n].matchType = FWP_MATCH_EQUAL;
        if (v4) {
            if (prefix > 32) prefix = 32;
            std::memcpy(&am4.addr, addr, 4);
            const std::uint32_t hm = (prefix <= 0) ? 0u : (prefix >= 32 ? 0xFFFFFFFFu : (~0u << (32 - prefix)));
            std::uint8_t mb[4] = { static_cast<std::uint8_t>((hm >> 24) & 0xFFu),
                                   static_cast<std::uint8_t>((hm >> 16) & 0xFFu),
                                   static_cast<std::uint8_t>((hm >> 8) & 0xFFu),
                                   static_cast<std::uint8_t>(hm & 0xFFu) };
            std::memcpy(&am4.mask, mb, 4);
            conds[n].conditionValue.type = FWP_V4_ADDR_MASK;
            conds[n].conditionValue.v4AddrMask = &am4;
        } else {
            if (prefix > 128) prefix = 128;
            std::memcpy(am6.addr, addr, 16);
            am6.prefixLength = static_cast<UINT8>(prefix < 0 ? 0 : prefix);
            conds[n].conditionValue.type = FWP_V6_ADDR_MASK;
            conds[n].conditionValue.v6AddrMask = &am6;
        }
        ++n;
    }
    f.numFilterConditions = static_cast<UINT32>(n);
    f.filterCondition = n > 0 ? conds : nullptr;
    UINT64 id = 0;
    const DWORD rc = add(static_cast<HANDLE>(engine_), &f, nullptr, &id);
    if (rc != ERROR_SUCCESS || id == 0) {
        SSN_LOGW("FwpmFilterAdd0 policy rc=%lu v%d prefix=%d allow=%d", static_cast<unsigned long>(rc),
                 v4 ? 4 : 6, prefix, allow ? 1 : 0);
        return false;
    }
    if (idOut) *idOut = id;
    return true;
}

void WfpBackend::DelFilterLocked(std::uint64_t id) {
    if (id == 0 || engine_ == nullptr) return;
    FnFilterDel del = reinterpret_cast<FnFilterDel>(Fn(kFnFilterDelById));
    del(static_cast<HANDLE>(engine_), id);
}

bool WfpBackend::InstallDefaultBlockLocked() {
    if (blockOn_) return true;
    AppEnt tmp;  // blob 为空 → 无条件 BLOCK
    std::uint64_t i4 = 0;
    std::uint64_t i6 = 0;
    if (!AddFilterLocked(tmp, true, false, &i4)) return false;
    if (!AddFilterLocked(tmp, false, false, &i6)) {
        DelFilterLocked(i4);
        return false;
    }
    g4_ = i4;
    g6_ = i6;
    blockOn_ = true;
    return true;
}

void WfpBackend::RemoveDefaultBlockLocked() {
    if (!blockOn_) return;
    DelFilterLocked(g4_);
    DelFilterLocked(g6_);
    g4_ = g6_ = 0;
    blockOn_ = false;
}

void WfpBackend::CopyBlobLocked(AppEnt& e, const void* srcv) {
    if (e.blob != nullptr) return;
    const FWP_BYTE_BLOB* s = static_cast<const FWP_BYTE_BLOB*>(srcv);
    if (s == nullptr || s->size == 0 || s->size > 8192) return;
    FWP_BYTE_BLOB* d = static_cast<FWP_BYTE_BLOB*>(std::malloc(sizeof(FWP_BYTE_BLOB) + s->size));
    if (d == nullptr) return;
    d->size = s->size;
    d->data = reinterpret_cast<UINT8*>(d) + sizeof(FWP_BYTE_BLOB);  // 数据紧跟结构体，一次分配
    std::memcpy(d->data, s->data, s->size);
    e.blob = d;  // 自建副本：BFE 的 blob 回调返回即失效
    e.blobMalloc = true;
}

void WfpBackend::FreeBlobLocked(AppEnt& e) {
    if (e.blob == nullptr) return;
    if (e.blobMalloc) {
        std::free(e.blob);
    } else {
        FnFreeMemory fm = reinterpret_cast<FnFreeMemory>(Fn(kFnFreeMemory));
        void* p = e.blob;
        fm(&p);
    }
    e.blob = nullptr;
    e.blobMalloc = false;
}

// 事件缺 blob 时按 DOS 路径补生成（OnVerdict 路径只有 ev.path 可用）。
bool WfpBackend::GetAppIdBlob(AppEnt& e) {
    if (e.blob != nullptr) return true;
    if (e.wpath.empty()) return false;
    FnGetAppId f = reinterpret_cast<FnGetAppId>(Fn(kFnGetAppId));
    FWP_BYTE_BLOB* raw = nullptr;
    if (f(e.wpath.c_str(), &raw) != ERROR_SUCCESS || raw == nullptr) return false;
    CopyBlobLocked(e, raw);
    FnFreeMemory fm = reinterpret_cast<FnFreeMemory>(Fn(kFnFreeMemory));
    void* p = raw;
    fm(&p);
    return e.blob != nullptr;
}

void WfpBackend::PurgeFiltersLocked() {
    for (std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.begin();
         it != apps_.end(); ++it) {
        DelFilterLocked(it->second.id4);
        DelFilterLocked(it->second.id6);
        FreeBlobLocked(it->second);
    }
    RemoveDefaultBlockLocked();
}

// 只逐出已拒绝（冷却到期优先）的表项；待决与已放行不动。全为待决时允许
// 短暂越界——待决项随弹窗答复很快回收，宁可多占内存也不误删生效中的 filter。
void WfpBackend::EvictLocked() {
    if (apps_.size() <= kMaxApps) return;
    const std::uint64_t now = NowMs();
    for (std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.begin();
         it != apps_.end() && apps_.size() > kMaxApps;) {
        AppEnt& e = it->second;
        const bool gone = e.state == 2 && now - e.sinceMs >= kAskCooloffMs;
        if (!gone) { ++it; continue; }
        DelFilterLocked(e.id4);
        DelFilterLocked(e.id6);
        FreeBlobLocked(e);
        it = apps_.erase(it);
    }
}

// token 收尾。Engine::Answer 会先调这里再调 hooks.onVerdict（→OnVerdict 落
// PERMIT filter），ExpireStuck/DropOldestPending 只调这里——所以此处只做
// 待决计数与状态迁移，放行动作交给 OnVerdict 单通道，避免双计。
void WfpBackend::Resolve(std::uint64_t token, FilterAction action) {
    if (token == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    for (std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.begin();
         it != apps_.end(); ++it) {
        AppEnt& e = it->second;
        if (e.token != token) continue;
        e.token = 0;
        if (e.state == 0) {
            blockedApps_.fetch_sub(1, std::memory_order_relaxed);
            e.state = (action == FilterAction::Allow) ? 1 : 2;
            e.sinceMs = NowMs();
            if (action == FilterAction::Allow) ++permittedApps_;
            else ++dropApps_;
        }
        return;
    }
    ++lateResolve_;
}

void WfpBackend::BindToken(std::uint64_t token, const Flow& flow) {
    if (token == 0 || flow.pathHash == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.find(flow.pathHash);
    if (it != apps_.end() && it->second.state == 0) it->second.token = token;
}

}  // namespace ssn
