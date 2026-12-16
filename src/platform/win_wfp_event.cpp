// WfpBackend 的事件解析、判定落地与模式切换（与 win_wfp.cpp、win_wfp_filter.cpp
// 属同一个类）。FWPM 结构体字段已对照 mingw fwpmtypes.h 逐名核实：
//   FWPM_NET_EVENT_HEADER1 无 pid → 五元组 QueryOwnerPid 反查；
//   FWPM_NET_EVENT1.classifyDrop 为 FWPM_NET_EVENT_CLASSIFY_DROP1*（filterId 在此）；
//   appId 是 FWP_BYTE_BLOB（UTF-16LE 的 NT 设备路径），字段名 Size/Data。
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
#include "win_procinfo.h"

namespace ssn {
namespace {

constexpr std::uint64_t kAskCooloffMs = 60000;  // 拒绝后重问窗口，对齐 engine kDenyCooloffMs
constexpr std::uint64_t kDenyAggMs = 500;      // 黑名单命中的统计聚合窗口

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                        nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

// appId blob → 小写 UTF-8 的 NT 路径（\device\harddiskvolume3\...），作 map 键。
std::string BlobToNtPath(const FWP_BYTE_BLOB* b) {
    if (b == nullptr || b->size < 2 || b->size > 8192) return std::string();
    const int cw = static_cast<int>(b->size / sizeof(wchar_t));
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<LPCWCH>(b->data), cw,
                                        nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<LPCWCH>(b->data), cw, &s[0], n,
                          nullptr, nullptr);
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] >= 'A' && s[i] <= 'Z') s[i] = static_cast<char>(s[i] - 'A' + 'a');
    }
    return s;
}

// 按事件头的地址族填充 Flow 的本地/远端地址（v6 直接拷贝 16 字节网络序）。
inline void FillFlowAddrs(const FWPM_NET_EVENT_HEADER1& h, Flow* f) {
    if (h.ipVersion == FWP_IP_VERSION_V6) {
        f->laddr = IpAddr();
        f->laddr.v6 = 1;
        std::memcpy(f->laddr.b, h.localAddrV6.byteArray16, 16);
        f->raddr = IpAddr();
        f->raddr.v6 = 1;
        std::memcpy(f->raddr.b, h.remoteAddrV6.byteArray16, 16);
    } else {
        f->laddr = IpAddr::FromV4(h.localAddrV4);
        f->raddr = IpAddr::FromV4(h.remoteAddrV4);
    }
}

}  // namespace

// 事件不带 pid：五元组反查拥有进程，补路径/签名/SID。WFP 事件的地址与端口
// 均为主机序，与 Ipv4 约定一致，无需转换。失败只留空字段，绝不弹窗误判。
void WfpBackend::FillProcInfoLocked(AppEnt& e, const void* hdrv) {
    const FWPM_NET_EVENT_HEADER1* h = static_cast<const FWPM_NET_EVENT_HEADER1*>(hdrv);
    if (h == nullptr || e.pid != 0) return;
    std::uint32_t pid = 0;
    bool found = false;
    if (h->ipVersion == FWP_IP_VERSION_V6) {
        found = QueryOwnerPid6(h->ipProtocol, h->localAddrV6.byteArray16, h->localPort,
                               h->remoteAddrV6.byteArray16, h->remotePort, &pid);
    } else {
        found = QueryOwnerPid(h->ipProtocol, h->localAddrV4, h->localPort, h->remoteAddrV4,
                              h->remotePort, &pid);
    }
    if (!found || pid == 0) return;
    ProcInfo pi;
    const std::uint64_t now = NowMs();
    if (!procCache_.Get(pid, now, &pi)) {
        pi = ProcInfo();
        QueryProcInfo(pid, &pi);
        procCache_.Put(pid, pi, SSN_PROC_TTL_MS);
    }
    e.pid = pid;
    if (pi.ok) {  // DOS 路径覆盖 NT 路径显示，规则通配才能命中
        e.pathUtf8 = pi.path;
        e.signature = pi.signature;
        e.ownerSid = pi.ownerSid;
        e.wpath = Utf8ToWide(pi.path);
    }
}

void WfpBackend::PushEventLocked(AppEnt& e, std::uint64_t key, const void* hdrv, bool isNew) {
    const FWPM_NET_EVENT_HEADER1* h = static_cast<const FWPM_NET_EVENT_HEADER1*>(hdrv);
    if (h == nullptr || flows_ == nullptr) return;
    FlowEvent ev;
    ev.flow.proto = (h->ipProtocol == 6) ? Protocol::Tcp : Protocol::Udp;
    FillFlowAddrs(*h, &ev.flow);
    ev.flow.lport = h->localPort;
    ev.flow.rport = h->remotePort;
    ev.flow.pid = e.pid;
    ev.flow.pathHash = key;
    ev.flow.startTick = NowMs();
    ev.flow.direction = Direction::Out;  // WFP 事件不带字节数，tx/rx 保持 0
    ev.path = e.pathUtf8;
    ev.signature = e.signature;
    ev.ownerSid = e.ownerSid;
    ev.isNew = isNew;
    ev.inbound = false;
    flows_->TryPush(ev);
}

// 记录当前模式；兜底块的有无由装配层按“模式 + 规则里是否有询问规则”通过 SetDefaultBlock 控制。
// SilentAllow 下已允许程序保留 PERMIT filter（无害，且切换模式时免重复询问）。
void WfpBackend::SetMode(AppMode mode) {
    mode_.store(mode, std::memory_order_relaxed);
}

void WfpBackend::SetDefaultBlock(bool on) {
    std::lock_guard<std::mutex> lk(mu_);
    if (engine_ == nullptr) return;
    if (on && !blockOn_) {
        if (!InstallDefaultBlockLocked()) SSN_LOGW("wfp install default block failed");
    } else if (!on && blockOn_) {
        RemoveDefaultBlockLocked();
    }
}

void WfpBackend::OnRulesChanged() {
    std::lock_guard<std::mutex> lk(mu_);
    // 规则变化后，之前按旧规则/默认动作被拒的程序需要重新评估：清掉 state=2 的表项，
    // 下次被兜底块拦下时会再次走引擎判定（引擎缓存也在 PublishRules 里失效了）。
    for (std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.begin(); it != apps_.end();) {
        AppEnt& e = it->second;
        if (e.state == 2) {
            DelFilterLocked(e.id4);
            DelFilterLocked(e.id6);
            FreeBlobLocked(e);
            it = apps_.erase(it);
        } else {
            ++it;
        }
    }
}

// 引擎判定 → PERMIT filter（Deny 判定则把待决表项收尾为拒绝，不放行）。
// Answer 路径里 Resolve 已把 state 置 1、计数已清，这里只补 filter；规则/缓存直接
// Allow 的路径（无 Resolve）在此完成全部记账。
void WfpBackend::OnVerdict(const FlowEvent& ev, const FlowVerdict& v) {
    if (ev.flow.pathHash == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (v.filter != FilterAction::Allow) {
        std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.find(ev.flow.pathHash);
        if (it != apps_.end() && it->second.state == 0) {
            it->second.state = 2;
            it->second.sinceMs = NowMs();
            blockedApps_.fetch_sub(1, std::memory_order_relaxed);
            ++dropApps_;
        }
        return;
    }
    AppEnt& e = apps_[ev.flow.pathHash];
    if (e.blob == nullptr) {
        if (e.pathUtf8.empty()) e.pathUtf8 = ev.path;
        if (e.signature.empty()) e.signature = ev.signature;
        if (e.ownerSid.empty()) e.ownerSid = ev.ownerSid;
        if (e.pid == 0) e.pid = ev.flow.pid;
        if (e.wpath.empty()) e.wpath = Utf8ToWide(ev.path);
        if (!GetAppIdBlob(e)) {
            apps_.erase(ev.flow.pathHash);  // 造不出 blob 就留空占位，避免误配
            ++noBlob_;
            return;
        }
    }
    if (e.state == 1 && (e.id4 != 0 || e.id6 != 0)) return;  // 幂等：已有 permit
    DelFilterLocked(e.id4);
    DelFilterLocked(e.id6);
    e.id4 = e.id6 = 0;
    const bool ok4 = AddFilterLocked(e, true, true, &e.id4);
    const bool ok6 = AddFilterLocked(e, false, true, &e.id6);
    if (!ok4 && !ok6) { e.state = 2; e.sinceMs = NowMs(); return; }  // 挂失败按拒绝处理
    if (e.state == 0) blockedApps_.fetch_sub(1, std::memory_order_relaxed);
    e.state = 1;
    e.token = 0;
    ++permittedApps_;
    EvictLocked();
}

// BFE 工作线程入口：blob 拷贝、查表、挂 filter、入环，全程不阻塞不做决策。
void WfpBackend::HandleEvent(const void* evv) {
    if (!running_.load(std::memory_order_acquire) || evv == nullptr) return;
    const FWPM_NET_EVENT1* ev = static_cast<const FWPM_NET_EVENT1*>(evv);
    eventsSeen_.fetch_add(1, std::memory_order_relaxed);
    if (ev->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || ev->classifyDrop == nullptr) return;
    const FWPM_NET_EVENT_HEADER1& h = ev->header;
    if (h.ipVersion != FWP_IP_VERSION_V4 && h.ipVersion != FWP_IP_VERSION_V6) return;
    if (h.ipProtocol != 6 && h.ipProtocol != 17) return;
    if ((h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) == 0) return;
    if ((h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) == 0 || h.appId.size == 0) { ++noBlob_; return; }
    const std::string ntPath = BlobToNtPath(&h.appId);
    const std::uint64_t key = ntPath.empty() ? 0 : HashPathLower(ntPath);
    if (key == 0) { ++noBlob_; return; }
    const AppMode m = mode_.load(std::memory_order_relaxed);
    const bool observeOnly = observeOnly_.load(std::memory_order_relaxed) != 0;
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t fid = ev->classifyDrop->filterId;
    // 兜底块产生的事件走“规则/默认动作 + 询问”流程；黑名单 BLOCK 产生的只记账。
    const bool ownDefault = blockOn_ && (fid == g4_ || fid == g6_);
    if (paceByFilter_.count(fid) != 0) return;  // 限速节流造成的丢弃：不记账不询问
    if (!ownDefault) {
        PushDenyHitLocked(fid, &h);
        return;
    }
    std::unordered_map<std::uint64_t, AppEnt>::iterator it = apps_.find(key);
    if (it != apps_.end()) {
        AppEnt& e = it->second;
        if (e.state == 1) return;
        const std::uint64_t now = NowMs();
        const bool reask = (e.state == 2 || (e.state == 0 && e.token == 0)) &&
                           now - e.sinceMs >= kAskCooloffMs;
        // 默认放行/默认拒绝下，已拒绝的程序保持阻断；只有 Alert（默认询问）或
        // SilentAllow 下存在询问规则时，冷却到期后才重新交给引擎评估。
        if (!reask || (m != AppMode::Alert && m != AppMode::SilentAllow)) return;
        e.state = 0;
        e.sinceMs = now;
        ++blockedApps_;
        PushEventLocked(e, key, &h, false);
        return;
    }
    AppEnt e;
    e.pathUtf8 = ntPath;  // 反查失败时至少显示 NT 路径
    CopyBlobLocked(e, &h.appId);
    FillProcInfoLocked(e, &h);
    e.sinceMs = NowMs();
    const bool observe = observeOnly || m == AppMode::Observe || m == AppMode::Off;
    if (blockOn_ && !observe) {
        // 兜底块在位（Alert / SilentDeny / 有询问规则的 SilentAllow）：新程序交给引擎，
        // 由“已设规则优先、未命中按模式默认”决定放行、拒绝或弹窗询问。
        e.state = 0;
        ++blockedApps_;
        PushEventLocked(e, key, &h, true);
    } else if (AddFilterLocked(e, true, true, &e.id4)) {
        // 兜底块不在位（Observe/Off/无规则默认放行）仍收到 drop = 模式切换竞态：放行收尾。
        AddFilterLocked(e, false, true, &e.id6);
        e.state = 1;
        ++permittedApps_;
    } else {
        e.state = 2;  // 造不出 permit：保守记为拒绝，避免刷屏
        ++dropApps_;
    }
    apps_[key] = std::move(e);
    EvictLocked();
}

// 黑名单 BLOCK filter 命中：进程路径直接取自规则，不必反查连接表（被拒的连接表项
// 多半已消失）。同一程序在 kDenyAggMs 内的多次尝试合并成一条 count=N 的事件，
// 重试风暴时也不会逐条入环。非本程序挂的 filter 一律忽略（Defender/火绒的 drop）。
bool WfpBackend::PushDenyHitLocked(std::uint64_t filterId, const void* hdrv) const {
    std::unordered_map<std::uint64_t, std::string>::const_iterator ref = denyByFilter_.find(filterId);
    if (ref == denyByFilter_.end()) return false;
    DenyAgg& a = denyAgg_[filterId];
    const std::uint64_t now = NowMs();
    if (a.lastMs != 0 && now - a.lastMs < kDenyAggMs) {
        if (a.pending < 0xFFFFu) ++a.pending;
        return true;
    }
    const FWPM_NET_EVENT_HEADER1* h = static_cast<const FWPM_NET_EVENT_HEADER1*>(hdrv);
    FlowEvent ev;
    if (h != nullptr) {
        ev.flow.proto = (h->ipProtocol == 6) ? Protocol::Tcp : Protocol::Udp;
        FillFlowAddrs(*h, &ev.flow);
        ev.flow.lport = h->localPort;
        ev.flow.rport = h->remotePort;
    }
    ev.flow.pathHash = HashPathLower(ref->second);
    ev.flow.startTick = now;
    ev.flow.direction = Direction::Out;
    ev.path = ref->second;
    ev.count = a.pending + 1u;
    ev.denied = true;
    if (flows_ != nullptr) flows_->TryPush(ev);
    a.pending = 0;
    a.lastMs = now;
    return true;
}

void WfpBackend::FlushDenyAggLocked(std::uint64_t nowMs) const {
    for (std::unordered_map<std::uint64_t, DenyAgg>::iterator it = denyAgg_.begin();
         it != denyAgg_.end();) {
        if (denyByFilter_.count(it->first) == 0) {
            it = denyAgg_.erase(it);  // filter 已撤，窗口作废
            continue;
        }
        DenyAgg& a = it->second;
        if (a.pending != 0 && nowMs - a.lastMs >= kDenyAggMs) {
            // 借一次空事件补记：地址已不可得，只有次数有意义。
            FWPM_NET_EVENT_HEADER1 h;
            std::memset(&h, 0, sizeof(h));
            h.ipProtocol = 6;
            PushDenyHitLocked(it->first, &h);
        }
        ++it;
    }
}

void __stdcall WfpEventCb0(void* context, const void* ev) {
    WfpBackend* self = static_cast<WfpBackend*>(context);
    if (self != nullptr) self->HandleEvent(ev);
}

// 黑名单同步：按条件集合做增量——多余的删 filter、新增的挂 BLOCK。
// 默认放行的网络不受影响，只有命中 Deny 规则的程序/IP/端口组合被挡。
void WfpBackend::SyncDenyFilters(const std::vector<DenySpec>& specs) {
    std::lock_guard<std::mutex> lk(mu_);
    if (engine_ == nullptr) return;
    std::unordered_map<std::string, int> want;
    for (const DenySpec& s : specs) {
        if (!s.key.empty()) want[s.key] = 1;
    }
    int removed = 0;
    for (auto it = denies_.begin(); it != denies_.end();) {
        if (want.count(it->first) != 0) {
            ++it;
            continue;
        }
        DelFilterLocked(it->second.id4);
        DelFilterLocked(it->second.id6);
        denyByFilter_.erase(it->second.id4);
        denyByFilter_.erase(it->second.id6);
        denyAgg_.erase(it->second.id4);
        denyAgg_.erase(it->second.id6);
        FreeBlobLocked(it->second);
        it = denies_.erase(it);
        ++removed;
    }
    int added = 0;
    for (const DenySpec& s : specs) {
        if (s.key.empty() || denies_.count(s.key) != 0) continue;
        // 不允许无条件拒绝：至少要有一个条件，否则会拦掉整机网络。
        if (s.appPath.empty() && s.raddr.IsZero() && s.rport == 0) continue;
        AppEnt e;
        if (!s.appPath.empty()) {
            e.pathUtf8 = s.appPath;
            e.wpath = Utf8ToWide(s.appPath);
            if (!GetAppIdBlob(e)) continue;
        }
        // 复用限速的高权重 BLOCK filter：可组合 appId + 远端端口 + 远端地址，优先级压过 PERMIT。
        bool ok4 = false, ok6 = false;
        if (s.raddr.IsZero() || !s.raddr.v6) ok4 = AddPaceFilterLocked(e, true, s.rport, s.raddr, &e.id4);
        if (s.raddr.IsZero() || s.raddr.v6) ok6 = AddPaceFilterLocked(e, false, s.rport, s.raddr, &e.id6);
        if (!ok4 && !ok6) {
            FreeBlobLocked(e);
            continue;
        }
        e.state = 2;
        e.sinceMs = NowMs();
        denyByFilter_[e.id4] = s.appPath;
        if (e.id6 != 0) denyByFilter_[e.id6] = s.appPath;
        denies_.emplace(s.key, std::move(e));
        ++added;
    }
    if (added > 0 || removed > 0)
        SSN_LOGI("wfp deny filters applied total=%zu added=%d removed=%d", denies_.size(), added, removed);
}

// 旧接口保留兼容：只按程序路径下发。
void WfpBackend::SyncDenies(const std::vector<std::string>& paths) {
    std::vector<DenySpec> specs;
    specs.reserve(paths.size());
    for (const std::string& p : paths) {
        if (p.empty()) continue;
        DenySpec s;
        s.key = "p|" + p;
        s.appPath = p;
        specs.push_back(std::move(s));
    }
    SyncDenyFilters(specs);
}

void WfpBackend::ClearNetPoliciesLocked() {
    for (auto& kv : netPolicies_) {
        DelFilterLocked(kv.second.id4);
        DelFilterLocked(kv.second.id6);
        FreeBlobLocked(kv.second);
    }
    netPolicies_.clear();
    policyByFilter_.clear();
}

void WfpBackend::SyncNetPolicies(const std::vector<NetPolicyFilter>& filters) {
    std::lock_guard<std::mutex> lk(mu_);
    if (engine_ == nullptr) return;
    std::unordered_map<std::string, int> want;
    for (const NetPolicyFilter& f : filters) {
        if (!f.key.empty()) want[f.key] = 1;
    }
    int removed = 0;
    for (auto it = netPolicies_.begin(); it != netPolicies_.end();) {
        if (want.count(it->first) != 0) {
            ++it;
            continue;
        }
        DelFilterLocked(it->second.id4);
        DelFilterLocked(it->second.id6);
        policyByFilter_.erase(it->second.id4);
        policyByFilter_.erase(it->second.id6);
        FreeBlobLocked(it->second);
        it = netPolicies_.erase(it);
        ++removed;
    }
    int added = 0;
    for (const NetPolicyFilter& f : filters) {
        if (f.key.empty() || netPolicies_.count(f.key) != 0) continue;
        // 联网控制必须按程序下发；无条件拒绝会变成断网。
        if (f.appPath.empty()) continue;
        AppEnt e;
        e.pathUtf8 = f.appPath;
        e.wpath = Utf8ToWide(f.appPath);
        if (!GetAppIdBlob(e)) continue;
        const bool anyAddr = f.prefix < 0;
        const bool want4 = anyAddr || !f.v6;
        const bool want6 = anyAddr || f.v6;
        bool ok4 = false, ok6 = false;
        if (want4) ok4 = AddPolicyFilterLocked(e, true, anyAddr ? -1 : f.prefix, f.addr, f.allow,
                                               f.priority, &e.id4);
        if (want6) ok6 = AddPolicyFilterLocked(e, false, anyAddr ? -1 : f.prefix, f.addr, f.allow,
                                               f.priority, &e.id6);
        if (!ok4 && !ok6) {
            FreeBlobLocked(e);
            continue;
        }
        e.state = f.allow ? 1 : 2;
        e.sinceMs = NowMs();
        policyByFilter_[e.id4] = f.key;
        if (e.id6 != 0) policyByFilter_[e.id6] = f.key;
        netPolicies_.emplace(f.key, std::move(e));
        ++added;
    }
    if (added > 0 || removed > 0)
        SSN_LOGI("wfp net policies applied total=%zu added=%d removed=%d", netPolicies_.size(), added,
                 removed);
}

void WfpBackend::ClearPacingLocked() {
    for (auto& kv : pacing_) {
        DelFilterLocked(kv.second.id4);
        DelFilterLocked(kv.second.id6);
        FreeBlobLocked(kv.second);
    }
    pacing_.clear();
    paceByFilter_.clear();
}

// 限速节流：按条件集合增量挂/摘 BLOCK filter（应用 / 目标 IP / 端口，可组合）。
void WfpBackend::SyncPacing(const std::vector<PaceSpec>& specs) {
    std::lock_guard<std::mutex> lk(mu_);
    if (engine_ == nullptr) return;
    std::unordered_map<std::string, int> want;
    for (const PaceSpec& s : specs) {
        if (!s.key.empty()) want[s.key] = 1;
    }
    for (auto it = pacing_.begin(); it != pacing_.end();) {
        if (want.count(it->first) != 0) {
            ++it;
            continue;
        }
        DelFilterLocked(it->second.id4);
        DelFilterLocked(it->second.id6);
        paceByFilter_.erase(it->second.id4);
        paceByFilter_.erase(it->second.id6);
        FreeBlobLocked(it->second);
        it = pacing_.erase(it);
    }
    for (const PaceSpec& s : specs) {
        if (s.key.empty() || pacing_.count(s.key) != 0) continue;
        AppEnt e;
        if (!s.appPath.empty()) {
            e.pathUtf8 = s.appPath;
            e.wpath = Utf8ToWide(s.appPath);
            if (!GetAppIdBlob(e)) continue;  // 造不出 appId blob 无法按程序过滤
        }
        bool ok4 = false, ok6 = false;
        if (s.raddr.IsZero() || !s.raddr.v6)
            ok4 = AddPaceFilterLocked(e, true, s.rport, s.raddr, &e.id4);
        if (s.raddr.IsZero() || s.raddr.v6)
            ok6 = AddPaceFilterLocked(e, false, s.rport, s.raddr, &e.id6);
        if (!ok4 && !ok6) {
            FreeBlobLocked(e);
            continue;
        }
        e.state = 2;
        e.sinceMs = NowMs();
        paceByFilter_[e.id4] = s.key;
        if (e.id6 != 0) paceByFilter_[e.id6] = s.key;
        pacing_.emplace(s.key, std::move(e));
    }
}

}  // namespace ssn
