#include "win_backend.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// winsock2.h 必须早于 windows.h，否则旧 winsock.h 抢先引入导致 AF_INET 未声明。
#include <winerror.h>
#include <winsock2.h>
#include <windows.h>

#include <cstdio>

#include "log.h"
#include "rules.h"

namespace ssn {
namespace {

// 只拦出站 IPv4 TCP/UDP：IPv6 与控制类报文不进用户态，避免误伤系统自身。
const char* const kFilter = "outbound and ip and (tcp or udp) and !loopback";

// WinDivert 官方文档列出的打开失败错误码 → 可降级的后端状态。
BackendState Classify(DWORD e) {
    switch (e) {
        case ERROR_ACCESS_DENIED:
        case ERROR_PRIVILEGE_NOT_HELD:
            return BackendState::NoPermission;
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_MOD_NOT_FOUND:
        case ERROR_BAD_EXE_FORMAT:
        case ERROR_SERVICE_DOES_NOT_EXIST:
            return BackendState::BackendMissing;
        case ERROR_INVALID_IMAGE_HASH:
        case ERROR_DRIVER_BLOCKED:
        case ERROR_INVALID_PARAMETER:
            return BackendState::Unapproved;
        case ERROR_PIPE_BUSY:
        case ERROR_BUSY:
        case ERROR_ALREADY_EXISTS:
            return BackendState::AlreadyRunning;
        default:
            return BackendState::LoadFailed;
    }
}

}  // namespace

WinBackend::WinBackend()
    : handle_(nullptr),
      table_(nullptr),
      flows_(nullptr),
      prompts_(nullptr),
      state_(BackendState::Stopped),
      mode_(AppMode::Alert),
      observeOnly_(0),
      running_(false),
      pktsSeen_(0),
      flowsSeen_(0),
      heldCount_(0),
      dropHeld_(0),
      passHeld_(0),
      lateResolve_(0),
      badPkt_(0),
      available_(false),
      sniff_(false),
      holdTtlMs_(SSN_HELD_TTL_MS) {
    held_.reserve(SSN_HELD_CAP);
}

WinBackend::~WinBackend() { Stop(); }

BackendCaps WinBackend::Caps() const {
    BackendCaps c;
    c.canBlock = available_;
    c.hasPidAtDecision = available_;
    c.hasRemoteHostname = false;  // 网络层拿不到域名，Flow::host 只能留空
    c.canPauseFlow = available_ && !sniff_;
    c.canObserveOnly = true;
    c.needsElevation = true;
    return c;
}

void WinBackend::Fail(const std::string& why, BackendState s) {
    std::lock_guard<std::mutex> lk(heldMu_);
    err_ = why;
    state_.store(s, std::memory_order_release);
    available_ = false;
}

BackendState WinBackend::OpenHandle(std::string* why) {
    const UINT64 flags = observeOnly_.load(std::memory_order_relaxed) ? WINDIVERT_FLAG_SNIFF : 0;
    sniff_ = (flags != 0);
    HANDLE h = WinDivertOpen(kFilter, WINDIVERT_LAYER_NETWORK, 0, flags);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        char buf[128];
        std::snprintf(buf, sizeof(buf), "WinDivertOpen 失败, GetLastError=%lu",
                      static_cast<unsigned long>(e));
        if (why) *why = buf;
        return Classify(e);
    }
    // 队列时间默认 1s：决策要等用户点弹窗，必须留足排队时间。
    WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_TIME, 5000);
    WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
    handle_ = h;
    if (why) why->clear();
    return BackendState::Ok;
}

BackendState WinBackend::Start(const RuleTable* table, Ring<FlowEvent>* flows,
                               Ring<PromptReq>* prompts) {
    if (!table || !flows) return BackendState::LoadFailed;
    if (running_.load(std::memory_order_acquire)) return state_.load(std::memory_order_acquire);
    std::string why;
    const BackendState s = OpenHandle(&why);
    if (s != BackendState::Ok) {
        Fail(why, s);  // 只降级不崩溃：上层按 BackendStateHint 显示中文原因
        SSN_LOGE("windivert degraded: %s", why.c_str());
        return s;
    }
    table_ = table;
    flows_ = flows;
    prompts_ = prompts;
    {
        std::lock_guard<std::mutex> lk(heldMu_);
        held_.clear();
        tokenMap_.clear();
        pidCache_.Clear();
        procCache_.Clear();
        err_.clear();
    }
    pktsSeen_.store(0, std::memory_order_relaxed);
    flowsSeen_.store(0, std::memory_order_relaxed);
    stop_.Reset();
    available_ = true;
    state_.store(BackendState::Ok, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    try {
        th_ = std::thread(&WinBackend::ThreadMain, this);
    } catch (...) {
        running_.store(false, std::memory_order_release);
        WinDivertClose(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
        Fail("捕获线程创建失败", BackendState::LoadFailed);
        return BackendState::LoadFailed;
    }
    SSN_LOGI("windivert started sniff=%d", sniff_ ? 1 : 0);
    return BackendState::Ok;
}

void WinBackend::Stop() {
    if (running_.exchange(false)) {
        stop_.Stop();
        // 关闭句柄会让阻塞中的 WinDivertRecvEx 立即返回失败，线程靠 running_ 退出。
        if (handle_ != nullptr) WinDivertClose(static_cast<HANDLE>(handle_));
    }
    if (th_.joinable()) th_.join();
    std::lock_guard<std::mutex> lk(heldMu_);
    held_.clear();
    tokenMap_.clear();
    heldCount_.store(0, std::memory_order_relaxed);
    state_.store(BackendState::Stopped, std::memory_order_release);
}

long WinBackend::FindHeld(std::uint64_t flowKey) const {
    for (std::size_t i = 0; i < held_.size(); ++i)
        if (held_[i].flowKey == flowKey) return static_cast<long>(i);
    return -1;
}

void WinBackend::FreeAt(std::size_t i) {
    if (i >= held_.size()) return;
    if (i + 1 < held_.size()) held_[i] = held_.back();  // 无序池，O(1) 移除
    held_.pop_back();
    heldCount_.store(held_.size(), std::memory_order_relaxed);
}

// 要求调用方持有 heldMu_。返回 false 表示该流没有扣住的报文（已释放或从未扣住）。
bool WinBackend::ReleaseLocked(std::uint64_t flowKey, FilterAction action) {
    const long idx = FindHeld(flowKey);
    if (idx < 0) return false;
    const std::size_t i = static_cast<std::size_t>(idx);
    if (action == FilterAction::Deny) {
        pidCache_.Put(flowKey, SSN_PID_DENY_MARK, SSN_FLOW_DENY_TTL);
        FreeAt(i);  // 不回注即静默掐断，靠 TCP 重传超时体现"被拦"
        ++dropHeld_;
        return true;
    }
    const std::uint32_t pid = held_[i].pid;
    pidCache_.Put(flowKey, pid ? pid : 1u, SSN_FLOW_PID_TTL);
    Inject(held_[i].data, held_[i].len, &held_[i].addr);
    FreeAt(i);
    ++passHeld_;
    return true;
}

void WinBackend::ResolveFlow(std::uint64_t flowKey, FilterAction action) {
    std::lock_guard<std::mutex> lk(heldMu_);
    if (!ReleaseLocked(flowKey, action)) ++lateResolve_;
}

void WinBackend::BindToken(std::uint64_t token, std::uint64_t flowKey) {
    if (token == 0 || flowKey == 0) return;
    std::lock_guard<std::mutex> lk(heldMu_);
    if (tokenMap_.size() > 4096) tokenMap_.clear();  // 有界，绝不无界增长
    tokenMap_[token] = flowKey;
}

void WinBackend::Resolve(std::uint64_t token, FilterAction action) {
    std::lock_guard<std::mutex> lk(heldMu_);
    std::unordered_map<std::uint64_t, std::uint64_t>::iterator it = tokenMap_.find(token);
    if (it == tokenMap_.end()) { ++lateResolve_; return; }
    const std::uint64_t fk = it->second;
    tokenMap_.erase(it);
    if (!ReleaseLocked(fk, action)) ++lateResolve_;
}

// 超时未答复按丢弃处理，与 Engine::ExpireStuck 的拒绝语义保持一致。
void WinBackend::ReleaseExpired(std::uint64_t now) {
    std::lock_guard<std::mutex> lk(heldMu_);
    for (std::size_t i = 0; i < held_.size();) {
        if (held_[i].expire > now) { ++i; continue; }
        const std::uint64_t fk = held_[i].flowKey;
        FreeAt(i);
        pidCache_.Put(fk, SSN_PID_DENY_MARK, SSN_FLOW_DENY_TTL);
        ++dropHeld_;
    }
}

void WinBackend::Inject(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a) {
    if (!pkt || len == 0 || !a) return;
    if (sniff_) return;  // 复制模式下原包已自行出栈，回注会造成重复发包
    WINDIVERT_ADDRESS addr = *a;
    // 2.2 签名：(handle, pPacket, packetLen, pSendLen, pAddr)，地址在第 5 个参数。
    if (!WinDivertSend(static_cast<HANDLE>(handle_), pkt, static_cast<UINT>(len), nullptr,
                       &addr)) {
        ++badPkt_;
    }
}

void WinBackend::Info(BackendInfo* out) const {
    if (!out) return;
    out->state = state_.load(std::memory_order_acquire);
    out->caps = Caps();
    out->pkts = pktsSeen_.load(std::memory_order_relaxed);
    out->flows = flowsSeen_.load(std::memory_order_relaxed);
    out->held = heldCount_.load(std::memory_order_relaxed);
    out->dropped = dropHeld_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(heldMu_);
    out->error = err_;
}

std::unique_ptr<IFirewallBackend> MakeWinBackend() {
    return std::unique_ptr<IFirewallBackend>(new WinBackend());
}

}  // namespace ssn
