#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <thread>
#include <vector>

#include "backend.h"
#include "ring.h"
#include "types.h"
#include "win_procinfo.h"
#include "windivert.h"

namespace ssn {

class DnsSnoop;  // src/net/dns_snoop.h，仅指针前置声明

constexpr std::size_t SSN_HELD_CAP = 256;
constexpr std::size_t SSN_BATCH_PKTS = 16;
constexpr std::size_t SSN_MAX_PKT = 1536;
constexpr std::uint64_t SSN_HELD_TTL_MS = 22000ull;  // 必须 > Engine 的 askTimeoutMs
constexpr std::uint32_t SSN_PID_DENY_MARK = 0xFFFFFFFFu;  // 缓存命中即静默丢弃
constexpr std::uint32_t SSN_PID_PENDING = 0xFFFFFFFEu;    // 已扣住，禁止重复弹窗
constexpr std::uint64_t SSN_FLOW_PID_TTL = 300000ull;  // 已放行流的四元组抑制 TTL
constexpr std::uint64_t SSN_FLOW_DENY_TTL = 60000ull;  // 已拒绝流的静默丢弃窗口

// WinDivert 的 IP 字段是网络字节序，core 里的 Ipv4 统一按主机字节序存储。
// 端口/协议号同理。自己实现，避免 ntohs 把 ws2_32.lib 拖进依赖。
inline std::uint32_t SsnNetToHost(std::uint32_t v) {
    return (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
inline std::uint16_t SsnNtoHs(std::uint16_t v) {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}

// 扣包池索引键。装配层拿 PromptReq/FlowEvent 里的 Flow 也能算出同一个值，
// 因此不依赖 WinDivert 内部句柄就能精确释放被扣住的报文。
inline std::uint64_t HeldKeyFromFlow(const Flow& f) {
    return FlowTupleKey(static_cast<std::uint8_t>(f.proto), f.laddr, f.lport, f.raddr,
                        f.rport);
}

// 被扣住等待决策的原始报文。data 自持有，不指向 RecvEx 的批缓冲。
struct HeldPkt {
    std::uint64_t flowKey = 0;
    std::uint64_t expire = 0;
    std::uint32_t pid = 0;
    std::uint16_t len = 0;
    std::uint8_t decision = 0;  // 0=待定 1=放行 2=丢弃
    WINDIVERT_ADDRESS addr;     // 原样保存，放行时按同一路径回注
    unsigned char data[SSN_MAX_PKT];
};

// WinDivert 2.2 后端。仅拦截 IPv4 出站 TCP/UDP，IPv6 一律放行。
// 打开失败（无管理员 / 缺 dll / 驱动被拦）只置状态并返回，不抛不崩。
//
// 释放路径：报文按 flowKey（归一化五元组哈希）索引。装配层在弹窗出现时调用一次
// BindToken(req.token, HeldKeyFromFlow(req.flow))，接口里的 Resolve(token) 就能精确
// 命中 Engine 的答复/超时/溢出三条路径；未绑定时只计 lateResolve_，由 TTL 兜底。
// 报文在 holdTtlMs_ 后仍未收到决策则按丢弃处理（与 Engine 的超时拒绝一致）。
class WinBackend : public IFirewallBackend {
public:
    WinBackend();
    ~WinBackend() override;

    WinBackend(const WinBackend&) = delete;
    WinBackend& operator=(const WinBackend&) = delete;

    const char* Name() const override { return "windivert"; }
    BackendCaps Caps() const override;
    BackendState State() const override { return state_.load(std::memory_order_acquire); }

    BackendState Start(const RuleTable* table, Ring<FlowEvent>* flows,
                       Ring<PromptReq>* prompts) override;
    void Stop() override;
    void Resolve(std::uint64_t token, FilterAction action) override;
    void SetMode(AppMode mode) override { mode_.store(mode, std::memory_order_relaxed); }
    void Info(BackendInfo* out) const override;

    void ResolveFlow(std::uint64_t flowKey, FilterAction action);
    void BindToken(std::uint64_t token, std::uint64_t flowKey);
    void SetObserveOnly(bool on) { observeOnly_.store(on ? 1 : 0, std::memory_order_relaxed); }
    // 挂上 DNS 嗅探表后，出站首包建 FlowEvent 时填 flow.host（域名规则/弹窗生效）。
    void SetDns(DnsSnoop* dns);
    void SetHeldTtlMs(std::uint64_t ms) { holdTtlMs_ = (ms > 1000ull) ? ms : SSN_HELD_TTL_MS; }
    bool IsAvailable() const { return available_; }
    std::uint64_t HeldNow() const { return heldCount_.load(std::memory_order_relaxed); }

private:
    BackendState OpenHandle(std::string* why);
    void ThreadMain();
    // 包头由 ThreadMain 里的 WinDivertHelperParsePacket 一次性解析好再传进来，
    // 本类内部不再手工偏移 IP 头长度。ip 为空表示非 IPv4，直接放行。
    void OnPacket(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a,
                  const PWINDIVERT_IPHDR ip, const PWINDIVERT_TCPHDR th,
                  const PWINDIVERT_UDPHDR uh);
    void ReleaseExpired(std::uint64_t now);
    // 以下三个函数要求调用方已持有 heldMu_。
    long FindHeld(std::uint64_t flowKey) const;
    bool ReleaseLocked(std::uint64_t flowKey, FilterAction action);
    void FreeAt(std::size_t i);
    bool Hold(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a, std::uint64_t fk,
              std::uint32_t pid, std::uint64_t now);
    void Inject(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a);
    void Fail(const std::string& why, BackendState s);

    void* handle_;
    const RuleTable* table_;
    Ring<FlowEvent>* flows_;
    Ring<PromptReq>* prompts_;
    std::atomic<BackendState> state_;
    std::atomic<AppMode> mode_;
    std::atomic<int> observeOnly_;
    std::atomic<bool> running_;
    std::atomic<std::uint64_t> pktsSeen_;
    std::atomic<std::uint64_t> flowsSeen_;
    std::atomic<std::uint64_t> heldCount_;
    std::atomic<std::uint64_t> dropHeld_;
    std::atomic<std::uint64_t> passHeld_;
    std::atomic<std::uint64_t> lateResolve_;
    std::atomic<std::uint64_t> badPkt_;
    StopSignal stop_;
    std::thread th_;
    mutable std::mutex heldMu_;
    std::vector<HeldPkt> held_;
    std::unordered_map<std::uint64_t, std::uint64_t> tokenMap_;
    PidCache pidCache_;
    ProcInfoCache procCache_;
    DnsSnoop* dns_ = nullptr;
    std::string err_;
    bool available_;
    bool sniff_;
    std::uint64_t holdTtlMs_;
};

std::unique_ptr<IFirewallBackend> MakeWinBackend();

}  // namespace ssn
