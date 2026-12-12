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

class DnsSnoop;  // src/net/dns_snoop.hï¼ä»æéåç½®å£°æ

constexpr std::size_t SSN_HELD_CAP = 256;
constexpr std::size_t SSN_BATCH_PKTS = 16;
constexpr std::size_t SSN_MAX_PKT = 1536;
constexpr std::uint64_t SSN_HELD_TTL_MS = 22000ull;  // å¿é¡» > Engine ç askTimeoutMs
constexpr std::uint32_t SSN_PID_DENY_MARK = 0xFFFFFFFFu;  // ç¼å­å½ä¸­å³éé»ä¸¢å¼
constexpr std::uint32_t SSN_PID_PENDING = 0xFFFFFFFEu;    // å·²æ£ä½ï¼ç¦æ­¢éå¤å¼¹çª
constexpr std::uint64_t SSN_FLOW_PID_TTL = 300000ull;  // å·²æ¾è¡æµçååç»æå¶ TTL
constexpr std::uint64_t SSN_FLOW_DENY_TTL = 60000ull;  // å·²æç»æµçéé»ä¸¢å¼çªå£

// WinDivert ç IP å­æ®µæ¯ç½ç»å­èåºï¼core éç Ipv4 ç»ä¸æä¸»æºå­èåºå­å¨ã
// ç«¯å£/åè®®å·åçãèªå·±å®ç°ï¼é¿å ntohs æ ws2_32.lib æè¿ä¾èµã
inline std::uint32_t SsnNetToHost(std::uint32_t v) {
    return (v << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
}
inline std::uint16_t SsnNtoHs(std::uint16_t v) {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}

// æ£åæ± ç´¢å¼é®ãè£éå±æ¿ PromptReq/FlowEvent éç Flow ä¹è½ç®åºåä¸ä¸ªå¼ï¼
// å æ­¤ä¸ä¾èµ WinDivert åé¨å¥æå°±è½ç²¾ç¡®éæ¾è¢«æ£ä½çæ¥æã
inline std::uint64_t HeldKeyFromFlow(const Flow& f) {
    return FlowTupleKey(static_cast<std::uint8_t>(f.proto), f.laddr, f.lport, f.raddr,
                        f.rport);
}

// è¢«æ£ä½ç­å¾å³ç­çåå§æ¥æãdata èªææï¼ä¸æå RecvEx çæ¹ç¼å²ã
struct HeldPkt {
    std::uint64_t flowKey = 0;
    std::uint64_t expire = 0;
    std::uint32_t pid = 0;
    std::uint16_t len = 0;
    std::uint8_t decision = 0;  // 0=å¾å® 1=æ¾è¡ 2=ä¸¢å¼
    WINDIVERT_ADDRESS addr;     // åæ ·ä¿å­ï¼æ¾è¡æ¶æåä¸è·¯å¾åæ³¨
    unsigned char data[SSN_MAX_PKT];
};

// WinDivert 2.2 åç«¯ãä»æ¦æª IPv4 åºç« TCP/UDPï¼IPv6 ä¸å¾æ¾è¡ã
// æå¼å¤±è´¥ï¼æ ç®¡çå / ç¼º dll / é©±å¨è¢«æ¦ï¼åªç½®ç¶æå¹¶è¿åï¼ä¸æä¸å´©ã
//
// éæ¾è·¯å¾ï¼æ¥ææ flowKeyï¼å½ä¸åäºåç»åå¸ï¼ç´¢å¼ãè£éå±å¨å¼¹çªåºç°æ¶è°ç¨ä¸æ¬¡
// BindToken(req.token, HeldKeyFromFlow(req.flow))ï¼æ¥å£éç Resolve(token) å°±è½ç²¾ç¡®
// å½ä¸­ Engine çç­å¤/è¶æ¶/æº¢åºä¸æ¡è·¯å¾ï¼æªç»å®æ¶åªè®¡ lateResolve_ï¼ç± TTL ååºã
// æ¥æå¨ holdTtlMs_ åä»æªæ¶å°å³ç­åæä¸¢å¼å¤çï¼ä¸ Engine çè¶æ¶æç»ä¸è´ï¼ã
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
    // æä¸ DNS åæ¢è¡¨åï¼åºç«é¦åå»º FlowEvent æ¶å¡« flow.hostï¼ååè§å/å¼¹çªçæï¼ã
    void SetDns(DnsSnoop* dns);
    void SetHeldTtlMs(std::uint64_t ms) { holdTtlMs_ = (ms > 1000ull) ? ms : SSN_HELD_TTL_MS; }
    bool IsAvailable() const { return available_; }
    std::uint64_t HeldNow() const { return heldCount_.load(std::memory_order_relaxed); }

private:
    BackendState OpenHandle(std::string* why);
    void ThreadMain();
    // åå¤´ç± ThreadMain éç WinDivertHelperParsePacket ä¸æ¬¡æ§è§£æå¥½åä¼ è¿æ¥ï¼
    // æ¬ç±»åé¨ä¸åæå·¥åç§» IP å¤´é¿åº¦ãip ä¸ºç©ºè¡¨ç¤ºé IPv4ï¼ç´æ¥æ¾è¡ã
    void OnPacket(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a,
                  const PWINDIVERT_IPHDR ip, const PWINDIVERT_TCPHDR th,
                  const PWINDIVERT_UDPHDR uh);
    void ReleaseExpired(std::uint64_t now);
    // ä»¥ä¸ä¸ä¸ªå½æ°è¦æ±è°ç¨æ¹å·²ææ heldMu_ã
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
