// WinBackend çæ¹æè·ä¸éåè§£æè·¯å¾ï¼ä¸ win_backend.cpp å±åä¸ä¸ªç±»ã
// b8ï¼æ°å¢ SetDns åï¼åºç«è¿æ¥å»º FlowEvent æ¶ç¨ DNS/SNI è¡¨å¡« flow.hostï¼
// ååè§ååå¼¹çªæ¾ç¤ºéä¹çæï¼æªæè¡¨æ¶è¡ä¸ºä¸ b7 å®å¨ä¸è´ã
#include "win_backend.h"

#include <winsock2.h>
#include <windows.h>

#include <cstring>
#include <vector>

#include "dns_snoop.h"
#include "log.h"

namespace ssn {

void WinBackend::SetDns(DnsSnoop* dns) { dns_ = dns; }

void WinBackend::ThreadMain() {
    std::vector<unsigned char> buf(SSN_BATCH_PKTS * SSN_MAX_PKT);
    std::vector<WINDIVERT_ADDRESS> add(SSN_BATCH_PKTS);
    std::uint64_t sweep = NowMs();
    while (running_.load(std::memory_order_acquire)) {
        UINT recvLen = 0;
        UINT addrLen = static_cast<UINT>(add.size() * sizeof(WINDIVERT_ADDRESS));
        const BOOL ok = WinDivertRecvEx(static_cast<HANDLE>(handle_), buf.data(),
                                        static_cast<UINT>(buf.size()), &recvLen, 0, add.data(),
                                        &addrLen, nullptr);
        if (!ok) {
            const DWORD e = GetLastError();
            if (!running_.load(std::memory_order_acquire)) break;  // Stop() å·²å³é­å¥æ
            if (e == ERROR_INSUFFICIENT_BUFFER) continue;
            if (e == ERROR_NO_DATA || e == ERROR_PIPE_NOT_CONNECTED ||
                e == ERROR_OPERATION_ABORTED)
                break;
            SSN_LOGW("recvex err=%lu", static_cast<unsigned long>(e));
            if (!stop_.Wait(50)) break;  // æçéé¿ï¼ç»ä¸ç©ºè½¬
            continue;
        }
        std::size_t n = (addrLen > 0) ? (addrLen / sizeof(WINDIVERT_ADDRESS)) : 1;
        if (n > SSN_BATCH_PKTS) n = SSN_BATCH_PKTS;
        // æ¹æ¬¡é å®æ¹æ¨èç ppNext/pNextLen éåï¼ä¸ä¾èµæ¹å¤´åé¨å¸å±ï¼ä¹ä¸æå·¥åç§»åå¤´ã
        void* p = buf.data();
        unsigned len = recvLen;
        const WINDIVERT_ADDRESS* a = add.data();
        for (std::size_t i = 0; i < n && p != nullptr && len > 0; ++i, ++a) {
            void* next = nullptr;
            unsigned nextLen = 0;
            PWINDIVERT_IPHDR ip = nullptr;
            PWINDIVERT_IPV6HDR ip6 = nullptr;
            PWINDIVERT_TCPHDR th = nullptr;
            PWINDIVERT_UDPHDR uh = nullptr;
            if (!WinDivertHelperParsePacket(p, len, &ip, &ip6, nullptr, nullptr, nullptr, &th, &uh,
                                            nullptr, nullptr, &next, &nextLen)) {
                ++badPkt_;
                break;
            }
            OnPacket(p, len, a, ip, th, uh);
            p = next;
            len = nextLen;
        }
        pktsSeen_.fetch_add(n, std::memory_order_relaxed);
        const std::uint64_t now = NowMs();
        if (now - sweep >= 250ull) {
            sweep = now;
            ReleaseExpired(now);
        }
    }
    running_.store(false, std::memory_order_release);
}

void WinBackend::OnPacket(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a,
                          const PWINDIVERT_IPHDR ip, const PWINDIVERT_TCPHDR th,
                          const PWINDIVERT_UDPHDR uh) {
    if (!pkt || !a || len == 0) { ++badPkt_; return; }
    // é IPv4 ææ²¡æä¼ è¾å±å¤´ï¼ä¸è®¤è¯çä¸å¾æ¾è¡ï¼å®å¯æ¼æ¦ä¹ä¸ææ­ç³»ç»ã
    if (!ip || (!th && !uh)) { Inject(pkt, len, a); return; }
    const bool tcp = (th != nullptr);
    const std::uint8_t proto = tcp ? 6 : 17;
    const std::uint16_t sport = tcp ? SsnNtoHs(th->SrcPort) : SsnNtoHs(uh->SrcPort);
    const std::uint16_t dport = tcp ? SsnNtoHs(th->DstPort) : SsnNtoHs(uh->DstPort);
    const Ipv4 laddr = SsnNetToHost(ip->SrcAddr);
    const Ipv4 raddr = SsnNetToHost(ip->DstAddr);
    const std::uint64_t fk = FlowTupleKey(proto, laddr, sport, raddr, dport);
    const std::uint64_t now = NowMs();
    bool known = false, drop = false;
    {
        std::lock_guard<std::mutex> lk(heldMu_);
        std::uint32_t cpid = 0;
        if (pidCache_.Get(fk, now, &cpid)) {
            known = true;
            drop = (cpid == SSN_PID_DENY_MARK);
        }
    }
    if (drop) { ++dropHeld_; return; }  // å·²å¤å®æç»ï¼ä¸åæ³¨ï¼éä¼ åæ ·éé»ä¸¢
    if (known) { Inject(pkt, len, a); return; }  // å« SSN_PID_PENDINGï¼å·²æ£ä½ï¼ä¸åéå¤å¼¹çª
    std::uint32_t pid = 0;
    QueryOwnerPid(proto, laddr, sport, raddr, dport, &pid);
    const AppMode m = mode_.load(std::memory_order_relaxed);
    // ç½ç»å±æ²¡æè¿æ¥ç¶æï¼TCP è®¤ SYN ä¸é ACKï¼UDP æ¯ä¸ªåçèµ·æ¥é½ä¸æ ·ï¼
    // è¯¥ååç»å¨ PidCache éæ¥ä¸å°å°±æé¦åå¤çï¼åç»­åä¼å½ä¸­ PENDING/ALLOWã
    const bool first = tcp ? (th->Syn && !th->Ack) : true;
    const bool blocking = !sniff_ && !observeOnly_.load(std::memory_order_relaxed);
    if (m == AppMode::Off || !blocking || !first) { Inject(pkt, len, a); return; }
    ProcInfo pi;
    bool cached = false;
    {
        std::lock_guard<std::mutex> lk(heldMu_);
        cached = procCache_.Get(pid, now, &pi);
    }
    if (!cached) {
        pi = ProcInfo();
        QueryProcInfo(pid, &pi);
        std::lock_guard<std::mutex> lk(heldMu_);
        procCache_.Put(pid, pi, SSN_PROC_TTL_MS);
    }
    FlowEvent ev;
    ev.flow.proto = tcp ? Protocol::Tcp : Protocol::Udp;
    ev.flow.laddr = laddr;
    ev.flow.lport = sport;
    ev.flow.raddr = raddr;
    ev.flow.rport = dport;
    ev.flow.pid = pid;
    ev.flow.pathHash = HashPathLower(pi.path);
    ev.flow.startTick = now;
    ev.flow.txBytes = len;
    ev.flow.direction = a->Outbound ? Direction::Out : Direction::In;
    ev.path = pi.path;
    ev.signature = pi.signature;
    ev.ownerSid = pi.ownerSid;
    ev.bytes = len;
    ev.isNew = true;
    ev.inbound = !a->Outbound;
    // DNS/SNI è¡¨å½ä¸­æå¡« hostï¼Lookup èªå¸¦éä¸è¿ææ£æ¥ï¼æ¿ä¸å°å°±çç©ºæ¾ç¤ºè£¸ IPã
    if (dns_ != nullptr) dns_->Lookup(raddr, &ev.flow.host);
    bool held = false;
    {
        std::lock_guard<std::mutex> lk(heldMu_);
        if (m == AppMode::SilentAllow) {
            pidCache_.Put(fk, pid ? pid : 1u, SSN_FLOW_PID_TTL);
        } else if (m == AppMode::SilentDeny) {
            pidCache_.Put(fk, SSN_PID_DENY_MARK, SSN_FLOW_DENY_TTL);
        } else {
            held = Hold(pkt, len, a, fk, pid, now);
            pidCache_.Put(fk, SSN_PID_PENDING, holdTtlMs_);
        }
        if (flows_) flows_->TryPush(ev);  // å³ç­å¨å¨ coreï¼åç«¯åªæ¬è¿äºå®
        if (held) flowsSeen_.fetch_add(1, std::memory_order_relaxed);
    }
    // æ± æ»¡æ¶åæ¾è¡æ¥æï¼æ¥å¿ä¸è§åç§å¸¸è®°å½ï¼ä¸è½å ä¸ºæ¦æªé¢åº¦èå°½èå¡æ­»ç½ç»ã
    if (!held) Inject(pkt, len, a);
}

// è¦æ±è°ç¨æ¹ææ heldMu_ãdata èªææï¼ä¸æåä¼å¤ç¨çæ¹ç¼å²ã
bool WinBackend::Hold(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a, std::uint64_t fk,
                      std::uint32_t pid, std::uint64_t now) {
    if (!pkt || !a || len == 0 || len > SSN_MAX_PKT) return false;
    if (FindHeld(fk) >= 0) return true;  // åæµå·²æ£ä½ï¼ä¸éå¤å¥æ± 
    if (held_.size() >= SSN_HELD_CAP) return false;
    held_.push_back(HeldPkt());
    HeldPkt& e = held_.back();
    e.flowKey = fk;
    e.pid = pid;
    e.expire = now + holdTtlMs_;
    e.decision = 0;
    e.addr = *a;
    e.len = static_cast<std::uint16_t>(len);
    std::memcpy(e.data, pkt, len);
    heldCount_.store(held_.size(), std::memory_order_relaxed);
    return true;
}

}  // namespace ssn
