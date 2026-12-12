// WinBackend 的批捕获与逐包解析路径，与 win_backend.cpp 属同一个类。
// b8：新增 SetDns 后，出站连接建 FlowEvent 时用 DNS/SNI 表填 flow.host，
// 域名规则和弹窗显示随之生效；未挂表时行为与 b7 完全一致。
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
            if (!running_.load(std::memory_order_acquire)) break;  // Stop() 已关闭句柄
            if (e == ERROR_INSUFFICIENT_BUFFER) continue;
            if (e == ERROR_NO_DATA || e == ERROR_PIPE_NOT_CONNECTED ||
                e == ERROR_OPERATION_ABORTED)
                break;
            SSN_LOGW("recvex err=%lu", static_cast<unsigned long>(e));
            if (!stop_.Wait(50)) break;  // 有界退避，绝不空转
            continue;
        }
        std::size_t n = (addrLen > 0) ? (addrLen / sizeof(WINDIVERT_ADDRESS)) : 1;
        if (n > SSN_BATCH_PKTS) n = SSN_BATCH_PKTS;
        // 批次靠官方推荐的 ppNext/pNextLen 遍历，不依赖批头内部布局，也不手工偏移包头。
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
    // 非 IPv4 或没有传输层头：不认识的一律放行，宁可漏拦也不掐断系统。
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
    if (drop) { ++dropHeld_; return; }  // 已判定拒绝：不回注，重传同样静默丢
    if (known) { Inject(pkt, len, a); return; }  // 含 SSN_PID_PENDING：已扣住，不再重复弹窗
    std::uint32_t pid = 0;
    QueryOwnerPid(proto, laddr, sport, raddr, dport, &pid);
    const AppMode m = mode_.load(std::memory_order_relaxed);
    // 网络层没有连接状态：TCP 认 SYN 且非 ACK；UDP 每个包看起来都一样，
    // 该四元组在 PidCache 里查不到就按首包处理，后续包会命中 PENDING/ALLOW。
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
    // DNS/SNI 表命中才填 host：Lookup 自带锁与过期检查，拿不到就留空显示裸 IP。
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
        if (flows_) flows_->TryPush(ev);  // 决策全在 core，后端只搬运事实
        if (held) flowsSeen_.fetch_add(1, std::memory_order_relaxed);
    }
    // 池满时先放行报文：日志与规则照常记录，不能因为拦截额度耗尽而卡死网络。
    if (!held) Inject(pkt, len, a);
}

// 要求调用方持有 heldMu_。data 自持有，不指向会复用的批缓冲。
bool WinBackend::Hold(const void* pkt, unsigned len, const WINDIVERT_ADDRESS* a, std::uint64_t fk,
                      std::uint32_t pid, std::uint64_t now) {
    if (!pkt || !a || len == 0 || len > SSN_MAX_PKT) return false;
    if (FindHeld(fk) >= 0) return true;  // 同流已扣住，不重复入池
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
