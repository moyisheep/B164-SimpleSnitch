#include "etw_net.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <evntcons.h>
#include <evntrace.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace ssn {
namespace {

// Microsoft-Windows-Kernel-Network 提供者与关键字。
// 事件：10 TCPv4 发送 / 11 TCPv4 接收 / 12 UDPv4 发送 / 13 UDPv4 接收
//       14~17 为对应 IPv6 版本。
// 负载（v4）：PID(4) size(4) daddr(4) saddr(4) dport(2) sport(2) = 20 字节；
// 地址为网络字节序。
const GUID kNetProvider = { 0x7dd42a49, 0x5329, 0x4832,
                            { 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88 } };
constexpr ULONG kKeywordIpv4 = 0x10;
constexpr ULONG kKeywordIpv6 = 0x20;
constexpr wchar_t kSessionName[] = L"SimpleSnitchNetTrace";

std::uint32_t Swap32(std::uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}
std::uint16_t Swap16(std::uint16_t v) {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}

std::vector<char> MakeProps() {
    const std::size_t nameBytes = (wcslen(kSessionName) + 1) * sizeof(wchar_t);
    std::vector<char> buf(sizeof(EVENT_TRACE_PROPERTIES) + nameBytes, 0);
    EVENT_TRACE_PROPERTIES* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
    p->Wnode.BufferSize = static_cast<ULONG>(buf.size());
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;  // QPC
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    p->BufferSize = 64;  // KB，事件量不大，缓冲小一点更省内存
    p->FlushTimer = 1;
    return buf;
}

class EtwTrafficSource : public ITrafficSource {
public:
    EtwTrafficSource() = default;
    ~EtwTrafficSource() override { Stop(); }

    const char* Name() const override { return "etw"; }

    bool Start() override {
        if (running_.load(std::memory_order_acquire)) return true;
        err_.clear();
        stopping_.store(false, std::memory_order_release);
        traceFailed_.store(false, std::memory_order_release);
        // 清掉上次异常退出可能残留的同名会话。
        {
            std::vector<char> buf = MakeProps();
            ControlTraceW(0, kSessionName, reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data()),
                          EVENT_TRACE_CONTROL_STOP);
        }
        std::vector<char> buf = MakeProps();
        ULONG rc = StartTraceW(&session_, kSessionName,
                               reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data()));
        if (rc == ERROR_ALREADY_EXISTS) {
            std::vector<char> stopBuf = MakeProps();
            ControlTraceW(0, kSessionName,
                          reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stopBuf.data()),
                          EVENT_TRACE_CONTROL_STOP);
            buf = MakeProps();
            rc = StartTraceW(&session_, kSessionName,
                             reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data()));
        }
        if (rc != ERROR_SUCCESS) {
            session_ = 0;
            char msg[160];
            std::snprintf(msg, sizeof(msg), "StartTrace rc=%lu%s", static_cast<unsigned long>(rc),
                          rc == ERROR_ACCESS_DENIED ? "（需要管理员权限）" : "");
            err_ = msg;
            return false;
        }
        rc = EnableTraceEx2(session_, &kNetProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            TRACE_LEVEL_VERBOSE, kKeywordIpv4 | kKeywordIpv6, 0, 0, nullptr);
        if (rc != ERROR_SUCCESS) {
            std::vector<char> stopBuf = MakeProps();
            ControlTraceW(session_, kSessionName,
                          reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stopBuf.data()),
                          EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
            char msg[160];
            std::snprintf(msg, sizeof(msg), "EnableTraceEx2 rc=%lu%s", static_cast<unsigned long>(rc),
                          rc == ERROR_ACCESS_DENIED ? "（需要管理员权限）" : "");
            err_ = msg;
            return false;
        }
        EVENT_TRACE_LOGFILEW lf;
        std::memset(&lf, 0, sizeof(lf));
        lf.LoggerName = const_cast<LPWSTR>(kSessionName);
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = &EtwTrafficSource::EventCb;
        lf.Context = this;
        trace_ = OpenTraceW(&lf);
        if (trace_ == INVALID_PROCESSTRACE_HANDLE || trace_ == 0) {
            std::vector<char> stopBuf = MakeProps();
            ControlTraceW(session_, kSessionName,
                          reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stopBuf.data()),
                          EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
            trace_ = 0;
            err_ = "OpenTrace 失败";
            return false;
        }
        running_.store(true, std::memory_order_release);
        th_ = std::thread([this]() {
            const ULONG rc = ProcessTrace(&trace_, 1, nullptr, nullptr);
            // 正常 Stop 会让 ProcessTrace 返回取消类错误；只有非预期退出才记为故障。
            if (rc != ERROR_SUCCESS && !stopping_.load(std::memory_order_acquire))
                traceFailed_.store(true, std::memory_order_release);
            running_.store(false, std::memory_order_release);
        });
        return true;
    }

    void Stop() override {
        stopping_.store(true, std::memory_order_release);
        const bool was = running_.exchange(false, std::memory_order_acq_rel);
        if (!was && session_ == 0) return;
        if (session_ != 0) {
            std::vector<char> buf = MakeProps();
            ControlTraceW(session_, kSessionName,
                          reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data()),
                          EVENT_TRACE_CONTROL_STOP);
        }
        if (th_.joinable()) th_.join();
        if (trace_ != 0 && trace_ != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(trace_);
        }
        trace_ = 0;
        session_ = 0;
    }

    bool Running() const override { return running_.load(std::memory_order_acquire); }
    const char* Error() const override {
        if (traceFailed_.load(std::memory_order_acquire))
            return "ProcessTrace 异常退出（ETW 实时采集已停止）";
        return err_.c_str();
    }

    std::size_t Drain(std::vector<TrafficDelta>* out) override {
        if (!out) return 0;
        std::size_t n = 0;
        TrafficDelta d;
        while (n < 8192 && ring_.TryPop(&d)) {
            out->push_back(d);
            ++n;
        }
        return n;
    }

    std::uint64_t Dropped() const override { return ring_.Dropped(); }

private:
    static void WINAPI EventCb(EVENT_RECORD* rec) {
        if (!rec || rec->UserContext == nullptr) return;
        static_cast<EtwTrafficSource*>(rec->UserContext)->OnEvent(rec);
    }

    void OnEvent(EVENT_RECORD* rec) {
        const USHORT id = rec->EventHeader.EventDescriptor.Id;
        if (id < 10 || id > 17) return;
        const unsigned char* p = static_cast<const unsigned char*>(rec->UserData);
        if (p == nullptr) return;
        const bool v6 = (id >= 14);
        const std::size_t need = v6 ? 44 : 20;
        if (rec->UserDataLength < need) return;
        std::uint32_t pid = 0, size = 0;
        std::uint16_t dport = 0, sport = 0;
        std::memcpy(&pid, p, 4);
        std::memcpy(&size, p + 4, 4);
        if (size == 0) return;
        const bool tcp = (id == 10 || id == 11 || id == 14 || id == 15);
        const bool send = (id == 10 || id == 12 || id == 14 || id == 16);
        TrafficDelta d;
        d.pid = pid;
        d.proto = tcp ? 6 : 17;
        d.dir = send ? 0 : 1;
        if (v6) {
            // IPv6 负载：PID(4) size(4) daddr(16) saddr(16) dport(2) sport(2)，地址为网络字节序。
            const unsigned char* src = send ? (p + 8) : (p + 24);  // 远端地址：发送取 daddr，接收取 saddr
            d.raddr.v6 = 1;
            std::memcpy(d.raddr.b, src, 16);
            std::memcpy(&dport, p + 40, 2);
            std::memcpy(&sport, p + 42, 2);
        } else {
            std::uint32_t daddr = 0, saddr = 0;
            std::memcpy(&daddr, p + 8, 4);
            std::memcpy(&saddr, p + 12, 4);
            std::memcpy(&dport, p + 16, 2);
            std::memcpy(&sport, p + 18, 2);
            d.raddr = IpAddr::FromV4(Swap32(send ? daddr : saddr));
        }
        // ETW 负载里的端口与地址同为网络字节序，需转主机序（与系统连接表一致）。
        d.rport = Swap16(send ? dport : sport);
        d.bytes = size;
        ring_.TryPush(d);
    }

    Ring<TrafficDelta> ring_{ 65536 };
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = 0;
    std::thread th_;
    std::atomic<bool> running_{ false };
    std::atomic<bool> stopping_{ false };
    std::atomic<bool> traceFailed_{ false };
    std::string err_;
};

}  // namespace

std::unique_ptr<ITrafficSource> MakeEtwTrafficSource() {
    return std::unique_ptr<ITrafficSource>(new EtwTrafficSource());
}

}  // namespace ssn

#else

namespace ssn {
std::unique_ptr<ITrafficSource> MakeEtwTrafficSource() { return nullptr; }
}  // namespace ssn

#endif
