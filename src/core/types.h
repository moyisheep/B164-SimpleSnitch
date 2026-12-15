#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ssn {

using Ipv4 = std::uint32_t;

constexpr std::size_t SSN_MAX_PORTS = 16;
constexpr std::size_t SSN_MAX_MSG = 200;
constexpr std::uint64_t SSN_INVALID_ID = 0;

enum class Direction : std::uint8_t { Out = 0, In = 1, Both = 2 };
enum class Protocol : std::uint8_t { Any = 0, Tcp = 1, Udp = 2, Icmp = 3 };
enum class NetKind : std::uint8_t { Any = 0, Hostname = 1, DomainSuffix = 2, Ipv4Exact = 3, Cidr = 4 };
enum class FilterAction : std::uint8_t { Ask = 0, Allow = 1, Deny = 2 };
enum class PrivacyAction : std::uint8_t { Record = 0, Hide = 1 };
enum class NotifyAction : std::uint8_t { None = 0, Log = 1, Toast = 2 };
enum class RuleSource : std::uint8_t { User = 0, Group = 1, Subscribe = 2, Prompt = 3 };
enum class AppMode : std::uint8_t { Alert = 0, SilentAllow = 1, SilentDeny = 2, Observe = 3, Off = 4 };
enum class DecisionKind : std::uint8_t { Permanent = 0, Session = 1, Temp = 2, Once = 3 };
enum class BackendState : std::uint8_t {
    Ok = 0, NoPermission = 1, BackendMissing = 2, LoadFailed = 3,
    Unapproved = 4, AlreadyRunning = 5, Stopped = 6
};

// 询问时连接处于什么状态：扣包（WinDivert 扣留 SYN）或先拦后问（WFP 挂 BLOCK filter）。
enum class PromptMode : std::uint8_t { PacketHold = 0, BlockThenAsk = 1 };

struct BackendCaps {
    bool canBlock = false;
    // false = 后端不扣原始报文，弹窗时连接要么已放行要么被 filter 拦死。
    // 默认 true 与 WinBackend 既有行为一致，win_backend.* 无需改动。
    bool canHoldSyn = true;
    PromptMode promptMode = PromptMode::PacketHold;
    bool hasPidAtDecision = false;
    bool hasRemoteHostname = false;
    bool canPauseFlow = false;
    bool canObserveOnly = false;
    bool needsElevation = false;
};

struct Ipv4Net {
    Ipv4 addr = 0;
    Ipv4 mask = 0;
    bool Contains(Ipv4 ip) const { return (ip & mask) == (addr & mask); }
};

struct PortRange {
    std::uint16_t lo = 0;
    std::uint16_t hi = 0;
    bool Contains(std::uint16_t p) const { return p >= lo && p <= hi; }
};

struct MatchSpec {
    Direction direction = Direction::Out;
    Protocol proto = Protocol::Any;
    std::string procPattern;
    bool useSignature = false;
    std::string signature;
    std::string ownerSid;
    NetKind netKind = NetKind::Any;
    std::string netValue;
    Ipv4Net net;
    std::vector<PortRange> ports;
    std::uint32_t profileTag = 0;

    bool MatchesPort(std::uint16_t p) const {
        if (ports.empty()) return true;
        for (const PortRange& r : ports) { if (r.Contains(p)) return true; }
        return false;
    }
    bool HasNet() const { return netKind != NetKind::Any; }
    bool HasProcess() const { return !procPattern.empty() || !signature.empty(); }
};

struct RuleStats {
    std::uint64_t hits = 0;
    std::uint64_t lastUsedTick = 0;
};

struct Rule {
    std::uint64_t id = SSN_INVALID_ID;
    std::string name;
    MatchSpec spec;
    FilterAction filter = FilterAction::Ask;
    PrivacyAction privacy = PrivacyAction::Record;
    NotifyAction notify = NotifyAction::None;
    RuleSource source = RuleSource::User;
    std::uint32_t groupId = 0;
    bool enabled = true;
    std::int32_t priorityHint = 0;
    RuleStats stats;
};

struct Flow {
    Protocol proto = Protocol::Tcp;
    Ipv4 laddr = 0;
    std::uint16_t lport = 0;
    Ipv4 raddr = 0;
    std::uint16_t rport = 0;
    std::uint32_t pid = 0;
    std::uint64_t pathHash = 0;
    std::string host;
    std::uint64_t startTick = 0;
    std::uint64_t txBytes = 0;
    std::uint64_t rxBytes = 0;
    Direction direction = Direction::Out;
};

struct FlowVerdict {
    FilterAction filter = FilterAction::Ask;
    std::uint64_t filterRuleId = SSN_INVALID_ID;
    std::uint64_t privacyRuleId = SSN_INVALID_ID;
    std::uint64_t notifyRuleId = SSN_INVALID_ID;
    bool needsAsk = false;
    bool degraded = false;

    bool IsFinal() const { return !needsAsk && filter != FilterAction::Ask; }
};

struct Decision {
    DecisionKind kind = DecisionKind::Permanent;
    FilterAction action = FilterAction::Allow;
    std::uint64_t flowHash = 0;
    std::uint64_t ttlSeconds = 0;
    bool narrowToPort = false;
    bool narrowToProto = false;
};

inline Ipv4 MaskFromPrefix(int prefix) {
    if (prefix <= 0) return 0;
    if (prefix >= 32) return 0xFFFFFFFFu;
    return ~((1u << (32 - prefix)) - 1u);
}

inline const char* ToString(Direction v) {
    static const char* const k[] = { "out", "in", "both" };
    return k[static_cast<int>(v) & 3];
}
inline const char* ToString(Protocol v) {
    static const char* const k[] = { "any", "tcp", "udp", "icmp" };
    const int i = static_cast<int>(v);
    return (i >= 0 && i < 4) ? k[i] : "?";
}
inline const char* ToString(NetKind v) {
    static const char* const k[] = { "any", "hostname", "domain", "ipv4", "cidr" };
    const int i = static_cast<int>(v);
    return (i >= 0 && i < 5) ? k[i] : "?";
}
inline const char* ToString(FilterAction v) {
    static const char* const k[] = { "ask", "allow", "deny" };
    return k[static_cast<int>(v) % 3];
}
inline const char* ToString(PrivacyAction v) { return v == PrivacyAction::Hide ? "hide" : "record"; }
inline const char* ToString(NotifyAction v) {
    static const char* const k[] = { "none", "log", "toast" };
    return k[static_cast<int>(v) % 3];
}
inline const char* ToString(RuleSource v) {
    static const char* const k[] = { "user", "group", "subscribe", "prompt" };
    return k[static_cast<int>(v) % 4];
}
inline const char* ToString(AppMode v) {
    static const char* const k[] = { "alert", "silent-allow", "silent-deny", "observe", "off" };
    const int i = static_cast<int>(v);
    return (i >= 0 && i < 5) ? k[i] : "?";
}
inline const char* ToString(DecisionKind v) {
    static const char* const k[] = { "permanent", "session", "temp", "once" };
    return k[static_cast<int>(v) % 4];
}
inline const char* ToString(BackendState v) {
    static const char* const k[] = {
        "ok", "no-permission", "backend-missing", "load-failed",
        "unapproved", "already-running", "stopped"
    };
    const int i = static_cast<int>(v);
    return (i >= 0 && i < 7) ? k[i] : "?";
}

inline bool IsTerminal(BackendState s) { return s == BackendState::Ok; }

}  // namespace ssn
