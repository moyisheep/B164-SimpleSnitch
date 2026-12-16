#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace ssn {

using Ipv4 = std::uint32_t;

// 统一地址表示：v6=0 时 b[0..3] 为 IPv4（主机序高字节在前）；v6=1 时为 16 字节 IPv6。
struct IpAddr {
    std::uint8_t v6 = 0;
    std::uint8_t b[16] = { 0 };

    bool operator==(const IpAddr& o) const {
        return v6 == o.v6 && std::memcmp(b, o.b, 16) == 0;
    }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }

    static IpAddr FromV4(std::uint32_t hostOrder) {
        IpAddr a;
        a.v6 = 0;
        a.b[0] = static_cast<std::uint8_t>((hostOrder >> 24) & 0xFFu);
        a.b[1] = static_cast<std::uint8_t>((hostOrder >> 16) & 0xFFu);
        a.b[2] = static_cast<std::uint8_t>((hostOrder >> 8) & 0xFFu);
        a.b[3] = static_cast<std::uint8_t>(hostOrder & 0xFFu);
        return a;
    }
    std::uint32_t V4() const {
        return (static_cast<std::uint32_t>(b[0]) << 24) | (static_cast<std::uint32_t>(b[1]) << 16) |
               (static_cast<std::uint32_t>(b[2]) << 8) | static_cast<std::uint32_t>(b[3]);
    }
    bool IsZero() const {
        for (int i = 0; i < 16; ++i)
            if (b[i] != 0) return false;
        return true;
    }
    std::uint64_t Hash() const {
        std::uint64_t h = 1469598103934665603ull;
        h ^= v6;
        h *= 1099511628211ull;
        for (int i = 0; i < 16; ++i) {
            h ^= b[i];
            h *= 1099511628211ull;
        }
        return h == 0 ? 1ull : h;
    }
};

struct IpAddrHash {
    std::size_t operator()(const IpAddr& a) const { return static_cast<std::size_t>(a.Hash()); }
};

std::string FormatIp(const IpAddr& a);
bool ParseIp(const std::string& s, IpAddr* out);
bool IsLoopbackAddr(const IpAddr& a);

inline bool Ipv6PrefixMatch(const std::uint8_t* a, const std::uint8_t* b, int prefix) {
    if (prefix <= 0) return true;
    if (prefix > 128) prefix = 128;
    const int full = prefix / 8;
    const int rem = prefix % 8;
    for (int i = 0; i < full; ++i)
        if (a[i] != b[i]) return false;
    if (rem != 0) {
        const std::uint8_t m = static_cast<std::uint8_t>(0xFFu << (8 - rem));
        if ((a[full] & m) != (b[full] & m)) return false;
    }
    return true;
}

constexpr std::size_t SSN_MAX_PORTS = 16;
constexpr std::size_t SSN_MAX_MSG = 200;
constexpr std::uint64_t SSN_INVALID_ID = 0;

enum class Direction : std::uint8_t { Out = 0, In = 1, Both = 2 };
enum class Protocol : std::uint8_t { Any = 0, Tcp = 1, Udp = 2, Icmp = 3 };
enum class NetKind : std::uint8_t {
    Any = 0, Hostname = 1, DomainSuffix = 2, Ipv4Exact = 3, Cidr = 4,
    Ipv6Exact = 5, Cidr6 = 6
};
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

// 询问时连接处于什么状态：扣包（扣留 SYN）或先拦后问（WFP 挂 BLOCK filter）。
enum class PromptMode : std::uint8_t { PacketHold = 0, BlockThenAsk = 1 };

struct BackendCaps {
    bool canBlock = false;
    // false = 后端不扣原始报文，弹窗时连接要么已放行要么被 filter 拦死。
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
    std::uint8_t net6[16] = { 0 };  // IPv6 精确地址 / 前缀网络（网络字节序）
    int net6Prefix = 0;             // 0..128（Cidr6 用；Ipv6Exact 视为 128）
    std::vector<PortRange> ports;
    std::uint32_t profileTag = 0;

    bool MatchesPort(std::uint16_t p) const {
        if (ports.empty()) return true;
        for (const PortRange& r : ports) { if (r.Contains(p)) return true; }
        return false;
    }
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
    IpAddr laddr;
    std::uint16_t lport = 0;
    IpAddr raddr;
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
    // 是否有规则命中；未命中时由当前模式决定默认动作（询问/放行/拒绝）。
    bool matched = false;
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

// 应用身份键：仅 svchost 按托管服务拆分后的名字形如 "svchost.exe (Dnscache)" 时
// 需以「路径 + 带标签名」区分（共用一个 exe 路径）；其余应用以路径为准（空路径退回 name）。
inline bool IsTaggedAppName(const std::string& name) {
    static const char kPrefix[] = "svchost.exe (";
    const std::size_t plen = sizeof(kPrefix) - 1;
    if (name.size() <= plen || name.back() != ')') return false;
    for (std::size_t i = 0; i < plen; ++i) {
        char c = name[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != kPrefix[i]) return false;
    }
    return true;
}
inline std::string AppIdentityKey(const std::string& name, const std::string& path) {
    // svchost 服务拆分行只由带标签名区分（标签本身已全局唯一，且只有 svchost 会打标签）。
    // 统一返回小写，便于各处 LowerCopy/LowerKey 幂等比较，也让 v3 旧库能直接对齐：
    // 旧版把 lower(name) 当作 key 写进 path 列，迁移后 ident 仍是 lower(name)。
    if (IsTaggedAppName(name)) {
        std::string lowName = name;
        for (char& c : lowName)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return lowName;
    }
    return path.empty() ? name : path;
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
    static const char* const k[] = { "any", "hostname", "domain", "ipv4", "cidr", "ipv6", "cidr6" };
    const int i = static_cast<int>(v);
    return (i >= 0 && i < 7) ? k[i] : "?";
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

}  // namespace ssn
