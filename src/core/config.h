#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

// 界面/服务统一的版本号（握手与设置页展示用；改动了快照布局时还要同步升 kSnapVersion）。
constexpr const char* kAppVersion = "0.9.3";

// core 层不得调用 Win32 API，故数据根目录只来自显式参数、环境变量或当前目录。
constexpr const char* kEnvHome = "SSN_HOME";
constexpr const char* kRootDirName = "simple-snitch";
constexpr const char* kConfigName = "config.json";
constexpr const char* kRulesName = "rules.json";
constexpr const char* kDenyLogName = "deny.log";

struct Paths {
    std::string root;
    std::string configFile;
    std::string rulesFile;
    std::string denyLogFile;
    std::string profilesDir;  // <root>/profiles，规则 Profile 快照目录
};

// 单应用限速（KB/s；0 表示不限）。路径小写归一化后匹配。
struct AppLimit {
    std::string path;
    std::uint32_t rxKBps = 0;  // 下载限速
    std::uint32_t txKBps = 0;  // 上传限速
};

// 目标 IP / 远端端口限速（KB/s；0 表示不限）。
struct TargetLimit {
    std::string ip;
    std::uint32_t rxKBps = 0;
    std::uint32_t txKBps = 0;
};

struct PortLimit {
    std::uint16_t port = 0;
    std::uint32_t rxKBps = 0;
    std::uint32_t txKBps = 0;
};

// 流量配额：日/月用量上限（字节，rx+tx 合计）。kind: 0 应用（按路径） 1 目标 IP。
struct Quota {
    int kind = 0;
    std::string key;                 // 应用=小写归一化路径；目标=IP 文本
    std::uint64_t dayBytes = 0;      // 0=不限
    std::uint64_t monthBytes = 0;    // 0=不限
    int action = 0;                  // 超限动作：0=静默拒绝（下发 WFP 拒绝 filter） 1=仅告警
    bool enabled = true;
};

// 定时/条件模式：命中时临时覆盖全局模式，未命中时恢复用户设定的基础模式。
struct Schedule {
    std::string name;
    bool enabled = true;
    int mode = 1;                    // 命中后切换到的 AppMode 值
    std::uint32_t daysMask = 0x7F;   // bit0=周一 … bit6=周日
    std::uint16_t startMin = 0;      // 0..1439（本地时间，分钟）
    std::uint16_t endMin = 0;        // 0..1439；startMin > endMin 表示跨午夜
    int netEnv = 0;                  // 0=不限 1=有线 2=无线 3=VPN（取 kNetEnv*）
};

// ---- 联网控制：按程序的联网权限策略 ----
// 特定 IP / 网段例外：allow=true 放行，false 拒绝；优先级高于局域网/互联网开关。
struct PolicyIpRule {
    std::string ip;     // IP 或 CIDR 文本（1.2.3.4 / 10.0.0.0/8 / 2001:db8::/32）
    bool allow = true;
};

// 一个程序的联网权限：总开关 + 局域网 + 互联网 + 特定 IP 例外。
// 全默认（开 + 局域网 + 互联网 + 无例外）等于没有策略，不落库、不下发 filter。
struct AppNetPolicy {
    std::string path;          // 程序完整路径（保留原始大小写，用于生成 WFP appId）
    bool enabled = true;       // 总开关：关 = 该程序完全断网
    bool allowLan = true;      // 局域网（内网网段）
    bool allowInternet = true; // 互联网
    std::vector<PolicyIpRule> ips;  // 特定 IP 例外（最多 kMaxPolicyIps 条）
    std::int64_t updated = 0;  // unix 秒
};

constexpr std::size_t kMaxNetPolicies = 256;
constexpr std::size_t kMaxPolicyIps = 32;

// 策略用的地址/网段：v4/v6 统一成 16 字节网络序 + 前缀长度（v4 为 0..32，v6 为 0..128）。
// 主机位已按前缀清零，掩码比较不受写法影响。
struct PolicyAddr {
    bool v6 = false;
    std::uint8_t b[16] = { 0 };
    int prefix = 0;
};

// 解析 IP 或 CIDR 文本；非法返回 false（调用方据此拒绝用户输入）。
inline bool ParsePolicyAddr(const std::string& text, PolicyAddr* out) {
    if (out == nullptr) return false;
    std::string s;
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        s.push_back(c);
    }
    if (s.empty() || s.size() > 64) return false;
    int prefix = -1;
    const std::size_t slash = s.find('/');
    if (slash != std::string::npos) {
        const std::string ps = s.substr(slash + 1);
        if (ps.empty() || ps.size() > 3) return false;
        int v = 0;
        for (char c : ps) {
            if (c < '0' || c > '9') return false;
            v = v * 10 + (c - '0');
        }
        prefix = v;
        s.erase(slash);
    }
    IpAddr a;
    if (!ParseIp(s, &a)) return false;
    const int maxPrefix = a.v6 ? 128 : 32;
    if (prefix < 0) prefix = maxPrefix;
    if (prefix > maxPrefix) return false;
    PolicyAddr r;
    r.v6 = a.v6 != 0;
    std::memcpy(r.b, a.b, 16);
    const int full = prefix / 8;
    const int rem = prefix % 8;
    for (int i = full + (rem != 0 ? 1 : 0); i < 16; ++i) r.b[i] = 0;
    if (rem != 0) r.b[full] = static_cast<std::uint8_t>(r.b[full] & (0xFFu << (8 - rem)));
    r.prefix = prefix;
    *out = r;
    return true;
}

// 「局域网」范围：私网 + 回环 + 链路本地（含 IPv6 对应段）。
inline const std::vector<PolicyAddr>& LanRanges() {
    static const std::vector<PolicyAddr> kRanges = [] {
        std::vector<PolicyAddr> v;
        const char* const texts[] = { "10.0.0.0/8",     "172.16.0.0/12",  "192.168.0.0/16",
                                      "127.0.0.0/8",    "169.254.0.0/16", "::1/128",
                                      "fc00::/7",       "fe80::/10" };
        for (const char* t : texts) {
            PolicyAddr a;
            if (ParsePolicyAddr(t, &a)) v.push_back(a);
        }
        return v;
    }();
    return kRanges;
}

constexpr std::size_t kMaxQuotas = 64;
constexpr std::size_t kMaxSchedules = 16;
constexpr std::uint64_t kQuotaBytesMax = 1099511627776ull;  // 1 TiB
constexpr std::size_t kMaxScheduleName = 63;

// 按 UTF-8 码点边界截断，并把非法字节替换为 '?'。
// 用户输入（规则名等）可能带坏字节或被按字节截断在字符中间，直接写进 JSON 会让 dump() 抛异常。
inline void SanitizeUtf8(std::string& s, std::size_t maxBytes) {
    std::string out;
    out.reserve(s.size() < maxBytes ? s.size() : maxBytes);
    std::size_t i = 0;
    while (i < s.size() && out.size() < maxBytes) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        std::size_t len = 0;
        if (c < 0x80) len = 1;
        else if (c >= 0xC2 && c <= 0xDF) len = 2;
        else if (c >= 0xE0 && c <= 0xEF) len = 3;
        else if (c >= 0xF0 && c <= 0xF4) len = 4;
        if (len == 0 || i + len > s.size()) {
            out.push_back('?');
            ++i;
            continue;
        }
        bool ok = true;
        for (std::size_t k = 1; k < len; ++k) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) ok = false;
        }
        const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
        if (ok && len == 3 && ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 >= 0xA0))) ok = false;  // 过长编码 / 代理区
        if (ok && len == 4 && ((c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 >= 0x90))) ok = false;
        if (!ok) {
            out.push_back('?');
            ++i;
            continue;
        }
        if (out.size() + len > maxBytes) break;  // 不在字符中间截断
        out.append(s, i, len);
        i += len;
    }
    s.swap(out);
}

struct Config {
    AppMode mode = AppMode::SilentAllow;  // 黑名单制：默认放行，只拦 Deny 规则
    FilterAction defaultFilter = FilterAction::Ask;
    bool observeOnly = false;
    bool autoStartBackend = true;
    bool resolveHostnames = true;  // 解析 IP→域名（轮询系统 DNS 缓存）；关闭后只显示 IP
    std::uint64_t askTimeoutMs = 20000;
    std::uint64_t cacheTtlSec = 300;
    std::size_t pendingCap = 128;
    int minLogLevel = 1;  // 0=trace 1=info 2=warn 3=error
    std::vector<AppLimit> limits;        // 应用限速表（最多 64 条）
    std::vector<TargetLimit> targetLimits;  // 目标 IP 限速表（最多 64 条）
    std::vector<PortLimit> portLimits;      // 远端端口限速表（最多 64 条）
    std::vector<Quota> quotas;              // 流量配额表（最多 64 条）
    std::vector<Schedule> schedules;        // 定时/条件模式规则（最多 16 条）
    std::vector<AppNetPolicy> netPolicies;  // 联网控制策略表（最多 kMaxNetPolicies 条）
    bool dbAutoCompress = true;             // 自动压缩历史数据库（只回收空闲页，不删除数据）
    bool perfLog = true;                    // 每 10 秒输出一条 perf[10s] 性能日志（日志已按大小轮转）

    // 越界值夹紧，避免配置文件被手改后把引擎调死。
    void Clamp() {
        if (askTimeoutMs < 1000ull) askTimeoutMs = 1000ull;
        if (askTimeoutMs > 600000ull) askTimeoutMs = 600000ull;
        if (cacheTtlSec < 5ull) cacheTtlSec = 5ull;
        if (cacheTtlSec > 86400ull) cacheTtlSec = 86400ull;
        if (pendingCap < 1u) pendingCap = 1u;
        if (pendingCap > 4096u) pendingCap = 4096u;
        if (minLogLevel < 0) minLogLevel = 0;
        if (minLogLevel > 3) minLogLevel = 3;
        const int m = static_cast<int>(mode);
        mode = (m >= 0 && m < 5) ? mode : AppMode::Alert;
        const int f = static_cast<int>(defaultFilter);
        defaultFilter = (f >= 0 && f < 3) ? defaultFilter : FilterAction::Ask;
        if (limits.size() > 64) limits.resize(64);
        for (AppLimit& l : limits) {
            if (l.rxKBps > 1048576u) l.rxKBps = 1048576u;
            if (l.txKBps > 1048576u) l.txKBps = 1048576u;
        }
        if (targetLimits.size() > 64) targetLimits.resize(64);
        for (TargetLimit& l : targetLimits) {
            if (l.rxKBps > 1048576u) l.rxKBps = 1048576u;
            if (l.txKBps > 1048576u) l.txKBps = 1048576u;
        }
        if (portLimits.size() > 64) portLimits.resize(64);
        for (PortLimit& l : portLimits) {
            if (l.rxKBps > 1048576u) l.rxKBps = 1048576u;
            if (l.txKBps > 1048576u) l.txKBps = 1048576u;
        }
        if (quotas.size() > kMaxQuotas) quotas.resize(kMaxQuotas);
        for (Quota& q : quotas) {
            if (q.kind < 0) q.kind = 0;
            if (q.kind > 1) q.kind = 1;
            if (q.action < 0) q.action = 0;
            if (q.action > 1) q.action = 1;
            if (q.dayBytes > kQuotaBytesMax) q.dayBytes = kQuotaBytesMax;
            if (q.monthBytes > kQuotaBytesMax) q.monthBytes = kQuotaBytesMax;
        }
        if (schedules.size() > kMaxSchedules) schedules.resize(kMaxSchedules);
        for (Schedule& s : schedules) {
            SanitizeUtf8(s.name, kMaxScheduleName);
            if (s.mode < 0 || s.mode > 4) s.mode = 1;
            s.daysMask &= 0x7Fu;
            if (s.startMin > 1439u) s.startMin = 1439u;
            if (s.endMin > 1439u) s.endMin = 1439u;
            if (s.netEnv < 0 || s.netEnv > 3) s.netEnv = 0;
        }
        if (netPolicies.size() > kMaxNetPolicies) netPolicies.resize(kMaxNetPolicies);
        for (AppNetPolicy& p : netPolicies) {
            SanitizeUtf8(p.path, 2048);
            if (p.ips.size() > kMaxPolicyIps) p.ips.resize(kMaxPolicyIps);
            std::vector<PolicyIpRule> keepIps;
            keepIps.reserve(p.ips.size());
            for (PolicyIpRule& r : p.ips) {
                PolicyAddr a;
                if (!ParsePolicyAddr(r.ip, &a)) continue;
                keepIps.push_back(std::move(r));
            }
            p.ips.swap(keepIps);
        }
        {
            std::vector<AppNetPolicy> keep;
            keep.reserve(netPolicies.size());
            for (AppNetPolicy& p : netPolicies) {
                if (p.path.empty()) continue;
                if (p.enabled && p.allowLan && p.allowInternet && p.ips.empty()) continue;
                bool merged = false;
                for (AppNetPolicy& q : keep) {
                    if (q.path.size() != p.path.size()) continue;
                    bool same = true;
                    for (std::size_t i = 0; i < p.path.size(); ++i) {
                        unsigned char a = static_cast<unsigned char>(p.path[i]);
                        unsigned char b = static_cast<unsigned char>(q.path[i]);
                        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
                        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
                        if (a != b) { same = false; break; }
                    }
                    if (!same) continue;
                    if (p.updated >= q.updated) q = p;
                    merged = true;
                    break;
                }
                if (!merged) keep.push_back(std::move(p));
            }
            netPolicies.swap(keep);
        }
    }
};

// 调度规则命中判定（纯函数，不依赖 Win32 / 时钟，便于单测）。
// wday 取 std::tm::tm_wday（0=周日 … 6=周六）；minuteOfDay 为本地时间 0..1439；
// netEnv 取 snapshot.h 的 kNetEnv*（0=Unknown）。
// 语义：
//   - 未启用 / 网络环境条件不满足 → 不命中；
//   - 星期掩码 bit0=周一 … bit6=周日（与 tm_wday 的换算：bit = (wday + 6) % 7）；
//   - startMin < endMin：区间 [start, end)；
//   - startMin > endMin：跨午夜，[start, 24:00) 归属“当天”，[0, end) 归属“前一天”
//     （即规则从当天 start 一直生效到次日 end，星期掩码按窗口起点所在日判定）；
//   - startMin == endMin：视为全天生效。
inline bool ScheduleMatches(const Schedule& s, int wday, int minuteOfDay, std::uint32_t netEnv) {
    if (!s.enabled) return false;
    if (s.netEnv != 0 && static_cast<std::uint32_t>(s.netEnv) != netEnv) return false;
    const int st = s.startMin > 1439u ? 1439 : static_cast<int>(s.startMin);
    const int en = s.endMin > 1439u ? 1439 : static_cast<int>(s.endMin);
    const int todayBit = (((wday % 7) + 7 + 6) % 7);  // 周一=0 … 周日=6
    const int prevBit = (todayBit + 6) % 7;
    if (st == en) return (s.daysMask & (1u << todayBit)) != 0;
    if (st < en) {
        if (minuteOfDay < st || minuteOfDay >= en) return false;
        return (s.daysMask & (1u << todayBit)) != 0;
    }
    if (minuteOfDay >= st) return (s.daysMask & (1u << todayBit)) != 0;
    if (minuteOfDay < en) return (s.daysMask & (1u << prevBit)) != 0;
    return false;
}

// cliHome 非空则优先；其次 %SSN_HOME%；最后 <cwd>/simple-snitch。
inline std::string ResolveConfigRoot(const std::string& cliHome) {
    if (!cliHome.empty()) return cliHome;
#ifdef _WIN32
    char* env = nullptr;
    if (_dupenv_s(&env, nullptr, kEnvHome) == 0 && env && *env) {
        const std::string r(env);
        std::free(env);
        return r;
    }
    std::free(env);
#else
    const char* env = std::getenv(kEnvHome);
    if (env && *env) return env;
#endif
    std::error_code ec;
    std::filesystem::path cwd = std::filesystem::current_path(ec);
    if (ec) return std::string(kRootDirName);
    return (cwd / kRootDirName).string();
}

inline Paths BuildPaths(const std::string& root) {
    namespace fs = std::filesystem;
    fs::path base(root);
    Paths p;
    p.root = root;
    p.configFile = (base / kConfigName).string();
    p.rulesFile = (base / kRulesName).string();
    p.denyLogFile = (base / kDenyLogName).string();
    p.profilesDir = (base / "profiles").string();
    return p;
}

inline Paths DefaultPaths(const std::string& cliHome) {
    return BuildPaths(ResolveConfigRoot(cliHome));
}

inline bool EnsureRootDirs(const Paths& p, std::string* err) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(p.root), ec);
    if (ec) {
        if (err) *err = "create_directories: " + ec.message();
        return false;
    }
    return true;
}

// 数据目录指针文件：放在默认目录下的 datadir.txt，记录用户自定义的数据根目录。
// 为空/不存在时使用默认目录；界面与后台服务各自读取自己默认目录下的指针文件。
constexpr const char* kDataDirPointerName = "datadir.txt";

inline std::string TrimPathText(std::string s) {
    // 去掉 UTF-8 BOM 与首尾空白/换行。
    if (s.size() >= 3 && static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB && static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
    std::size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    std::size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

inline std::string ReadDataDirPointer(const std::string& baseRoot) {
    if (baseRoot.empty()) return std::string();
    std::ifstream f((std::filesystem::path(baseRoot) / kDataDirPointerName).string(), std::ios::binary);
    if (!f) return std::string();
    std::string line;
    std::getline(f, line);
    return TrimPathText(line);
}

inline bool WriteDataDirPointer(const std::string& baseRoot, const std::string& dir) {
    if (baseRoot.empty()) return false;
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path p = fs::path(baseRoot) / kDataDirPointerName;
    if (dir.empty()) {
        fs::remove(p, ec);
        return true;
    }
    fs::create_directories(baseRoot, ec);
    std::ofstream f(p.string(), std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << TrimPathText(dir);
    return static_cast<bool>(f);
}

// 把旧数据目录中的配置、规则、Profile 与历史库复制到新目录（目标已存在的文件保留，不覆盖）。
inline bool CopyDataDir(const std::string& fromRoot, const std::string& toRoot, std::string* err) {
    namespace fs = std::filesystem;
    if (fromRoot.empty() || toRoot.empty()) return true;
    std::error_code ec;
    const fs::path from = fs::path(fromRoot).lexically_normal();
    const fs::path to = fs::path(toRoot).lexically_normal();
    if (from == to) return true;
    fs::create_directories(to, ec);
    if (ec) {
        if (err) *err = ec.message();
        return false;
    }
    const char* const files[] = { kConfigName, kRulesName, kDenyLogName, "history.db", "history.db-wal",
                                  "history.db-shm" };
    for (const char* name : files) {
        const fs::path src = from / name;
        const fs::path dst = to / name;
        if (!fs::exists(src, ec) || ec) continue;
        if (fs::exists(dst, ec) && !ec) continue;
        ec.clear();
        fs::copy_file(src, dst, fs::copy_options::none, ec);
        if (ec) {
            if (err) *err = std::string("copy ") + name + ": " + ec.message();
            return false;
        }
    }
    const fs::path psrc = from / "profiles";
    if (fs::exists(psrc, ec) && !ec && fs::is_directory(psrc, ec)) {
        const fs::path pdst = to / "profiles";
        if (!fs::exists(pdst, ec)) {
            fs::copy(psrc, pdst, fs::copy_options::recursive, ec);
            if (ec) {
                if (err) *err = std::string("copy profiles: ") + ec.message();
                return false;
            }
        }
    }
    return true;
}

}  // namespace ssn
