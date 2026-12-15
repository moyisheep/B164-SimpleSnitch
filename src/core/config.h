#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

// 界面/服务统一的版本号（握手与设置页展示用；改动了快照布局时还要同步升 kSnapVersion）。
constexpr const char* kAppVersion = "0.9.2";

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
    }
};

// cliHome 非空则优先；其次 %SSN_HOME%；最后 <cwd>/simple-snitch。
inline std::string ResolveConfigRoot(const std::string& cliHome) {
    if (!cliHome.empty()) return cliHome;
    const char* env = std::getenv(kEnvHome);
    if (env && *env) return env;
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
