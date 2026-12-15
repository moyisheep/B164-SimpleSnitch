#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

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

struct Config {
    AppMode mode = AppMode::SilentAllow;  // 黑名单制：默认放行，只拦 Deny 规则
    FilterAction defaultFilter = FilterAction::Ask;
    bool observeOnly = false;
    bool autoStartBackend = true;
    bool toastEnabled = true;
    bool privacyEnabled = false;
    bool denyLogToFile = false;
    bool dnsSnoopEnabled = false;  // 默认关：WFP 构建下嗅探要开 WinDivert 驱动，会被火绒拦
    bool sniEnabled = false;       // 额外嗅探出站 443 ClientHello 取 SNI
    bool resolveHostnames = true;  // 解析 IP→域名（轮询系统 DNS 缓存）；关闭后只显示 IP
    std::uint64_t askTimeoutMs = 20000;
    std::uint64_t cacheTtlSec = 300;
    std::size_t pendingCap = 128;
    int cacheBits = 12;
    int minLogLevel = 1;  // 0=trace 1=info 2=warn 3=error
    std::string backendName;  // 空=按能力位图自动选择
    std::vector<std::string> ignorePaths;  // 前缀命中的进程不弹窗（系统服务用）

    // 越界值夹紧，避免配置文件被手改后把引擎调死。
    void Clamp() {
        if (askTimeoutMs < 1000ull) askTimeoutMs = 1000ull;
        if (askTimeoutMs > 600000ull) askTimeoutMs = 600000ull;
        if (cacheTtlSec < 5ull) cacheTtlSec = 5ull;
        if (cacheTtlSec > 86400ull) cacheTtlSec = 86400ull;
        if (pendingCap < 1u) pendingCap = 1u;
        if (pendingCap > 4096u) pendingCap = 4096u;
        if (cacheBits < 8) cacheBits = 8;
        if (cacheBits > 16) cacheBits = 16;
        if (minLogLevel < 0) minLogLevel = 0;
        if (minLogLevel > 3) minLogLevel = 3;
        const int m = static_cast<int>(mode);
        mode = (m >= 0 && m < 5) ? mode : AppMode::Alert;
        const int f = static_cast<int>(defaultFilter);
        defaultFilter = (f >= 0 && f < 3) ? defaultFilter : FilterAction::Ask;
    }

    bool ShouldIgnore(const std::string& path) const {
        if (path.empty()) return false;
        for (std::size_t i = 0; i < ignorePaths.size(); ++i) {
            const std::string& pre = ignorePaths[i];
            if (pre.empty()) continue;
            if (path.size() < pre.size()) continue;
            bool ok = true;
            for (std::size_t k = 0; k < pre.size(); ++k) {
                char a = path[k], b = pre[k];
                if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
                if (a != b) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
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

}  // namespace ssn
