#include "runtime.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string_view>

#include "backup.h"
#include "log.h"
#include "store.h"

#include "nlohmann/json.hpp"
#ifdef _WIN32
#include "win_autostart.h"
#include "win_procinfo.h"
#include "win_wfp.h"
#endif

namespace ssn {

// 校验客户端提交的可写目录（export_history / set_data_dir）。比 SafeBackupPath 宽松：
// 不拒绝 ProgramData（SimpleSnitch 数据本就住在 ProgramData\SimpleSnitch），也不做文件扩展名检查。
// 放在 ssn 作用域（而非匿名 namespace），供 service.cpp 链接调用。
bool SafeDataDir(const std::string& dir, std::string* err) {
    namespace fs = std::filesystem;
    if (dir.empty()) {
        if (err) *err = "目录为空";
        return false;
    }
    const fs::path p(dir);
    auto reject = [&](const std::string& why) -> bool {
        if (err) *err = "目录不安全：" + why;
        return false;
    };
    if (!p.is_absolute()) return reject("需要绝对路径");
    for (const auto& part : p)
        if (part == "..") return reject("不允许包含 ..");
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(p, ec);
    std::string low = (ec ? p : canon).string();
    for (char& c : low)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    static const char* const kBad[] = {
        "\\windows\\", "\\program files", "\\system volume information", "\\$recycle.bin",
        "\\recovery\\", "\\perflogs\\", "\\boot\\"
    };
    for (const char* d : kBad)
        if (low.find(d) != std::string::npos) return reject("不允许使用系统目录");
    if (low.size() == 3 && low[1] == ':' && low[2] == '\\') return reject("不允许使用驱动器根目录");
    return true;
}

namespace {

constexpr std::uint64_t kSaveIntervalMs = 5000ull;
constexpr std::uint64_t kEmergencyMs = 30000ull;
constexpr std::uint64_t kPerfLogIntervalMs = 10000ull;

std::uint64_t SteadyUs() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

// 连接去重键：pid/proto/远端地址与端口 的 64 位 FNV 混合（POD 运算，不分配字符串）。
std::uint64_t ConnHashKey(const ConnRow& c) {
    std::uint64_t h = 1469598103934665603ull;
    auto mix = [&h](std::uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            h ^= (v >> (i * 8)) & 0xFFull;
            h *= 1099511628211ull;
        }
    };
    mix(c.pid);
    mix(static_cast<std::uint64_t>(c.proto));
    mix(c.raddr.Hash());
    mix(c.rport);
    mix(c.lport);  // 同一进程到同一目标的并行连接靠本地端口区分，避免时长相互串用
    return h == 0 ? 1ull : h;
}
constexpr std::uint64_t kDemoPidBase = 4000;
constexpr const char* kDemoApps[8] = {
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\Microsoft VS Code\\Code.exe",
    "C:\\Windows\\System32\\svchost.exe",
    "C:\\Program Files\\Steam\\steam.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Ollama\\ollama.exe",
    "C:\\Windows\\explorer.exe",
    "C:\\Program Files\\Tencent\\WeChat\\WeChat.exe",
};

void CopyStr(char* dst, std::size_t cap, const std::string& s) {
    if (!dst || cap == 0) return;
    const std::size_t n = s.size() < cap - 1 ? s.size() : cap - 1;
    if (n) std::memcpy(dst, s.data(), n);
    dst[n] = '\0';
}

std::string BaseName(const std::string& path) {
    const std::size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

// 备份/恢复路径校验：服务端以 SYSTEM 运行而客户端只需 IU，路径由客户端提供，
// 若不限制就能借 SYSTEM 权限覆盖系统文件/服务二进制实现提权（备份过程还会额外写
// <path>.snap.tmp / <path>.dbsnap.tmp，SnapshotDb 甚至会先 remove 目标）。
bool SafeBackupPath(const std::string& file, std::string* err) {
    namespace fs = std::filesystem;
    auto lower = [](std::string s) {
        for (char& c : s)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return s;
    };
    const fs::path p(file);
    auto reject = [&](const char* why) -> bool {
        if (err) *err = std::string("备份路径不安全：") + why;
        return false;
    };
    if (!p.is_absolute()) return reject("需要绝对路径");
    for (const auto& part : p)
        if (part == "..") return reject("不允许包含 ..");
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(p, ec);
    const std::string low = lower((ec ? p : canon).string());
    static const char* const kBadDirs[] = {
        "\\windows\\", "\\program files", "\\programdata\\", "\\system volume information",
        "\\$recycle.bin", "\\recovery\\", "\\perflogs\\", "\\boot\\"
    };
    for (const char* d : kBadDirs)
        if (low.find(d) != std::string::npos) return reject("不允许写入系统或程序目录");
    const std::string ext = lower(p.extension().string());
    static const char* const kBadExt[] = { ".exe", ".dll", ".sys", ".ocx", ".drv", ".msi",
                                           ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".tmp",
                                           ".json", ".db", ".log", ".ini", ".lnk" };
    for (const char* e : kBadExt)
        if (ext == e) return reject("不允许覆盖可执行、配置或临时文件");
    if (fs::is_directory(p, ec)) return reject("目标是目录");
    return true;
}

std::string LowerKey(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::string AppPaceKey(const std::string& pathOrName) { return "app:" + LowerKey(pathOrName); }
std::string IpPaceKey(const std::string& ip) { return "ip:" + ip; }
std::string PortPaceKey(std::uint16_t port) { return "port:" + std::to_string(port); }

std::string FmtIp(Ipv4 ip) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu), static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
}

// 进程级默认网络环境探针（main.cpp 装配处注入；core 层本身不引用 Win32）。
std::function<std::uint32_t()>& DefaultNetEnvProbe() {
    static std::function<std::uint32_t()> fn;
    return fn;
}

}  // namespace

Runtime::Runtime() {
    // 进程级默认探针（main.cpp 在构造前注入）；未注入时保持为空 → kNetEnvUnknown。
    netEnvProbe_ = DefaultNetEnvProbe();
}
Runtime::~Runtime() { Shutdown(); }

bool Runtime::Elevated() const {
#ifdef _WIN32
    return IsElevated();
#else
    return false;
#endif
}

bool Runtime::Init(const std::string& cliHome, bool demo) {
    demo_ = demo;
    paths_ = DefaultPaths(cliHome);
    std::string err;
    if (!EnsureRootDirs(paths_, &err)) {
        SSN_LOGE("root dir: %s", err.c_str());
        return false;
    }
    Store::LoadConfig(&cfg_, paths_, &err);
    if (!err.empty()) SSN_LOGW("config: %s", err.c_str());
    cfg_.Clamp();
    LoadReport rep = Store::LoadRules(&set_, paths_);
    SSN_LOGI("rules loaded=%zu skipped=%zu groups=%zu nextId=%llu", rep.rulesLoaded,
             rep.rulesSkipped, rep.groupsLoaded, static_cast<unsigned long long>(rep.nextRuleId));
    set_.SetDefaultFilter(cfg_.defaultFilter);
    set_.SetObserveOnly(cfg_.observeOnly);
    table_.Publish(std::make_shared<const CompiledRules>(set_.Compile()));

    backend_ = CreateBackend();
    engine_.Attach(&set_, &table_, backend_.get(), &flows_, &prompts_);
    ApplyConfig();
    ReloadPolicyState();

    EngineHooks hooks;
    hooks.onVerdict = [this](const FlowEvent& ev, const FlowVerdict& v) {
        stats_.Record(ev, v);
        traffic_.NoteFlow(ev, v, ev.flow.startTick ? ev.flow.startTick : NowMs());
        if (v.filterRuleId != SSN_INVALID_ID) rulesDirty_ = true;  // 命中计数落盘
#ifdef _WIN32
        if (std::strcmp(backend_->Name(), "wfp") == 0)
            static_cast<WfpBackend*>(backend_.get())->OnVerdict(ev, v);
#endif
    };
    engine_.SetHooks(hooks);

    // 演示数据源：给界面预览用，不触碰真实网络。
    if (demo_) {
        demoHosts_.clear();
        demoHosts_[0x8E4A480Eu] = "www.google.com";      // 142.74.72.14
        demoHosts_[0x14CDA3A6u] = "api.github.com";      // 20.205.163.166
        demoHosts_[0x0D6B2A0Eu] = "login.microsoft.com"; // 13.107.42.14
        demoHosts_[0x974B018Cu] = "cdn.jsdelivr.net";    // 151.75.1.140
        demoHosts_[0x681084E5u] = "chat.openai.com";     // 104.16.132.229
        demoHosts_[0x2D2D4359u] = "steamcontent.com";    // 45.45.67.89
        demoHosts_[0x01010101u] = "localhost";           // 1.1.1.1 placeholder
        demoHosts6_.clear();
        demoHosts6_["2001:4860:4860::8888"] = "dns.google";
        demoHosts6_["2400:3200::1"] = "dns.alidns.com";
        demoHosts6_["2606:4700:4700::1111"] = "cloudflare-dns.com";
    }

    traffic_.SetHostLookup([this](const IpAddr& ip) -> std::string {
        if (!cfg_.resolveHostnames) return std::string();
        if (demo_) {
            if (ip.v6) {
                auto it6 = demoHosts6_.find(FormatIp(ip));
                return it6 == demoHosts6_.end() ? std::string() : it6->second;
            }
            auto it = demoHosts_.find(ip.V4());
            return it == demoHosts_.end() ? std::string() : it->second;
        }
        return dnsIndex_.Lookup(ip);  // 只读本机 DNS 缓存，不发起网络查询
    });
    traffic_.SetServiceLookup([](std::uint32_t pid) -> std::string {
#ifdef _WIN32
        return QueryProcessServiceTag(pid);
#else
        (void)pid;
        return std::string();
#endif
    });
    traffic_.SetProcLookup([this](std::uint32_t pid, std::string* path) -> bool {
        if (demo_) {
            if (pid >= kDemoPidBase && pid < kDemoPidBase + 8) {
                *path = kDemoApps[pid - kDemoPidBase];
                return true;
            }
            return false;
        }
#ifdef _WIN32
        ProcInfo pi;
        if (!QueryProcInfo(pid, &pi) || !pi.ok) return false;
        *path = pi.path;
        return true;
#else
        (void)pid;
        (void)path;
        return false;
#endif
    });

    dnsTick_ = NowMs();
    if (cfg_.resolveHostnames) dnsIndex_.Poll(dnsTick_);
    {
        std::string herr;
        if (!history_.Open((std::filesystem::path(paths_.root) / "history.db").string(), &herr))
            SSN_LOGW("history db open failed: %s", herr.c_str());
        else {
            history_.SetAutoCompress(cfg_.dbAutoCompress);
            SSN_LOGI("history db ready file=%s", history_.File().c_str());
        }
    }
    if (!demo_) {
        trafficSrc_ = MakeTrafficSource();
        if (trafficSrc_ && trafficSrc_->Start()) {
            SSN_LOGI("traffic source on: %s", trafficSrc_->Name());
        } else {
            SSN_LOGW("traffic source unavailable: %s",
                     trafficSrc_ ? trafficSrc_->Error() : "no source");
        }
        if (cfg_.autoStartBackend) StartBackend();
    }
    inited_ = true;
    SSN_LOGI("runtime init ok demo=%d backend=%s state=%s elevated=%d", demo_ ? 1 : 0,
             backend_ ? backend_->Name() : "-", backend_ ? ToString(backend_->State()) : "-",
             Elevated() ? 1 : 0);
    return true;
}

bool Runtime::StartBackend() {
    if (!backend_) return false;
    const BackendState st = backend_->Start(&table_, &flows_, &prompts_);
    backendStarted_ = (st == BackendState::Ok);
    if (backendStarted_) {
        SyncBackendPolicy();
        PushDenyRules();
        SyncNetPolicyFilters();
    }
    if (!backendStarted_) SSN_LOGW("backend unavailable state=%s", ToString(st));
    return backendStarted_;
}

bool Runtime::ObserveMode() const {
    // 用引擎的「当前生效模式」而不是 cfg_.mode：调度覆盖与紧急放行期间 cfg_.mode 都不是实际生效的模式。
    const AppMode m = engine_.Mode();
    return cfg_.observeOnly || m == AppMode::Observe || m == AppMode::Off;
}

bool Runtime::HasAskRules() const {
    for (const Rule& r : set_.Rules()) {
        if (r.enabled && r.filter == FilterAction::Ask) return true;
    }
    return false;
}

void Runtime::SyncBackendPolicy() {
    if (!backend_) return;
    // 兜底块含义：未被显式放行的连接先拦截再交给引擎按“规则优先、未命中按模式默认”判定。
    // — Alert：默认询问，必须兜底；
    // — SilentDeny：默认拒绝，必须兜底（否则未命中规则的流量会被放行）；
    // — SilentAllow：默认放行，只有存在“询问”规则时才需要兜底（让询问规则能真正弹窗）；
    // — Observe/Off：只观察，不挂。
    // 用引擎的“当前生效模式”而不是 cfg_.mode：紧急放行期间引擎模式是 SilentAllow，
    // 若仍按 cfg_.mode 折算，兜底块与拒绝 filter 会继续生效，紧急放行形同虚设。
    const AppMode m = engine_.Mode();
    const bool observe = cfg_.observeOnly || m == AppMode::Observe || m == AppMode::Off;
    // 紧急放行期间不挂兜底块：连“询问规则需要兜底”这一条也一并取消，否则流量仍会被扣住。
    const bool emergency = emergencyUntil_ != 0;
    const bool needBlock = !observe && !emergency &&
                           (m == AppMode::Alert || m == AppMode::SilentDeny ||
                            (m == AppMode::SilentAllow && HasAskRules()));
    backend_->SetMode(m);
    backend_->SetDefaultBlock(needBlock);
}

void Runtime::ApplyConfig() {
    engine_.SetMode(cfg_.mode);
    engine_.SetAskTimeoutMs(cfg_.askTimeoutMs);
    engine_.SetCacheTtlSec(cfg_.cacheTtlSec);
    engine_.SetPendingCap(cfg_.pendingCap);
    Log::Get().SetLevel(static_cast<LogLevel>(cfg_.minLogLevel));
    SyncBackendPolicy();
    SyncNetPolicyFilters();
}

void Runtime::PushDenyRules() {
    if (!backend_) return;
    if (ObserveMode() || emergencyUntil_ != 0) {
        // 只观察/关闭：拒绝规则只记录不生效，撤回所有拒绝 filter。
        // 紧急放行期间同理：必须真的全部放行，否则“紧急放行”只剩模式切换、拦截照旧。
        backend_->SyncDenyFilters(std::vector<DenySpec>());
        return;
    }
    // 把可落成 WFP BLOCK filter 的 Deny 规则翻译为「程序 + 远端 IP + 远端端口」条件组合：
    // 精确 IPv4/IPv6、单个端口、带路径的程序都可以直接生效；域名/网段/多端口/纯 exe 名
    // 无法用单条 ALE_AUTH_CONNECT 条件表达，保留给询问模式下的引擎评估。
    std::vector<DenySpec> specs;
    for (const Rule& r : set_.Rules()) {
        if (!r.enabled || r.filter != FilterAction::Deny) continue;
        const MatchSpec& s = r.spec;
        bool expressible = true;
        std::string appPath;
        if (!s.procPattern.empty()) {
            if (s.procPattern.find('\\') != std::string::npos || s.procPattern.find('/') != std::string::npos)
                appPath = s.procPattern;
            else
                expressible = false;
        }
        IpAddr raddr;
        if (s.netKind == NetKind::Ipv4Exact) {
            raddr = IpAddr::FromV4(s.net.addr);
        } else if (s.netKind == NetKind::Ipv6Exact) {
            raddr.v6 = 1;
            std::memcpy(raddr.b, s.net6, 16);
        } else if (s.netKind != NetKind::Any) {
            expressible = false;  // Hostname / DomainSuffix / Cidr / Cidr6
        }
        std::uint16_t rport = 0;
        if (!s.ports.empty()) {
            if (s.ports.size() == 1 && s.ports[0].lo == s.ports[0].hi)
                rport = s.ports[0].lo;
            else
                expressible = false;
        }
        if (!expressible) continue;
        if (appPath.empty() && raddr.IsZero() && rport == 0) continue;  // 不支持无条件拒绝
        DenySpec d;
        // 键包含全部条件：规则条件被编辑后 key 变化，触发重建 filter。
        d.key = "d" + std::to_string(r.id) + "|" + appPath + "|" +
                (raddr.IsZero() ? std::string() : FormatIp(raddr)) + "|" + std::to_string(rport);
        d.appPath = appPath;
        d.raddr = raddr;
        d.rport = rport;
        specs.push_back(std::move(d));
    }
    // 配额阻断：叠加在规则之外的兜底（不写 RuleSet / rules.json）。
    // 暂停期间不下发（与「暂停不阻断」一致）；紧急放行 / 观察 / 关闭已在上面整体撤回。
    if (!paused_) {
        for (const QuotaSlot& q : quotaSlots_) {
            if (!q.st.blocking) continue;
            DenySpec d;
            if (q.kind == 0) {
                // WFP 需要完整路径才能生成 appId blob；纯 exe 名无法下发。
                const std::string& path = q.origKey.empty() ? q.key : q.origKey;
                if (path.find('\\') == std::string::npos && path.find('/') == std::string::npos) continue;
                d.appPath = path;  // 保留原始大小写：WFP 按文件名解析 appId
            } else {
                IpAddr a;
                if (!ParseIp(q.key, &a) || a.IsZero()) continue;
                d.raddr = a;
            }
            d.key = "q" + std::to_string(q.kind) + "|" + q.key;
            specs.push_back(std::move(d));
        }
    }
    backend_->SyncDenyFilters(specs);
}

void Runtime::PublishRules() {
    table_.Publish(std::make_shared<const CompiledRules>(set_.Compile()));
    engine_.InvalidateCache();
    if (backend_) backend_->OnRulesChanged();
    SyncBackendPolicy();
    PushDenyRules();
    rulesDirty_ = true;
}

void Runtime::BindTokenToFlow(std::uint64_t token, const Flow& flow) {
#ifdef _WIN32
    if (std::strcmp(backend_->Name(), "wfp") == 0) {
        static_cast<WfpBackend*>(backend_.get())->BindToken(token, flow);
        return;
    }
    (void)token;
    (void)flow;
#else
    (void)token;
    (void)flow;
#endif
}

void Runtime::Tick(std::uint64_t now) {
    if (!inited_) return;
    const std::uint64_t tTick = SteadyUs();
    if (!paused_) {
        engine_.Pump(256, now);
        engine_.ExpireStuck(now);
        PromptReq req;
        while (prompts_.TryPop(&req)) BindTokenToFlow(req.token, req.flow);
    }
    if (demo_) InjectDemo(now);
    if (trafficSrc_) {
        deltaScratch_.clear();
        trafficSrc_->Drain(&deltaScratch_);
        for (const TrafficDelta& d : deltaScratch_) traffic_.Record(d, now);
    }
    traffic_.Tick(now);
    if (histTick_ == 0) histTick_ = now;
    if (now - histTick_ >= 1000ull) {
        histTick_ = now;
        const std::uint64_t t0 = SteadyUs();
        history_.Sample(now, traffic_);
        perfSample_.Add(SteadyUs() - t0);
    }

    if (now - dnsTick_ >= 3000ull) {
        dnsTick_ = now;
        if (!demo_ && cfg_.resolveHostnames) {
            dnsIndex_.Poll(now);
            const std::size_t dc = dnsIndex_.Count();
            if (dc != lastDnsCount_) {
                lastDnsCount_ = dc;
                const std::string dnsErr = dnsIndex_.Error();
                SSN_LOGI("dns cache entries=%zu err=%s", dc, dnsErr.c_str());
            }
        }
    }
    if (now - connTick_ >= 1000ull) {
        connTick_ = now;
        const std::uint64_t t0 = SteadyUs();
        PollConnTable(&conns_);
        // 维护连接首次观测时间（用于界面“时长”列），同时记录新出现的连接入历史库（按分钟聚合）。
        {
            std::unordered_map<std::uint64_t, std::uint64_t> cur;
            cur.reserve(conns_.size() * 2 + 8);
            const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
            for (const ConnRow& c : conns_) {
                if (c.raddr.IsZero() || c.rport == 0 || IsLoopbackAddr(c.raddr)) continue;
                const std::uint64_t key = ConnHashKey(c);
                auto it = connFirstSeen_.find(key);
                if (it != connFirstSeen_.end()) {
                    cur.emplace(key, it->second);
                    continue;
                }
                cur.emplace(key, now);
                if (demo_ || !history_.Ready()) continue;
                const std::string ip = FormatIp(c.raddr);
                std::string appName = c.name;
                if (appName.empty() && c.pid == 0) continue;
                if (appName.empty()) appName = "pid " + std::to_string(c.pid);
                // 必须带真实 exe 路径写历史：空路径会让 AppId("", name) 生成「按名」的 app 行，
                // 与流量侧「按路径」的行 id 不同 → 详情页「最近连接」恒空、app 表堆积孤儿行。
                // 拿不到路径（进程已退出/无权限）时宁可跳过，也不错写孤儿行。
                std::string appPath;
                if (!traffic_.ProcPath(c.pid, now, &appPath) || appPath.empty()) continue;
                history_.NoteConnection(sec, appName, appPath, ip, ResolveHostText(ip), c.rport,
                                        static_cast<std::uint8_t>(c.proto));
            }
            connFirstSeen_.swap(cur);
        }
        perfConns_.Add(SteadyUs() - t0);
    }
    if (now - paceTick_ >= 200ull) {
        paceTick_ = now;
        const std::uint64_t t0 = SteadyUs();
        ApplyPacing(now);
        perfPacing_.Add(SteadyUs() - t0);
    }
    // 配额评估与调度判定：与 ApplyPacing 同级节流，但周期放宽到 5 秒（协议要求）。
    if (quotaTick_ == 0 || now - quotaTick_ >= 5000ull) {
        quotaTick_ = now;
        EvaluateQuotas(now);
    }
    if (schedTick_ == 0 || now - schedTick_ >= 5000ull) {
        schedTick_ = now;
        ApplySchedule(now);
    }
    if (emergencyUntil_ != 0 && now >= emergencyUntil_) {
        emergencyUntil_ = 0;
        engine_.SetMode(preEmergencyMode_);
        // 到期恢复：同普通 SetMode 一样同步后端策略与拒绝 filter，否则会停留在“全部放行”。
        SyncBackendPolicy();
        PushDenyRules();
        SSN_LOGI("emergency allow expired, mode=%s", ToString(preEmergencyMode_));
    }
    MaybeSave(now);
    perfTick_.Add(SteadyUs() - tTick);
    MaybePerfLog(now);
}

void Runtime::MaybePerfLog(std::uint64_t now) {
    if (perfLogAt_ == 0) perfLogAt_ = now;
    if (now - perfLogAt_ < kPerfLogIntervalMs) return;
    perfLogAt_ = now;
    if (!cfg_.perfLog) {
        // 开关关闭时只清空累计，不写日志（避免之后打开时均值失真）。
        perfTick_.Reset(); perfSample_.Reset(); perfConns_.Reset(); perfPacing_.Reset(); perfSnap_.Reset();
        perfQApp_.Reset(); perfQTarget_.Reset(); perfQPort_.Reset(); perfQHour_.Reset(); perfQSummary_.Reset();
        history_.TakePerf();
        return;
    }
    const HistoryPerf hp = history_.TakePerf();
    const double flushAvgMs = hp.flushCount
                                  ? static_cast<double>(hp.flushSumUs) /
                                        static_cast<double>(hp.flushCount) / 1000.0
                                  : 0.0;
    const double flushMaxMs = static_cast<double>(hp.flushMaxUs) / 1000.0;
    SSN_LOGI(
        "perf[10s] tick=%.2f/%.2f sample=%.2f/%.2f conns=%.2f/%.2f pacing=%.2f/%.2f "
        "snap=%.2f/%.2f(n=%llu) qApp=%.2f qTarget=%.2f qPort=%.2f qHour=%.2f qSum=%.2f | "
        "flush=%.2f/%.2f(n=%llu) cache=%llu/%llu (ms avg/max)",
        perfTick_.AvgMs(), perfTick_.MaxMs(), perfSample_.AvgMs(), perfSample_.MaxMs(),
        perfConns_.AvgMs(), perfConns_.MaxMs(), perfPacing_.AvgMs(), perfPacing_.MaxMs(),
        perfSnap_.AvgMs(), perfSnap_.MaxMs(), static_cast<unsigned long long>(perfSnap_.count),
        perfQApp_.AvgMs(), perfQTarget_.AvgMs(), perfQPort_.AvgMs(), perfQHour_.AvgMs(),
        perfQSummary_.AvgMs(), flushAvgMs, flushMaxMs, static_cast<unsigned long long>(hp.flushCount),
        static_cast<unsigned long long>(hp.cacheHits),
        static_cast<unsigned long long>(hp.cacheMisses));
    perfTick_.Reset();
    perfSample_.Reset();
    perfConns_.Reset();
    perfPacing_.Reset();
    perfSnap_.Reset();
    perfQApp_.Reset();
    perfQTarget_.Reset();
    perfQPort_.Reset();
    perfQHour_.Reset();
    perfQSummary_.Reset();
}

void Runtime::MaybeSave(std::uint64_t now) {
    if (saveTick_ != 0 && now - saveTick_ < kSaveIntervalMs) return;
    saveTick_ = now;
    std::string err;
    if (rulesDirty_) {
        if (Store::SaveRules(set_, paths_, &err)) rulesDirty_ = false;
        else SSN_LOGE("save rules: %s", err.c_str());
    }
    if (cfgDirty_) {
        if (Store::SaveConfig(cfg_, paths_, &err)) cfgDirty_ = false;
        else SSN_LOGE("save config: %s", err.c_str());
    }
}

// 追加写前若超过 4MB 则轮转到 audit.log.old，避免长期运行占满磁盘。
void RotateLogIfLarge(const std::string& path, std::uintmax_t limit) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) return;
    const std::uintmax_t sz = std::filesystem::file_size(path, ec);
    if (ec || sz <= limit) return;
    const std::string old = path + ".old";
    std::filesystem::remove(old, ec);
    std::filesystem::rename(path, old, ec);
}

std::string CleanLogLine(const std::string& s) {
    std::string out = s;
    for (char& c : out)
        if (c == '\n' || c == '\r') c = ' ';
    return out;
}

// 审计日志：规则/限速/模式/恢复等管理操作追加写入 <root>/audit.log（失败忽略）。
void AppendAudit(const Paths& paths, const char* action, const std::string& detail) {
    const std::string path = (std::filesystem::path(paths.root) / "audit.log").string();
    RotateLogIfLarge(path, 4ull << 20);
    std::ofstream f(path, std::ios::app | std::ios::binary);
    if (!f) return;
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    f << buf << " | " << action << " | " << CleanLogLine(detail) << "\n";
}

void Runtime::SetMode(AppMode m) {
    // 用户在紧急放行期间主动改模式：直接结束紧急状态，避免到期后被 preEmergencyMode_ 静默回滚。
    if (emergencyUntil_ != 0) {
        emergencyUntil_ = 0;
        SSN_LOGI("emergency allow cancelled by explicit mode change");
    }
    cfg_.mode = m;
    baseMode_ = m;  // 用户设定 = 基础模式（调度仍可覆盖）
    cfgDirty_ = true;
    // 调度窗口内用户手动改模式：本次窗口让位给用户，避免「点了没反应」；
    // 条件变化（不再命中或换成另一条规则）后自动恢复调度接管。
    if (schedActive_ && schedHitIdx_ >= 0) {
        schedSuspended_ = true;
        schedSuspendedIdx_ = schedHitIdx_;
    }
    engine_.SetMode(m);
    SyncBackendPolicy();
    PushDenyRules();
    AppendAudit(paths_, "mode", ToString(m));
    SSN_LOGI("mode=%s", ToString(m));
    ApplySchedule(NowMs());
}

void Runtime::SetPaused(bool p) {
    if (paused_ == p) return;
    paused_ = p;
    // 暂停期间不下发配额阻断；恢复时按当前状态重新下发（规则自身的拒绝 filter 不受影响）。
    PushDenyRules();
}

void Runtime::SetDefaultNetEnvProbe(std::function<std::uint32_t()> fn) {
    DefaultNetEnvProbe() = std::move(fn);
}

void Runtime::SetNetEnvProbe(std::function<std::uint32_t()> fn) { netEnvProbe_ = std::move(fn); }

void Runtime::ReloadPolicyState() {
    baseMode_ = cfg_.mode;
    schedActive_ = false;
    schedMode_ = -1;
    schedName_.clear();
    schedHitIdx_ = -1;
    schedSuspended_ = false;
    schedSuspendedIdx_ = -1;
    schedHits_.assign(cfg_.schedules.size(), 0);
    RebuildQuotaIndex();
    quotaTick_ = 0;
    schedTick_ = 0;
}

void Runtime::RebuildQuotaIndex() {
    // 保留同 (kind,key) 的历史运行态，避免编辑配额时把 hits/超限状态清零。
    std::unordered_map<std::string, QuotaRuntimeState> old;
    old.reserve(quotaSlots_.size() * 2 + 8);
    for (const QuotaSlot& s : quotaSlots_)
        old[std::to_string(s.kind) + "|" + s.key] = s.st;
    quotaSlots_.clear();
    quotaAppIdx_.clear();
    quotaIpIdx_.clear();
    quotaSlots_.reserve(cfg_.quotas.size());
    for (const Quota& q : cfg_.quotas) {
        QuotaSlot s;
        s.kind = q.kind == 1 ? 1 : 0;
        s.key = (s.kind == 0) ? LowerKey(q.key) : q.key;
        s.origKey = q.key;
        const auto it = old.find(std::to_string(s.kind) + "|" + s.key);
        if (it != old.end()) s.st = it->second;
        const std::size_t idx = quotaSlots_.size();
        if (s.kind == 0) quotaAppIdx_[s.key] = idx;
        else quotaIpIdx_[s.key] = idx;
        quotaSlots_.push_back(std::move(s));
    }
}

void Runtime::EvaluateQuotas(std::uint64_t now) {
    (void)now;
    if (cfg_.quotas.empty()) {
        if (!quotaSlots_.empty()) {
            quotaSlots_.clear();
            quotaAppIdx_.clear();
            quotaIpIdx_.clear();
        }
        return;
    }
    if (quotaSlots_.size() != cfg_.quotas.size()) RebuildQuotaIndex();
    const std::size_t n = cfg_.quotas.size();
    quotaKeyScratch_.clear();
    quotaKeyScratch_.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        QuotaKey k;
        k.kind = quotaSlots_[i].kind;
        k.key = quotaSlots_[i].key;
        quotaKeyScratch_.push_back(std::move(k));
    }
    // 用量来源：历史库聚合（含未落库增量，重启不丢）；历史库不可用时退回本次会话累计。
    bool haveUsage = false;
    if (history_.Ready()) {
        haveUsage = history_.QuotaUsageBatch(quotaKeyScratch_, &quotaUsageScratch_);
    }
    if (!haveUsage) {
        quotaUsageScratch_.assign(n, QuotaUsage());
        std::vector<TrafficAppRow> apps;
        std::vector<TrafficIpRow> ips;
        bool appsOk = false, ipsOk = false;
        for (std::size_t i = 0; i < n; ++i) {
            if (quotaSlots_[i].kind != 0) continue;
            if (!appsOk) {
                traffic_.CollectApps(&apps);
                appsOk = true;
            }
            const std::string& key = quotaSlots_[i].key;
            for (const TrafficAppRow& a : apps) {
                if (LowerKey(a.path) == key || LowerKey(a.name) == key) {
                    quotaUsageScratch_[i].dayBytes = a.rx + a.tx;
                    quotaUsageScratch_[i].monthBytes = a.rx + a.tx;
                    quotaUsageScratch_[i].found = true;
                    break;
                }
            }
        }
        for (std::size_t i = 0; i < n; ++i) {
            if (quotaSlots_[i].kind != 1) continue;
            if (!ipsOk) {
                traffic_.CollectIps(&ips);
                ipsOk = true;
            }
            for (const TrafficIpRow& r : ips) {
                if (r.ip == quotaSlots_[i].key) {
                    quotaUsageScratch_[i].dayBytes = r.rx + r.tx;
                    quotaUsageScratch_[i].monthBytes = r.rx + r.tx;
                    quotaUsageScratch_[i].found = true;
                    break;
                }
            }
        }
    }
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t dayKey = HistoryDb::LocalDayKey(sec);
    const std::int64_t monthKey = PeriodStartDay(Period::Month, sec);
    bool anyChanged = false;
    for (std::size_t i = 0; i < n; ++i) {
        const Quota& q = cfg_.quotas[i];
        QuotaSlot& s = quotaSlots_[i];
        const std::uint32_t prevHits = s.st.hits;
        bool over = false;
        const bool changed = QuotaEvalStep(s.st, q.enabled, q.action, q.dayBytes, q.monthBytes,
                                           quotaUsageScratch_[i].dayBytes,
                                           quotaUsageScratch_[i].monthBytes, dayKey, monthKey, &over);
        anyChanged = anyChanged || changed;
        if (s.st.hits != prevHits) {
            // 只打 key 的类型与用量，不打印完整路径以外的敏感信息。
            SSN_LOGW("quota over kind=%d action=%d usedDay=%llu usedMonth=%llu limitDay=%llu limitMonth=%llu",
                     s.kind, q.action, static_cast<unsigned long long>(s.st.usedDay),
                     static_cast<unsigned long long>(s.st.usedMonth),
                     static_cast<unsigned long long>(q.dayBytes),
                     static_cast<unsigned long long>(q.monthBytes));
        }
    }
    if (anyChanged) PushDenyRules();
}

void Runtime::ApplySchedule(std::uint64_t now) {
    (void)now;
    std::uint32_t env = kNetEnvUnknown;
    if (netEnvProbe_) {
        try {
            env = netEnvProbe_();
        } catch (...) {
            env = kNetEnvUnknown;
        }
    }
    netEnv_ = env;
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    const int minute = tm.tm_hour * 60 + tm.tm_min;
    schedHits_.assign(cfg_.schedules.size(), 0);
    int hit = -1;
    for (std::size_t i = 0; i < cfg_.schedules.size(); ++i) {
        if (ScheduleMatches(cfg_.schedules[i], tm.tm_wday, minute, env)) {
            schedHits_[i] = 1;
            if (hit < 0) hit = static_cast<int>(i);  // 多条同时命中取第一条（确定性）
        }
    }
    schedHitIdx_ = hit;
    // 用户在调度窗口内手动改过模式：同一条规则仍命中时让位给用户，条件变化后恢复接管。
    if (schedSuspended_) {
        if (hit == schedSuspendedIdx_) {
            schedActive_ = false;
            schedMode_ = -1;
            schedName_.clear();
            return;
        }
        schedSuspended_ = false;
        schedSuspendedIdx_ = -1;
    }
    schedActive_ = hit >= 0;
    schedMode_ = hit >= 0 ? cfg_.schedules[static_cast<std::size_t>(hit)].mode : -1;
    schedName_ = hit >= 0 ? cfg_.schedules[static_cast<std::size_t>(hit)].name : std::string();
    // 紧急放行期间不切换模式（状态如实反映）。
    if (emergencyUntil_ != 0) return;
    const AppMode want = hit >= 0 ? static_cast<AppMode>(schedMode_) : baseMode_;
    if (engine_.Mode() == want) return;
    // 与 SetMode 同一条路径：引擎模式 + 后端策略 + 拒绝 filter。
    engine_.SetMode(want);
    SyncBackendPolicy();
    PushDenyRules();
    // 自动切换拦截策略必须留审计痕迹（可能把静默放行改成静默拒绝）。
    AppendAudit(paths_, "schedule", "rule=" + schedName_ + " mode=" + ToString(want));
    SSN_LOGI("schedule mode=%s rule=%s", ToString(want), schedName_.c_str());
}

bool Runtime::SetQuota(int kind, const std::string& keyIn, std::uint64_t dayBytes,
                       std::uint64_t monthBytes, int action, bool enabled, std::string* msg) {
    const int k = (kind == 1) ? 1 : 0;
    std::string raw = TrimPathText(keyIn);   // 保留原始大小写（配置展示与 WFP appId 用）
    std::string key = (k == 0) ? LowerKey(raw) : raw;  // 匹配键：应用统一小写
    if (key.empty()) {
        if (msg) *msg = (k == 0) ? "路径为空" : "目标为空";
        return false;
    }
    if (dayBytes > kQuotaBytesMax) dayBytes = kQuotaBytesMax;
    if (monthBytes > kQuotaBytesMax) monthBytes = kQuotaBytesMax;
    if (action < 0) action = 0;
    if (action > 1) action = 1;
    for (auto it = cfg_.quotas.begin(); it != cfg_.quotas.end(); ++it) {
        const std::string cur = (it->kind == 0) ? LowerKey(it->key) : it->key;
        if (it->kind != k || cur != key) continue;
        if (dayBytes == 0 && monthBytes == 0 && !enabled) {
            cfg_.quotas.erase(it);
            cfgDirty_ = true;
            RebuildQuotaIndex();
            PushDenyRules();
            if (msg) *msg = "已删除配额";
            return true;
        }
        it->kind = k;
        it->key = raw;
        it->dayBytes = dayBytes;
        it->monthBytes = monthBytes;
        it->action = action;
        it->enabled = enabled;
        cfgDirty_ = true;
        RebuildQuotaIndex();
        quotaTick_ = 0;  // 下一 Tick 立即重算
        if (msg) *msg = "配额已保存";
        return true;
    }
    if (dayBytes == 0 && monthBytes == 0 && !enabled) {
        if (msg) *msg = "未设置配额";
        return true;
    }
    if (cfg_.quotas.size() >= kMaxQuotas) {
        if (msg) *msg = "配额条目已满（最多 64 条）";
        return false;
    }
    Quota q;
    q.kind = k;
    q.key = raw;
    q.dayBytes = dayBytes;
    q.monthBytes = monthBytes;
    q.action = action;
    q.enabled = enabled;
    cfg_.quotas.push_back(q);
    cfgDirty_ = true;
    RebuildQuotaIndex();
    quotaTick_ = 0;
    if (msg) *msg = "配额已保存";
    SSN_LOGI("quota set kind=%d day=%llu month=%llu action=%d enabled=%d", k,
             static_cast<unsigned long long>(dayBytes), static_cast<unsigned long long>(monthBytes),
             action, enabled ? 1 : 0);
    return true;
}

std::string Runtime::QuotasJson() const {
    nlohmann::json j;
    j["ok"] = true;
    j["kind"] = "quotas";
    nlohmann::json items = nlohmann::json::array();
    for (std::size_t i = 0; i < cfg_.quotas.size(); ++i) {
        const Quota& q = cfg_.quotas[i];
        nlohmann::json x;
        x["kind"] = q.kind;
        x["key"] = q.key;
        x["day"] = q.dayBytes;
        x["month"] = q.monthBytes;
        x["action"] = q.action;
        x["enabled"] = q.enabled;
        const QuotaRuntimeState st = i < quotaSlots_.size() ? quotaSlots_[i].st : QuotaRuntimeState();
        x["usedDay"] = st.usedDay;
        x["usedMonth"] = st.usedMonth;
        x["state"] = st.state;
        x["hits"] = st.hits;
        items.push_back(std::move(x));
    }
    j["items"] = items;
    // 非法 UTF-8（客户端传来的坏字节）不能让它抛异常：否则 get_quotas 永远不回包。
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

std::string Runtime::NetPoliciesJson() const {
    nlohmann::json j;
    j["ok"] = true;
    j["kind"] = "netPolicies";
    nlohmann::json items = nlohmann::json::array();
    for (const AppNetPolicy& p : cfg_.netPolicies) {
        nlohmann::json x;
        x["path"] = p.path;
        x["enabled"] = p.enabled;
        x["allowLan"] = p.allowLan;
        x["allowInternet"] = p.allowInternet;
        x["updated"] = p.updated;
        nlohmann::json ips = nlohmann::json::array();
        for (const PolicyIpRule& r : p.ips)
            ips.push_back(nlohmann::json({ { "ip", r.ip }, { "allow", r.allow } }));
        x["ips"] = std::move(ips);
        items.push_back(std::move(x));
    }
    j["items"] = items;
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

void Runtime::SyncNetPolicyFilters() {
    if (!backend_) return;
    std::vector<NetPolicyFilter> specs;
    const std::int64_t nowSec = static_cast<std::int64_t>(std::time(nullptr));
    for (std::size_t pi = 0; pi < cfg_.netPolicies.size(); ++pi) {
        const AppNetPolicy& p = cfg_.netPolicies[pi];
        if (p.path.empty()) continue;
        const std::string low = LowerKey(p.path);
        const std::string base = "n|" + std::to_string(pi) + "|" + low + "|";
        auto addAny = [&](bool v6, bool allow, int priority) {
            NetPolicyFilter f;
            f.key = base + (v6 ? "v6" : "v4") + "|any|" + (allow ? "a" : "d") + "|" +
                    std::to_string(priority);
            f.appPath = p.path;
            f.v6 = v6;
            f.prefix = -1;
            f.allow = allow;
            f.priority = priority;
            specs.push_back(std::move(f));
        };
        auto addAddr = [&](const PolicyAddr& a, bool allow, int priority, const std::string& tag) {
            NetPolicyFilter f;
            f.key = base + (a.v6 ? "v6" : "v4") + "|" + tag + "|" + (allow ? "a" : "d") + "|" +
                    std::to_string(priority);
            f.appPath = p.path;
            f.v6 = a.v6;
            std::memcpy(f.addr, a.b, 16);
            f.prefix = a.prefix;
            f.allow = allow;
            f.priority = priority;
            specs.push_back(std::move(f));
        };
        if (!p.enabled) {
            // 总开关关闭：完全断网，忽略特定 IP 例外。
            addAny(false, false, 0);
            addAny(true, false, 0);
            continue;
        }
        if (!p.allowLan && !p.allowInternet) {
            addAny(false, false, 0);
            addAny(true, false, 0);
        } else if (!p.allowInternet && p.allowLan) {
            addAny(false, false, 0);
            addAny(true, false, 0);
            std::size_t li = 0;
            for (const PolicyAddr& a : LanRanges()) {
                addAddr(a, true, 1, "lan" + std::to_string(li++));
            }
        } else if (p.allowInternet && !p.allowLan) {
            std::size_t li = 0;
            for (const PolicyAddr& a : LanRanges()) {
                addAddr(a, false, 0, "lan" + std::to_string(li++));
            }
        }
        std::size_t ii = 0;
        for (const PolicyIpRule& r : p.ips) {
            PolicyAddr a;
            if (!ParsePolicyAddr(r.ip, &a)) continue;
            addAddr(a, r.allow, r.allow ? 3 : 2, "ip" + std::to_string(ii++));
        }
    }
    backend_->SyncNetPolicies(specs);
}

bool Runtime::SetNetPolicy(const std::string& pathIn, bool enabled, bool allowLan,
                           bool allowInternet, const std::vector<PolicyIpRule>& ipsIn,
                           std::string* msg) {
    const std::string raw = TrimPathText(pathIn);
    if (raw.empty()) {
        if (msg) *msg = "程序路径为空";
        return false;
    }
    if (ipsIn.size() > kMaxPolicyIps) {
        if (msg) *msg = "特定 IP 规则过多（最多 32 条）";
        return false;
    }
    std::vector<PolicyIpRule> ips;
    ips.reserve(ipsIn.size());
    for (const PolicyIpRule& r : ipsIn) {
        const std::string t = TrimPathText(r.ip);
        PolicyAddr a;
        if (t.empty() || !ParsePolicyAddr(t, &a)) {
            if (msg) *msg = "IP 或网段格式非法：" + t;
            return false;
        }
        PolicyIpRule nr;
        nr.ip = t;
        nr.allow = r.allow;
        ips.push_back(std::move(nr));
    }
    const std::string low = LowerKey(raw);
    const bool isDefault = enabled && allowLan && allowInternet && ips.empty();
    for (auto it = cfg_.netPolicies.begin(); it != cfg_.netPolicies.end(); ++it) {
        if (LowerKey(it->path) != low) continue;
        if (isDefault) {
            cfg_.netPolicies.erase(it);
            cfgDirty_ = true;
            SyncNetPolicyFilters();
            AppendAudit(paths_, "netPolicy", "remove path=" + raw);
            if (msg) *msg = "已删除联网策略";
            return true;
        }
        it->path = raw;
        it->enabled = enabled;
        it->allowLan = allowLan;
        it->allowInternet = allowInternet;
        it->ips = std::move(ips);
        it->updated = static_cast<std::int64_t>(std::time(nullptr));
        cfgDirty_ = true;
        SyncNetPolicyFilters();
        AppendAudit(paths_, "netPolicy", "update path=" + raw);
        if (msg) *msg = "联网策略已保存";
        return true;
    }
    if (isDefault) {
        if (msg) *msg = "联网策略已恢复默认";
        return true;
    }
    if (cfg_.netPolicies.size() >= kMaxNetPolicies) {
        if (msg) *msg = "联网策略条目已满（最多 256 条）";
        return false;
    }
    AppNetPolicy p;
    p.path = raw;
    p.enabled = enabled;
    p.allowLan = allowLan;
    p.allowInternet = allowInternet;
    p.ips = std::move(ips);
    p.updated = static_cast<std::int64_t>(std::time(nullptr));
    cfg_.netPolicies.push_back(std::move(p));
    cfgDirty_ = true;
    SyncNetPolicyFilters();
    AppendAudit(paths_, "netPolicy", "add path=" + raw);
    SSN_LOGI("net policy set enabled=%d lan=%d internet=%d", enabled ? 1 : 0, allowLan ? 1 : 0,
             allowInternet ? 1 : 0);
    if (msg) *msg = "联网策略已保存";
    return true;
}

bool Runtime::RemoveNetPolicy(const std::string& path, std::string* msg) {
    const std::string low = LowerKey(TrimPathText(path));
    if (low.empty()) {
        if (msg) *msg = "程序路径为空";
        return false;
    }
    for (auto it = cfg_.netPolicies.begin(); it != cfg_.netPolicies.end(); ++it) {
        if (LowerKey(it->path) != low) continue;
        cfg_.netPolicies.erase(it);
        cfgDirty_ = true;
        SyncNetPolicyFilters();
        AppendAudit(paths_, "netPolicy", "remove path=" + path);
        if (msg) *msg = "已删除联网策略";
        return true;
    }
    if (msg) *msg = "未找到该程序的联网策略";
    return true;
}

bool Runtime::ReplaceNetPoliciesJson(const std::string& json, std::string* err) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(json);
    } catch (const std::exception& e) {
        if (err) *err = std::string("json parse: ") + e.what();
        return false;
    }
    const nlohmann::json* arr = nullptr;
    if (root.is_array()) {
        arr = &root;
    } else if (root.is_object() && root.contains("items") && root["items"].is_array()) {
        arr = &root["items"];
    } else {
        if (err) *err = "缺少 items 数组";
        return false;
    }
    std::vector<AppNetPolicy> out;
    std::size_t skipped = 0;
    for (const auto& x : *arr) {
        if (!x.is_object()) {
            ++skipped;
            continue;
        }
        if (out.size() >= kMaxNetPolicies) {
            ++skipped;
            continue;
        }
        AppNetPolicy p;
        p.path = x.contains("path") && x["path"].is_string() ? x["path"].get<std::string>() : std::string();
        p.enabled = x.contains("enabled") && x["enabled"].is_boolean() ? x["enabled"].get<bool>() : true;
        p.allowLan = x.contains("allowLan") && x["allowLan"].is_boolean() ? x["allowLan"].get<bool>() : true;
        p.allowInternet = x.contains("allowInternet") && x["allowInternet"].is_boolean()
                              ? x["allowInternet"].get<bool>()
                              : true;
        p.updated = x.contains("updated") && x["updated"].is_number()
                        ? x["updated"].get<std::int64_t>()
                        : static_cast<std::int64_t>(std::time(nullptr));
        if (x.contains("ips") && x["ips"].is_array()) {
            for (const auto& rj : x["ips"]) {
                if (!rj.is_object()) continue;
                if (p.ips.size() >= kMaxPolicyIps) break;
                PolicyIpRule r;
                r.ip = rj.contains("ip") && rj["ip"].is_string() ? rj["ip"].get<std::string>() : std::string();
                r.allow = rj.contains("allow") && rj["allow"].is_boolean() ? rj["allow"].get<bool>() : true;
                PolicyAddr a;
                if (r.ip.empty() || !ParsePolicyAddr(r.ip, &a)) continue;
                p.ips.push_back(std::move(r));
            }
        }
        if (p.path.empty()) {
            ++skipped;
            continue;
        }
        out.push_back(std::move(p));
    }
    cfg_.netPolicies = std::move(out);
    cfg_.Clamp();
    cfgDirty_ = true;
    SyncNetPolicyFilters();
    AppendAudit(paths_, "netPolicy",
                "replace count=" + std::to_string(cfg_.netPolicies.size()) +
                    " skipped=" + std::to_string(skipped));
    SSN_LOGI("net policies replaced: %zu (skipped %zu)", cfg_.netPolicies.size(), skipped);
    if (err) {
        *err = "已保存 " + std::to_string(cfg_.netPolicies.size()) + " 条" +
               (skipped ? "，跳过 " + std::to_string(skipped) + " 条" : std::string());
    }
    return true;
}

std::string Runtime::SchedulesJson() const {
    nlohmann::json j;
    j["ok"] = true;
    j["kind"] = "schedules";
    nlohmann::json items = nlohmann::json::array();
    for (std::size_t i = 0; i < cfg_.schedules.size(); ++i) {
        const Schedule& s = cfg_.schedules[i];
        nlohmann::json x;
        x["name"] = s.name;
        x["enabled"] = s.enabled;
        x["mode"] = s.mode;
        x["days"] = s.daysMask;
        x["start"] = s.startMin;
        x["end"] = s.endMin;
        x["net"] = s.netEnv;
        x["active"] = (i < schedHits_.size() && schedHits_[i] != 0);
        items.push_back(std::move(x));
    }
    j["items"] = items;
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

bool Runtime::ReplaceSchedulesJson(const std::string& json, std::string* err) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(json);
    } catch (const std::exception& e) {
        if (err) *err = std::string("json parse: ") + e.what();
        return false;
    }
    const nlohmann::json* arr = nullptr;
    if (root.is_array()) {
        arr = &root;
    } else if (root.is_object() && root.contains("items") && root["items"].is_array()) {
        arr = &root["items"];
    } else {
        if (err) *err = "缺少 items 数组";
        return false;
    }
    auto getInt = [](const nlohmann::json& o, const char* a, const char* b, int dflt) {
        if (o.contains(a) && o[a].is_number()) return o[a].get<int>();
        if (b && o.contains(b) && o[b].is_number()) return o[b].get<int>();
        return dflt;
    };
    std::vector<Schedule> out;
    std::size_t skipped = 0;
    for (const auto& x : *arr) {
        if (!x.is_object()) {
            ++skipped;
            continue;
        }
        if (out.size() >= kMaxSchedules) {
            ++skipped;
            continue;
        }
        Schedule s;
        s.name = x.contains("name") && x["name"].is_string() ? x["name"].get<std::string>() : std::string();
        s.enabled = x.contains("enabled") && x["enabled"].is_boolean() ? x["enabled"].get<bool>() : true;
        s.mode = getInt(x, "mode", nullptr, 1);
        const int days = getInt(x, "days", "daysMask", 0x7F);
        s.daysMask = days < 0 ? 0u : static_cast<std::uint32_t>(days);
        const int st = getInt(x, "start", "startMin", 0);
        const int en = getInt(x, "end", "endMin", 0);
        s.startMin = static_cast<std::uint16_t>(st < 0 ? 0 : (st > 1439 ? 1439 : st));
        s.endMin = static_cast<std::uint16_t>(en < 0 ? 0 : (en > 1439 ? 1439 : en));
        s.netEnv = getInt(x, "net", "netEnv", 0);
        out.push_back(std::move(s));
    }
    cfg_.schedules = out;
    cfg_.Clamp();
    cfgDirty_ = true;
    schedHits_.assign(cfg_.schedules.size(), 0);
    ApplySchedule(NowMs());
    AppendAudit(paths_, "schedules",
                "replace count=" + std::to_string(cfg_.schedules.size()) +
                    " skipped=" + std::to_string(skipped));
    SSN_LOGI("schedules replaced: %zu (skipped %zu)", cfg_.schedules.size(), skipped);
    if (err) {
        *err = "已保存 " + std::to_string(cfg_.schedules.size()) + " 条" +
               (skipped ? "，跳过 " + std::to_string(skipped) + " 条" : std::string());
    }
    return true;
}

void Runtime::SetObserveOnly(bool on) {
    if (cfg_.observeOnly == on) return;
    cfg_.observeOnly = on;
    cfgDirty_ = true;
    set_.SetObserveOnly(on);
    PublishRules();
    AppendAudit(paths_, "observe", on ? "on" : "off");
    SSN_LOGI("observeOnly=%d", on ? 1 : 0);
}

void Runtime::SetResolveHostnames(bool on) {
    if (cfg_.resolveHostnames == on) return;
    cfg_.resolveHostnames = on;
    cfgDirty_ = true;
    if (on && !demo_) dnsTick_ = 0;  // 下一 Tick 立即刷新 DNS 缓存
    SSN_LOGI("resolve hostnames=%d", on ? 1 : 0);
}

void Runtime::ToggleEmergency(std::uint64_t now) {
    if (emergencyUntil_ != 0) {
        emergencyUntil_ = 0;
        engine_.SetMode(preEmergencyMode_);
        // 退出紧急：必须把兜底块与拒绝 filter 按恢复后的模式重新下发，否则会继续放行。
        SyncBackendPolicy();
        PushDenyRules();
        SSN_LOGI("emergency allow off, mode=%s", ToString(preEmergencyMode_));
        return;
    }
    preEmergencyMode_ = engine_.Mode();
    engine_.SetMode(AppMode::SilentAllow);
    emergencyUntil_ = now + kEmergencyMs;
    // 进入紧急：同步撤回兜底块、拒绝 filter 与限速 filter，保证“真的全部放行”。
    SyncBackendPolicy();
    PushDenyRules();
    if (!paceApplied_.empty()) {
        paceApplied_.clear();
        paceState_.clear();
        if (backend_) backend_->SyncPacing(std::vector<PaceSpec>());
    }
    SSN_LOGW("emergency allow ON, prev mode=%s", ToString(preEmergencyMode_));
}

int Runtime::EmergencyLeftSec(std::uint64_t now) const {
    if (emergencyUntil_ == 0) return 0;
    if (now >= emergencyUntil_) return 0;
    return static_cast<int>((emergencyUntil_ - now + 999ull) / 1000ull);
}

void Runtime::ResetStats() {
    stats_.Reset();
    traffic_.Reset();
}

bool Runtime::Answer(std::uint64_t token, FilterAction action, DecisionKind kind,
                     std::uint64_t ttlSec, bool narrow) {
    Decision d;
    d.kind = kind;
    d.action = action;
    d.ttlSeconds = (kind == DecisionKind::Temp && ttlSec) ? ttlSec : 0ull;
    d.narrowToPort = narrow;
    const bool ok = engine_.Answer(token, d, NowMs());
    if (ok && kind == DecisionKind::Permanent) {
        rulesDirty_ = true;
        // 永久规则已写进规则集：拒绝 filter 与兜底块必须重新下发（引擎只负责通知 OnRulesChanged）。
        SyncBackendPolicy();
        PushDenyRules();
    }
    return ok;
}

bool Runtime::ReplaceRulesJson(const std::string& json, std::string* err) {
    RuleSet tmp;
    const LoadReport rep = Store::RulesFromJson(json, &tmp);
    if (!rep.ok) {
        if (err) *err = rep.error;
        return false;
    }
    // 保留服务端已累计的命中计数（界面编辑规则时不会把统计覆盖掉）。
    for (Rule& nr : tmp.RulesMut()) {
        Rule old;
        if (set_.Find(nr.id, &old)) nr.stats = old.stats;
    }
    set_ = tmp;
    set_.SetDefaultFilter(cfg_.defaultFilter);
    set_.SetObserveOnly(cfg_.observeOnly);
    PublishRules();
    AppendAudit(paths_, "rules", "replace count=" + std::to_string(set_.Rules().size()));
    SSN_LOGI("rules replaced: %zu", set_.Rules().size());
    return true;
}

std::string Runtime::RulesJson() const { return Store::RulesJson(set_); }

void Runtime::SaveConfigNow() {
    std::string err;
    if (Store::SaveConfig(cfg_, paths_, &err)) cfgDirty_ = false;
    else SSN_LOGE("save config: %s", err.c_str());
}

void Runtime::InjectDemo(std::uint64_t now) {
    if (demoNext_ != 0 && now < demoNext_) return;
    demoNext_ = now + 160ull;
    static const std::uint32_t kIps[8] = {
        0x8E4A480Eu, 0x14CDA3A6u, 0x0D6B2A0Eu, 0x974B018Cu,
        0x681084E5u, 0x2D2D4359u, 0x01010101u, 0x08080808u,
    };
    auto rnd = [this]() -> std::uint64_t {
        demoRand_ = demoRand_ * 6364136223846793005ull + 1442695040888963407ull;
        return demoRand_ >> 33;
    };
    // 缓慢起伏的波形，让曲线像真实流量而不是噪声。
    const double phase = static_cast<double>(now % 60000ull) / 60000.0 * 6.28318;
    const double wave = 0.55 + 0.45 * (0.6 * std::sin(phase * 3.0) + 0.4 * std::sin(phase * 7.0 + 1.2));
    const int ai = static_cast<int>(rnd() % 8);
    const int ii = static_cast<int>(rnd() % 8);
    const std::uint32_t rx = static_cast<std::uint32_t>((12000.0 + static_cast<double>(rnd() % 260000u)) * wave);
    const std::uint32_t tx = static_cast<std::uint32_t>(rx / 7.0 + static_cast<double>(rnd() % 9000u));
    TrafficDelta d;
    d.pid = static_cast<std::uint32_t>(kDemoPidBase + ai);
    static const std::uint16_t kDemoPorts[8] = { 443, 443, 443, 443, 80, 53, 8443, 5228 };
    d.rport = kDemoPorts[rnd() % 8];
    d.proto = (d.rport == 53) ? 17 : 6;
    if (rnd() % 5 == 0) {
        // 约 20% 的演示流量走 IPv6，用来展示 IPv6 目标与本地 DNS 缓存解析。
        static const char* const kIps6[3] = { "2001:4860:4860::8888", "2400:3200::1",
                                              "2606:4700:4700::1111" };
        ParseIp(kIps6[rnd() % 3], &d.raddr);
    } else {
        d.raddr = IpAddr::FromV4(kIps[ii]);
    }
    d.dir = 1;
    d.bytes = rx;
    traffic_.Record(d, now);
    d.dir = 0;
    d.bytes = tx;
    traffic_.Record(d, now);
    if (rnd() % 45 == 0) {
        FlowEvent ev;
        ev.path = kDemoApps[ai];
        ev.flow.pid = static_cast<std::uint32_t>(kDemoPidBase + ai);
        ev.flow.raddr = IpAddr::FromV4(kIps[ii]);
        ev.flow.rport = 443;
        ev.flow.startTick = now;
        FlowVerdict v;
        v.filter = FilterAction::Deny;
        traffic_.NoteFlow(ev, v, now);
    }
}

std::uint32_t Runtime::AppLimitRxKBps(const std::string& path) const {
    const std::string key = LowerKey(path);
    for (const AppLimit& l : cfg_.limits)
        if (LowerKey(l.path) == key) return l.rxKBps > 65535u ? 65535u : l.rxKBps;
    return 0;
}

std::uint32_t Runtime::AppLimitTxKBps(const std::string& path) const {
    const std::string key = LowerKey(path);
    for (const AppLimit& l : cfg_.limits)
        if (LowerKey(l.path) == key) return l.txKBps > 65535u ? 65535u : l.txKBps;
    return 0;
}

std::uint32_t Runtime::TargetLimitRxKBps(const std::string& ip) const {
    for (const TargetLimit& l : cfg_.targetLimits)
        if (l.ip == ip) return l.rxKBps;
    return 0;
}

std::uint32_t Runtime::TargetLimitTxKBps(const std::string& ip) const {
    for (const TargetLimit& l : cfg_.targetLimits)
        if (l.ip == ip) return l.txKBps;
    return 0;
}

std::uint32_t Runtime::PortLimitRxKBps(std::uint16_t port) const {
    for (const PortLimit& l : cfg_.portLimits)
        if (l.port == port) return l.rxKBps;
    return 0;
}

std::uint32_t Runtime::PortLimitTxKBps(std::uint16_t port) const {
    for (const PortLimit& l : cfg_.portLimits)
        if (l.port == port) return l.txKBps;
    return 0;
}

std::uint32_t Runtime::LimitHits(int kind, const std::string& key) const {
    std::string pk;
    if (kind == 0) pk = AppPaceKey(key);
    else if (kind == 1) pk = IpPaceKey(key);
    else {
        const int pv = std::atoi(key.c_str());
        pk = PortPaceKey(static_cast<std::uint16_t>(pv > 0 ? pv : 0));
    }
    const auto it = paceHits_.find(pk);
    return it == paceHits_.end() ? 0u : it->second;
}

bool Runtime::SetTargetLimit(const std::string& ip, std::uint32_t rxKBps, std::uint32_t txKBps,
                             std::string* msg) {
    std::string key = TrimPathText(ip);
    if (key.empty()) {
        if (msg) *msg = "目标为空";
        return false;
    }
    if (rxKBps > 1048576u) rxKBps = 1048576u;
    if (txKBps > 1048576u) txKBps = 1048576u;
    for (auto it = cfg_.targetLimits.begin(); it != cfg_.targetLimits.end(); ++it) {
        if (it->ip != key) continue;
        if (rxKBps == 0 && txKBps == 0) {
            cfg_.targetLimits.erase(it);
            cfgDirty_ = true;
            if (msg) *msg = "已取消限速";
        } else {
            it->rxKBps = rxKBps;
            it->txKBps = txKBps;
            cfgDirty_ = true;
            if (msg) *msg = "限速已保存";
        }
        return true;
    }
    if (rxKBps == 0 && txKBps == 0) {
        if (msg) *msg = "未设置限速";
        return true;
    }
    if (cfg_.targetLimits.size() >= 64) {
        if (msg) *msg = "限速条目已满（最多 64 条）";
        return false;
    }
    TargetLimit l;
    l.ip = key;
    l.rxKBps = rxKBps;
    l.txKBps = txKBps;
    cfg_.targetLimits.push_back(l);
    cfgDirty_ = true;
    if (msg) *msg = "限速已保存";
    SSN_LOGI("target rate limit set ip=%s rx=%uKB/s tx=%uKB/s", key.c_str(), rxKBps, txKBps);
    return true;
}

bool Runtime::SetPortLimit(std::uint16_t port, std::uint32_t rxKBps, std::uint32_t txKBps,
                           std::string* msg) {
    if (port == 0) {
        if (msg) *msg = "端口无效";
        return false;
    }
    if (rxKBps > 1048576u) rxKBps = 1048576u;
    if (txKBps > 1048576u) txKBps = 1048576u;
    for (auto it = cfg_.portLimits.begin(); it != cfg_.portLimits.end(); ++it) {
        if (it->port != port) continue;
        if (rxKBps == 0 && txKBps == 0) {
            cfg_.portLimits.erase(it);
            cfgDirty_ = true;
            if (msg) *msg = "已取消限速";
        } else {
            it->rxKBps = rxKBps;
            it->txKBps = txKBps;
            cfgDirty_ = true;
            if (msg) *msg = "限速已保存";
        }
        return true;
    }
    if (rxKBps == 0 && txKBps == 0) {
        if (msg) *msg = "未设置限速";
        return true;
    }
    if (cfg_.portLimits.size() >= 64) {
        if (msg) *msg = "限速条目已满（最多 64 条）";
        return false;
    }
    PortLimit l;
    l.port = port;
    l.rxKBps = rxKBps;
    l.txKBps = txKBps;
    cfg_.portLimits.push_back(l);
    cfgDirty_ = true;
    if (msg) *msg = "限速已保存";
    SSN_LOGI("port rate limit set port=%u rx=%uKB/s tx=%uKB/s", static_cast<unsigned>(port), rxKBps,
             txKBps);
    return true;
}

bool Runtime::SetLimit(int kind, const std::string& key, std::uint32_t rxKBps,
                       std::uint32_t txKBps, std::string* msg) {
    if (kind == 1) return SetTargetLimit(key, rxKBps, txKBps, msg);
    if (kind == 2) {
        const int pv = std::atoi(key.c_str());
        if (pv <= 0 || pv > 65535) {
            if (msg) *msg = "端口无效";
            return false;
        }
        return SetPortLimit(static_cast<std::uint16_t>(pv), rxKBps, txKBps, msg);
    }
    return SetAppLimit(key, rxKBps, txKBps, msg);
}

bool Runtime::ExportHistoryCsv(const std::string& dir, std::string* msg, int period,
                               const std::string& range, const std::string& scope,
                               const std::string& search, const std::string& inc,
                               const std::string& exc) {
    if (!history_.Ready()) {
        if (msg) *msg = "历史数据库未就绪";
        return false;
    }
    const std::int64_t nowSec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t today = HistoryDb::LocalDayKey(nowSec);
    std::int64_t fromDay = 0, toDay = 0;
    auto parseYmd = [](const std::string& t, std::int64_t* outKey) -> bool {
        int y = 0, m = 0, d = 0, consumed = 0;
        if (std::sscanf(t.c_str(), "%d-%d-%d%n", &y, &m, &d, &consumed) != 3) return false;
        while (consumed < static_cast<int>(t.size()) && (t[static_cast<std::size_t>(consumed)] == ' ' ||
               t[static_cast<std::size_t>(consumed)] == '\t'))
            ++consumed;
        if (consumed != static_cast<int>(t.size())) return false;  // 拒绝 2026-01-01x 之类尾随垃圾
        if (y < 1970 || y > 2200 || m < 1 || m > 12 || d < 1 || d > 31) return false;
        std::tm tm{};
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = d;
        tm.tm_hour = 12;
        tm.tm_isdst = -1;
        const std::time_t tt = std::mktime(&tm);
        if (tt == static_cast<std::time_t>(-1)) return false;
        std::tm back{};
#ifdef _WIN32
        localtime_s(&back, &tt);
#else
        localtime_r(&tt, &back);
#endif
        if (back.tm_year != tm.tm_year || back.tm_mon != tm.tm_mon || back.tm_mday != tm.tm_mday)
            return false;  // 拒绝 2026-02-31 之类会被 mktime 自动进位的日期
        *outKey = HistoryDb::LocalDayKey(static_cast<std::int64_t>(tt));
        return true;
    };
    std::string trimmed = range;
    while (!trimmed.empty() && (trimmed.front() == ' ' || trimmed.front() == '\t')) trimmed.erase(trimmed.begin());
    while (!trimmed.empty() && (trimmed.back() == ' ' || trimmed.back() == '\t')) trimmed.pop_back();
    bool rangeOk = true;
    if (!trimmed.empty()) {
        const std::size_t sep = trimmed.find('~');
        const std::string a = sep == std::string::npos ? trimmed : trimmed.substr(0, sep);
        const std::string b = sep == std::string::npos ? std::string() : trimmed.substr(sep + 1);
        std::int64_t k1 = 0, k2 = 0;
        if (!a.empty() && !parseYmd(a, &k1)) rangeOk = false;
        if (!b.empty() && !parseYmd(b, &k2)) rangeOk = false;
        if (rangeOk) {
            fromDay = k1;
            toDay = k2;
            // 只填了单日（无 ~）：导出范围应是「那一天」，而不是「该日到永远」。
            if (sep == std::string::npos) toDay = fromDay;
            if (fromDay > 0 && toDay > 0 && fromDay > toDay) std::swap(fromDay, toDay);
        }
    } else if (period >= 0 && period < kPeriodCount && period != static_cast<int>(Period::All)) {
        const Period pp = static_cast<Period>(period);
        if (pp == Period::Day) {
            fromDay = customDay_ > 0 ? customDay_ : today;
            toDay = fromDay;
        } else {
            fromDay = PeriodStartDay(pp, nowSec);
            toDay = today;
        }
    }
    if (!rangeOk) {
        if (msg) *msg = "日期范围格式应为 YYYY-MM-DD~YYYY-MM-DD";
        return false;
    }
    return history_.ExportCsv(dir, msg, fromDay, toDay, scope, search, inc, exc);
}

bool Runtime::SetDbAutoCompress(bool on) {
    if (cfg_.dbAutoCompress == on) return true;
    cfg_.dbAutoCompress = on;
    cfgDirty_ = true;
    history_.SetAutoCompress(on);
    SSN_LOGI("db auto compress=%d", on ? 1 : 0);
    return true;
}

bool Runtime::CompactHistoryDb(std::string* msg) {
    return history_.Compact(msg);
}

std::string Runtime::LimitsJson() const {
    nlohmann::json j;
    j["ok"] = true;
    j["kind"] = "limits";
    nlohmann::json items = nlohmann::json::array();
    for (const AppLimit& l : cfg_.limits) {
        nlohmann::json x;
        x["kind"] = 0;
        x["key"] = l.path;
        x["rx"] = l.rxKBps;
        x["tx"] = l.txKBps;
        x["hits"] = LimitHits(0, l.path);
        items.push_back(x);
    }
    for (const TargetLimit& l : cfg_.targetLimits) {
        nlohmann::json x;
        x["kind"] = 1;
        x["key"] = l.ip;
        x["rx"] = l.rxKBps;
        x["tx"] = l.txKBps;
        x["hits"] = LimitHits(1, l.ip);
        items.push_back(x);
    }
    for (const PortLimit& l : cfg_.portLimits) {
        nlohmann::json x;
        x["kind"] = 2;
        x["key"] = std::to_string(l.port);
        x["rx"] = l.rxKBps;
        x["tx"] = l.txKBps;
        x["hits"] = LimitHits(2, std::to_string(l.port));
        items.push_back(x);
    }
    j["items"] = items;
    return j.dump();
}

std::string Runtime::DiagnosticsJson() const {
    try {
        const AppMode mode = Mode();
        const std::filesystem::path rootPath(paths_.root);
        const std::string historyPath = (rootPath / "history.db").string();
        const std::string auditPath = (rootPath / "audit.log").string();
        std::uint64_t auditBytes = 0;
        {
            std::error_code ec;
            const auto sz = std::filesystem::file_size(std::filesystem::path(auditPath), ec);
            if (!ec) auditBytes = static_cast<std::uint64_t>(sz);
        }

        BackendInfo bi;
        if (backend_) backend_->Info(&bi);
        const std::string backendName =
            backend_ && backend_->Name() ? backend_->Name() : "";
        const std::string stateText =
            backend_ ? BackendStateHint(bi.state) : BackendStateHint(BackendState::Stopped);

        const std::string trafficName = trafficSrc_ && trafficSrc_->Name() ? trafficSrc_->Name() : "";
        const std::string trafficError =
            trafficSrc_ && trafficSrc_->Error() ? trafficSrc_->Error() : "";
        const bool trafficRunning = trafficSrc_ && trafficSrc_->Running();

        const std::vector<Rule>& rules = set_.Rules();
        std::uint64_t ruleTotal = 0, ruleEnabled = 0, ruleAllow = 0, ruleDeny = 0, ruleAsk = 0;
        std::vector<Rule> activeRules;  // 实际参与匹配的规则：自身启用且所属组启用
        activeRules.reserve(rules.size());
        for (const Rule& r : rules) {
            ++ruleTotal;
            if (!r.enabled || !set_.GroupIsEnabled(r.groupId)) continue;
            ++ruleEnabled;
            if (r.filter == FilterAction::Allow) ++ruleAllow;
            else if (r.filter == FilterAction::Deny) ++ruleDeny;
            else ++ruleAsk;
            activeRules.push_back(r);
        }
        const std::vector<Group>& groups = set_.Groups();
        std::uint64_t groupsEnabled = 0;
        for (const Group& g : groups)
            if (g.enabled) ++groupsEnabled;

        const std::size_t appLimitCount = cfg_.limits.size();
        const std::size_t ipLimitCount = cfg_.targetLimits.size();
        const std::size_t portLimitCount = cfg_.portLimits.size();
        std::uint64_t limitHits = 0;
        for (const AppLimit& l : cfg_.limits) limitHits += LimitHits(0, l.path);
        for (const TargetLimit& l : cfg_.targetLimits) limitHits += LimitHits(1, l.ip);
        for (const PortLimit& l : cfg_.portLimits) limitHits += LimitHits(2, std::to_string(l.port));

        const bool histReady = history_.Ready();
        const HistorySummary hs = history_.Summary();

        nlohmann::json j;
        j["ok"] = true;
        j["kind"] = "diagnostics";
        j["version"] = kAppVersion;
        j["snapshotVersion"] = kSnapVersion;
        j["demo"] = demo_;
        j["elevated"] = Elevated();
        j["paused"] = paused_;
        j["observeOnly"] = cfg_.observeOnly;
        j["mode"] = static_cast<int>(mode);
        j["modeName"] = ToString(mode);

        nlohmann::json bj;
        bj["name"] = backendName;
        bj["state"] = static_cast<int>(bi.state);
        bj["stateText"] = stateText;
        bj["running"] = (bi.state == BackendState::Ok);
        bj["pkts"] = bi.pkts;
        bj["flows"] = bi.flows;
        bj["held"] = bi.held;
        bj["dropped"] = bi.dropped;
        bj["error"] = bi.error;
        nlohmann::json cj;
        cj["canBlock"] = bi.caps.canBlock;
        cj["canHoldSyn"] = bi.caps.canHoldSyn;
        cj["promptMode"] = static_cast<int>(bi.caps.promptMode);
        cj["hasPidAtDecision"] = bi.caps.hasPidAtDecision;
        cj["hasRemoteHostname"] = bi.caps.hasRemoteHostname;
        cj["canPauseFlow"] = bi.caps.canPauseFlow;
        cj["canObserveOnly"] = bi.caps.canObserveOnly;
        cj["needsElevation"] = bi.caps.needsElevation;
        bj["caps"] = cj;
        if (demo_) {
            // 演示模式没有真实后端：状态与 selfTest 的“演示模式无需拦截后端”保持一致。
            bj["state"] = static_cast<int>(BackendState::Ok);
            bj["stateText"] = "demo";
            bj["running"] = true;
        }
        j["backend"] = bj;

        nlohmann::json tj;
        tj["sourceName"] = trafficName;
        tj["running"] = trafficRunning;
        tj["error"] = trafficError;
        tj["dropped"] = trafficSrc_ ? static_cast<std::uint64_t>(trafficSrc_->Dropped()) : 0ull;
        tj["rx"] = traffic_.TotalRx();
        tj["tx"] = traffic_.TotalTx();
        tj["denied"] = traffic_.DeniedFlows();
        j["traffic"] = tj;

        const bool conflictScanSkipped = ruleEnabled > static_cast<std::uint64_t>(kRuleConflictScanLimit);
        const int ruleConflicts =
            conflictScanSkipped ? 0 : static_cast<int>(DetectRuleConflicts(activeRules).size());
        nlohmann::json rj;
        rj["total"] = ruleTotal;
        rj["enabled"] = ruleEnabled;
        rj["allow"] = ruleAllow;
        rj["deny"] = ruleDeny;
        rj["ask"] = ruleAsk;
        rj["conflicts"] = ruleConflicts;
        rj["conflictScanSkipped"] = conflictScanSkipped;
        rj["groups"] = groups.size();
        rj["groupsEnabled"] = groupsEnabled;
        j["rules"] = rj;

        nlohmann::json lj;
        lj["app"] = appLimitCount;
        lj["ip"] = ipLimitCount;
        lj["port"] = portLimitCount;
        lj["hits"] = limitHits;
        j["limits"] = lj;

        nlohmann::json qj;
        qj["count"] = cfg_.quotas.size();
        std::uint32_t quotaOver = 0;
        for (const QuotaSlot& q : quotaSlots_)
            if (q.st.state == kQuotaOver) ++quotaOver;
        qj["over"] = quotaOver;
        j["quotas"] = qj;

        nlohmann::json sj;
        sj["count"] = cfg_.schedules.size();
        sj["active"] = schedActive_ ? 1 : 0;
        sj["mode"] = schedMode_;
        sj["baseMode"] = static_cast<int>(baseMode_);
        sj["netEnv"] = netEnv_;
        j["schedules"] = sj;

        nlohmann::json hj;
        hj["ready"] = histReady;
        hj["path"] = historyPath;
        hj["bytes"] = hs.dbBytes;
        hj["days"] = hs.days;
        hj["minuteRows"] = hs.minuteRows;
        hj["hourRows"] = hs.hourRows;
        hj["appRows"] = hs.appRows;
        hj["targetRows"] = hs.targetRows;
        hj["portRows"] = hs.portRows;
        hj["autoCompress"] = cfg_.dbAutoCompress;
        j["history"] = hj;

        nlohmann::json pj;
        pj["root"] = paths_.root;
        pj["config"] = paths_.configFile;
        pj["rules"] = paths_.rulesFile;
        j["paths"] = pj;

        nlohmann::json aj;
        aj["path"] = auditPath;
        aj["bytes"] = auditBytes;
        j["audit"] = aj;

        nlohmann::json checks = nlohmann::json::array();
        auto addCheck = [&checks](const char* id, const char* level, const char* title,
                                  const std::string& detail) {
            nlohmann::json c;
            c["id"] = id;
            c["level"] = level;
            c["ok"] = std::strcmp(level, "ok") == 0;
            c["title"] = title;
            c["detail"] = detail;
            checks.push_back(std::move(c));
        };

        if (demo_) {
            addCheck("backend", "ok", "拦截后端", "演示模式无需拦截后端");
        } else if (!backend_) {
            addCheck("backend", "fail", "拦截后端", "未创建拦截后端，无法拦截网络流量");
        } else if (bi.state == BackendState::Ok) {
            addCheck("backend", "ok", "拦截后端",
                     (backendName.empty() ? std::string("后端") : backendName) + "：" + stateText);
        } else if (bi.state == BackendState::NoPermission) {
            std::string d = std::string(stateText) + "（未以管理员或后台服务运行，只能观察/统计）";
            if (!bi.error.empty()) d += "：" + bi.error;
            addCheck("backend", "warn", "拦截后端", d);
        } else {
            std::string d = stateText;
            if (!bi.error.empty()) d += "：" + bi.error;
            addCheck("backend", "fail", "拦截后端", d);
        }

        if (demo_) {
            addCheck("traffic", "warn", "流量采集", "演示模式未启用系统流量采集源（使用内置演示流量）");
        } else if (!trafficSrc_) {
            addCheck("traffic", "fail", "流量采集", "未创建流量采集源");
        } else if (trafficRunning) {
            addCheck("traffic", "ok", "流量采集",
                     (trafficName.empty() ? std::string("采集源") : trafficName) + " 运行中");
        } else {
            addCheck("traffic", "fail", "流量采集",
                     std::string("采集源未运行") +
                         (trafficError.empty() ? "" : "：" + trafficError));
        }

        if (histReady) {
            addCheck("history", "ok", "历史数据库",
                     "已就绪，文件 " + std::to_string(hs.dbBytes) + " 字节，已保存 " +
                         std::to_string(hs.days) + " 天记录");
        } else {
            const std::string herr = history_.Error() ? history_.Error() : "";
            addCheck("history", "fail", "历史数据库",
                     std::string("历史数据库未就绪") + (herr.empty() ? "" : "：" + herr));
        }

        std::error_code dirEc;
        const bool dirExists =
            !paths_.root.empty() &&
            std::filesystem::exists(std::filesystem::path(paths_.root), dirEc) && !dirEc;
        if (dirExists) {
            addCheck("datadir", "ok", "数据目录", "可用：" + paths_.root);
        } else {
            addCheck("datadir", "fail", "数据目录",
                     paths_.root.empty() ? "数据目录为空" : "目录不存在：" + paths_.root);
        }

        std::string ruleDetail = "共 " + std::to_string(ruleTotal) + " 条，已启用 " +
                                 std::to_string(ruleEnabled) + " 条（放行 " +
                                 std::to_string(ruleAllow) + " / 拒绝 " +
                                 std::to_string(ruleDeny) + " / 询问 " +
                                 std::to_string(ruleAsk) + "）";
        if (mode == AppMode::Alert && ruleAsk == 0) ruleDetail += "；Ask 模式无询问规则时默认询问";
        if (ruleDeny > 0) ruleDetail += "；启用拒绝规则 " + std::to_string(ruleDeny) + " 条";
        if (conflictScanSkipped)
            ruleDetail += "；启用的规则超过 " + std::to_string(kRuleConflictScanLimit) + " 条，已跳过冲突扫描";
        else if (ruleConflicts > 0)
            ruleDetail += "；发现 " + std::to_string(ruleConflicts) + " 处条件重叠/重复冲突";
        addCheck("rules", ruleConflicts > 0 || conflictScanSkipped ? "warn" : "ok", "规则集", ruleDetail);

        addCheck("limits", "ok", "限速规则",
                 "已配置 " + std::to_string(appLimitCount + ipLimitCount + portLimitCount) +
                     " 条（应用 " + std::to_string(appLimitCount) + " / IP " +
                     std::to_string(ipLimitCount) + " / 端口 " + std::to_string(portLimitCount) +
                     "），累计命中 " + std::to_string(limitHits) + " 次");

        j["selfTest"] = checks;
        return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    } catch (...) {
        return "{\"ok\":false,\"kind\":\"diagnostics\",\"msg\":\"diagnostics failed\"}";
    }
}

std::string Runtime::ResolveHostText(const std::string& ip) const {
    if (!cfg_.resolveHostnames || ip.empty()) return std::string();
    IpAddr a;
    if (!ParseIp(ip, &a)) return std::string();
    if (demo_) {
        if (a.v6) {
            auto it6 = demoHosts6_.find(FormatIp(a));
            return it6 == demoHosts6_.end() ? std::string() : it6->second;
        }
        auto it = demoHosts_.find(a.V4());
        return it == demoHosts_.end() ? std::string() : it->second;
    }
    return dnsIndex_.Lookup(a);
}

bool Runtime::SetAppLimit(const std::string& path, std::uint32_t rxKBps, std::uint32_t txKBps,
                          std::string* msg) {
    const std::string key = LowerKey(TrimPathText(path));
    if (key.empty()) {
        if (msg) *msg = "路径为空";
        return false;
    }
    // 上限收敛到 65535 KB/s：快照里的 SnapApp.limitRx/limitTx 是 uint16，超过会被截断，
    // 导致应用列表与详情页 JSON 的限速值不一致。
    if (rxKBps > 65535u || txKBps > 65535u) {
        SSN_LOGW("app rate limit clamped to 65535 KB/s (rx=%u tx=%u)", rxKBps, txKBps);
        if (rxKBps > 65535u) rxKBps = 65535u;
        if (txKBps > 65535u) txKBps = 65535u;
    }
    for (auto it = cfg_.limits.begin(); it != cfg_.limits.end(); ++it) {
        if (LowerKey(it->path) != key) continue;
        if (rxKBps == 0 && txKBps == 0) {
            cfg_.limits.erase(it);
            cfgDirty_ = true;
            if (msg) *msg = "已取消限速";
        } else {
            it->rxKBps = rxKBps;
            it->txKBps = txKBps;
            cfgDirty_ = true;
            if (msg) *msg = "限速已保存";
        }
        return true;
    }
    if (rxKBps == 0 && txKBps == 0) {
        if (msg) *msg = "未设置限速";
        return true;
    }
    if (cfg_.limits.size() >= 64) {
        if (msg) *msg = "限速条目已满（最多 64 条）";
        return false;
    }
    AppLimit l;
    l.path = key;
    l.rxKBps = rxKBps;
    l.txKBps = txKBps;
    cfg_.limits.push_back(l);
    cfgDirty_ = true;
    if (msg) *msg = "限速已保存";
    SSN_LOGI("rate limit set path=%s rx=%uKB/s tx=%uKB/s", key.c_str(), rxKBps, txKBps);
    return true;
}

// 限速节流：按 200ms 窗口检查各限速应用的实时速率，超限则临时挂 BLOCK filter
// 约 180ms 后再放开（bang-bang 节流），把平均速率压到设定值附近。
void Runtime::ApplyPacing(std::uint64_t now) {
    if (!backend_) return;
    if (ObserveMode() || emergencyUntil_ != 0 ||
        (cfg_.limits.empty() && cfg_.targetLimits.empty() && cfg_.portLimits.empty())) {
        if (!paceApplied_.empty()) {
            paceApplied_.clear();
            paceState_.clear();
            backend_->SyncPacing(std::vector<PaceSpec>());
        }
        return;
    }
    // 快速通道：当前没有任何节流在进行（paceState_/paceApplied_ 皆空）时，
    // 只要全局速率不超过「所有限速项里最小的那个阈值」，任何单项都不可能超限
    // （单项速率 ≤ 全局速率），check() 必然全部 no-op —— 直接跳过 3 次全量 Collect。
    if (paceState_.empty() && paceApplied_.empty()) {
        std::uint64_t minRx = ~0ull, minTx = ~0ull;  // 字节/秒；~0 表示该项无限制
        auto scan = [&minRx, &minTx](std::uint32_t rxKBps, std::uint32_t txKBps) {
            if (rxKBps != 0) minRx = std::min<std::uint64_t>(minRx, static_cast<std::uint64_t>(rxKBps) * 1024ull);
            if (txKBps != 0) minTx = std::min<std::uint64_t>(minTx, static_cast<std::uint64_t>(txKBps) * 1024ull);
        };
        for (const AppLimit& l : cfg_.limits) scan(l.rxKBps, l.txKBps);
        for (const TargetLimit& l : cfg_.targetLimits) scan(l.rxKBps, l.txKBps);
        for (const PortLimit& l : cfg_.portLimits) scan(l.rxKBps, l.txKBps);
        if ((minRx == ~0ull || traffic_.RxRate() <= minRx) &&
            (minTx == ~0ull || traffic_.TxRate() <= minTx)) {
            return;
        }
    }
    constexpr std::uint64_t kCycleMs = 1000ull;
    std::vector<TrafficAppRow> apps;
    std::vector<TrafficIpRow> ips;
    std::vector<TrafficPortRow> ports;
    if (!cfg_.limits.empty()) traffic_.CollectApps(&apps);
    if (!cfg_.targetLimits.empty()) traffic_.CollectIps(&ips);
    if (!cfg_.portLimits.empty()) traffic_.CollectPorts(&ports);

    // 索引化查找，避免“限速条数 × 每一行 LowerKey”的重复字符串比较。
    std::unordered_map<std::string, const TrafficAppRow*> appByPath, appByName;
    appByPath.reserve(apps.size() * 2 + 8);
    appByName.reserve(apps.size() * 2 + 8);
    for (const TrafficAppRow& a : apps) {
        if (!a.path.empty()) appByPath.emplace(LowerKey(a.path), &a);
        if (!a.name.empty()) appByName.emplace(LowerKey(a.name), &a);
    }
    std::unordered_map<std::string, const TrafficIpRow*> ipMap;
    ipMap.reserve(ips.size() * 2 + 8);
    for (const TrafficIpRow& r : ips) ipMap.emplace(r.ip, &r);
    std::unordered_map<std::uint16_t, const TrafficPortRow*> portMap;
    portMap.reserve(ports.size() * 2 + 8);
    for (const TrafficPortRow& r : ports) portMap.emplace(r.port, &r);

    std::unordered_map<std::string, PaceState> next;
    std::vector<PaceSpec> specs;
    auto check = [&](const std::string& key, const PaceSpec& spec, std::uint32_t rxKBps,
                     std::uint32_t txKBps, bool have, std::uint64_t rxRate, std::uint64_t txRate) {
        PaceState st;
        const auto pit = paceState_.find(key);
        if (pit != paceState_.end()) st = pit->second;
        const std::uint64_t limitRx = static_cast<std::uint64_t>(rxKBps) * 1024ull;
        const std::uint64_t limitTx = static_cast<std::uint64_t>(txKBps) * 1024ull;
        bool over = false;
        double allowed = 1.0;
        if (have) {
            if (limitRx != 0 && rxRate > limitRx) {
                over = true;
                allowed = std::min(allowed, static_cast<double>(limitRx) / static_cast<double>(rxRate));
            }
            if (limitTx != 0 && txRate > limitTx) {
                over = true;
                allowed = std::min(allowed, static_cast<double>(limitTx) / static_cast<double>(txRate));
            }
        }
        if (over) {
            if (allowed < 0.05) allowed = 0.05;
            if (allowed > 0.95) allowed = 0.95;
            // 阻断期间测得的平均速率会被“零流量时段”稀释，直接按它算占空比会过冲；
            // 因此允许比例只缓升（每周期最多 +5%），首次超限时直接采用计算值。
            st.allowed = st.cycleStart == 0 ? allowed : std::min(st.allowed * 1.05, allowed);
            st.calmCycles = 0;
            if (st.cycleStart == 0 || now >= st.cycleStart + kCycleMs) {
                // 新周期：仅在本周期开头阻断 (1 - 允许比例) 的时长，其余放行，形成平滑占空比限速。
                st.cycleStart = now;
                const double blockMs = (1.0 - st.allowed) * static_cast<double>(kCycleMs);
                st.blockUntil = now + static_cast<std::uint64_t>(blockMs + 0.5);
                if (paceHits_[key] < 0xFFFFFFFFu) ++paceHits_[key];
            }
        } else if (st.cycleStart != 0) {
            // 已进入节流：连续 2 个周期不超限才退出，避免限速边缘来回抖动。
            if (now >= st.cycleStart + kCycleMs) {
                ++st.calmCycles;
                if (st.calmCycles >= 2) {
                    st = PaceState();
                } else {
                    st.cycleStart = now;
                    st.blockUntil = now;  // 本周期全放行
                }
            }
        }
        st.blocked = st.cycleStart != 0 && now < st.blockUntil;
        if (st.cycleStart != 0) {
            if (st.blocked) {
                PaceSpec s = spec;
                s.key = key;
                specs.push_back(std::move(s));
            }
            next[key] = st;
        }
    };

    for (const AppLimit& l : cfg_.limits) {
        const std::string key = AppPaceKey(l.path);
        const std::string low = LowerKey(l.path);
        const TrafficAppRow* hit = nullptr;
        auto it = appByPath.find(low);
        if (it != appByPath.end()) hit = it->second;
        if (!hit) {
            it = appByName.find(low);
            if (it != appByName.end()) hit = it->second;
        }
        PaceSpec spec;
        spec.appPath = low;
        check(key, spec, l.rxKBps, l.txKBps, hit != nullptr, hit ? hit->rxRate : 0ull,
              hit ? hit->txRate : 0ull);
    }
    for (const TargetLimit& l : cfg_.targetLimits) {
        const std::string key = IpPaceKey(l.ip);
        const TrafficIpRow* hit = nullptr;
        const auto it = ipMap.find(l.ip);
        if (it != ipMap.end()) hit = it->second;
        PaceSpec spec;
        ParseIp(l.ip, &spec.raddr);
        check(key, spec, l.rxKBps, l.txKBps, hit != nullptr, hit ? hit->rxRate : 0ull,
              hit ? hit->txRate : 0ull);
    }
    for (const PortLimit& l : cfg_.portLimits) {
        const std::string key = PortPaceKey(l.port);
        const TrafficPortRow* hit = nullptr;
        const auto it = portMap.find(l.port);
        if (it != portMap.end()) hit = it->second;
        PaceSpec spec;
        spec.rport = l.port;
        check(key, spec, l.rxKBps, l.txKBps, hit != nullptr, hit ? hit->rxRate : 0ull,
              hit ? hit->txRate : 0ull);
    }
    paceState_ = std::move(next);
    std::sort(specs.begin(), specs.end(), [](const PaceSpec& a, const PaceSpec& b) {
        return a.key < b.key;
    });
    std::string joined;
    for (const PaceSpec& s : specs) {
        joined += s.key;
        joined += '|';
        joined += s.appPath;
        joined += '|';
        joined += std::to_string(s.rport);
        joined += '|';
        joined += FormatIp(s.raddr);
        joined += '\n';
    }
    if (joined != paceApplied_) {
        paceApplied_ = joined;
        backend_->SyncPacing(specs);
    }
}

void Runtime::SetCustomDay(std::int64_t dayKey) {
    if (customDay_ == dayKey) return;
    customDay_ = dayKey;
    history_.SetCustomDay(dayKey);
}

void Runtime::FillSnapshot(UiSnapshot* s, std::uint64_t now) { FillSnapshot(s, now, period_); }

void Runtime::FillSnapshot(UiSnapshot* s, std::uint64_t now, Period period) {
    if (!s) return;
    const std::uint64_t tSnap = SteadyUs();
    std::memset(s, 0, sizeof(*s));
    s->magic = kSnapMagic;
    s->version = kSnapVersion;

    BackendInfo bi;
    if (backend_) backend_->Info(&bi);
    s->backendState = static_cast<std::int32_t>(bi.state);
    CopyStr(s->backendName, sizeof(s->backendName), backend_ ? backend_->Name() : "-");
    CopyStr(s->backendError, sizeof(s->backendError), bi.error);
    s->mode = static_cast<std::int32_t>(engine_.Mode());
    s->paused = paused_ ? 1u : 0u;
    s->emergencyLeftSec = static_cast<std::uint32_t>(EmergencyLeftSec(now));
    s->elevated = Elevated() ? 1u : 0u;
    s->serviceMode = 0;
    s->demo = demo_ ? 1u : 0u;

    if (demo_) {
        s->backendState = static_cast<std::int32_t>(BackendState::Ok);
        CopyStr(s->backendName, sizeof(s->backendName), "demo");
    }

    const std::int64_t snapNowSec = static_cast<std::int64_t>(std::time(nullptr));
    const bool pastDay = (period == Period::Day && history_.CustomDayKey() > 0 &&
                          history_.CustomDayKey() != HistoryDb::LocalDayKey(snapNowSec));

    s->allowedFlows = stats_.AllowedFlows();
    s->deniedFlows = traffic_.DeniedFlows();
    s->pending = engine_.PendingCount();
    s->activeConns = conns_.size();
    s->flowsSeen = engine_.FlowsSeen();

    s->rxRate = pastDay ? 0u : traffic_.RxRate();
    s->txRate = pastDay ? 0u : traffic_.TxRate();
    s->totalRx = traffic_.TotalRx();
    s->totalTx = traffic_.TotalTx();
    s->trafficDropped = trafficSrc_ ? trafficSrc_->Dropped() : 0;
    s->tcpTx = traffic_.TcpTx();
    s->tcpRx = traffic_.TcpRx();
    s->udpTx = traffic_.UdpTx();
    s->udpRx = traffic_.UdpRx();
    s->peakTxRate = traffic_.PeakTxRate();
    s->peakRxRate = traffic_.PeakRxRate();
    s->resolveHostnames = cfg_.resolveHostnames ? 1u : 0u;
    s->dbAutoCompress = cfg_.dbAutoCompress ? 1u : 0u;
    s->dnsHosts = !cfg_.resolveHostnames ? 0ull
                  : (demo_ ? static_cast<std::uint64_t>(demoHosts_.size())
                           : static_cast<std::uint64_t>(dnsIndex_.Count()));
    CopyStr(s->trafficName, sizeof(s->trafficName),
            demo_ ? "demo" : (trafficSrc_ ? trafficSrc_->Name() : "-"));
    if (!demo_ && trafficSrc_ && !trafficSrc_->Running())
        CopyStr(s->trafficError, sizeof(s->trafficError), trafficSrc_->Error());

    if (!pastDay) {
        float hRx[SNAP_HIST] = { 0 };
        float hTx[SNAP_HIST] = { 0 };
        traffic_.HistCopy(hRx, hTx, SNAP_HIST);
        const std::size_t hn = traffic_.HistCount() < SNAP_HIST ? traffic_.HistCount() : SNAP_HIST;
        s->histCount = static_cast<std::uint32_t>(hn);
        for (std::size_t i = 0; i < hn; ++i) {
            s->histRx[i] = hRx[i] < 0.0f ? 0u : static_cast<std::uint32_t>(hRx[i]);
            s->histTx[i] = hTx[i] < 0.0f ? 0u : static_cast<std::uint32_t>(hTx[i]);
        }
    }

    std::unordered_map<std::uint32_t, std::uint32_t> live;
    std::unordered_map<std::string, std::uint32_t> liveByIp;
    std::unordered_map<std::uint16_t, std::uint32_t> liveByPort;
    // 每个 IP / 端口上「当前有活动连接」的应用名，用于在 IP 页/端口页直接显示程序名。
    // 只记第一个遇到的（连接表顺序稳定），避免同一 IP 上多应用时来回跳变。
    std::unordered_map<std::string, std::string> liveAppByIp;
    std::unordered_map<std::uint16_t, std::string> liveAppByPort;
    if (!pastDay) for (const ConnRow& c : conns_) {
        if (c.pid != 0) ++live[c.pid];
        if (!c.raddr.IsZero()) {
            const std::string ip = FormatIp(c.raddr);
            ++liveByIp[ip];
            if (!c.name.empty()) liveAppByIp.emplace(ip, c.name);
        }
        if (c.rport != 0) {
            ++liveByPort[c.rport];
            if (!c.name.empty()) liveAppByPort.emplace(c.rport, c.name);
        }
    }

    // 当前统计周期的应用 / 目标 / 端口：以历史库按周期聚合为主（含未落盘增量），
    // 再用本次会话的实时字段（PID/速率/趋势/连接数）补齐；历史库不可用时退回会话数据。
    s->period = static_cast<std::uint32_t>(period);
    // 限速配置键可能是完整路径，也可能是纯 exe 名（与 ApplyPacing 的匹配口径一致）：
    // 查找时先按 path 再按 name，两条都命中时以 path 为准。
    std::unordered_map<std::string, const AppLimit*> limMap;
    limMap.reserve(cfg_.limits.size() * 2 + 8);
    for (const AppLimit& l : cfg_.limits) limMap[LowerKey(l.path)] = &l;
    // 待回写的目标域名：循环结束后一次性批量提交，避免每解析一条就失效一次 30s 聚合缓存。
    std::vector<std::pair<std::string, std::string>> hostFixes;

    std::vector<TrafficAppRow> sessApps;
    traffic_.CollectApps(&sessApps);
    bool histAppsOk = false;
    const std::vector<HistoryAppTotal>* histApps = nullptr;
    if (history_.Ready()) {
        const std::uint64_t t0 = SteadyUs();
        histApps = &history_.AppTotalsView(1024, period, &histAppsOk);
        perfQApp_.Add(SteadyUs() - t0);
    }
    std::vector<TrafficAppRow> apps;
    if (histAppsOk && histApps) {
        apps.reserve(histApps->size() + 4);
        for (const HistoryAppTotal& h : *histApps) {
            TrafficAppRow r;
            r.name = h.name.empty() ? BaseName(h.path) : h.name;
            r.path = h.path;
            r.rx = h.rx;
            r.tx = h.tx;
            r.denied = h.denied;
            r.topPort = h.topPort;
            r.lastDay = h.lastDay;  // 历史最后活跃日，供「最近」列对纯历史行显示
            apps.push_back(std::move(r));
        }
        // 索引键直接用历史库算好的小写身份键（string_view 指向其内部缓冲，不再每行重新拼串）。
        const std::vector<std::string>& histKeys = history_.AppTotalsKeys();
        std::unordered_map<std::string_view, std::size_t> idx;
        idx.reserve(apps.size() * 2 + 8);
        for (std::size_t i = 0; i < apps.size() && i < histKeys.size(); ++i)
            idx.emplace(std::string_view(histKeys[i]), i);
        // 会话侧新增行的键必须落在稳定存储里（deque 的元素引用在 push_back 后仍有效）。
        std::deque<std::string> sessKeys;
        if (!pastDay) for (const TrafficAppRow& a : sessApps) {
            std::string key = LowerKey(AppIdentityKey(a.name, a.path));
            auto it = idx.find(std::string_view(key));
            if (it == idx.end()) {
                sessKeys.push_back(std::move(key));
                idx.emplace(std::string_view(sessKeys.back()), apps.size());
                apps.push_back(a);
                continue;
            }
            TrafficAppRow& r = apps[it->second];
            r.pid = a.pid;
            r.ips = a.ips;
            r.flows = a.flows;
            r.ports = a.ports;
            r.txRate = a.txRate;
            r.rxRate = a.rxRate;
            r.lastTick = a.lastTick;
            if (r.topPort == 0) r.topPort = a.topPort;
            r.topPort2 = a.topPort2;
            if (r.name.empty()) r.name = a.name;
            if (r.path.empty()) r.path = a.path;
            for (int k = 0; k < kAppSparkPoints; ++k) {
                r.sparkRx[k] = a.sparkRx[k];
                r.sparkTx[k] = a.sparkTx[k];
            }
        }
        std::sort(apps.begin(), apps.end(), [](const TrafficAppRow& a, const TrafficAppRow& b) {
            return (a.rx + a.tx) > (b.rx + b.tx);
        });
    } else if (!pastDay) {
        apps = sessApps;
    }
    const std::size_t na = apps.size() < SNAP_APPS ? apps.size() : SNAP_APPS;
    s->appCount = static_cast<std::uint32_t>(na);
    for (std::size_t i = 0; i < na; ++i) {
        const TrafficAppRow& a = apps[i];
        SnapApp& o = s->apps[i];
        CopyStr(o.name, sizeof(o.name), a.name);
        CopyStr(o.path, sizeof(o.path), a.path);
#ifdef _WIN32
        // 程序友好名（PE 版本资源 FileDescription）：有路径才查，内部按路径缓存，不会每帧重复读文件。
        CopyStr(o.friendly, sizeof(o.friendly), a.path.empty() ? std::string()
                                                               : QueryFriendlyNameForFile(a.path));
#else
        o.friendly[0] = '\0';
#endif
        o.pid = a.pid;
        auto it = live.find(a.pid);
        o.live = (it == live.end()) ? 0u : it->second;
        if (demo_ && a.pid >= kDemoPidBase && a.pid < kDemoPidBase + 8) o.live = 1u + (a.pid % 4u);
#ifdef _WIN32
        // 运行状态：有 PID 直接判存活；历史行没有 PID 时按镜像路径判（内部 2s 快照缓存）。
        // demo 模式没有真实进程，按「有连接即运行」处理，避免界面显示成全部已退出。
        if (demo_) {
            o.running = o.live > 0 ? 1u : 0u;
        } else if (a.pid != 0) {
            o.running = IsProcessAlive(a.pid) ? 1u : 0u;
        } else {
            o.running = IsPathRunning(a.path) ? 1u : 0u;
        }
#else
        o.running = o.live > 0 ? 1u : 0u;
#endif
        o.ips = a.ips;
        o.flows = a.flows;
        o.ports = a.ports;
        o.topPort = a.topPort;
        o.topPort2 = a.topPort2;
        // 限速配置键可能是完整路径或纯 exe 名：先按路径查，再按名称查（与 ApplyPacing 口径一致，
        // 否则按名配置的限速在应用列表里永远不显示）。svchost 服务拆分行共用 exe 路径，不按服务单独限速。
        const AppLimit* lm = nullptr;
        if (!a.path.empty()) {
            const auto lit = limMap.find(LowerKey(a.path));
            if (lit != limMap.end()) lm = lit->second;
        }
        if (!lm && !a.name.empty()) {
            const auto lit = limMap.find(LowerKey(a.name));
            if (lit != limMap.end()) lm = lit->second;
        }
        if (lm) {
            o.limitRx = static_cast<std::uint16_t>(lm->rxKBps > 65535u ? 65535u : lm->rxKBps);
            o.limitTx = static_cast<std::uint16_t>(lm->txKBps > 65535u ? 65535u : lm->txKBps);
        } else {
            o.limitRx = 0;
            o.limitTx = 0;
        }
        {
            // 限速命中次数同样先按路径、再按名称查（ApplyPacing 用配置键记命中）。
            std::uint32_t hits = 0;
            if (!a.path.empty()) {
                const auto hit = paceHits_.find(AppPaceKey(a.path));
                if (hit != paceHits_.end()) hits = hit->second;
            }
            if (hits == 0 && !a.name.empty()) {
                const auto hit = paceHits_.find(AppPaceKey(a.name));
                if (hit != paceHits_.end()) hits = hit->second;
            }
            o.limitHits = hits;
        }
        // 流量配额（只读 5 秒评估缓存，不做 SQL）：先按路径、再按名称查，与限速口径一致。
        if (!quotaAppIdx_.empty()) {
            const QuotaSlot* qs = nullptr;
            if (!a.path.empty()) {
                const auto qit = quotaAppIdx_.find(LowerKey(a.path));
                if (qit != quotaAppIdx_.end()) qs = &quotaSlots_[qit->second];
            }
            if (!qs && !a.name.empty()) {
                const auto qit = quotaAppIdx_.find(LowerKey(a.name));
                if (qit != quotaAppIdx_.end()) qs = &quotaSlots_[qit->second];
            }
            if (qs && qs->st.state != kQuotaNone) {
                const Quota& q = cfg_.quotas[static_cast<std::size_t>(qs - quotaSlots_.data())];
                o.quotaDayBytes = qs->st.usedDay;
                o.quotaMonthBytes = qs->st.usedMonth;
                o.quotaDayLimit = q.dayBytes;
                o.quotaMonthLimit = q.monthBytes;
                o.quotaState = qs->st.state;
                o.quotaHits = qs->st.hits;
            }
        }
        o.tx = a.tx;
        o.rx = a.rx;
        o.txRate = a.txRate;
        o.rxRate = a.rxRate;
        o.denied = a.denied;
        o.lastTick = a.lastTick;
        o.lastDay = a.lastDay;
        for (int k = 0; k < SNAP_SPARK && k < kAppSparkPoints; ++k) {
            o.sparkRx[k] = a.sparkRx[k];
            o.sparkTx[k] = a.sparkTx[k];
        }
    }

    std::vector<TrafficIpRow> sessIps;
    traffic_.CollectIps(&sessIps);
    bool histIpsOk = false;
    const std::vector<HistoryTargetTotal>* histTargets = nullptr;
    if (history_.Ready()) {
        const std::uint64_t t0 = SteadyUs();
        histTargets = &history_.TargetTotalsView(1024, period, &histIpsOk);
        perfQTarget_.Add(SteadyUs() - t0);
    }
    std::vector<TrafficIpRow> ips;
    if (histIpsOk && histTargets) {
        // 预留到「历史 + 会话」容量：idx 的键是 ips 元素的 string_view，扩容会让它们悬空。
        ips.reserve(histTargets->size() + sessIps.size() + 8);
        for (const HistoryTargetTotal& h : *histTargets) {
            TrafficIpRow r;
            r.ip = h.ip;
            r.host = h.host;
            // 旧历史行没存域名：用当前本机 DNS 缓存补全并回填历史库，目标页即可显示域名。
            // 回写先攒在 hostFixes 里，循环结束后批量提交（只失效一次聚合缓存）。
            if (r.host.empty()) {
                r.host = ResolveHostText(h.ip);
                if (!r.host.empty()) hostFixes.emplace_back(h.ip, r.host);
            }
            r.rx = h.rx;
            r.tx = h.tx;
            r.denied = h.denied;
            r.topPort = h.topPort;
            ips.push_back(std::move(r));
        }
        std::unordered_map<std::string_view, std::size_t> idx;
        idx.reserve(ips.size() * 2 + 8);
        for (std::size_t i = 0; i < ips.size(); ++i) idx.emplace(std::string_view(ips[i].ip), i);
        if (!pastDay) for (const TrafficIpRow& a : sessIps) {
            auto it = idx.find(std::string_view(a.ip));
            if (it == idx.end()) {
                // 新行的 ip 字符串在 ips 里，先扩容再取视图，避免悬空。
                ips.push_back(a);
                idx.emplace(std::string_view(ips.back().ip), ips.size() - 1);
                continue;
            }
            TrafficIpRow& r = ips[it->second];
            r.apps = a.apps;
            r.portCount = a.portCount;
            r.topPort2 = a.topPort2;
            r.txRate = a.txRate;
            r.rxRate = a.rxRate;
            r.lastTick = a.lastTick;
            if (r.topPort == 0) r.topPort = a.topPort;
            if (r.host.empty()) r.host = a.host;
        }
        // 会话与历史都没域名时再尝试一次本机缓存解析（例如仅连接表出现的 IP）。
        for (TrafficIpRow& r : ips) {
            if (r.host.empty()) r.host = ResolveHostText(r.ip);
        }
        std::sort(ips.begin(), ips.end(), [](const TrafficIpRow& a, const TrafficIpRow& b) {
            return (a.rx + a.tx) > (b.rx + b.tx);
        });
    } else if (!pastDay) {
        ips = sessIps;
    }
    if (!hostFixes.empty()) history_.UpdateTargetHosts(hostFixes);
    const std::size_t ni = ips.size() < SNAP_IPS ? ips.size() : SNAP_IPS;
    s->ipCount = static_cast<std::uint32_t>(ni);
    for (std::size_t i = 0; i < ni; ++i) {
        const TrafficIpRow& r = ips[i];
        SnapIp& o = s->ips[i];
        CopyStr(o.ip, sizeof(o.ip), r.ip);
        CopyStr(o.host, sizeof(o.host), r.host);
        o.apps = r.apps;
        {
            const auto li = liveByIp.find(r.ip);
            o.live = (li == liveByIp.end()) ? 0u : li->second;
        }
        o.running = o.live > 0 ? 1u : 0u;
        {
            const auto ai = liveAppByIp.find(r.ip);
            CopyStr(o.liveApp, sizeof(o.liveApp), ai == liveAppByIp.end() ? std::string() : ai->second);
        }
        o.portCount = r.portCount;
        o.topPort = r.topPort;
        o.topPort2 = r.topPort2;
        o.tx = r.tx;
        o.rx = r.rx;
        o.txRate = r.txRate;
        o.rxRate = r.rxRate;
        o.denied = r.denied;
        o.lastTick = r.lastTick;
        {
            const auto hit = paceHits_.find(IpPaceKey(r.ip));
            o.limitHits = hit == paceHits_.end() ? 0u : hit->second;
        }
        if (!quotaIpIdx_.empty()) {
            const auto qit = quotaIpIdx_.find(r.ip);
            if (qit != quotaIpIdx_.end() && qit->second < quotaSlots_.size() &&
                quotaSlots_[qit->second].st.state != kQuotaNone) {
                const QuotaSlot& qs = quotaSlots_[qit->second];
                const Quota& q = cfg_.quotas[qit->second];
                o.quotaDayBytes = qs.st.usedDay;
                o.quotaMonthBytes = qs.st.usedMonth;
                o.quotaDayLimit = q.dayBytes;
                o.quotaMonthLimit = q.monthBytes;
                o.quotaState = qs.st.state;
                o.quotaHits = qs.st.hits;
            }
        }
    }

    std::vector<TrafficPortRow> sessPorts;
    traffic_.CollectPorts(&sessPorts);
    bool histPortsOk = false;
    const std::vector<HistoryPortTotal>* histPorts = nullptr;
    if (history_.Ready()) {
        const std::uint64_t t0 = SteadyUs();
        histPorts = &history_.PortTotalsView(256, period, &histPortsOk);
        perfQPort_.Add(SteadyUs() - t0);
    }
    std::vector<TrafficPortRow> ports;
    if (histPortsOk && histPorts) {
        ports.reserve(histPorts->size() + 4);
        for (const HistoryPortTotal& h : *histPorts) {
            TrafficPortRow r;
            r.port = h.port;
            r.apps = h.apps;
            r.rx = h.rx;
            r.tx = h.tx;
            r.denied = h.denied;
            // 不填 lastTick：h.lastDay 是日键（如 20261216），而 UI 按单调毫秒渲染「最近」
            // 并与其他行混排，填进去会显示成「开机时长前」并打乱排序。会话命中时再覆盖。
            r.lastTick = 0;
            ports.push_back(r);
        }
        std::unordered_map<std::uint16_t, std::size_t> idx;
        idx.reserve(ports.size() * 2 + 8);
        for (std::size_t i = 0; i < ports.size(); ++i) idx[ports[i].port] = i;
        if (!pastDay) for (const TrafficPortRow& a : sessPorts) {
            auto it = idx.find(a.port);
            if (it == idx.end()) {
                idx[a.port] = ports.size();
                ports.push_back(a);
                continue;
            }
            TrafficPortRow& r = ports[it->second];
            if (r.apps == 0) r.apps = a.apps;
            r.ips = a.ips;
            r.tcpBytes = a.tcpBytes;
            r.udpBytes = a.udpBytes;
            r.lastTick = a.lastTick;
        }
        std::sort(ports.begin(), ports.end(), [](const TrafficPortRow& a, const TrafficPortRow& b) {
            return (a.rx + a.tx) > (b.rx + b.tx);
        });
    } else if (!pastDay) {
        ports = sessPorts;
    }
    const std::size_t npt = ports.size() < SNAP_PORTS ? ports.size() : SNAP_PORTS;
    s->portCount = static_cast<std::uint32_t>(npt);
    for (std::size_t i = 0; i < npt; ++i) {
        const TrafficPortRow& r = ports[i];
        SnapPort& o = s->ports[i];
        o.port = r.port;
        o.apps = r.apps;
        o.ips = r.ips;
        {
            const auto li = liveByPort.find(r.port);
            o.live = (li == liveByPort.end()) ? 0u : li->second;
        }
        o.running = o.live > 0 ? 1u : 0u;
        {
            const auto ai = liveAppByPort.find(r.port);
            CopyStr(o.liveApp, sizeof(o.liveApp), ai == liveAppByPort.end() ? std::string() : ai->second);
        }
        o.tx = r.tx;
        o.rx = r.rx;
        o.tcpBytes = r.tcpBytes;
        o.udpBytes = r.udpBytes;
        o.denied = r.denied;
        o.lastTick = r.lastTick;
    }

    const std::size_t nc = conns_.size() < SNAP_CONNS ? conns_.size() : SNAP_CONNS;
    s->connCount = static_cast<std::uint32_t>(nc);
    for (std::size_t i = 0; i < nc; ++i) {
        const ConnRow& c = conns_[i];
        SnapConn& o = s->conns[i];
        CopyStr(o.name, sizeof(o.name), c.name);
        o.pid = c.pid;
        o.rport = c.rport;
        o.lport = c.lport;
        CopyStr(o.raddr, sizeof(o.raddr), FormatIp(c.raddr));
        CopyStr(o.laddr, sizeof(o.laddr), FormatIp(c.laddr));
        o.state = c.state;
        o.proto = static_cast<std::uint8_t>(c.proto);
        const auto fs = connFirstSeen_.find(ConnHashKey(c));
        o.ageSec = (fs != connFirstSeen_.end() && now > fs->second)
                       ? static_cast<std::uint32_t>((now - fs->second) / 1000ull)
                       : 0u;
    }

    // 长期历史概要 + 最近 30 天日流量
    {
        const std::uint64_t tSum = SteadyUs();
        const HistorySummary hs = history_.Summary();
        perfQSummary_.Add(SteadyUs() - tSum);
        s->histReady = hs.ready ? 1u : 0u;
        s->histDbBytes = hs.dbBytes;
        s->histDays = hs.days;
        s->todayRx = hs.todayRx;
        s->todayTx = hs.todayTx;
        s->weekRx = hs.weekRx;
        s->weekTx = hs.weekTx;
        s->monthRx = hs.monthRx;
        s->monthTx = hs.monthTx;
        s->prev7Rx = hs.prev7Rx;
        s->prev7Tx = hs.prev7Tx;
        s->prev30Rx = hs.prev30Rx;
        s->prev30Tx = hs.prev30Tx;
        s->histMinuteRows = static_cast<std::uint32_t>(hs.minuteRows);
        s->histHourRows = static_cast<std::uint32_t>(hs.hourRows);
        s->histAppRows = static_cast<std::uint32_t>(hs.appRows);
        s->histTargetRows = static_cast<std::uint32_t>(hs.targetRows);
        s->histPortRows = static_cast<std::uint32_t>(hs.portRows);
        s->histTotalRx = hs.totalRx;
        s->histTotalTx = hs.totalTx;
        s->histTotalDenied = hs.totalDenied;
        s->todayDenied = hs.todayDenied;
        CopyStr(s->dataDir, sizeof(s->dataDir), paths_.root);
        if (!demo_ && cfg_.resolveHostnames) {
            const std::string dnsErr = dnsIndex_.Error();
            CopyStr(s->dnsError, sizeof(s->dnsError), dnsErr);
        }
        std::uint64_t prx = 0, ptx = 0, pden = 0;
        if (!hs.ready || !history_.PeriodTotals(period, &prx, &ptx, &pden)) {
            prx = traffic_.TotalRx();
            ptx = traffic_.TotalTx();
            pden = traffic_.DeniedFlows();
        }
        s->periodRx = prx;
        s->periodTx = ptx;
        s->periodDenied = pden;
        if (hs.ready) {
            const std::uint64_t t0 = SteadyUs();
            history_.QueryHourly(period, s->hourRx, s->hourTx);
            perfQHour_.Add(SteadyUs() - t0);
        }
        // 本周 vs 上周（自然周，周一起点）
        {
            const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
            const std::int64_t weekStart = PeriodStartDay(Period::Week, sec);
            std::uint64_t r1 = 0, t1 = 0, d1 = 0, r2 = 0, t2 = 0, d2 = 0;
            if (hs.ready) {
                history_.RangeTotals(weekStart, weekStart + 7, &r1, &t1, &d1);
                history_.RangeTotals(weekStart - 7, weekStart, &r2, &t2, &d2);
            }
            s->thisWeekRx = r1;
            s->thisWeekTx = t1;
            s->thisWeekDenied = d1;
            s->lastWeekRx = r2;
            s->lastWeekTx = t2;
            s->lastWeekDenied = d2;
        }
        std::vector<HistoryDayPoint> dp;
        if (history_.QueryDays(30, &dp)) {
            const std::size_t nd = dp.size() < 30 ? dp.size() : 30;
            s->histDailyCount = static_cast<std::uint32_t>(nd);
            for (std::size_t i = 0; i < nd; ++i) {
                s->histDailyRx[i] = dp[i].rx;
                s->histDailyTx[i] = dp[i].tx;
                s->histDailyDay[i] = HistoryDb::DayToUnix(dp[i].day);
            }
        }
    }

    // 流量配额 / 定时模式摘要（只读 5 秒评估缓存，不做 SQL）。
    {
        std::uint32_t over = 0;
        for (const QuotaSlot& q : quotaSlots_)
            if (q.st.state == kQuotaOver) ++over;
        s->quotaCount = static_cast<std::uint32_t>(cfg_.quotas.size());
        s->quotaOver = over;
        s->schedCount = static_cast<std::uint32_t>(cfg_.schedules.size());
        s->schedActive = schedActive_ ? 1u : 0u;
        s->schedMode = schedActive_ ? schedMode_ : -1;
        s->netEnv = netEnv_;
        CopyStr(s->schedName, sizeof(s->schedName), schedActive_ ? schedName_ : std::string());
    }

    const std::size_t np = engine_.PendingCount() < SNAP_PROMPTS ? engine_.PendingCount() : SNAP_PROMPTS;
    std::size_t nw = 0;
    for (std::size_t i = 0; i < np; ++i) {
        PromptReq req;
        if (!engine_.PendingAt(i, &req)) break;
        SnapPrompt& o = s->prompts[i];
        o.token = req.token;
        CopyStr(o.app, sizeof(o.app), req.path.empty() ? ("pid " + std::to_string(req.flow.pid)) : BaseName(req.path));
        CopyStr(o.path, sizeof(o.path), req.path);
        CopyStr(o.host, sizeof(o.host), req.host);
        CopyStr(o.ip, sizeof(o.ip), FormatIp(req.flow.raddr));
        o.pid = req.flow.pid;
        o.rport = req.flow.rport;
        o.proto = static_cast<std::uint16_t>(req.flow.proto);
        o.deadlineTick = req.deadlineTick;
        nw = i + 1;
    }
    s->promptCount = static_cast<std::uint32_t>(nw);  // 以实际写入条数为准，中途失败不残留全零项
    perfSnap_.Add(SteadyUs() - tSnap);
}

void Runtime::Shutdown() {
    if (!inited_) return;
    inited_ = false;
    if (trafficSrc_) {
        trafficSrc_->Stop();
        trafficSrc_.reset();
    }
    if (backend_) {
        backend_->Stop();
        SSN_LOGI("backend stopped");
    }
    history_.Flush();
    history_.Close();
    std::string err;
    if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGE("exit save rules: %s", err.c_str());
    if (!Store::SaveConfig(cfg_, paths_, &err)) SSN_LOGE("exit save config: %s", err.c_str());
}

// ---------------- 备份 / 恢复 / 详情查询 ----------------

bool Runtime::BackupTo(const std::string& file, std::string* msg) {
    if (file.empty()) {
        if (msg) *msg = "备份路径为空";
        return false;
    }
    if (!SafeBackupPath(file, msg)) return false;
    std::string snap;
    std::string err;
    const std::string snapFile = file + ".snap.tmp";
    const bool snapOk = history_.Ready() && history_.SnapshotTo(snapFile, &err);
    const bool ok = Backup::Create(paths_, file, snapOk ? snapFile : std::string(), &err);
    std::error_code ec;
    std::filesystem::remove(snapFile, ec);
    if (!ok) {
        if (msg) *msg = "备份失败：" + err;
        SSN_LOGW("backup failed: %s", err.c_str());
        return false;
    }
    if (msg) *msg = "已备份到 " + file;
    SSN_LOGI("backup ok file=%s snap=%d", file.c_str(), snapOk ? 1 : 0);
    return true;
}

bool Runtime::RestoreFrom(const std::string& file, std::string* msg) {
    if (file.empty()) {
        if (msg) *msg = "恢复路径为空";
        return false;
    }
    if (!SafeBackupPath(file, msg)) return false;
    const std::string dbFile = (std::filesystem::path(paths_.root) / "history.db").string();
    history_.Close();
    std::string err;
    if (!Backup::Restore(paths_, file, &err)) {
        std::string reopenErr;
        history_.Open(dbFile, &reopenErr);
        if (msg) *msg = "恢复失败：" + err;
        SSN_LOGW("restore failed: %s", err.c_str());
        return false;
    }
    // 重新加载配置与规则并生效。
    Config nc;
    std::string e;
    if (Store::LoadConfig(&nc, paths_, &e)) {
        nc.Clamp();
        cfg_ = nc;
    }
    cfgDirty_ = false;
    RuleSet ns;
    Store::LoadRules(&ns, paths_);
    ns.SetDefaultFilter(cfg_.defaultFilter);
    ns.SetObserveOnly(cfg_.observeOnly);
    set_ = ns;
    rulesDirty_ = false;
    PublishRules();
    ApplyConfig();
    ReloadPolicyState();  // 配置已整份替换：基础模式、配额与调度状态需重新对齐
    dnsTick_ = 0;
    std::string herr;
    history_.Open(dbFile, &herr);
    ResetStats();  // 历史累计已包含本次已落盘数据，清空会话避免重复计数
    if (msg) *msg = "已从备份恢复";
    SSN_LOGI("restore ok file=%s history=%d", file.c_str(), history_.Ready() ? 1 : 0);
    return true;
}

bool Runtime::ChangeDataDir(const std::string& newRoot, std::string* msg) {
    const std::string target = TrimPathText(newRoot);
    if (target.empty()) {
        if (msg) *msg = "数据目录为空";
        return false;
    }
    namespace fs = std::filesystem;
    const fs::path oldRoot = fs::path(paths_.root).lexically_normal();
    const fs::path newPath = fs::path(target).lexically_normal();
    if (oldRoot == newPath) {
        if (msg) *msg = "数据目录未变化";
        return true;
    }
    const std::string oldRootStr = oldRoot.string();
    history_.Flush();
    history_.Close();
    std::string err;
    const Paths np = BuildPaths(newPath.string());
    if (!EnsureRootDirs(np, &err)) {
        if (msg) *msg = "无法创建目录：" + err;
        history_.Open((oldRoot / "history.db").string(), &err);
        return false;
    }
    if (!CopyDataDir(oldRootStr, newPath.string(), &err)) {
        if (msg) *msg = "复制数据失败：" + err;
        history_.Open((oldRoot / "history.db").string(), &err);
        return false;
    }
    paths_ = np;
    SaveConfigNow();
    if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGW("save rules to new dir: %s", err.c_str());
    const std::string dbFile = (newPath / "history.db").string();
    std::string herr;
    if (!history_.Open(dbFile, &herr)) {
        SSN_LOGW("history open at new dir failed: %s", herr.c_str());
        if (msg) *msg = "历史库打开失败：" + herr;
        return false;
    }
    lastDnsCount_ = static_cast<std::size_t>(-1);
    ResetStats();  // 历史累计已包含本次已落盘数据，清空会话避免重复计数
    if (msg) *msg = "数据目录已更改为 " + newPath.string();
    SSN_LOGI("data dir changed %s -> %s", oldRootStr.c_str(), newPath.string().c_str());
    return true;
}

std::string Runtime::AppDetailJson(const std::string& ident, Period period) {
    nlohmann::json j;
    TrafficAppDetail d;
    const bool inSession = traffic_.AppDetail(ident, &d) && d.found;
    HistoryAppTotal h;
    const bool inHist = history_.Ready() && history_.QueryAppTotal(ident, period, &h);
    if (!inSession && !inHist) {
        j["ok"] = false;
        j["kind"] = "app_detail";
        return j.dump();
    }
    if (inHist) {
        // 周期总量以历史库为准（含未落盘增量）；会话数据只补实时字段。
        d.found = true;
        if (d.name.empty()) d.name = h.name.empty() ? BaseName(h.path) : h.name;
        if (d.path.empty()) d.path = h.path;
        d.rx = h.rx;
        d.tx = h.tx;
        d.denied = h.denied;
    }
    const std::uint64_t now = NowMs();
    std::uint32_t live = 0;
    std::vector<std::string> liveIps;
    std::vector<std::uint16_t> livePorts;
    nlohmann::json conns = nlohmann::json::array();
    for (const ConnRow& c : conns_) {
        const bool match = (!d.name.empty() && c.name == d.name) || (d.pid != 0 && c.pid == d.pid);
        if (!match) continue;
        ++live;
        liveIps.push_back(FormatIp(c.raddr));
        livePorts.push_back(c.rport);
        nlohmann::json cj;
        cj["raddr"] = FormatIp(c.raddr);
        cj["rport"] = c.rport;
        cj["lport"] = c.lport;
        cj["proto"] = c.proto;
        cj["state"] = c.state;
        conns.push_back(cj);
    }
    const bool recent = inSession && d.lastTick != 0 && now - d.lastTick < 180000ull;
    const bool appActive = recent || live != 0;
    j["ok"] = true;
    j["kind"] = "app_detail";
    j["name"] = d.name;
    j["path"] = d.path;
    j["pid"] = d.pid;
    j["tx"] = d.tx;
    j["rx"] = d.rx;
    j["txRate"] = d.txRate;
    j["rxRate"] = d.rxRate;
    j["denied"] = d.denied;
    j["flows"] = d.flows;
    j["live"] = live;
    j["active"] = appActive;
    j["period"] = PeriodName(period);
    const std::string limKey = d.path.empty() ? d.name : d.path;
    j["limitRx"] = AppLimitRxKBps(limKey);
    j["limitTx"] = AppLimitTxKBps(limKey);
    j["limitHits"] = LimitHits(0, limKey);
    // 进程信息：发布者签名、父进程、命令行、svchost 托管服务（缺少权限时字段留空）
    {
        std::string publisher, parent, cmdline, services;
        int sigState = 0;
        if (d.pid != 0) {
#ifdef _WIN32
            ProcDetail pd;
            if (QueryProcDetail(d.pid, &pd)) {
                publisher = pd.publisher;
                sigState = pd.sigState;
                parent = pd.parentName;
                cmdline = pd.cmdline;
                services = pd.services;
            }
#endif
        }
        if (publisher.empty() && !d.path.empty()) {
#ifdef _WIN32
            publisher = QueryPublisherForFile(d.path, &sigState);
#endif
        }
        j["publisher"] = publisher;
        j["sigState"] = sigState;
        j["parent"] = parent;
        j["cmdline"] = cmdline;
        j["services"] = services;
    }
    j["conns"] = conns;
    {
        std::vector<HistoryRecentConn> rc;
        if (history_.Ready()) history_.QueryAppRecentConns(ident, 20, &rc);
        nlohmann::json rj = nlohmann::json::array();
        for (const HistoryRecentConn& r : rc) {
            nlohmann::json x;
            x["ts"] = r.ts;
            x["ip"] = r.ip;
            x["host"] = r.host;
            x["port"] = r.port;
            x["proto"] = r.proto;
            x["count"] = r.count;
            rj.push_back(x);
        }
        j["recent"] = rj;
    }

    // 目标 IP：历史（周期）为主 + 会话标记活动状态。
    struct IpOut {
        std::string ip, host;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t rport = 0;
        bool active = false;
    };
    std::vector<HistoryPairTotal> hp;
    if (history_.Ready()) history_.QueryAppTargets(ident, 256, period, &hp);
    std::vector<IpOut> ipRows;
    std::unordered_map<std::string, std::size_t> ipIdx;
    ipRows.reserve(hp.size() + d.ips.size());
    std::vector<std::pair<std::string, std::string>> hostFixes;  // 批量回填，结束后一次提交
    for (const HistoryPairTotal& p : hp) {
        ipIdx[p.ip] = ipRows.size();
        IpOut o;
        o.ip = p.ip;
        o.host = p.host;
        if (o.host.empty()) {
            o.host = ResolveHostText(p.ip);
            if (!o.host.empty()) hostFixes.emplace_back(p.ip, o.host);
        }
        o.rx = p.rx;
        o.tx = p.tx;
        o.denied = p.denied;
        o.rport = p.topPort;
        ipRows.push_back(std::move(o));
    }
    for (const TrafficPairRow& p : d.ips) {
        const bool active = (p.lastTick != 0 && now - p.lastTick < 180000ull) ||
                            std::find(liveIps.begin(), liveIps.end(), p.ipStr) != liveIps.end();
        auto it = ipIdx.find(p.ipStr);
        if (it != ipIdx.end()) {
            IpOut& o = ipRows[it->second];
            if (o.host.empty()) o.host = p.host;
            if (o.rport == 0) o.rport = p.rport;
            o.active = o.active || active;
        } else {
            ipIdx[p.ipStr] = ipRows.size();
            IpOut o;
            o.ip = p.ipStr;
            o.host = p.host;
            o.rx = p.rx;
            o.tx = p.tx;
            o.denied = p.denied;
            o.rport = p.rport;
            o.active = active;
            ipRows.push_back(std::move(o));
        }
    }
    // 活动连接中的远端地址即使尚无流量配对，也要出现在目标列表并标记为活动中。
    for (const ConnRow& c : conns_) {
        const bool match = (!d.name.empty() && c.name == d.name) || (d.pid != 0 && c.pid == d.pid);
        if (!match || c.raddr.IsZero()) continue;
        const std::string ip = FormatIp(c.raddr);
        auto it = ipIdx.find(ip);
        if (it != ipIdx.end()) {
            IpOut& o = ipRows[it->second];
            o.active = true;
            if (o.rport == 0) o.rport = c.rport;
        } else {
            ipIdx[ip] = ipRows.size();
            IpOut o;
            o.ip = ip;
            o.rport = c.rport;
            o.active = true;
            ipRows.push_back(std::move(o));
        }
    }
    for (IpOut& o : ipRows) {
        if (std::find(liveIps.begin(), liveIps.end(), o.ip) != liveIps.end()) o.active = true;
        if (o.host.empty()) o.host = ResolveHostText(o.ip);
    }
    if (!hostFixes.empty()) history_.UpdateTargetHosts(hostFixes);
    std::sort(ipRows.begin(), ipRows.end(), [](const IpOut& a, const IpOut& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    nlohmann::json ips = nlohmann::json::array();
    for (const IpOut& p : ipRows) {
        nlohmann::json pj;
        pj["ip"] = p.ip;
        pj["host"] = p.host;
        pj["rx"] = p.rx;
        pj["tx"] = p.tx;
        pj["denied"] = p.denied;
        pj["rport"] = p.rport;
        pj["active"] = p.active;
        ips.push_back(pj);
    }
    j["ips"] = ips;

    // 远端端口：历史 + 会话合并。
    struct PortOut {
        std::uint16_t port = 0;
        std::uint64_t bytes = 0;
        bool active = false;
    };
    std::vector<HistoryPortBytes> hpo;
    if (history_.Ready()) history_.QueryAppPorts(ident, 64, period, &hpo);
    std::vector<PortOut> portRows;
    std::unordered_map<std::uint16_t, std::size_t> portIdx;
    for (const HistoryPortBytes& p : hpo) {
        portIdx[p.port] = portRows.size();
        PortOut o;
        o.port = p.port;
        o.bytes = p.rx + p.tx;
        portRows.push_back(o);
    }
    for (const TrafficAppPortRow& p : d.ports) {
        const bool active = recent || std::find(livePorts.begin(), livePorts.end(), p.port) != livePorts.end();
        auto it = portIdx.find(p.port);
        if (it != portIdx.end()) {
            portRows[it->second].active = portRows[it->second].active || active;
            if (portRows[it->second].bytes == 0) portRows[it->second].bytes = p.bytes;
        } else {
            portIdx[p.port] = portRows.size();
            PortOut o;
            o.port = p.port;
            o.bytes = p.bytes;
            o.active = active;
            portRows.push_back(o);
        }
    }
    for (std::uint16_t lp : livePorts) {
        auto it = portIdx.find(lp);
        if (it != portIdx.end()) {
            portRows[it->second].active = true;
        } else {
            portIdx[lp] = portRows.size();
            PortOut o;
            o.port = lp;
            o.active = true;
            portRows.push_back(o);
        }
    }
    for (PortOut& o : portRows) {
        if (std::find(livePorts.begin(), livePorts.end(), o.port) != livePorts.end()) o.active = true;
    }
    std::sort(portRows.begin(), portRows.end(), [](const PortOut& a, const PortOut& b) {
        return a.bytes > b.bytes;
    });
    nlohmann::json ports = nlohmann::json::array();
    for (const PortOut& p : portRows) {
        nlohmann::json pj;
        pj["port"] = p.port;
        pj["bytes"] = p.bytes;
        pj["active"] = p.active;
        pj["limitRx"] = PortLimitRxKBps(p.port);
        pj["limitTx"] = PortLimitTxKBps(p.port);
        pj["limitHits"] = LimitHits(2, std::to_string(p.port));
        ports.push_back(pj);
    }
    j["ports"] = ports;
    // 近 14 天历史（来自 SQLite）
    std::vector<HistoryDayPoint> hist;
    // 优先用 UI 传入的身份键：svchost 拆分行共用 exe 路径，若直接按 path 查会
    // 命中同路径下的任意服务，导致历史曲线串到别的服务上。
    if (!ident.empty()) history_.QueryAppDays(ident, 14, &hist);
    // 服务拆分行共用 exe 路径，按 path 兜底会串入其他服务的曲线；只对普通应用启用。
    if (hist.empty() && !d.path.empty() && d.path != ident && !IsTaggedAppName(d.name))
        history_.QueryAppDays(d.path, 14, &hist);
    if (hist.empty() && !d.name.empty() && d.name != ident)
        history_.QueryAppDays(d.name, 14, &hist);
    nlohmann::json hj = nlohmann::json::array();
    for (const HistoryDayPoint& p : hist) {
        nlohmann::json x;
        x["day"] = p.day;
        x["rx"] = p.rx;
        x["tx"] = p.tx;
        hj.push_back(x);
    }
    j["history"] = hj;
    return j.dump();
}

std::string Runtime::IpDetailJson(const std::string& ip, Period period) {
    nlohmann::json j;
    TrafficIpDetail d;
    const bool inSession = traffic_.IpDetail(ip, &d) && d.found;
    HistoryTargetTotal h;
    const bool inHist = history_.Ready() && history_.QueryTargetTotal(ip, period, &h);
    if (!inSession && !inHist) {
        j["ok"] = false;
        j["kind"] = "ip_detail";
        return j.dump();
    }
    if (inHist) {
        d.found = true;
        if (d.ip.empty()) d.ip = h.ip;
        if (d.host.empty()) d.host = h.host;
        if (d.host.empty()) {
            d.host = ResolveHostText(d.ip);
            if (!d.host.empty()) history_.UpdateTargetHost(d.ip, d.host);
        }
        d.rx = h.rx;
        d.tx = h.tx;
        d.denied = h.denied;
    }
    if (d.host.empty() && !d.ip.empty()) d.host = ResolveHostText(d.ip);
    const std::uint64_t now = NowMs();
    std::vector<std::string> liveApps;  // 连向该 IP 的进程名
    std::vector<std::uint16_t> livePorts;
    bool hasConn = false;
    nlohmann::json conns = nlohmann::json::array();
    for (const ConnRow& c : conns_) {
        if (FormatIp(c.raddr) != d.ip) continue;
        hasConn = true;
        if (!c.name.empty()) liveApps.push_back(c.name);
        if (c.rport != 0) livePorts.push_back(c.rport);
        nlohmann::json cj;
        cj["name"] = c.name;
        cj["pid"] = c.pid;
        cj["rport"] = c.rport;
        cj["lport"] = c.lport;
        cj["proto"] = c.proto;
        cj["state"] = c.state;
        conns.push_back(cj);
    }
    j["ok"] = true;
    j["kind"] = "ip_detail";
    j["ip"] = d.ip;
    j["host"] = d.host;
    j["tx"] = d.tx;
    j["rx"] = d.rx;
    j["txRate"] = d.txRate;
    j["rxRate"] = d.rxRate;
    j["denied"] = d.denied;
    j["period"] = PeriodName(period);
    j["limitRx"] = TargetLimitRxKBps(d.ip);
    j["limitTx"] = TargetLimitTxKBps(d.ip);
    j["limitHits"] = LimitHits(1, d.ip);
    {
        std::vector<HistoryRecentAppConn> rc;
        if (history_.Ready()) history_.QueryTargetRecentConns(d.ip, 20, &rc);
        nlohmann::json rj = nlohmann::json::array();
        for (const HistoryRecentAppConn& r : rc) {
            nlohmann::json x;
            x["ts"] = r.ts;
            x["name"] = r.name;
            x["path"] = r.path;
            x["port"] = r.port;
            x["proto"] = r.proto;
            x["count"] = r.count;
            rj.push_back(x);
        }
        j["recent"] = rj;
    }
    const bool recent = inSession && d.lastTick != 0 && now - d.lastTick < 180000ull;
    j["active"] = recent || hasConn;

    // 会话中最近活跃的应用名集合，用于判断历史应用是否"正在活动"。
    std::vector<TrafficAppRow> sessApps;
    traffic_.CollectApps(&sessApps);
    auto appActive = [&](const std::string& name, const std::string& path) -> bool {
        if (std::find(liveApps.begin(), liveApps.end(), name) != liveApps.end()) return true;
        const std::string lp = LowerKey(AppIdentityKey(name, path));
        for (const TrafficAppRow& a : sessApps) {
            if (LowerKey(AppIdentityKey(a.name, a.path)) != lp && LowerKey(a.name) != LowerKey(name))
                continue;
            if (a.lastTick != 0 && now - a.lastTick < 180000ull) return true;
        }
        return false;
    };

    struct AppOut {
        std::string name, path;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        bool active = false;
    };
    std::vector<HistoryAppRefTotal> ha;
    if (history_.Ready()) history_.QueryTargetApps(d.ip, 256, period, &ha);
    std::vector<AppOut> appRows;
    std::unordered_map<std::string, std::size_t> appIdx;
    appRows.reserve(ha.size() + d.apps.size());
    for (const HistoryAppRefTotal& a : ha) {
        const std::string key = LowerKey(AppIdentityKey(a.name, a.path));
        appIdx[key] = appRows.size();
        AppOut o;
        o.name = a.name;
        o.path = a.path;
        o.rx = a.rx;
        o.tx = a.tx;
        o.denied = a.denied;
        o.active = appActive(a.name, a.path);
        appRows.push_back(std::move(o));
    }
    for (const TrafficIpAppRow& a : d.apps) {
        const std::string key = LowerKey(AppIdentityKey(a.name, a.path));
        const bool active = appActive(a.name, a.path);
        auto it = appIdx.find(key);
        if (it != appIdx.end()) {
            appRows[it->second].active = appRows[it->second].active || active;
        } else {
            appIdx[key] = appRows.size();
            AppOut o;
            o.name = a.name;
            o.path = a.path;
            o.rx = a.rx;
            o.tx = a.tx;
            o.denied = a.denied;
            o.active = active;
            appRows.push_back(std::move(o));
        }
    }
    std::sort(appRows.begin(), appRows.end(), [](const AppOut& a, const AppOut& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    nlohmann::json apps = nlohmann::json::array();
    for (const AppOut& a : appRows) {
        nlohmann::json aj;
        aj["name"] = a.name;
        aj["path"] = a.path;
        aj["rx"] = a.rx;
        aj["tx"] = a.tx;
        aj["denied"] = a.denied;
        aj["active"] = a.active;
        apps.push_back(aj);
    }
    j["apps"] = apps;

    struct PortOut {
        std::uint16_t port = 0;
        std::uint64_t bytes = 0;
        bool active = false;
    };
    std::vector<HistoryPortBytes> hpo;
    if (history_.Ready()) history_.QueryTargetPorts(d.ip, 64, period, &hpo);
    std::vector<PortOut> portRows;
    std::unordered_map<std::uint16_t, std::size_t> portIdx;
    for (const HistoryPortBytes& p : hpo) {
        portIdx[p.port] = portRows.size();
        PortOut o;
        o.port = p.port;
        o.bytes = p.rx + p.tx;
        portRows.push_back(o);
    }
    for (const TrafficAppPortRow& p : d.ports) {
        const bool active = recent || std::find(livePorts.begin(), livePorts.end(), p.port) != livePorts.end();
        auto it = portIdx.find(p.port);
        if (it != portIdx.end()) {
            portRows[it->second].active = portRows[it->second].active || active;
            if (portRows[it->second].bytes == 0) portRows[it->second].bytes = p.bytes;
        } else {
            portIdx[p.port] = portRows.size();
            PortOut o;
            o.port = p.port;
            o.bytes = p.bytes;
            o.active = active;
            portRows.push_back(o);
        }
    }
    for (std::uint16_t lp : livePorts) {
        auto it = portIdx.find(lp);
        if (it != portIdx.end()) {
            portRows[it->second].active = true;
        } else {
            portIdx[lp] = portRows.size();
            PortOut o;
            o.port = lp;
            o.active = true;
            portRows.push_back(o);
        }
    }
    std::sort(portRows.begin(), portRows.end(), [](const PortOut& a, const PortOut& b) {
        return a.bytes > b.bytes;
    });
    nlohmann::json ports = nlohmann::json::array();
    for (const PortOut& p : portRows) {
        nlohmann::json pj;
        pj["port"] = p.port;
        pj["bytes"] = p.bytes;
        pj["active"] = p.active;
        pj["limitRx"] = PortLimitRxKBps(p.port);
        pj["limitTx"] = PortLimitTxKBps(p.port);
        pj["limitHits"] = LimitHits(2, std::to_string(p.port));
        ports.push_back(pj);
    }
    j["ports"] = ports;
    j["conns"] = conns;
    return j.dump();
}

std::string Runtime::BriefJson(int kind, const std::string& key) { return BriefJson(kind, key, period_); }

std::string Runtime::BriefJson(int kind, const std::string& key, Period period) {
    nlohmann::json j;
    j["kind"] = "brief";
    j["hoverKind"] = kind;
    j["hoverKey"] = key;
    struct Item {
        std::string text;
        bool active = false;  // 当前有活动连接；否则只是历史记录
    };
    std::vector<Item> ips, ports, apps, conns;
    auto addUnique = [](std::vector<Item>& v, const std::string& s, std::size_t cap, bool active) {
        if (s.empty()) return;
        for (Item& e : v) {
            if (e.text == s) {
                if (active) e.active = true;  // 同一条目先从历史进来、后从活动连接进来时升级为活跃
                return;
            }
        }
        if (v.size() >= cap) return;
        v.push_back({ s, active });
    };
    auto joinAddr = [](const ConnRow& c, bool showProto) {
        std::string line = c.name.empty() ? ("pid " + std::to_string(c.pid)) : c.name;
        line += " → " + FormatIp(c.raddr) + ":" + std::to_string(c.rport);
        if (showProto) line += (c.proto == Protocol::Udp ? " UDP" : " TCP");
        return line;
    };
    if (kind == 1) {
        // 应用：连接（连接表）/ IP 列表 / 端口列表
        TrafficAppDetail d;
        const bool live = traffic_.AppDetail(key, &d) && d.found;
        if (live) {
            for (const TrafficPairRow& p : d.ips) {
                addUnique(ips, p.host.empty() ? p.ipStr : (p.host + "  " + p.ipStr), 12, true);
            }
            for (const TrafficAppPortRow& p : d.ports) addUnique(ports, std::to_string(p.port), 24, true);
        }
        if (history_.Ready()) {
            std::vector<HistoryPairTotal> ht;
            if (history_.QueryAppTargets(key, 12, period, &ht)) {
                for (const HistoryPairTotal& t : ht) {
                    addUnique(ips, t.host.empty() ? t.ip : (t.host + "  " + t.ip), 12, false);
                }
            }
            std::vector<HistoryPortBytes> hp;
            if (history_.QueryAppPorts(key, 64, period, &hp)) {
                for (const HistoryPortBytes& t : hp) addUnique(ports, std::to_string(t.port), 24, false);
            }
        }
        const std::string lowName = LowerKey(BaseName(key));
        for (const ConnRow& c : conns_) {
            if (c.raddr.IsZero() || c.rport == 0) continue;
            const bool match = (live && d.pid != 0 && c.pid == d.pid) ||
                               (!c.name.empty() && LowerKey(c.name) == lowName);
            if (match) addUnique(conns, joinAddr(c, true), 12, true);
        }
    } else if (kind == 2) {
        // IP：应用 / 端口 / 连接
        IpAddr ipa;
        const bool ipOk = ParseIp(key, &ipa);
        TrafficIpDetail d;
        const bool live = traffic_.IpDetail(key, &d) && d.found;
        if (live) {
            for (const TrafficIpAppRow& a : d.apps) addUnique(apps, a.name, 12, true);
            for (const TrafficAppPortRow& p : d.ports) addUnique(ports, std::to_string(p.port), 24, true);
        }
        if (history_.Ready()) {
            std::vector<HistoryAppRefTotal> ha;
            if (history_.QueryTargetApps(key, 12, period, &ha)) {
                for (const HistoryAppRefTotal& a : ha) addUnique(apps, a.name, 12, false);
            }
            std::vector<HistoryPortBytes> hp;
            if (history_.QueryTargetPorts(key, 64, period, &hp)) {
                for (const HistoryPortBytes& t : hp) addUnique(ports, std::to_string(t.port), 24, false);
            }
        }
        if (ipOk) {
            for (const ConnRow& c : conns_) {
                if (c.raddr != ipa || c.rport == 0) continue;
                addUnique(conns, joinAddr(c, true), 12, true);
            }
        }
    } else if (kind == 3) {
        // 端口：应用 / IP / 连接
        const int pv = std::atoi(key.c_str());
        const std::uint16_t port = static_cast<std::uint16_t>(pv > 0 && pv <= 65535 ? pv : 0);
        if (port != 0) {
            if (history_.Ready()) {
                std::vector<HistoryAppRefTotal> ha;
                if (history_.QueryPortApps(port, 12, period, &ha)) {
                    for (const HistoryAppRefTotal& a : ha) addUnique(apps, a.name, 12, false);
                }
            }
            std::vector<std::pair<std::string, std::uint64_t>> pips;
            traffic_.PortIps(port, &pips);
            for (const auto& kv : pips) addUnique(ips, kv.first, 12, false);
            for (const ConnRow& c : conns_) {
                if (c.rport != port) continue;
                addUnique(conns, joinAddr(c, false), 12, true);
                if (!c.name.empty()) addUnique(apps, c.name, 12, true);
                if (!c.raddr.IsZero()) addUnique(ips, FormatIp(c.raddr), 12, true);
            }
        }
    }
    auto dump = [](std::vector<Item>& v) {
        std::stable_sort(v.begin(), v.end(), [](const Item& a, const Item& b) { return a.active && !b.active; });
        nlohmann::json arr = nlohmann::json::array();
        for (const Item& e : v) {
            nlohmann::json o;
            o["t"] = e.text;
            o["a"] = e.active;
            arr.push_back(o);
        }
        return arr;
    };
    j["ips"] = dump(ips);
    j["ports"] = dump(ports);
    j["apps"] = dump(apps);
    j["conns"] = dump(conns);
    return j.dump();
}

std::string Runtime::PortDetailJson(std::uint16_t port, Period period) {
    nlohmann::json j;
    j["kind"] = "port_detail";
    j["port"] = port;
    HistoryPortTotal h;
    const bool inHist = history_.Ready() && history_.QueryPortTotal(port, period, &h);
    TrafficPortRow live{};
    bool hasLive = false;
    {
        std::vector<TrafficPortRow> pr;
        traffic_.CollectPorts(&pr);
        for (const TrafficPortRow& r : pr) {
            if (r.port == port) {
                live = r;
                hasLive = true;
                break;
            }
        }
    }
    if (!inHist && !hasLive) {
        j["ok"] = false;
        return j.dump();
    }
    const std::uint64_t now = NowMs();
    j["ok"] = true;
    // 周期总量以历史库为准；历史库没有该端口（或全为 0）时退回会话累计，避免恒 ok=true 却流量全 0。
    std::uint64_t rx = inHist ? h.rx : 0ull;
    std::uint64_t tx = inHist ? h.tx : 0ull;
    std::uint64_t denied = inHist ? h.denied : 0ull;
    if (hasLive && rx == 0 && tx == 0 && denied == 0) {
        rx = live.rx;
        tx = live.tx;
        denied = live.denied;
    }
    j["rx"] = rx;
    j["tx"] = tx;
    j["denied"] = denied;
    j["rxRate"] = hasLive ? live.rxRate : 0ull;
    j["txRate"] = hasLive ? live.txRate : 0ull;
    j["period"] = PeriodName(period);
    j["active"] = hasLive && live.lastTick != 0 && now - live.lastTick < 180000ull;
    j["limitRx"] = PortLimitRxKBps(port);
    j["limitTx"] = PortLimitTxKBps(port);
    j["limitHits"] = LimitHits(2, std::to_string(port));

    // 使用该端口的应用（历史周期内按流量排序）
    nlohmann::json appsJ = nlohmann::json::array();
    if (history_.Ready()) {
        std::vector<HistoryAppRefTotal> ha;
        if (history_.QueryPortApps(port, 64, period, &ha)) {
            for (const HistoryAppRefTotal& a : ha) {
                nlohmann::json x;
                x["name"] = a.name;
                x["path"] = a.path;
                x["bytes"] = a.rx;
                appsJ.push_back(std::move(x));
            }
        }
    }
    // 访问过的目标 IP（会话）+ 当前活动连接
    nlohmann::json ipsJ = nlohmann::json::array();
    std::vector<std::pair<std::string, std::uint64_t>> pips;
    traffic_.PortIps(port, &pips);
    std::unordered_set<std::string> seenIp;
    for (const auto& kv : pips) {
        seenIp.insert(kv.first);
        nlohmann::json x;
        x["ip"] = kv.first;
        x["bytes"] = kv.second;
        ipsJ.push_back(std::move(x));
    }
    nlohmann::json connsJ = nlohmann::json::array();
    for (const ConnRow& c : conns_) {
        if (c.rport != port) continue;
        nlohmann::json x;
        x["name"] = c.name;
        x["pid"] = c.pid;
        x["raddr"] = FormatIp(c.raddr);
        x["laddr"] = FormatIp(c.laddr);
        x["rport"] = c.rport;
        x["lport"] = c.lport;
        x["proto"] = static_cast<int>(c.proto);
        x["state"] = c.state;
        connsJ.push_back(std::move(x));
        if (!c.raddr.IsZero()) {
            const std::string ipstr = FormatIp(c.raddr);
            if (seenIp.insert(ipstr).second) {
                nlohmann::json x2;
                x2["ip"] = ipstr;
                x2["bytes"] = 0;
                ipsJ.push_back(std::move(x2));
            }
        }
    }
    j["apps"] = appsJ;
    j["ips"] = ipsJ;
    j["conns"] = connsJ;
    return j.dump();
}

std::string Runtime::HistorySummaryJson() {
    const HistorySummary s = history_.Summary();
    nlohmann::json j;
    j["ok"] = s.ready;
    j["kind"] = "history";
    j["dbBytes"] = s.dbBytes;
    j["days"] = s.days;
    j["todayRx"] = s.todayRx;
    j["todayTx"] = s.todayTx;
    j["weekRx"] = s.weekRx;
    j["weekTx"] = s.weekTx;
    j["monthRx"] = s.monthRx;
    j["monthTx"] = s.monthTx;
    j["totalRx"] = s.totalRx;
    j["totalTx"] = s.totalTx;
    j["totalDenied"] = s.totalDenied;
    j["todayDenied"] = s.todayDenied;
    j["oldestDay"] = s.oldestDay;
    j["newestDay"] = s.newestDay;
    j["appRows"] = s.appRows;
    j["targetRows"] = s.targetRows;
    j["portRows"] = s.portRows;
    return j.dump();
}

std::string Runtime::DaysWithDataJson(std::int64_t fromDay, std::int64_t toDay) {
    std::vector<std::int64_t> days;
    history_.DaysWithData(fromDay, toDay, &days);
    nlohmann::json j;
    j["kind"] = "daysData";
    j["days"] = days;
    return j.dump();
}

}  // namespace ssn
