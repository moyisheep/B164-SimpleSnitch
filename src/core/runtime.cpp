#include "runtime.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>

#include "backup.h"
#include "dns_snoop.h"
#include "log.h"
#include "store.h"

#include "nlohmann/json.hpp"
#ifdef _WIN32
#include "win_autostart.h"
#include "win_procinfo.h"
#include "win_wfp.h"
#ifdef SSN_BACKEND_WINDIVERT
#include "win_backend.h"
#endif
#endif

namespace ssn {
namespace {

constexpr std::uint64_t kSaveIntervalMs = 5000ull;
constexpr std::uint64_t kEmergencyMs = 30000ull;
constexpr std::uint64_t kDemoPidBase = 4000;
constexpr const char* kDemoApps[8] = {
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Users\\MoYi-Sheep\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    "C:\\Windows\\System32\\svchost.exe",
    "C:\\Program Files\\Steam\\steam.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Users\\MoYi-Sheep\\AppData\\Local\\Programs\\Ollama\\ollama.exe",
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

std::string LowerKey(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::string FmtIp(Ipv4 ip) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu), static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
}

}  // namespace

Runtime::Runtime() = default;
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

    // DNS 嗅探是可选增强（依赖 WinDivert SNIFF 句柄）；默认改走系统 DNS 缓存索引，免驱动。
    if (cfg_.dnsSnoopEnabled) {
        dns_ = new DnsSnoop();
        std::string derr;
        if (dns_->Start(cfg_.sniEnabled, &derr)) {
#ifdef _WIN32
            if (std::strcmp(backend_->Name(), "wfp") == 0)
                static_cast<WfpBackend*>(backend_.get())->SetDns(dns_);
#ifdef SSN_BACKEND_WINDIVERT
            else static_cast<WinBackend*>(backend_.get())->SetDns(dns_);
#endif
#endif
        } else {
            SSN_LOGW("dns snoop off: %s", derr.c_str());
            delete dns_;
            dns_ = nullptr;
        }
    }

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
            SSN_LOGI("history db ready file=%s", history_.File().c_str());
            LoadHistoryTotals();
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
#ifdef SSN_BACKEND_WINDIVERT
    WinBackend* win = (std::strcmp(backend_->Name(), "wfp") != 0)
                          ? static_cast<WinBackend*>(backend_.get()) : nullptr;
    if (win != nullptr) win->SetHeldTtlMs(cfg_.askTimeoutMs + 2000ull);
#endif
    BackendState st = backend_->Start(&table_, &flows_, &prompts_);
    if (st != BackendState::Ok) {
#ifdef SSN_BACKEND_WINDIVERT
        if (win != nullptr) {
            SSN_LOGW("backend start failed state=%s, retry observe", ToString(st));
            win->SetObserveOnly(true);
            st = win->Start(&table_, &flows_, &prompts_);
            if (st == BackendState::Ok) {
                cfg_.mode = AppMode::Observe;
                engine_.SetMode(AppMode::Observe);
                backend_->SetMode(AppMode::Observe);
            }
        }
#endif
    }
    backendStarted_ = (st == BackendState::Ok);
    if (backendStarted_) PushDenyRules();
    if (!backendStarted_) SSN_LOGW("backend unavailable state=%s", ToString(st));
    return backendStarted_;
}

void Runtime::ApplyConfig() {
    engine_.SetMode(cfg_.mode);
    engine_.SetAskTimeoutMs(cfg_.askTimeoutMs);
    engine_.SetCacheTtlSec(cfg_.cacheTtlSec);
    engine_.SetPendingCap(cfg_.pendingCap);
    Log::Get().SetLevel(static_cast<LogLevel>(cfg_.minLogLevel));
    if (backend_) backend_->SetMode(cfg_.mode);
}

void Runtime::PushDenyRules() {
    if (!backend_) return;
    std::vector<std::string> deny;
    for (const Rule& r : set_.Rules()) {
        if (!r.enabled || r.filter != FilterAction::Deny) continue;
        const std::string& pat = r.spec.procPattern;
        if (pat.find('\\') != std::string::npos || pat.find('/') != std::string::npos)
            deny.push_back(pat);
    }
    backend_->SyncDenies(deny);
}

void Runtime::PublishRules() {
    table_.Publish(std::make_shared<const CompiledRules>(set_.Compile()));
    engine_.InvalidateCache();
    PushDenyRules();
    rulesDirty_ = true;
}

void Runtime::BindTokenToFlow(std::uint64_t token, const Flow& flow) {
#ifdef _WIN32
    if (std::strcmp(backend_->Name(), "wfp") == 0) {
        static_cast<WfpBackend*>(backend_.get())->BindToken(token, flow);
        return;
    }
#ifdef SSN_BACKEND_WINDIVERT
    static_cast<WinBackend*>(backend_.get())->BindToken(token, HeldKeyFromFlow(flow));
#endif
#else
    (void)token;
    (void)flow;
#endif
}

void Runtime::Tick(std::uint64_t now) {
    if (!inited_) return;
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
        history_.Sample(now, traffic_);
    }

    if (now - dnsTick_ >= 3000ull) {
        dnsTick_ = now;
        if (!demo_ && cfg_.resolveHostnames) {
            dnsIndex_.Poll(now);
            const std::size_t dc = dnsIndex_.Count();
            if (dc != lastDnsCount_) {
                lastDnsCount_ = dc;
                SSN_LOGI("dns cache entries=%zu err=%s", dc, dnsIndex_.Error());
            }
        }
    }
    if (now - connTick_ >= 1000ull) {
        connTick_ = now;
        PollConnTable(&conns_);
    }
    if (emergencyUntil_ != 0 && now >= emergencyUntil_) {
        emergencyUntil_ = 0;
        engine_.SetMode(preEmergencyMode_);
        if (backend_) backend_->SetMode(preEmergencyMode_);
        SSN_LOGI("emergency allow expired, mode=%s", ToString(preEmergencyMode_));
    }
    MaybeSave(now);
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

void Runtime::SetMode(AppMode m) {
    cfg_.mode = m;
    cfgDirty_ = true;
    engine_.SetMode(m);
    if (backend_) backend_->SetMode(m);
    SSN_LOGI("mode=%s", ToString(m));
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
        if (backend_) backend_->SetMode(preEmergencyMode_);
        SSN_LOGI("emergency allow off, mode=%s", ToString(preEmergencyMode_));
        return;
    }
    preEmergencyMode_ = engine_.Mode();
    engine_.SetMode(AppMode::SilentAllow);
    if (backend_) backend_->SetMode(AppMode::SilentAllow);
    emergencyUntil_ = now + kEmergencyMs;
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
    if (ok && kind == DecisionKind::Permanent) rulesDirty_ = true;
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
        ev.flow.raddr = kIps[ii];
        ev.flow.rport = 443;
        ev.flow.startTick = now;
        FlowVerdict v;
        v.filter = FilterAction::Deny;
        traffic_.NoteFlow(ev, v, now);
    }
}

void Runtime::LoadHistoryTotals() {
    histApps_.clear();
    histTargets_.clear();
    if (!history_.Ready()) return;
    history_.QueryAppTotals(512, &histApps_);
    history_.QueryTargetTotals(512, &histTargets_);
    SSN_LOGI("history totals loaded apps=%zu targets=%zu", histApps_.size(), histTargets_.size());
}

const HistoryAppTotal* Runtime::FindHistApp(const std::string& ident) const {
    const std::string key = LowerKey(ident);
    if (key.empty()) return nullptr;
    for (const HistoryAppTotal& h : histApps_) {
        if (LowerKey(h.path) == key || LowerKey(h.name) == key) return &h;
    }
    return nullptr;
}

const HistoryTargetTotal* Runtime::FindHistTarget(const std::string& ip) const {
    if (ip.empty()) return nullptr;
    for (const HistoryTargetTotal& h : histTargets_) {
        if (h.ip == ip) return &h;
    }
    return nullptr;
}

void Runtime::FillSnapshot(UiSnapshot* s, std::uint64_t now) {
    if (!s) return;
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

    s->allowedFlows = stats_.AllowedFlows();
    s->deniedFlows = traffic_.DeniedFlows();
    s->pending = engine_.PendingCount();
    s->activeConns = conns_.size();
    s->flowsSeen = engine_.FlowsSeen();

    s->rxRate = traffic_.RxRate();
    s->txRate = traffic_.TxRate();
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
    s->dnsHosts = !cfg_.resolveHostnames ? 0ull
                  : (demo_ ? static_cast<std::uint64_t>(demoHosts_.size())
                           : static_cast<std::uint64_t>(dnsIndex_.Count()));
    CopyStr(s->trafficName, sizeof(s->trafficName),
            demo_ ? "demo" : (trafficSrc_ ? trafficSrc_->Name() : "-"));
    if (!demo_ && trafficSrc_ && !trafficSrc_->Running())
        CopyStr(s->trafficError, sizeof(s->trafficError), trafficSrc_->Error());

    float hRx[SNAP_HIST] = { 0 };
    float hTx[SNAP_HIST] = { 0 };
    traffic_.HistCopy(hRx, hTx, SNAP_HIST);
    const std::size_t hn = traffic_.HistCount() < SNAP_HIST ? traffic_.HistCount() : SNAP_HIST;
    s->histCount = static_cast<std::uint32_t>(hn);
    for (std::size_t i = 0; i < hn; ++i) {
        s->histRx[i] = hRx[i] < 0.0f ? 0u : static_cast<std::uint32_t>(hRx[i]);
        s->histTx[i] = hTx[i] < 0.0f ? 0u : static_cast<std::uint32_t>(hTx[i]);
    }

    std::unordered_map<std::uint32_t, std::uint32_t> live;
    for (const ConnRow& c : conns_) {
        if (c.pid != 0) ++live[c.pid];
    }

    std::vector<TrafficAppRow> apps;
    traffic_.CollectApps(&apps);
    if (!histApps_.empty()) {
        // 合并跨重启的历史累计：本次会话出现过的应用在会话值上叠加历史值，
        // 未出现的应用以历史值单独成行（速率/趋势为 0，仅展示累计流量）。
        std::unordered_map<std::string, std::size_t> idx;
        idx.reserve(apps.size() * 2 + 8);
        for (std::size_t i = 0; i < apps.size(); ++i) {
            idx[LowerKey(apps[i].path.empty() ? apps[i].name : apps[i].path)] = i;
        }
        for (const HistoryAppTotal& h : histApps_) {
            const std::string key = LowerKey(h.path.empty() ? h.name : h.path);
            auto it = idx.find(key);
            if (it != idx.end()) {
                TrafficAppRow& r = apps[it->second];
                r.rx += h.rx;
                r.tx += h.tx;
                r.denied += h.denied;
                if (r.topPort == 0) r.topPort = h.topPort;
                if (r.name.empty()) r.name = h.name;
                if (r.path.empty()) r.path = h.path;
            } else {
                TrafficAppRow r;
                r.name = h.name;
                r.path = h.path;
                r.rx = h.rx;
                r.tx = h.tx;
                r.denied = h.denied;
                r.topPort = h.topPort;
                apps.push_back(std::move(r));
            }
        }
        std::sort(apps.begin(), apps.end(), [](const TrafficAppRow& a, const TrafficAppRow& b) {
            return (a.rx + a.tx) > (b.rx + b.tx);
        });
    }
    const std::size_t na = apps.size() < SNAP_APPS ? apps.size() : SNAP_APPS;
    s->appCount = static_cast<std::uint32_t>(na);
    for (std::size_t i = 0; i < na; ++i) {
        const TrafficAppRow& a = apps[i];
        SnapApp& o = s->apps[i];
        CopyStr(o.name, sizeof(o.name), a.name);
        CopyStr(o.path, sizeof(o.path), a.path);
        o.pid = a.pid;
        auto it = live.find(a.pid);
        o.live = (it == live.end()) ? 0u : it->second;
        if (demo_ && a.pid >= kDemoPidBase && a.pid < kDemoPidBase + 8) o.live = 1u + (a.pid % 4u);
        o.ips = a.ips;
        o.flows = a.flows;
        o.topPort = a.topPort;
        o.topPort2 = a.topPort2;
        o.tx = a.tx;
        o.rx = a.rx;
        o.txRate = a.txRate;
        o.rxRate = a.rxRate;
        o.denied = a.denied;
        o.lastTick = a.lastTick;
        for (int k = 0; k < SNAP_SPARK && k < kAppSparkPoints; ++k) {
            o.sparkRx[k] = a.sparkRx[k];
            o.sparkTx[k] = a.sparkTx[k];
        }
    }

    std::vector<TrafficIpRow> ips;
    traffic_.CollectIps(&ips);
    if (!histTargets_.empty()) {
        std::unordered_map<std::string, std::size_t> idx;
        idx.reserve(ips.size() * 2 + 8);
        for (std::size_t i = 0; i < ips.size(); ++i) idx[ips[i].ip] = i;
        for (const HistoryTargetTotal& h : histTargets_) {
            auto it = idx.find(h.ip);
            if (it != idx.end()) {
                TrafficIpRow& r = ips[it->second];
                r.rx += h.rx;
                r.tx += h.tx;
                r.denied += h.denied;
                if (r.topPort == 0) r.topPort = h.topPort;
                if (r.host.empty()) r.host = h.host;
            } else {
                TrafficIpRow r;
                r.ip = h.ip;
                r.host = h.host;
                r.rx = h.rx;
                r.tx = h.tx;
                r.denied = h.denied;
                r.topPort = h.topPort;
                ips.push_back(std::move(r));
            }
        }
        std::sort(ips.begin(), ips.end(), [](const TrafficIpRow& a, const TrafficIpRow& b) {
            return (a.rx + a.tx) > (b.rx + b.tx);
        });
    }
    const std::size_t ni = ips.size() < SNAP_IPS ? ips.size() : SNAP_IPS;
    s->ipCount = static_cast<std::uint32_t>(ni);
    for (std::size_t i = 0; i < ni; ++i) {
        const TrafficIpRow& r = ips[i];
        SnapIp& o = s->ips[i];
        CopyStr(o.ip, sizeof(o.ip), r.ip);
        CopyStr(o.host, sizeof(o.host), r.host);
        o.apps = r.apps;
        o.topPort = r.topPort;
        o.topPort2 = r.topPort2;
        o.tx = r.tx;
        o.rx = r.rx;
        o.txRate = r.txRate;
        o.rxRate = r.rxRate;
        o.denied = r.denied;
        o.lastTick = r.lastTick;
    }

    std::vector<TrafficPortRow> ports;
    traffic_.CollectPorts(&ports);
    const std::size_t npt = ports.size() < SNAP_PORTS ? ports.size() : SNAP_PORTS;
    s->portCount = static_cast<std::uint32_t>(npt);
    for (std::size_t i = 0; i < npt; ++i) {
        const TrafficPortRow& r = ports[i];
        SnapPort& o = s->ports[i];
        o.port = r.port;
        o.apps = r.apps;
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
        CopyStr(o.raddr, sizeof(o.raddr), FmtIp(c.raddr));
        CopyStr(o.laddr, sizeof(o.laddr), FmtIp(c.laddr));
        o.state = c.state;
        o.proto = static_cast<std::uint8_t>(c.proto);
    }

    // 长期历史概要 + 最近 30 天日流量
    {
        const HistorySummary hs = history_.Summary();
        s->histReady = hs.ready ? 1u : 0u;
        s->histDbBytes = hs.dbBytes;
        s->histDays = hs.days;
        s->todayRx = hs.todayRx;
        s->todayTx = hs.todayTx;
        s->weekRx = hs.weekRx;
        s->weekTx = hs.weekTx;
        s->monthRx = hs.monthRx;
        s->monthTx = hs.monthTx;
        s->histTotalRx = hs.totalRx;
        s->histTotalTx = hs.totalTx;
        s->histTotalDenied = hs.totalDenied;
        s->todayDenied = hs.todayDenied;
        CopyStr(s->dataDir, sizeof(s->dataDir), paths_.root);
        if (!demo_ && cfg_.resolveHostnames) CopyStr(s->dnsError, sizeof(s->dnsError), dnsIndex_.Error());
        std::vector<HistoryDayPoint> dp;
        if (history_.QueryDays(30, &dp)) {
            const std::size_t nd = dp.size() < 30 ? dp.size() : 30;
            s->histDailyCount = static_cast<std::uint32_t>(nd);
            for (std::size_t i = 0; i < nd; ++i) {
                s->histDailyRx[i] = dp[i].rx;
                s->histDailyTx[i] = dp[i].tx;
            }
        }
    }

    const std::size_t np = engine_.PendingCount() < SNAP_PROMPTS ? engine_.PendingCount() : SNAP_PROMPTS;
    s->promptCount = static_cast<std::uint32_t>(np);
    for (std::size_t i = 0; i < np; ++i) {
        PromptReq req;
        if (!engine_.PendingAt(i, &req)) break;
        SnapPrompt& o = s->prompts[i];
        o.token = req.token;
        CopyStr(o.app, sizeof(o.app), req.path.empty() ? ("pid " + std::to_string(req.flow.pid)) : BaseName(req.path));
        CopyStr(o.path, sizeof(o.path), req.path);
        CopyStr(o.host, sizeof(o.host), req.host);
        CopyStr(o.ip, sizeof(o.ip), FmtIp(req.flow.raddr));
        o.pid = req.flow.pid;
        o.rport = req.flow.rport;
        o.proto = static_cast<std::uint16_t>(req.flow.proto);
        o.deadlineTick = req.deadlineTick;
    }
}

void Runtime::Shutdown() {
    if (!inited_) return;
    inited_ = false;
    if (dns_) {
        dns_->Stop();
        delete dns_;
        dns_ = nullptr;
    }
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
    dnsTick_ = 0;
    std::string herr;
    history_.Open(dbFile, &herr);
    LoadHistoryTotals();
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
    LoadHistoryTotals();
    ResetStats();  // 历史累计已包含本次已落盘数据，清空会话避免重复计数
    if (msg) *msg = "数据目录已更改为 " + newPath.string();
    SSN_LOGI("data dir changed %s -> %s", oldRootStr.c_str(), newPath.string().c_str());
    return true;
}

std::string Runtime::AppDetailJson(const std::string& ident) {
    nlohmann::json j;
    TrafficAppDetail d;
    const bool inSession = traffic_.AppDetail(ident, &d) && d.found;
    const HistoryAppTotal* h = FindHistApp(ident);
    if (!inSession && h == nullptr) {
        j["ok"] = false;
        j["kind"] = "app_detail";
        return j.dump();
    }
    if (!inSession) {
        // 本次会话未出现、仅存在于历史库的应用。
        d.found = true;
        d.name = h->name.empty() ? BaseName(h->path) : h->name;
        d.path = h->path;
        d.rx = h->rx;
        d.tx = h->tx;
        d.denied = h->denied;
    } else if (h != nullptr) {
        d.rx += h->rx;
        d.tx += h->tx;
        d.denied += h->denied;
        if (d.name.empty()) d.name = h->name;
        if (d.path.empty()) d.path = h->path;
    }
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
    std::uint32_t live = 0;
    nlohmann::json conns = nlohmann::json::array();
    for (const ConnRow& c : conns_) {
        if (c.name != d.name && c.pid != d.pid) continue;
        if (c.name == d.name) ++live;
        nlohmann::json cj;
        cj["raddr"] = FormatIp(IpAddr::FromV4(c.raddr));
        cj["rport"] = c.rport;
        cj["lport"] = c.lport;
        cj["proto"] = c.proto;
        cj["state"] = c.state;
        conns.push_back(cj);
    }
    j["live"] = live;
    j["conns"] = conns;
    nlohmann::json ips = nlohmann::json::array();
    for (const TrafficPairRow& p : d.ips) {
        nlohmann::json pj;
        pj["ip"] = p.ipStr;
        pj["host"] = p.host;
        pj["rx"] = p.rx;
        pj["tx"] = p.tx;
        pj["denied"] = p.denied;
        pj["rport"] = p.rport;
        ips.push_back(pj);
    }
    j["ips"] = ips;
    nlohmann::json ports = nlohmann::json::array();
    for (const TrafficAppPortRow& p : d.ports) {
        nlohmann::json pj;
        pj["port"] = p.port;
        pj["bytes"] = p.bytes;
        ports.push_back(pj);
    }
    j["ports"] = ports;
    // 近 14 天历史（来自 SQLite）
    std::vector<HistoryDayPoint> hist;
    if (!d.path.empty()) history_.QueryAppDays(d.path, 14, &hist);
    if (hist.empty() && !d.name.empty()) history_.QueryAppDays(d.name, 14, &hist);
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

std::string Runtime::IpDetailJson(const std::string& ip) {
    nlohmann::json j;
    TrafficIpDetail d;
    const bool inSession = traffic_.IpDetail(ip, &d) && d.found;
    const HistoryTargetTotal* h = FindHistTarget(ip);
    if (!inSession && h == nullptr) {
        j["ok"] = false;
        j["kind"] = "ip_detail";
        return j.dump();
    }
    if (!inSession) {
        // 本次会话未出现、仅存在于历史库的目标 IP。
        d.found = true;
        d.ip = ip;
        d.host = h->host;
        d.rx = h->rx;
        d.tx = h->tx;
        d.denied = h->denied;
    } else if (h != nullptr) {
        d.rx += h->rx;
        d.tx += h->tx;
        d.denied += h->denied;
        if (d.host.empty()) d.host = h->host;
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
    nlohmann::json apps = nlohmann::json::array();
    for (const TrafficIpAppRow& a : d.apps) {
        nlohmann::json aj;
        aj["name"] = a.name;
        aj["path"] = a.path;
        aj["rx"] = a.rx;
        aj["tx"] = a.tx;
        aj["denied"] = a.denied;
        apps.push_back(aj);
    }
    j["apps"] = apps;
    nlohmann::json ports = nlohmann::json::array();
    for (const TrafficAppPortRow& p : d.ports) {
        nlohmann::json pj;
        pj["port"] = p.port;
        pj["bytes"] = p.bytes;
        ports.push_back(pj);
    }
    j["ports"] = ports;
    nlohmann::json conns = nlohmann::json::array();
    for (const ConnRow& c : conns_) {
        if (FormatIp(IpAddr::FromV4(c.raddr)) != d.ip) continue;
        nlohmann::json cj;
        cj["name"] = c.name;
        cj["pid"] = c.pid;
        cj["rport"] = c.rport;
        cj["lport"] = c.lport;
        cj["proto"] = c.proto;
        cj["state"] = c.state;
        conns.push_back(cj);
    }
    j["conns"] = conns;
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

}  // namespace ssn
