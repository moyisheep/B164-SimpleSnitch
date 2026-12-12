#include "app.h"

#include <chrono>
#include <cstdio>
#include <cstring>

#include "backend.h"
#include "log.h"
#include "store.h"
#include "win_wfp.h"  // 装配层工厂 CreateBackend；WFP 为 b10 起默认后端
#ifdef SSN_BACKEND_WINDIVERT
#include "win_backend.h"  // 扣包后端的 SetHeldTtlMs/SetObserveOnly/HeldKeyFromFlow
#endif

namespace ssn {
namespace {

constexpr std::uint64_t kSaveIntervalMs = 5000ull;      // 规则脏盘节流
constexpr std::uint64_t kDenyLogIntervalMs = 2000ull;   // deny.log 节流
constexpr std::uint64_t kPerfIntervalMs = 500ull;       // 性能面板刷新
constexpr std::uint64_t kEmergencyMs = 30000ull;        // 紧急放行时长

}  // namespace

bool App::Init(const std::string& cliHome) {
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
             rep.rulesSkipped, rep.groupsLoaded,
             static_cast<unsigned long long>(rep.nextRuleId));
    set_.SetDefaultFilter(cfg_.defaultFilter);
    set_.SetObserveOnly(cfg_.observeOnly);
    table_.Publish(std::make_shared<const CompiledRules>(set_.Compile()));

    backend_ = CreateBackend();  // SSN_BACKEND_WINDIVERT 编译期选 WinDivert，否则 WFP
    engine_.Attach(&set_, &table_, backend_.get(), &flows_, &prompts_);
    ApplyConfig();

    EngineHooks hooks;
    hooks.onVerdict = [this](const FlowEvent& ev, const FlowVerdict& v) {
        stats_.Record(ev, v);
        monitor_.OnVerdict(ev, v);
        // WFP 必须把 Allow 判定落成 PERMIT filter，否则兜底 BLOCK 会拦死一切；
        // 引擎 Answer 路径先 Resolve（清 token/计数）再走这里，OnVerdict 幂等。
        if (std::strcmp(backend_->Name(), "wfp") == 0)
            static_cast<WfpBackend*>(backend_.get())->OnVerdict(ev, v);
    };  // 故意不接 onAsk：Engine::Ask 已把请求压进 prompts_ 环，重复消费会双入队。
    engine_.SetHooks(hooks);

    // DNS 嗅探是旁路只读增强：句柄打不开只留日志，弹窗继续显示裸 IP。
    // 注意 dns_snoop 自身依赖 WinDivert SNIFF 句柄——纯 WFP 构建下 Start 会失败，
    // 弹窗显示裸 IP、域名规则退化（见 docs/wfp-cmake.md）。
    if (cfg_.dnsSnoopEnabled) {
        std::string derr;
        if (dns_.Start(cfg_.sniEnabled, &derr)) {
            if (std::strcmp(backend_->Name(), "wfp") == 0)
                static_cast<WfpBackend*>(backend_.get())->SetDns(&dns_);
#ifdef SSN_BACKEND_WINDIVERT
            else static_cast<WinBackend*>(backend_.get())->SetDns(&dns_);
#endif
        } else SSN_LOGW("dns snoop off: %s", derr.c_str());
    }
    prompt_.Attach(&engine_, backend_.get(),
                   [this](std::uint64_t token, const Flow& flow) {
                       BindTokenToFlow(token, flow);
                   });
    prompt_.SetDefaultSeconds(cfg_.cacheTtlSec);
    monitor_.Attach(&engine_, backend_.get(), &stats_, &set_, &table_, &dns_, &paths_, &perf_);

    std::string terr;
    trayOk_ = tray_.Create(GetModuleHandleW(nullptr), "SimpleSnitch", &terr);
    if (!trayOk_) SSN_LOGW("tray unavailable: %s", terr.c_str());

    if (cfg_.autoStartBackend) StartBackend();
    SSN_LOGI("app init ok backend=%s state=%s dns=%zu tray=%d", backend_->Name(),
             ToString(backend_->State()), dns_.Count(), trayOk_ ? 1 : 0);
    return true;
}

bool App::StartBackend() {
#ifdef SSN_BACKEND_WINDIVERT
    // 扣包后端才有扣留 TTL 可调；WFP 无扣包池，直接 Start。
    WinBackend* win = (std::strcmp(backend_->Name(), "wfp") != 0)
                          ? static_cast<WinBackend*>(backend_.get()) : nullptr;
    if (win != nullptr) win->SetHeldTtlMs(cfg_.askTimeoutMs + 2000ull);  // 必须 > 引擎超时
#endif
    BackendState st = backend_->Start(&table_, &flows_, &prompts_);
    if (st != BackendState::Ok) {
#ifdef SSN_BACKEND_WINDIVERT
        // 扣包后端拦截模式打不开就退而求其次：SNIFF 复制模式只观察不扣包。
        // WFP 没有无扣包的事件通道（兜底块摘掉就没了），不做 observe 重试。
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
    if (backendStarted_) PushDenyRules();  // 启动即把已有 Deny 规则落成 BLOCK filter
    if (!backendStarted_) SSN_LOGW("backend unavailable state=%s", ToString(st));
    return backendStarted_;
}

// 黑名单制：把启用的 Deny 规则（按程序路径）同步给后端。
void App::PushDenyRules() {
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

void App::ApplyConfig() {
    engine_.SetMode(cfg_.mode);
    engine_.SetAskTimeoutMs(cfg_.askTimeoutMs);
    engine_.SetCacheTtlSec(cfg_.cacheTtlSec);
    engine_.SetPendingCap(cfg_.pendingCap);
    Log::Get().SetLevel(static_cast<LogLevel>(cfg_.minLogLevel));
    backend_->SetMode(cfg_.mode);
}

void App::BindTokenToFlow(std::uint64_t token, const Flow& flow) {
    if (std::strcmp(backend_->Name(), "wfp") == 0) {
        // WFP 决策粒度是按程序（filter 按 appId），绑 pathHash 对应表项。
        static_cast<WfpBackend*>(backend_.get())->BindToken(token, flow);
        return;
    }
#ifdef SSN_BACKEND_WINDIVERT
    static_cast<WinBackend*>(backend_.get())->BindToken(token, HeldKeyFromFlow(flow));
#endif
}

void App::Tick() {
    const std::uint64_t now = NowMs();
    if (!monitor_.Paused()) {
        const auto t0 = std::chrono::steady_clock::now();
        engine_.Pump(256, now);
        engine_.ExpireStuck(now);  // 超时自动拒绝，必须每帧跑，否则扣包只能靠 TTL 兜底
        prompt_.Drain(&prompts_);
        const double us = std::chrono::duration<double, std::micro>(
                              std::chrono::steady_clock::now() - t0).count();
        // 指数滑动平均；单帧最大值直接保留。
        perf_.pumpAvgUs = perf_.pumpAvgUs <= 0.0 ? us : perf_.pumpAvgUs * 0.9 + us * 0.1;
        if (us > perf_.pumpMaxUs) perf_.pumpMaxUs = us;
    }
    // 紧急放行到期自动恢复。
    if (emergencyUntil_ != 0 && now >= emergencyUntil_) {
        emergencyUntil_ = 0;
        engine_.SetMode(preEmergencyMode_);
        backend_->SetMode(preEmergencyMode_);
        SSN_LOGI("emergency allow expired, mode=%s", ToString(preEmergencyMode_));
    }
    if (now - perfTickMs_ >= kPerfIntervalMs) {
        perfTickMs_ = now;
        UpdatePerf(now);
    }
    MaybeSave();
}

void App::UpdatePerf(std::uint64_t now) {
    const std::uint64_t h = engine_.CacheHits();
    const std::uint64_t m = engine_.CacheMisses();
    perf_.cacheHitPct = (h + m) ? static_cast<float>(100.0 * static_cast<double>(h) /
                                static_cast<double>(h + m)) : 0.0f;
    perf_.pending = static_cast<std::size_t>(engine_.PendingCount());
    perf_.flowsSeen = engine_.FlowsSeen();
    perf_.dnsCount = dns_.Count();
    perf_.ruleCount = table_.RuleCount();
    BackendInfo info;
    if (backend_) backend_->Info(&info);
    perf_.held = info.held;
    perf_.pkts = info.pkts;
    perf_.emergency = (emergencyUntil_ != 0);
    perf_.emergencyLeftSec =
        perf_.emergency ? static_cast<int>((emergencyUntil_ - now + 999ull) / 1000ull) : 0;
}

void App::Draw() {
    monitor_.Render();
    prompt_.Render();
    if (cfg_.toastEnabled && !silent_) prompt_.RenderToast();
    HandleTray();
    if (monitor_.ShouldQuit()) quit_ = true;
}

void App::HandleTray() {
    if (!trayOk_) return;
    const TrayIcon::Action a = tray_.Take();
    if (a == TrayIcon::None) return;
    if (a == TrayIcon::Show) {
        restoreReq_ = true;
        return;
    }
    if (a == TrayIcon::Quit) { quit_ = true; return; }
    if (a == TrayIcon::ToggleSilent) SetSilent(!silent_);
}

// 静默 = 不弹窗：切到静默放行（新连接不再询问，规则与统计照常），
// 取消时回到进入静默前记下的模式。
void App::SetSilent(bool on) {
    silent_ = on;
    tray_.SetSilent(on);
    tray_.SetTip(on ? "SimpleSnitch（静默）" : "SimpleSnitch");
    if (on) {
        preSilentMode_ = engine_.Mode();
        engine_.SetMode(AppMode::SilentAllow);
        backend_->SetMode(AppMode::SilentAllow);
        SSN_LOGI("silent on, prev mode=%s", ToString(preSilentMode_));
    } else {
        engine_.SetMode(preSilentMode_);
        backend_->SetMode(preSilentMode_);
        SSN_LOGI("silent off, restore mode=%s", ToString(preSilentMode_));
    }
}

void App::TogglePause() {
    monitor_.TogglePaused();
    SSN_LOGI("pause=%d", monitor_.Paused() ? 1 : 0);
}

void App::ToggleSilent() { SetSilent(!silent_); }

// 紧急放行：排障/断网自救。压过静默记录当前模式，30 秒后（或再按一次）恢复。
void App::EmergencyAllow() {
    const std::uint64_t now = NowMs();
    if (emergencyUntil_ != 0) {  // 已在紧急态：提前解除
        emergencyUntil_ = 0;
        engine_.SetMode(preEmergencyMode_);
        backend_->SetMode(preEmergencyMode_);
        SSN_LOGI("emergency allow off, mode=%s", ToString(preEmergencyMode_));
        return;
    }
    preEmergencyMode_ = engine_.Mode();
    engine_.SetMode(AppMode::SilentAllow);
    backend_->SetMode(AppMode::SilentAllow);
    emergencyUntil_ = now + kEmergencyMs;
    SSN_LOGW("emergency allow ON for %llu s, prev mode=%s",
             static_cast<unsigned long long>(kEmergencyMs / 1000ull),
             ToString(preEmergencyMode_));
}

void App::OnWindowClose() {
    if (trayOk_) hideReq_ = true;  // 有托盘：关窗=隐藏，进程继续守着
    else quit_ = true;
}

void App::MaybeSave() {
    const std::uint64_t now = NowMs();
    if (monitor_.Dirty() && now - lastSaveMs_ >= kSaveIntervalMs) {
        lastSaveMs_ = now;
        std::string err;
        if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGE("save rules: %s", err.c_str());
        else monitor_.MarkSaved();
    }
    if (cfg_.denyLogToFile && now - lastDenyMs_ >= kDenyLogIntervalMs) {
        lastDenyMs_ = now;
        LogRow row;
        for (std::size_t i = 0; i < stats_.LogCount() && i < 64; ++i) {
            if (!stats_.LogAt(i, &row)) break;
            if (row.action != FilterAction::Deny || row.tick <= lastDenyWritten_) continue;
            char line[SSN_MAX_MSG];
            std::snprintf(line, sizeof(line),
                          "t=%llu pid=%u %u.%u.%u.%u:%u %s degraded=%d",
                          static_cast<unsigned long long>(row.tick), row.pid,
                          static_cast<unsigned>((row.addr >> 24) & 0xFFu),
                          static_cast<unsigned>((row.addr >> 16) & 0xFFu),
                          static_cast<unsigned>((row.addr >> 8) & 0xFFu),
                          static_cast<unsigned>(row.addr & 0xFFu),
                          static_cast<unsigned>(row.rport), ToString(row.proto),
                          row.degraded ? 1 : 0);
            std::string err;
            Store::AppendDenyLog(paths_, line, &err);
            lastDenyWritten_ = row.tick;
        }
    }
}

void App::Shutdown() {
    tray_.Destroy();   // 先拆托盘，避免退出瞬间还点得到菜单
    dns_.Stop();       // 再停嗅探线程，最后关拦截句柄
    if (backend_) {
        backend_->Stop();
        SSN_LOGI("backend stopped");
    }
    std::string err;
    if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGE("exit save rules: %s", err.c_str());
    if (!Store::SaveConfig(cfg_, paths_, &err)) SSN_LOGE("exit save config: %s", err.c_str());
}

}  // namespace ssn
