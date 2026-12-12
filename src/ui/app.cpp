#include "app.h"

#include <cstdio>

#include "backend.h"
#include "log.h"
#include "store.h"
#include "win_backend.h"  // ä»è£éå±åè®¸è·¨å° platformï¼MakeWinBackend/BindToken/SetDns

namespace ssn {
namespace {

constexpr std::uint64_t kSaveIntervalMs = 5000ull;     // è§åèçèæµ
constexpr std::uint64_t kDenyLogIntervalMs = 2000ull;  // deny.log èæµ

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

    backend_.reset(new WinBackend());
    engine_.Attach(&set_, &table_, backend_.get(), &flows_, &prompts_);
    ApplyConfig();

    EngineHooks hooks;
    hooks.onVerdict = [this](const FlowEvent& ev, const FlowVerdict& v) {
        stats_.Record(ev, v);
        monitor_.OnVerdict(ev, v);
    };  // ææä¸æ¥ onAskï¼Engine::Ask å·²æè¯·æ±åè¿ prompts_ ç¯ï¼éå¤æ¶è´¹ä¼åå¥éã
    engine_.SetHooks(hooks);

    WinBackend* win = static_cast<WinBackend*>(backend_.get());
    // DNS åæ¢æ¯æè·¯åªè¯»å¢å¼ºï¼å¥ææä¸å¼åªçæ¥å¿ï¼å¼¹çªç»§ç»­æ¾ç¤ºè£¸ IPã
    if (cfg_.dnsSnoopEnabled) {
        std::string derr;
        if (dns_.Start(cfg_.sniEnabled, &derr)) win->SetDns(&dns_);
        else SSN_LOGW("dns snoop off: %s", derr.c_str());
    }
    prompt_.Attach(&engine_, backend_.get(),
                   [this](std::uint64_t token, const Flow& flow) {
                       BindTokenToFlow(token, flow);
                   });
    prompt_.SetDefaultSeconds(cfg_.cacheTtlSec);
    monitor_.Attach(&engine_, backend_.get(), &stats_, &set_, &table_, &dns_);

    std::string terr;
    trayOk_ = tray_.Create(GetModuleHandleW(nullptr), "SimpleSnitch", &terr);
    if (!trayOk_) SSN_LOGW("tray unavailable: %s", terr.c_str());

    if (cfg_.autoStartBackend) StartBackend();
    SSN_LOGI("app init ok backend=%s state=%s dns=%zu tray=%d", backend_->Name(),
             ToString(backend_->State()), dns_.Count(), trayOk_ ? 1 : 0);
    return true;
}

bool App::StartBackend() {
    WinBackend* win = static_cast<WinBackend*>(backend_.get());
    win->SetHeldTtlMs(cfg_.askTimeoutMs + 2000ull);  // å¿é¡» > å¼æè¶æ¶ï¼åä¿é©
    BackendState st = win->Start(&table_, &flows_, &prompts_);
    if (st != BackendState::Ok) {
        // æ¦æªæ¨¡å¼æä¸å¼å°±éèæ±å¶æ¬¡ï¼SNIFF å¤å¶æ¨¡å¼åªè§å¯ä¸æ£åã
        SSN_LOGW("backend start failed state=%s, retry observe", ToString(st));
        win->SetObserveOnly(true);
        st = win->Start(&table_, &flows_, &prompts_);
        if (st == BackendState::Ok) {
            cfg_.mode = AppMode::Observe;
            engine_.SetMode(AppMode::Observe);
            backend_->SetMode(AppMode::Observe);
        }
    }
    backendStarted_ = (st == BackendState::Ok);
    if (!backendStarted_) SSN_LOGW("backend unavailable state=%s", ToString(st));
    return backendStarted_;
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
    static_cast<WinBackend*>(backend_.get())->BindToken(token, HeldKeyFromFlow(flow));
}

void App::Tick() {
    const std::uint64_t now = NowMs();
    if (!monitor_.Paused()) {
        engine_.Pump(256, now);
        engine_.ExpireStuck(now);  // è¶æ¶èªå¨æç»ï¼å¿é¡»æ¯å¸§è·ï¼å¦åæ£ååªè½é  TTL ååº
        prompt_.Drain(&prompts_);
    }
    MaybeSave();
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

// éé» = ä¸å¼¹çªï¼åå°éé»æ¾è¡ï¼æ°è¿æ¥ä¸åè¯¢é®ï¼è§åä¸ç»è®¡ç§å¸¸ï¼ï¼
// åæ¶æ¶åå°è¿å¥éé»åè®°ä¸çæ¨¡å¼ã
void App::SetSilent(bool on) {
    silent_ = on;
    tray_.SetSilent(on);
    tray_.SetTip(on ? "SimpleSnitchï¼éé»ï¼" : "SimpleSnitch");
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

void App::OnWindowClose() {
    if (trayOk_) hideReq_ = true;  // ææçï¼å³çª=éèï¼è¿ç¨ç»§ç»­å®ç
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
    tray_.Destroy();   // åææçï¼é¿åéåºç¬é´è¿ç¹å¾å°èå
    dns_.Stop();       // åååæ¢çº¿ç¨ï¼æåå³æ¦æªå¥æ
    if (backend_) {
        backend_->Stop();
        SSN_LOGI("backend stopped");
    }
    std::string err;
    if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGE("exit save rules: %s", err.c_str());
    if (!Store::SaveConfig(cfg_, paths_, &err)) SSN_LOGE("exit save config: %s", err.c_str());
}

}  // namespace ssn
