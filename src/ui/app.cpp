#include "app.h"

#include <cstdio>

#include "backend.h"
#include "log.h"
#include "store.h"
#include "win_backend.h"  // 仅装配层允许跨到 platform；MakeWinBackend/BindToken

namespace ssn {
namespace {

constexpr std::uint64_t kSaveIntervalMs = 5000ull;     // 规则脏盘节流
constexpr std::uint64_t kDenyLogIntervalMs = 2000ull;  // deny.log 节流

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
    };  // 故意不接 onAsk：Engine::Ask 已把请求压进 prompts_ 环，重复消费会双入队。
    engine_.SetHooks(hooks);

    WinBackend* win = static_cast<WinBackend*>(backend_.get());
    prompt_.Attach(&engine_, backend_.get(),
                   [this](std::uint64_t token, const Flow& flow) {
                       BindTokenToFlow(token, flow);
                   });
    prompt_.SetDefaultSeconds(cfg_.cacheTtlSec);
    monitor_.Attach(&engine_, backend_.get(), &stats_, &set_, &table_);

    if (cfg_.autoStartBackend) StartBackend();
    SSN_LOGI("app init ok backend=%s state=%s", backend_->Name(),
             ToString(backend_->State()));
    return true;
}

bool App::StartBackend() {
    WinBackend* win = static_cast<WinBackend*>(backend_.get());
    win->SetHeldTtlMs(cfg_.askTimeoutMs + 2000ull);  // 必须 > 引擎超时，双保险
    BackendState st = win->Start(&table_, &flows_, &prompts_);
    if (st != BackendState::Ok) {
        // 拦截模式打不开就退而求其次：SNIFF 复制模式只观察不扣包。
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
        engine_.ExpireStuck(now);  // 超时自动拒绝，必须每帧跑，否则扣包只能靠 TTL 兜底
        prompt_.Drain(&prompts_);
    }
    MaybeSave();
}

void App::Draw() {
    monitor_.Render();
    prompt_.Render();
    if (cfg_.toastEnabled) prompt_.RenderToast();
    if (monitor_.ShouldQuit()) quit_ = true;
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
    if (backend_) {
        backend_->Stop();
        SSN_LOGI("backend stopped");
    }
    std::string err;
    if (!Store::SaveRules(set_, paths_, &err)) SSN_LOGE("exit save rules: %s", err.c_str());
    if (!Store::SaveConfig(cfg_, paths_, &err)) SSN_LOGE("exit save config: %s", err.c_str());
}

}  // namespace ssn
