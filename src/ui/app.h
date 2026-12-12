#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "config.h"
#include "dns_snoop.h"
#include "engine.h"
#include "monitor.h"
#include "prompt.h"
#include "ring.h"
#include "rules.h"
#include "stats.h"
#include "tray.h"
#include "types.h"

namespace ssn {

// 顶层装配：拥有 core 对象、后端、DNS 嗅探表与托盘，负责启动顺序、
// 每帧驱动顺序、降级与退出保存。
// app.cpp 是唯一允许 include platform 头的 UI 编译单元（分层约定的装配例外）。
// b10 起后端经 win_wfp.h 的 CreateBackend() 工厂选择（默认 WFP，可选 WinDivert），
// token 桥接按 Name() 分发：WFP 绑 flow.pathHash，WinDivert 绑 HeldKeyFromFlow 五元组。
class App {
public:
    bool Init(const std::string& cliHome);  // 失败返回 false，errOut 由日志承载
    void Tick();                            // 每帧一次引擎驱动 + 性能采样
    void Draw();                            // 每帧一次 UI 绘制 + 托盘动作消费
    void Shutdown();                        // 拆托盘/DNS + 停后端 + 保存规则/配置
    bool ShouldQuit() const { return quit_; }

    void SetStartMinimized(bool on) { startMinimized_ = on; }
    bool StartMinimized() const { return startMinimized_; }
    // 窗口关闭请求：有托盘→隐藏，无托盘→退出。main.cpp 转交。
    void OnWindowClose();
    bool TakeHideRequest() { const bool r = hideReq_; hideReq_ = false; return r; }
    bool TakeRestoreRequest() { const bool r = restoreReq_; restoreReq_ = false; return r; }
    bool Silent() const { return silent_; }

    // 快捷键入口（main.cpp 在 !io.WantCaptureKeyboard 时调用）。
    void TogglePause();
    void ToggleSilent();
    void EmergencyAllow();  // 30 秒全放行，再按一次提前解除

private:
    bool StartBackend();
    void PushDenyRules();
    void ApplyConfig();
    void BindTokenToFlow(std::uint64_t token, const Flow& flow);
    void MaybeSave();
    void HandleTray();
    void SetSilent(bool on);
    void UpdatePerf(std::uint64_t now);

    Config cfg_;
    Paths paths_;
    RuleSet set_;
    RuleTable table_;
    Stats stats_;
    Engine engine_;
    Ring<FlowEvent> flows_{ 4096 };
    Ring<PromptReq> prompts_{ 1024 };
    std::unique_ptr<IFirewallBackend> backend_;
    DnsSnoop dns_;
    TrayIcon tray_;
    PromptPanel prompt_;
    MonitorPanel monitor_;
    PerfSnap perf_;
    std::uint64_t lastSaveMs_ = 0;
    std::uint64_t lastDenyMs_ = 0;
    std::uint64_t lastDenyWritten_ = 0;
    std::uint64_t perfTickMs_ = 0;
    std::uint64_t emergencyUntil_ = 0;
    AppMode preEmergencyMode_ = AppMode::Alert;
    bool backendStarted_ = false;
    bool quit_ = false;
    bool trayOk_ = false;
    bool silent_ = false;
    bool startMinimized_ = false;
    bool hideReq_ = false;
    bool restoreReq_ = false;
    AppMode preSilentMode_ = AppMode::Alert;
};

}  // namespace ssn
