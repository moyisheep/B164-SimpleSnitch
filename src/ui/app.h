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

// é¡¶å±è£éï¼æ¥æ core å¯¹è±¡ãåç«¯ãDNS åæ¢è¡¨ä¸æçï¼è´è´£å¯å¨é¡ºåºã
// æ¯å¸§é©±å¨é¡ºåºãéçº§ä¸éåºä¿å­ã
// app.cpp æ¯å¯ä¸åè®¸ include platform å¤´ç UI ç¼è¯ååï¼åå±çº¦å®çè£éä¾å¤ï¼ï¼
// token æ¡¥æ¥ç´æ¥ç¨ win_backend.h ç HeldKeyFromFlowï¼ä¸éå¤å®ç°äºåç»åå¸ã
class App {
public:
    bool Init(const std::string& cliHome);  // å¤±è´¥è¿å falseï¼errOut ç±æ¥å¿æ¿è½½
    void Tick();                            // æ¯å¸§ä¸æ¬¡å¼æé©±å¨
    void Draw();                            // æ¯å¸§ä¸æ¬¡ UI ç»å¶ + æçå¨ä½æ¶è´¹
    void Shutdown();                        // ææç/DNS + ååç«¯ + ä¿å­è§å/éç½®
    bool ShouldQuit() const { return quit_; }

    void SetStartMinimized(bool on) { startMinimized_ = on; }
    bool StartMinimized() const { return startMinimized_; }
    // çªå£å³é­è¯·æ±ï¼ææçâéèï¼æ æçâéåºãmain.cpp è½¬äº¤ã
    void OnWindowClose();
    bool TakeHideRequest() { const bool r = hideReq_; hideReq_ = false; return r; }
    bool TakeRestoreRequest() { const bool r = restoreReq_; restoreReq_ = false; return r; }
    bool Silent() const { return silent_; }

private:
    bool StartBackend();
    void ApplyConfig();
    void BindTokenToFlow(std::uint64_t token, const Flow& flow);
    void MaybeSave();
    void HandleTray();
    void SetSilent(bool on);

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
    std::uint64_t lastSaveMs_ = 0;
    std::uint64_t lastDenyMs_ = 0;
    std::uint64_t lastDenyWritten_ = 0;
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
