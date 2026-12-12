#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "config.h"
#include "engine.h"
#include "monitor.h"
#include "prompt.h"
#include "ring.h"
#include "rules.h"
#include "stats.h"
#include "types.h"

namespace ssn {

// 顶层装配：拥有 core 对象与后端，负责启动顺序、每帧驱动顺序、降级与退出保存。
// app.cpp 是唯一允许 include platform 头的 UI 编译单元（分层约定的装配例外），
// token 桥接直接用 win_backend.h 的 HeldKeyFromFlow，不重复实现五元组哈希。
class App {
public:
    bool Init(const std::string& cliHome);  // 失败返回 false，errOut 由日志承载
    void Tick();                            // 每帧一次引擎驱动
    void Draw();                            // 每帧一次 UI 绘制
    void Shutdown();                        // 停后端 + 保存规则/配置
    bool ShouldQuit() const { return quit_; }

private:
    bool StartBackend();
    void ApplyConfig();
    void BindTokenToFlow(std::uint64_t token, const Flow& flow);
    void MaybeSave();

    Config cfg_;
    Paths paths_;
    RuleSet set_;
    RuleTable table_;
    Stats stats_;
    Engine engine_;
    Ring<FlowEvent> flows_{ 4096 };
    Ring<PromptReq> prompts_{ 1024 };
    std::unique_ptr<IFirewallBackend> backend_;
    PromptPanel prompt_;
    MonitorPanel monitor_;
    std::uint64_t lastSaveMs_ = 0;
    std::uint64_t lastDenyMs_ = 0;
    std::uint64_t lastDenyWritten_ = 0;
    bool backendStarted_ = false;
    bool quit_ = false;
};

}  // namespace ssn
