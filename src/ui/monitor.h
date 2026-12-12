#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "backend.h"
#include "engine.h"
#include "rules.h"
#include "stats.h"
#include "types.h"

namespace ssn {

// 实时曲线窗口：每秒一个采样点，保留最近 120 秒。
constexpr std::size_t SSN_RATE_WINDOW = 120;

// 主窗口：顶部降级红条 + 工具条 + 四个视图（连接/规则/Profile/日志）。
// 只依赖 core 头，不 include 任何 platform 头（分层硬约束）。
class MonitorPanel {
public:
    void Attach(Engine* engine, IFirewallBackend* backend, Stats* stats, RuleSet* set,
                RuleTable* table);

    // 每帧绘制一次；ShouldQuit/Paused 由装配层在 Render 之后读取。
    void Render();
    bool ShouldQuit() const { return quit_; }
    bool Paused() const { return paused_; }

    // 接 EngineHooks.onVerdict，仅做曲线计数；数据本体在 Stats。
    void OnVerdict(const FlowEvent& ev, const FlowVerdict& v);

    // 规则/分组任何改动后置脏，装配层节流落盘后调 MarkSaved。
    bool Dirty() const { return dirty_; }
    void MarkSaved() { dirty_ = false; }

private:
    void RenderBanner();
    void RenderToolbar();
    void RenderConnections();
    void RenderRules();
    void RenderProfile();
    void RenderLog();
    void SampleTick(std::uint64_t now);
    // 子串过滤（大小写敏感即可，路径/域名本来就小写）；两个 TU 共用。
    static bool Hit(const char* needle, const std::string& hay);
    // Compile + Publish 快照 + InvalidateCache + 置脏，规则改动的唯一出口。
    void PublishRules();
    static std::string BaseNameOf(const std::string& path);
    static std::string FmtAddr(Ipv4 ip);

    Engine* engine_ = nullptr;
    IFirewallBackend* backend_ = nullptr;
    Stats* stats_ = nullptr;
    RuleSet* set_ = nullptr;
    RuleTable* table_ = nullptr;

    int tab_ = 0;  // 0 连接 1 规则 2 Profile 3 日志
    bool quit_ = false;
    bool dirty_ = false;
    bool paused_ = false;
    char filter_[128] = { 0 };
    char newGroup_[96] = { 0 };

    std::uint64_t secMark_ = 0;
    std::uint64_t secAllow_ = 0;
    std::uint64_t secDeny_ = 0;
    std::vector<float> allowRate_;
    std::vector<float> denyRate_;
};

}  // namespace ssn
