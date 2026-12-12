#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "backend.h"
#include "config.h"
#include "engine.h"
#include "rules.h"
#include "stats.h"
#include "types.h"

namespace ssn {

class DnsSnoop;  // src/net/dns_snoop.h，仅指针前置声明

// 实时曲线窗口：每秒一个采样点，保留最近 120 秒。
constexpr std::size_t SSN_RATE_WINDOW = 120;

// 性能快照：App::Tick 每 500ms 填一次，MonitorPanel 只读展示。
// 定义在 ui 头：core 不感知性能面板，装配层与视图层共享这一个结构。
struct PerfSnap {
    double pumpAvgUs = 0.0;      // Pump+ExpireStuck+Drain 滑动平均
    double pumpMaxUs = 0.0;      // 单帧峰值
    float cacheHitPct = 0.0f;    // 决策缓存命中率
    std::size_t pending = 0;     // 引擎待决询问数
    std::uint64_t flowsSeen = 0;
    std::size_t dnsCount = 0;
    std::size_t ruleCount = 0;
    std::uint64_t held = 0;      // 后端扣包数
    std::uint64_t pkts = 0;      // 后端累计包数
    bool emergency = false;      // 紧急放行生效中
    int emergencyLeftSec = 0;
};

// 主窗口：顶部降级红条 + 工具条 + 五个视图（连接/规则/Profile/管理/日志），
// 外加可弹出的性能浮窗与关于浮窗。
// 只依赖 core 头；win_autostart 仅 monitor_rules.cpp 作为平台例外引用。
class MonitorPanel {
public:
    void Attach(Engine* engine, IFirewallBackend* backend, Stats* stats, RuleSet* set,
                RuleTable* table, DnsSnoop* dns, const Paths* paths, const PerfSnap* perf);

    // 每帧绘制一次；ShouldQuit/Paused 由装配层在 Render 之后读取。
    void Render();
    bool ShouldQuit() const { return quit_; }
    bool Paused() const { return paused_; }
    void TogglePaused() { paused_ = !paused_; }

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
    void RenderManage();       // monitor_perf.cpp：导入导出 + Profile 管理 + 开机项
    void RenderProfileList();  // RenderProfile 内嵌的快照列表
    void RenderPerfWindow();
    void RenderAbout();
    void RenderLog();
    void SampleTick(std::uint64_t now);
    // 子串过滤（大小写敏感即可，路径/域名本来就小写）；多个 TU 共用。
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
    DnsSnoop* dns_ = nullptr;      // 可空；仅红条处显示表大小
    const Paths* paths_ = nullptr;
    const PerfSnap* perf_ = nullptr;

    int tab_ = 0;  // 0 连接 1 规则 2 Profile 3 管理 4 日志
    bool quit_ = false;
    bool dirty_ = false;
    bool paused_ = false;
    bool showPerf_ = false;
    bool showAbout_ = false;
    bool replaceMode_ = false;  // 导入方式：false=合并 true=替换
    int selProfile_ = -1;
    char filter_[128] = { 0 };
    char newGroup_[96] = { 0 };
    char profName_[96] = { 0 };
    char ioPath_[260] = { 0 };   // 导入/导出文件路径（手填，无文件对话框）
    char relaunchMsg_[160] = { 0 };  // 以管理员重启失败时的一次性提示
    char msg_[256] = { 0 };     // 管理页一次性结果提示

    std::vector<std::string> profiles_;   // 缓存的快照名列表，按需刷新
    std::uint64_t profilesTick_ = 0;

    std::uint64_t secMark_ = 0;
    std::uint64_t secAllow_ = 0;
    std::uint64_t secDeny_ = 0;
    std::vector<float> allowRate_;
    std::vector<float> denyRate_;
};

}  // namespace ssn
