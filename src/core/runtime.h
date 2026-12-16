#pragma once

// Runtime：核心装配（规则/引擎/后端/统计/流量/连接表），不依赖 UI。
// 既跑在后台服务进程（SYSTEM，方案 A 推荐路径），也可在 UI 进程内本机运行（未安装服务时的降级）。
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "backend.h"
#include "config.h"
#include "conntab.h"
#include "dns_index.h"
#include "engine.h"
#include "history.h"
#include "quota.h"
#include "ring.h"
#include "rules.h"
#include "snapshot.h"
#include "stats.h"
#include "traffic.h"
#include "types.h"

namespace ssn {

// 校验客户端提交的可写目录（export_history / set_data_dir）：绝对路径、无 ..、非系统敏感目录。
bool SafeDataDir(const std::string& dir, std::string* err);

class Runtime {
public:
    Runtime();
    ~Runtime();

    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;

    bool Init(const std::string& cliHome, bool demo);
    void Tick(std::uint64_t now);
    void Shutdown();

    void SetMode(AppMode m);
    AppMode Mode() const { return engine_.Mode(); }
    // 用户设定的基础模式（调度未接管时的模式）。
    AppMode BaseMode() const { return baseMode_; }
    // 只观察开关（配置项）：拒绝/询问规则降级为放行，同时撤回拒绝与限速 filter。
    void SetObserveOnly(bool on);
    void SetPaused(bool p);
    // 是否把 IP 解析为域名（轮询系统 DNS 缓存）；关闭后只显示 IP 并停止轮询。
    void SetResolveHostnames(bool on);
    void ToggleEmergency(std::uint64_t now);
    int EmergencyLeftSec(std::uint64_t now) const;
    void ResetStats();
    bool Answer(std::uint64_t token, FilterAction action, DecisionKind kind, std::uint64_t ttlSec,
                bool narrow);
    // 统计周期（应用页/目标页/详情页）：默认全部。
    // 仅作为「调用方未显式给周期」时的兜底默认值；快照 / 悬浮简报必须按请求方自己的周期取数，
    // 否则多个界面客户端会互相覆盖统计周期。
    void SetPeriod(Period p) { period_ = p; }
    Period GetPeriod() const { return period_; }
    // 指定日期（Period::Day 生效；本地日键，0=今天）。
    void SetCustomDay(std::int64_t dayKey);
    std::int64_t GetCustomDay() const { return customDay_; }
    // 限速（KB/s，0=不限；两者都为 0 表示移除）。kind: 0=应用 1=目标 IP 2=远端端口。
    bool SetAppLimit(const std::string& path, std::uint32_t rxKBps, std::uint32_t txKBps,
                     std::string* msg);
    bool SetTargetLimit(const std::string& ip, std::uint32_t rxKBps, std::uint32_t txKBps,
                        std::string* msg);
    bool SetPortLimit(std::uint16_t port, std::uint32_t rxKBps, std::uint32_t txKBps,
                      std::string* msg);
    bool SetLimit(int kind, const std::string& key, std::uint32_t rxKBps, std::uint32_t txKBps,
                  std::string* msg);
    std::uint32_t AppLimitRxKBps(const std::string& path) const;
    std::uint32_t AppLimitTxKBps(const std::string& path) const;
    std::uint32_t TargetLimitRxKBps(const std::string& ip) const;
    std::uint32_t TargetLimitTxKBps(const std::string& ip) const;
    std::uint32_t PortLimitRxKBps(std::uint16_t port) const;
    std::uint32_t PortLimitTxKBps(std::uint16_t port) const;
    std::uint32_t LimitHits(int kind, const std::string& key) const;
    // 导出长期历史为 CSV 到指定目录；period 为当前统计周期，range 为 "YYYY-MM-DD~YYYY-MM-DD"（可空，优先于周期）。
    // scope："all"（默认）| "apps" | "targets" | "ports"；search/inc/exc 为行筛选（见 HistoryDb::ExportCsv）。
    bool ExportHistoryCsv(const std::string& dir, std::string* msg, int period = 4,
                          const std::string& range = std::string(),
                          const std::string& scope = "all",
                          const std::string& search = std::string(),
                          const std::string& inc = std::string(),
                          const std::string& exc = std::string());
    // 数据库自动压缩开关 / 立即压缩 / 全部限速规则列表 JSON。
    bool SetDbAutoCompress(bool on);
    bool DbAutoCompress() const { return cfg_.dbAutoCompress; }
    bool CompactHistoryDb(std::string* msg);
    std::string LimitsJson() const;
    // 诊断与自检（只读）：汇总版本/后端/采集/规则/限速/历史/路径与自检项，不抛异常。
    std::string DiagnosticsJson() const;

    // ---- 流量配额（今日/本月 rx+tx 合计，字节）----
    // kind: 0=应用（按路径） 1=目标 IP；dayBytes/monthBytes 为 0 表示不限；
    // action: 0=静默拒绝（下发 WFP 拒绝 filter） 1=仅告警；enabled=false 且两者皆 0 = 删除。
    bool SetQuota(int kind, const std::string& key, std::uint64_t dayBytes, std::uint64_t monthBytes,
                  int action, bool enabled, std::string* msg);
    // {"ok":true,"kind":"quotas","items":[{kind,key,day,month,action,enabled,usedDay,usedMonth,state,hits}]}
    std::string QuotasJson() const;

    // ---- 联网控制（按程序的局域网 / 互联网 / 特定 IP 权限）----
    bool SetNetPolicy(const std::string& path, bool enabled, bool allowLan, bool allowInternet,
                      const std::vector<PolicyIpRule>& ips, std::string* msg);
    bool RemoveNetPolicy(const std::string& path, std::string* msg);
    std::string NetPoliciesJson() const;
    bool ReplaceNetPoliciesJson(const std::string& json, std::string* err);

    // ---- 定时 / 条件模式 ----
    // {"ok":true,"kind":"schedules","items":[{name,enabled,mode,days,start,end,net,active}]}
    std::string SchedulesJson() const;
    // 整表替换（接受 {"items":[...]} 或裸数组）；非法项跳过并计数。
    bool ReplaceSchedulesJson(const std::string& json, std::string* err);
    // 注入网络环境探测（core 层不调用 Win32 API）；未注入时恒为 kNetEnvUnknown。
    void SetNetEnvProbe(std::function<std::uint32_t()> fn);
    // 进程级默认探针：供 Runtime 构造前（main.cpp 装配处）注入，实例未单独设置时生效。
    static void SetDefaultNetEnvProbe(std::function<std::uint32_t()> fn);

    // 整表替换规则（UI 编辑后整包下发）；JSON 为 Store::RulesJson 格式。
    bool ReplaceRulesJson(const std::string& json, std::string* err);
    std::string RulesJson() const;

    void FillSnapshot(UiSnapshot* s, std::uint64_t now);                    // 使用 period_
    void FillSnapshot(UiSnapshot* s, std::uint64_t now, Period period);     // 按请求方周期

    // 备份 / 恢复全部数据（配置、规则、Profile、历史库）。
    bool BackupTo(const std::string& file, std::string* msg);
    bool RestoreFrom(const std::string& file, std::string* msg);
    // 切换数据目录：复制现有数据到新目录、重开历史库并保存配置规则。
    bool ChangeDataDir(const std::string& newRoot, std::string* msg);
    // 详情查询（JSON），供界面详情页使用；period 为统计周期。
    std::string AppDetailJson(const std::string& ident, Period period);
    std::string IpDetailJson(const std::string& ip, Period period);
    std::string PortDetailJson(std::uint16_t port, Period period);
    // 悬浮明细（kind: 1 应用 2 IP 3 端口）：按需返回连接/IP/端口/应用的短列表。
    std::string BriefJson(int kind, const std::string& key);                 // 使用 period_
    std::string BriefJson(int kind, const std::string& key, Period period);  // 按请求方周期
    std::string HistorySummaryJson();
    // 指定日期区间内「有流量记录」的日键列表：{"kind":"daysData","days":[...]}。
    std::string DaysWithDataJson(std::int64_t fromDay, std::int64_t toDay);

    const Paths& PathsRef() const { return paths_; }
    bool Elevated() const;
    void SaveConfigNow();

private:
    bool StartBackend();
    void ApplyConfig();
    // 观礼/关闭模式：不拦截、不下发拒绝/限速 filter。
    bool ObserveMode() const;
    bool HasAskRules() const;
    // 把“当前模式 + 规则集”折算成后端策略：是否挂兜底块（决定默认放行/拒绝/询问怎么落地）。
    void SyncBackendPolicy();
    void BindTokenToFlow(std::uint64_t token, const Flow& flow);
    void PublishRules();
    void PushDenyRules();
    void SyncNetPolicyFilters();
    void MaybeSave(std::uint64_t now);
    void InjectDemo(std::uint64_t now);
    void ApplyPacing(std::uint64_t now);
    // 每 5 秒一次：配额用量评估与阻断下发。
    void EvaluateQuotas(std::uint64_t now);
    // 每 5 秒一次：调度判定并按需切换模式（走 SetMode 同一条路径）。
    void ApplySchedule(std::uint64_t now);
    // 配额表变化后重建索引（保留同 key 的历史运行态）。
    void RebuildQuotaIndex();
    // 配置重载（启动/恢复/切换数据目录）后重置基础模式与配额运行态。
    void ReloadPolicyState();
    std::string ResolveHostText(const std::string& ip) const;

    // 周期性性能打点：10 秒汇总一次平均/最大耗时，写 INFO 日志（诊断热路径用）。
    struct PerfStat {
        std::uint64_t sumUs = 0;
        std::uint64_t maxUs = 0;
        std::uint64_t count = 0;
        void Add(std::uint64_t us) {
            sumUs += us;
            ++count;
            if (us > maxUs) maxUs = us;
        }
        double AvgMs() const {
            return count ? static_cast<double>(sumUs) / static_cast<double>(count) / 1000.0 : 0.0;
        }
        double MaxMs() const { return static_cast<double>(maxUs) / 1000.0; }
        void Reset() { sumUs = maxUs = count = 0; }
    };
    void MaybePerfLog(std::uint64_t now);

    PerfStat perfTick_, perfSample_, perfConns_, perfPacing_;
    PerfStat perfSnap_, perfQApp_, perfQTarget_, perfQPort_, perfQHour_, perfQSummary_;
    std::uint64_t perfLogAt_ = 0;

    Config cfg_;
    Paths paths_;
    RuleSet set_;
    RuleTable table_;
    Stats stats_;
    Engine engine_;
    Ring<FlowEvent> flows_{ 4096 };
    Ring<PromptReq> prompts_{ 1024 };
    std::unique_ptr<IFirewallBackend> backend_;
    DnsIndex dnsIndex_;
    std::unique_ptr<ITrafficSource> trafficSrc_;
    TrafficStore traffic_;
    HistoryDb history_;
    std::vector<ConnRow> conns_;
    std::vector<TrafficDelta> deltaScratch_;
    Period period_ = Period::All;
    std::int64_t customDay_ = 0;
    // 限速节流状态：1 秒周期内的占空比脉冲（不再一次 BLOCK 180 秒的“断网式限速”）。
    struct PaceState {
        std::uint64_t cycleStart = 0;   // 当前周期起点（毫秒）
        std::uint64_t blockUntil = 0;   // 本周期阻断截止
        double allowed = 1.0;           // 允许通行比例 (0..1)，按超限倍率计算并缓升
        std::uint32_t calmCycles = 0;   // 连续未再超限的周期数（用于退出节流）
        bool blocked = false;
    };
    std::unordered_map<std::string, PaceState> paceState_;
    std::unordered_map<std::string, std::uint32_t> paceHits_;  // 限速触发次数
    std::uint64_t paceTick_ = 0;
    std::string paceApplied_;
    std::unordered_map<std::uint64_t, std::uint64_t> connFirstSeen_;  // 连接键 → 首次观测单调时间(ms)

    // ---- 流量配额运行态（与 cfg_.quotas 逐条对应；快照只读这里，不做 SQL）----
    struct QuotaSlot {
        int kind = 0;
        std::string key;         // 应用=小写路径；目标=IP 文本（匹配与索引用）
        std::string origKey;     // 配置里的原始写法（下发 WFP appId 用，保留大小写）
        QuotaRuntimeState st;
    };
    std::vector<QuotaSlot> quotaSlots_;
    std::unordered_map<std::string, std::size_t> quotaAppIdx_;
    std::unordered_map<std::string, std::size_t> quotaIpIdx_;
    std::vector<QuotaKey> quotaKeyScratch_;
    std::vector<QuotaUsage> quotaUsageScratch_;
    std::uint64_t quotaTick_ = 0;

    // ---- 定时 / 条件模式 ----
    AppMode baseMode_ = AppMode::SilentAllow;  // 用户设定的基础模式
    bool schedActive_ = false;
    int schedMode_ = -1;
    std::string schedName_;
    std::vector<char> schedHits_;              // 每条规则当前是否命中（与 cfg_.schedules 对应）
    int schedHitIdx_ = -1;                     // 当前命中的第一条规则下标（-1=无）
    bool schedSuspended_ = false;              // 用户在调度窗口内手动改过模式：本次窗口让位给用户
    int schedSuspendedIdx_ = -1;               // 被挂起的规则下标
    std::uint32_t netEnv_ = kNetEnvUnknown;
    std::uint64_t schedTick_ = 0;
    std::function<std::uint32_t()> netEnvProbe_;

    bool demo_ = false;
    bool paused_ = false;
    bool rulesDirty_ = false;
    bool cfgDirty_ = false;
    bool backendStarted_ = false;
    std::uint64_t emergencyUntil_ = 0;
    AppMode preEmergencyMode_ = AppMode::Alert;
    std::uint64_t connTick_ = 0;
    std::uint64_t dnsTick_ = 0;
    std::size_t lastDnsCount_ = static_cast<std::size_t>(-1);
    std::uint64_t histTick_ = 0;
    std::uint64_t saveTick_ = 0;
    std::uint64_t demoNext_ = 0;
    std::uint64_t demoRand_ = 0x2545F4914F6CDD1Dull;
    std::unordered_map<std::uint32_t, std::string> demoHosts_;
    std::unordered_map<std::string, std::string> demoHosts6_;
    bool inited_ = false;
};

}  // namespace ssn
