#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "config.h"
#include "dns_index.h"
#include "gfx.h"
#include "meta_cache.h"
#include "rules.h"
#include "runtime.h"
#include "service.h"
#include "snapshot.h"
#include "tray.h"

namespace ssn {

// 本地日键（HistoryDb 的天键）与日期文本的界面侧小工具。
std::int64_t TodayDayKey();
std::string DayKeyText(std::int64_t dayKey);
int DayKeyYm(std::int64_t dayKey);
std::int64_t YmdToDayKey(int year, int month, int day);

// 应用显示名：svchost 按托管服务拆分后名字形如 "svchost.exe (Dnscache)"，
// 界面统一显示「友好名 / 进程名 · 服务名」，否则同一 svchost 的多行看不出区别。
std::string SvchostTag(const std::string& name);
std::string AppTitle(const std::string& name, const std::string& friendly);
// 目录过长时保留盘符与最后一级目录、中间省略（比尾部截断更容易看出程序装在哪）。
std::string FitDir(Painter& p, const std::string& dir, float maxW);

// 表格列描述（主页列表与详情页子列表共用同一套表头）：
// 标题、宽度、右对齐、排序键、首次点击是否降序（数值列默认降序，文本列默认升序）。
struct ColDef {
    const char* title;
    float w;
    bool right;
    int key;
    bool desc = false;
};

// 纯 SDL3 界面装配层：数据来自后台服务（管道快照）或本机 Runtime，渲染全走 Painter 自绘。
class App {
public:
    App();
    ~App();

    bool Init(const std::string& cliHome, bool demo, bool minimized);
    void Shutdown();
    void SetStartPage(int page) { page_ = page; }
    void SetDemoPrompt(bool on) { demoPrompt_ = on; }

    void Tick();
    // 每帧绘制 + 交互（输入通过 OnMouse*/OnKey/OnText 注入，帧末自动清边沿标志）。
    void Render(Painter* p, float w, float h);

    void OnMouseMove(float x, float y);
    void OnMouseDown(float x, float y);
    void OnMouseUp(float x, float y);
    void OnWheel(float dy);
    void OnText(const char* utf8);
    void OnKey(int sdlKey, bool ctrl, bool shift);
    void OnRightClick(float x, float y);

    bool ShouldQuit() const { return quit_; }
    bool HasPendingPrompt() const { return !model_.prompts.empty(); }
    bool TakeAttention() { const bool r = attention_; attention_ = false; return r; }
    void OnWindowClose();
    bool TakeHideRequest() { const bool r = hideReq_; hideReq_ = false; return r; }
    bool TakeRestoreRequest() { const bool r = restoreReq_; restoreReq_ = false; return r; }
    bool TakeThemeChanged() { const bool r = themeChanged_; themeChanged_ = false; return r; }
    void TogglePause();
    void ToggleSilent();
    void Emergency();
    bool Silent() const { return silent_; }
    bool HandCursor() const { return hand_; }
    bool ResizeCursor() const { return resize_; }  // 表头列分隔线：横向缩放光标
    int ScalePref() const { return scalePref_; }
    bool TakeScaleChanged() { const bool r = scaleChanged_; scaleChanged_ = false; return r; }
    // 主循环快捷键（F8/F9/F10、Ctrl+K）据此屏蔽：引导会话未结束期间一律走 App::OnKey。
    bool OnboardingOpen() const { return onboardOpen_; }
    // 有待处理询问弹窗或演示询问时暂缓引导显示与输入拦截，避免询问被引导盖住而超时。
    bool OnboardingActive() const {
        return onboardOpen_ && model_.prompts.empty() && !demoPrompt_;
    }

private:
    struct AppRow {
        std::string name, path;
        std::string friendly;  // 程序友好名（PE 版本资源），空=取不到，界面回退到 exe 名
        std::uint32_t pid = 0, live = 0, ips = 0, flows = 0, ports = 0;
        bool running = false;  // 进程是否仍在运行（无 PID 的历史行按镜像路径判定）
        std::uint16_t topPort = 0, topPort2 = 0;
        std::uint64_t tx = 0, rx = 0, txRate = 0, rxRate = 0, denied = 0, lastTick = 0;
        std::int64_t lastDay = 0;  // 历史库最后活跃日（日键；纯历史行无会话 tick）
        std::uint32_t limitRx = 0, limitTx = 0, limitHits = 0;  // KB/s（0 不限）与触发次数
        // 流量配额（字节，rx+tx 合计；0=不限）
        std::uint64_t quotaDayBytes = 0, quotaMonthBytes = 0, quotaDayLimit = 0, quotaMonthLimit = 0;
        std::uint32_t quotaState = 0, quotaHits = 0;
        std::uint32_t sparkRx[SNAP_SPARK] = {};
        std::uint32_t sparkTx[SNAP_SPARK] = {};
    };
    struct IpRow {
        std::string ip, host;
        std::string liveApp;  // 当前与该 IP 有活动连接的应用名（空=无活动连接）
        std::uint32_t apps = 0;
        std::uint32_t limitHits = 0;
        std::uint32_t live = 0, portCount = 0;
        bool running = false;  // 当前是否有活动连接
        std::uint32_t groupIps = 0;  // 按域名聚合时该组包含的 IP 数
        std::vector<std::string> members;  // 按域名聚合时组内全部 IP（搜索/筛选次级 IP 用）
        std::uint16_t topPort = 0, topPort2 = 0;
        std::uint64_t tx = 0, rx = 0, txRate = 0, rxRate = 0, denied = 0, lastTick = 0;
        // 流量配额（字节，rx+tx 合计；0=不限）
        std::uint64_t quotaDayBytes = 0, quotaMonthBytes = 0, quotaDayLimit = 0, quotaMonthLimit = 0;
        std::uint32_t quotaState = 0, quotaHits = 0;
    };
    struct PortRow {
        std::uint16_t port = 0;
        std::string liveApp;  // 当前在该端口上有活动连接的应用名（空=无活动连接）
        std::uint32_t apps = 0;
        std::uint32_t ips = 0, live = 0;
        bool running = false;  // 当前是否有活动连接
        std::uint64_t tx = 0, rx = 0, tcpBytes = 0, udpBytes = 0, denied = 0, lastTick = 0;
    };
    // 域名页行：按完整域名 / 主域名 / 顶级域名聚合（由 model_.ips 归并而来）。
    struct DomainRow {
        std::string domain;   // 聚合键（展示名）
        std::string mainIp;   // 组内流量最大的 IP（点击跳转详情用）
        std::string liveApp;  // 组内任一有活动连接的应用名
        std::vector<std::string> members;  // 组内全部 IP（搜索用）
        std::vector<std::string> hostNames;  // 组内全部完整域名（去重；搜索用）
        std::uint32_t ips = 0, hostCount = 0, apps = 0, ports = 0, live = 0;
        bool running = false;
        std::uint64_t tx = 0, rx = 0, txRate = 0, rxRate = 0, denied = 0, lastTick = 0;
    };
    struct ConnItem {
        std::string name, raddr, laddr;
        std::uint32_t pid = 0;
        std::uint16_t rport = 0, lport = 0;
        std::uint8_t state = 0, proto = 0;
        std::uint32_t ageSec = 0;
    };
    struct FadingConn {
        ConnItem item;
        std::uint64_t goneAt = 0;
    };
    struct PromptItem {
        std::uint64_t token = 0;
        std::string app, path, host, ip;
        std::uint32_t pid = 0;
        std::uint16_t rport = 0, proto = 0;
        std::uint64_t deadline = 0;
    };
    struct Model {
        int backendState = 0;
        std::string backendName, backendError;
        int mode = 0;
        bool paused = false, elevated = false, serviceMode = false, demo = false;
    bool resolveHostnames = true;
    bool dbAutoCompress = true;
    int emergencyLeftSec = 0;
        std::string trafficName, trafficError;
        std::uint64_t allowed = 0, denied = 0, pending = 0, activeConns = 0, flowsSeen = 0;
        std::uint64_t rxRate = 0, txRate = 0, totalRx = 0, totalTx = 0;
        std::uint64_t tcpTx = 0, tcpRx = 0, udpTx = 0, udpRx = 0;
        std::uint64_t peakRx = 0, peakTx = 0, trafficDropped = 0, dnsHosts = 0;
        // 长期历史概要（SQLite）
        bool histReady = false;
        std::uint64_t histDbBytes = 0;
        std::uint32_t histDays = 0;
        std::uint64_t todayRx = 0, todayTx = 0, weekRx = 0, weekTx = 0, monthRx = 0, monthTx = 0;
        std::uint64_t histTotalRx = 0, histTotalTx = 0, histTotalDenied = 0, todayDenied = 0;
        std::uint64_t prev7Rx = 0, prev7Tx = 0, prev30Rx = 0, prev30Tx = 0;
        std::uint32_t histMinuteRows = 0, histHourRows = 0, histAppRows = 0, histTargetRows = 0,
                      histPortRows = 0;
        std::uint64_t periodRx = 0, periodTx = 0, periodDenied = 0;
        std::uint64_t thisWeekRx = 0, thisWeekTx = 0, thisWeekDenied = 0;
        std::uint64_t lastWeekRx = 0, lastWeekTx = 0, lastWeekDenied = 0;
        std::vector<std::uint64_t> hourRx, hourTx;  // 24 小时活跃分布
        std::string dataDir, dnsError;
        // 流量配额与定时/条件模式摘要
        std::uint32_t quotaCount = 0, quotaOver = 0;
        std::uint32_t schedCount = 0, schedActive = 0;
        std::int32_t schedMode = -1;
        std::uint32_t netEnv = 0;
        std::string schedName;
        std::vector<std::uint64_t> histDailyRx, histDailyTx;
        std::vector<std::int64_t> histDailyDay;
        std::vector<float> histRx, histTx;
        std::vector<AppRow> apps;
        std::vector<IpRow> ips;
        std::vector<PortRow> ports;
        std::vector<ConnItem> conns;
        std::vector<PromptItem> prompts;
        std::unordered_map<std::string, std::string> ipHost;  // IP → 域名（连接页复用）
    };

    // 详情页数据（应用详情 / 目标详情）
    struct DetailPair {
        std::string ip, host;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t rport = 0;
        bool active = false;
    };
    struct DetailAppRef {
        std::string name, path;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        bool active = false;
    };
    struct DetailPort {
        std::uint16_t port = 0;
        std::uint64_t bytes = 0;
        bool active = false;
        std::uint32_t limitRx = 0, limitTx = 0, limitHits = 0;
    };
    struct DetailRecent {
        std::int64_t ts = 0;
        std::string ip, host, name, path;
        std::uint16_t port = 0;
        std::uint8_t proto = 6;
        std::uint32_t count = 0;
    };
    struct DetailConn {
        std::string name, raddr;
        std::uint32_t pid = 0;
        std::uint16_t rport = 0, lport = 0;
        std::uint8_t proto = 0, state = 0;
    };
    struct AppDetailData {
        bool ok = false, active = false;
        std::string name, path;
        std::uint32_t pid = 0, live = 0;
        std::uint64_t tx = 0, rx = 0, txRate = 0, rxRate = 0, denied = 0, flows = 0;
        std::uint32_t limitRx = 0, limitTx = 0, limitHits = 0;
        std::string publisher, parent, cmdline, services;
        int sigState = 0;
        std::vector<DetailPair> ips;
        std::vector<DetailPort> ports;
        std::vector<DetailConn> conns;
        std::vector<DetailRecent> recent;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> hist;  // (rx,tx) 近 14 天
    };
    struct IpDetailData {
        bool ok = false, active = false;
        std::string ip, host;
        std::uint64_t tx = 0, rx = 0, txRate = 0, rxRate = 0, denied = 0;
        std::uint32_t limitRx = 0, limitTx = 0, limitHits = 0;
        std::vector<DetailAppRef> apps;
        std::vector<DetailPort> ports;
        std::vector<DetailConn> conns;
        std::vector<DetailRecent> recent;
    };

    struct PortDetailData {
        bool ok = false, active = false;
        std::uint16_t port = 0;
        std::uint64_t rx = 0, tx = 0, denied = 0, rxRate = 0, txRate = 0;
        std::uint32_t limitRx = 0, limitTx = 0, limitHits = 0;
        struct AppRef { std::string name, path; std::uint64_t bytes = 0; };
        struct IpRef { std::string ip; std::uint64_t bytes = 0; };
        struct Conn { std::string name, raddr, laddr; std::uint32_t pid = 0; std::uint16_t rport = 0, lport = 0; std::uint8_t proto = 0, state = 0; };
        std::vector<AppRef> apps;
        std::vector<IpRef> ips;
        std::vector<Conn> conns;
    };
    // 悬浮明细缓存（按 应用/IP/端口 按需查询）
    struct BriefItem {
        std::string text;
        bool active = false;  // 当前有活动连接（否则只是历史记录）
    };
    struct BriefCache {
        std::uint64_t tick = 0;
        bool ready = false, loading = false;
        std::vector<BriefItem> ips, ports, apps, conns;
    };

    struct LimitRow {
        int kind = 0;  // 0 应用 1 目标 2 端口
        std::string key;
        std::uint32_t rx = 0, tx = 0, hits = 0;
    };
    // 流量配额行（来源：Runtime::QuotasJson / 服务 get_quotas 回包）
    struct QuotaRow {
        int kind = 0;  // 0 应用（按路径） 1 目标 IP
        std::string key;
        std::uint64_t day = 0, month = 0;        // 上限（字节，0=不限）
        std::uint64_t usedDay = 0, usedMonth = 0;
        int action = 0;                          // 0=静默拒绝 1=仅告警
        bool enabled = true;
        int state = 0;                           // kQuotaNone / kQuotaOk / kQuotaOver
        std::uint32_t hits = 0;
    };
    // 定时/条件模式规则行（来源：Runtime::SchedulesJson / 服务 get_schedules 回包）
    struct SchedRow {
        std::string name;
        bool enabled = true;
        int mode = 1;
        std::uint32_t days = 0x7F;  // bit0=周一 … bit6=周日
        int startMin = 0, endMin = 0;
        int net = 0;                // 0=不限 1=有线 2=无线 3=VPN
        bool active = false;        // 当前是否命中
    };
    // 联网控制页：已安装/运行程序 + 按程序联网策略
    struct NetAppRow {
        std::string name, path, publisher;
        bool running = false;
    };
    struct NetIpRow {
        std::string ip;
        bool allow = true;
    };
    struct NetPolicyRow {
        std::string path;
        bool enabled = true, allowLan = true, allowInternet = true;
        std::vector<NetIpRow> ips;
    };
    // 列宽与显示项记忆：按「列排序键」记录用户拖拽后的宽度（0=未覆盖，用默认布局），
    // 以及被右键菜单隐藏的列；visCustom 为真表示用户改过显示项（可选列不再按宽度自动隐藏）。
    struct ColWidthTable {
        static constexpr int kCap = 24;
        int key[kCap] = {};
        float w[kCap] = {};
        int n = 0;
        int hidden[kCap] = {};
        int nHidden = 0;
        bool visCustom = false;
        bool IsHidden(int k) const {
            for (int i = 0; i < nHidden; ++i)
                if (hidden[i] == k) return true;
            return false;
        }
        void SetHidden(int k, bool on) {
            visCustom = true;
            for (int i = 0; i < nHidden; ++i) {
                if (hidden[i] != k) continue;
                if (on) return;
                for (int j = i; j + 1 < nHidden; ++j) hidden[j] = hidden[j + 1];
                --nHidden;
                return;
            }
            if (on && nHidden < kCap) hidden[nHidden++] = k;
        }
        // 默认隐藏（不置 visCustom）：用户未改过显示项时生效；一旦用户自定义即被其选择覆盖。
        void HideDefault(int k) {
            if (IsHidden(k)) return;
            if (nHidden < kCap) hidden[nHidden++] = k;
        }
        float Get(int k) const {
            for (int i = 0; i < n; ++i)
                if (key[i] == k) return w[i];
            return 0.0f;
        }
        void Set(int k, float v) {
            if (v <= 0.0f) {
                for (int i = 0; i < n; ++i) {
                    if (key[i] != k) continue;
                    for (int j = i; j + 1 < n; ++j) {
                        key[j] = key[j + 1];
                        w[j] = w[j + 1];
                    }
                    --n;
                    return;
                }
                return;
            }
            for (int i = 0; i < n; ++i) {
                if (key[i] == k) {
                    w[i] = v;
                    return;
                }
            }
            if (n < kCap) {
                key[n] = k;
                w[n] = v;
                ++n;
            }
        }
        void Clear() {
            n = 0;
            nHidden = 0;
            visCustom = false;
        }
    };
    // 诊断页数据（来源：本地 Runtime::DiagnosticsJson 或服务端 diagnose 回包）
    struct DiagCheck {
        std::string id, level, title, detail;
    };
    struct DiagData {
        bool ok = false;
        std::string msg, version;
        int snapshotVersion = 0;
        bool demo = false, elevated = false, paused = false, observeOnly = false;
        int mode = 0;
        std::string modeName;
        // 拦截后端
        std::string backendName, backendStateText, backendError;
        int backendState = 0;
        bool backendRunning = false;
        std::uint64_t backendPkts = 0, backendFlows = 0, backendHeld = 0, backendDropped = 0;
        bool canBlock = false, canHoldSyn = false, hasPidAtDecision = false, hasRemoteHostname = false,
             canPauseFlow = false, canObserveOnly = false, needsElevation = false;
        int promptMode = 0;
        // 流量采集
        std::string trafficSource, trafficError;
        bool trafficRunning = false;
        std::uint64_t trafficDropped = 0, trafficRx = 0, trafficTx = 0, trafficDenied = 0;
        // 规则与限速
        std::uint64_t rulesTotal = 0, rulesEnabled = 0, rulesAllow = 0, rulesDeny = 0, rulesAsk = 0,
                      rulesConflicts = 0, groups = 0, groupsEnabled = 0;
        bool rulesConflictScanSkipped = false;
        std::uint64_t limitApp = 0, limitIp = 0, limitPort = 0, limitHits = 0;
        // 历史数据库
        bool histReady = false, histAutoCompress = false;
        std::string histPath;
        std::uint64_t histBytes = 0, histDays = 0, histMinuteRows = 0, histHourRows = 0,
                      histAppRows = 0, histTargetRows = 0, histPortRows = 0;
        // 路径与审计
        std::string pathRoot, pathConfig, pathRules, auditPath;
        std::uint64_t auditBytes = 0;
        std::vector<DiagCheck> checks;
    };
    // 右键菜单目标（行悬停时记录，右键按下时使用）
    struct CtxTarget {
        int kind = 0;  // 1 应用 2 目标 3 端口
        std::string key, label, path;
        std::uint16_t port = 0;
    };

    // ---- 数据 ----
    void FromSnapshot(const UiSnapshot& s);
    void SortModel();
    void RebuildIpGroups();
    // 域名页：按当前聚合粒度（完整域名 / 主域名 / 顶级域名）归并 model_.ips。
    void RebuildDomains();
    // 取域名的聚合键：mode 0 完整域名 1 主域名（顶级域名+1） 2 顶级域名。
    static std::string DomainKey(const std::string& host, int mode);
    static std::uint64_t ConnIdent(const ConnItem& c);
    void ApplyRulesText(const std::string& json);
    void PushRules();
    void DoSetMode(int mode);
    void DoPause(bool on);
    void DoEmergency();
    void DoReset();
    void DoSetResolve(bool on);
    void DoSetObserve(bool on);
    void DoSetPeriod(int p);
    // 指定日期（本地日键，0=今天）：切到 Period::Day 并立即同步到数据源。
    void DoSetPeriodDay(std::int64_t dayKey);
    void ApplyPeriod(int p, std::int64_t dayKey);
    void DoSetScale(int pref);
    void DoSetDbCompress(bool on);
    void DoCompactDb();
    void DoGetLimits();
    void DoDenyRule(const CtxTarget& t);
    // 右键菜单「新建允许规则」：与 DoDenyRule 同一套规则构造，动作改为放行。
    void DoAllowRule(const CtxTarget& t);
    // 流量配额（远程 get_quotas / set_quota；本地 runtime_）
    void DoGetQuotas();
    void ApplyQuotasJson(const std::string& raw);
    void DoSetQuota(int kind, const std::string& key, std::uint64_t dayBytes, std::uint64_t monthBytes,
                    int action, bool enabled);
    void OpenQuotaDialog(int kind, const std::string& key, const std::string& name, std::uint64_t dayBytes,
                         std::uint64_t monthBytes, int action, bool enabled);
    // 定时/条件模式（远程 get_schedules / set_schedules 整表；本地 runtime_）
    void DoGetSchedules();
    void ApplySchedulesJson(const std::string& raw);
    void PushSchedules();
    void OpenSchedDialog(int index);
    // 联网控制（远程 get_net_policies / set_net_policy / list_apps；本地 runtime_ + EnumerateApps）
    void DoGetNetPolicies();
    void ApplyNetPoliciesJson(const std::string& raw);
    void DoGetNetApps();
    void DoGetDaysWithData(std::int64_t fromDay, std::int64_t toDay);  // 日历：查区间内有数据的日期
    void ApplyNetAppsJson(const std::string& raw);
    void DoSetNetPolicy(const std::string& path, bool enabled, bool allowLan, bool allowInternet,
                        const std::vector<NetIpRow>& ips);
    void DoRemoveNetPolicy(const std::string& path);
    void OpenNetIpDialog(const std::string& path, const std::string& name, bool enabled, bool allowLan,
                         bool allowInternet, const std::vector<NetIpRow>& ips);
    void RenderNetControl(Painter& p, float x, float y, float w, float h);
    void RenderNetModal(Painter& p, float w, float h);
    // 历史数据页：长期历史趋势、每日明细与数据库治理
    void RenderHistory(Painter& p, float x, float y, float w, float h);
    // 列宽拖拽与记忆（五张表共用）
    void FitCols(ColWidthTable& t, int n, const int* keys, float* cw, float inner, int flex);
    bool DragCols(ColWidthTable& t, int tableId, int n, const int* keys, const float* colX, const float* cw,
                  float hdrY, float hdrH);
    // 由完整列清单生成可见列：可选列（opt=true）默认按宽度决定是否显示，用户改过显示项后全部显示；
    // 隐藏列直接剔除；弹性列（flexIdx）宽度取 inner - 其余列宽，keys 用 flexKey 以便单独记忆宽度。
    int BuildVisibleCols(const ColDef* all, const bool* opt, int nAll, const ColWidthTable& t, float inner,
                         int flexIdx, float flexMin, int flexKey, ColDef* cols, float* cw, int* keys,
                         int* flexOut);
    // 记录本帧主表的表头区域与完整列清单，表头右键据此弹出「显示列」菜单。
    void RegisterCols(ColWidthTable* t, const ColDef* all, int nAll, int flexIdx, float hx, float hy, float hw,
                      float hh);
    void RenderColMenu(Painter& p);
    // 各表默认隐藏列（用户未自定义显示项时生效）：应用页默认不显示「文件位置」列，路径改由应用列悬浮提示。
    void ApplyDefaultHiddenCols();
    void OpenCtxMenu();
    void RenderContextMenu(Painter& p, float w, float h);
    void SwitchPage(int p);
    void OpenLimitDialog(int kind, const std::string& key, const std::string& name,
                         std::uint32_t rxKBps, std::uint32_t txKBps, std::uint32_t hits = 0);
    void DoSetLimit(int kind, const std::string& key, std::uint32_t rxKBps, std::uint32_t txKBps);
    void DoExportHistory();
    // 按当前筛选导出：把当前列表页的 search / inc / exc 与 scope 透传给 export_history。
    void DoExportHistoryFiltered();
    void DoExportHistoryEx(bool filtered);
    void DoSetTheme(int theme);
    void DoSetLang(int lang);
    void DoBackup();
    void DoRestore();
    void DoExport(bool json);
    void DoSetDataDir();
    void OnDataDirChanged(const std::string& newRoot, bool ok, const std::string& msg);
    std::string CurrentDataDir() const;
    void LoadUiPrefs();
    void SaveUiPrefs();
    void OpenOnboarding();
    void FinishOnboarding(bool skipped);
    void OpenAppDetail(const std::string& ident);
    std::string AppIdentForConn(const std::string& name, std::uint32_t pid) const;
    void OpenIpDetail(const std::string& ip);
    void OpenPortDetail(int port);
    void GoBackDetail();
    // 详情导航栈：返回按钮一次回到列表页，面包屑可直达任意中间层（避免逐层点返回）。
    void PushDetailNode();
    void JumpDetail(std::size_t depth);
    std::string DetailLabel(int kind, const std::string& key) const;
    // 返回 true 表示本帧发生了跳转（调用方应立即结束本页绘制）。
    bool DrawDetailNav(Painter& p, float x, float y, float w, const std::string& curLabel);
    // 详情页子列表排序视图（按数据版本 + 排序列缓存，避免每帧拷贝排序）。
    void EnsureAppDetViews();
    void EnsureIpDetViews();
    // 悬浮明细：metric 0=连接 1=IP 2=端口 3=应用
    void NoteHoverBrief(int kind, int metric, const std::string& key, const std::string& title);
    void RequestBrief(int kind, const std::string& key);
    void ApplyBriefJson(const std::string& raw);
    void RenderHoverTip(Painter& p);
    void RenderPathTip(Painter& p);
    void RequestDetail(bool force);
    void ApplyDetailReply(const std::string& json);
    void RequestDiagnostics();
    void ApplyDiagnosticsJson(const std::string& raw);
    void DoAnswer(std::uint64_t token, int action, int kind, std::uint64_t ttl, bool narrow);
    void SendCmd(const std::string& json);
    void SetSilent(bool on);
    void HandleTray();
    // 托盘气泡告警判定（内部 500ms 节流，同一时刻最多发一条）。
    void CheckNotifications();
    void Toast(const std::string& msg);
    void LaunchElevated(const wchar_t* args);
    std::string* FocusedText();

    // ---- 绘制 ----
    void RenderSidebar(Painter& p, float w, float h);
    // 紧凑下拉：chip 显示当前选项，点击展开（列表在帧末绘制，避免被表格内容盖住）；返回 chip 宽度。
    // kind：1 周期 2 域名聚合粒度；subs 为空时不显示右侧说明。
    float DropChip(Painter& p, int idBtn, int kind, float x, float y, const std::string& label,
                   const char* const* opts, const std::vector<std::string>& subs, int n, int sel);
    void RenderDropPopup(Painter& p);
    float PeriodChip(Painter& p, float x, float y);
    void RenderCalPopup(Painter& p);
    std::string PeriodRangeText(int period) const;
    std::string PeriodSumText() const;
    void RenderHeader(Painter& p, float x, float w, float h);
    void RenderModePopup(Painter& p, float x, float y, float w);
    void RenderOverview(Painter& p, float x, float y, float w, float h);
    void RenderStatsV2(Painter& p, float x, float y, float w, float h);
    void RenderApps(Painter& p, float x, float y, float w, float h);
    void RenderAppDetail(Painter& p, float x, float y, float w, float h);
    void RenderTargets(Painter& p, float x, float y, float w, float h);
    void RenderIpDetail(Painter& p, float x, float y, float w, float h);
    void RenderPorts(Painter& p, float x, float y, float w, float h);
    void RenderPortDetail(Painter& p, float x, float y, float w, float h);
    void RenderDomains(Painter& p, float x, float y, float w, float h);
    void RenderConnections(Painter& p, float x, float y, float w, float h);
    void RenderRules(Painter& p, float x, float y, float w, float h);
    void RenderSettings(Painter& p, float x, float y, float w, float h);
    void RenderDiagnostics(Painter& p, float x, float y, float w, float h);
    void RenderPromptModal(Painter& p, float w, float h);
    void RenderLimitModal(Painter& p, float w, float h);
    void RenderQuotaModal(Painter& p, float w, float h);
    void RenderSchedModal(Painter& p, float w, float h);
    // 行内配额进度（今日 / 本月用量条 + 百分比；超限标红并显示触发次数）。
    void DrawQuotaCell(Painter& p, float x, float y, float w, float h, std::uint64_t usedDay,
                       std::uint64_t limDay, std::uint64_t usedMonth, std::uint64_t limMonth,
                       std::uint32_t state, std::uint32_t hits);
    // 统一表头（主页列表与详情页子列表共用）：同样的高度、字体、排序箭头与分隔线。
    // colX/cw 长度 n+1/n；x0/innerW 决定分隔线范围；y 为表头区域顶部。
    // sortCol/sortDesc 为空时只画标题（不可点击排序）；colDrag 为真时吞掉本帧点击（正在拖分隔线）。
    // 返回本帧是否有点击改变了排序（调用方据此重排数据）。
    bool DrawTableHeader(Painter& p, const ColDef* cols, int n, const float* colX, const float* cw, float x0,
                         float innerW, float y, int idBase, int* sortCol, bool* sortDesc, bool colDrag);
    // 控件 hover 过渡进度（0..1，120ms 线性）；固定容量表，仅当前可见控件参与更新。
    float AnimHover(int id, bool hovered);
    void RenderOnboarding(Painter& p, float w, float h);
    void RenderToast(Painter& p, float w, float h);
    // 命令面板（Ctrl+K）：搜索应用/目标/端口/规则并直达详情或执行动作
    struct PaletteItem {
        std::string title, sub;
        int kind = 0;  // 0 命令 1 应用 2 目标 3 端口 4 规则
        std::string key;
    };
    void OpenPalette();
    void ClosePalette();
    std::vector<PaletteItem> PaletteItems() const;
    void RunPaletteItem(const PaletteItem& it);
    void RenderPalette(Painter& p, float w, float h);
    void DrawIcon(Painter& p, int which, float cx, float cy, Color c);
    // 程序图标：优先画缓存的真实图标（程序卸载后仍可显示），没有时回退到字母图标；
    // 首次见到的路径排入抽取队列，由 PumpIcons 每帧限量处理。
    void DrawAppIcon(Painter& p, float x, float y, const std::string& path, const std::string& name,
                     float size = 28.0f);
    void PumpIcons();
    // 把快照里的应用元数据（名称/友好名/最后见到时间）同步进缓存库，并回填缓存里的友好名。
    void SyncAppMeta(AppRow& r);
    void ReopenMetaCache();

    // ---- 小部件 ----
    bool Hover(float x, float y, float w, float h) const;
    bool Clickable(int id, float x, float y, float w, float h);
    bool Button(Painter& p, int id, float x, float y, float w, float h, const std::string& label,
                Color bg, Color fg, bool ghost = false);
    void Card(Painter& p, float x, float y, float w, float h);
    void Toggle(Painter& p, int id, float x, float y, bool on, bool* changed);
    void NetSwitch(Painter& p, int id, float x, float y, bool on, bool* changed);
    void TextField(Painter& p, int id, float x, float y, float w, float h, std::string* text,
                   const std::string& hint, bool clearable = false);
    void StatCard(Painter& p, float x, float y, float w, float h, const std::string& label,
                  const std::string& value, const std::string& sub, Color dot);
    void Scrollbar(Painter& p, float x, float y, float h, float content, float view, float scroll);

    // 格式化
    static std::string FmtBytes(std::uint64_t v);
    static std::string FmtRate(std::uint64_t v);
    static std::string FmtNum(std::uint64_t v);
    static std::string FmtAgo(std::uint64_t tick, std::uint64_t now);
    static std::string TrimStr(const std::string& s);
    static std::string Lower(std::string s);
    static bool Contains(const std::string& hay, const std::string& needle);
    static std::string ModeName(int m);
    static std::string BackendHint(int state);
    static const char* PortService(std::uint16_t port);
    static const char* NetEnvLabel(int env);

    // ---- 视图缓存 ----
    // 过滤/排序后的行指针列表按「model 版本 + 搜索词 + 筛选词 + 排序列/方向」缓存，
    // 只有键变化才重算；渲染时直接复用，避免每帧对 512/128 行做全量过滤、排序与字符串构造。
    void EnsureAppsView();
    void EnsureIpsView();
    void EnsurePortsView();
    void EnsureConnsView();
    void EnsureDomainsView();
    void EnsureRuleConflicts();

    // ---- 状态 ----
    bool remote_ = false;
    bool localInit_ = false;
    bool demo_ = false;
    bool rulesSynced_ = false;
    bool trayOk_ = false;
    bool silent_ = false;
    bool quit_ = false;
    bool hideReq_ = false;
    bool restoreReq_ = false;
    bool attention_ = false;
    bool hadPrompts_ = false;
    bool hand_ = false;
    bool resize_ = false;        // 本帧鼠标悬停在表头列分隔线上（横向缩放光标）
    float colHotX_ = -1.0f;      // 本帧悬停/拖拽中的列分隔线 x（<0 表示无），供表头高亮
    bool modeOpen_ = false;
    bool serviceBusy_ = false;
    bool demoPrompt_ = false;
    bool themeChanged_ = false;

    ServiceClient client_;
    std::unique_ptr<Runtime> runtime_;
    std::unique_ptr<UiSnapshot> snap_;
    std::string rulesTmp_;
    Model model_;
    RuleSet uiRules_;
    Paths uiPaths_;
    TrayIcon tray_;
    // 程序图标与元数据缓存（meta.db）：图标纹理按路径懒加载，程序卸载后仍能显示图标与名称。
    struct IconSlot {
        SDL_Texture* tex = nullptr;
        bool ready = false;  // 已尝试加载（成功或失败）
        std::string path;    // 原始路径（抽取图标与写库用）
    };
    MetaCache meta_;
    std::unordered_map<std::string, IconSlot> icons_;
    std::vector<std::string> iconQueue_;
    std::unordered_set<std::string> metaSynced_;
    std::string cliHome_;
    std::string defaultRoot_;
    DnsIndex uiDns_;  // 远程（服务）模式下由界面进程补充本机 DNS 缓存解析
    std::uint64_t uiDnsTick_ = 0;

    UiInput in_{};
    Painter* p_ = nullptr;
    float w_ = 1180.0f, h_ = 780.0f;
    int page_ = 0;
    int pressId_ = 0;
    int focusId_ = 0;
    int hoverId_ = 0;
    float contentY_ = 86.0f;
    bool bannerShown_ = false;
    std::string bannerText_;
    bool bannerGood_ = false;

    std::string searchApps_, searchIps_, searchConns_, searchPorts_, searchDomains_;
    // 视图缓存：modelVersion_ 在 FromSnapshot / SortModel / RebuildIpGroups 等改变行数据或顺序时自增，
    // fadingVersion_ 在 fadingConns_ 增删时自增，rulesVersion_ 在 uiRules_ 变更时自增。
    std::uint64_t modelVersion_ = 0;
    std::uint64_t fadingVersion_ = 0;
    std::uint64_t rulesVersion_ = 0;
    // 应用页：过滤后的行指针 + 汇总（条数 / 当前连接合计）
    std::vector<const AppRow*> appView_;
    std::uint64_t appViewVer_ = ~0ull;
    std::string appViewSearch_, appViewInc_, appViewExc_;
    std::uint64_t appViewLive_ = 0;
    // 目标（IP）页
    std::vector<const IpRow*> ipView_;
    std::uint64_t ipViewVer_ = ~0ull;
    std::string ipViewSearch_, ipViewInc_, ipViewExc_;
    std::string ipViewDomain_;  // 域名页跳转带过来的域名筛选（精确后缀匹配）
    bool ipViewGroup_ = false;
    std::size_t ipViewResolved_ = 0;
    // 从域名页跳转时按域名筛选 IP 页（host 等于该域名或以「.域名」结尾）。
    std::string ipDomainFilter_;
    // 域名页（聚合行由 RebuildDomains 生成，这里只缓存过滤后的行指针）
    std::vector<DomainRow> domains_;
    std::vector<const DomainRow*> domView_;
    std::uint64_t domViewVer_ = ~0ull;
    std::string domViewSearch_;
    int domMode_ = 1;  // 0 完整域名 1 主域名 2 顶级域名
    int domSortCol_ = 6;
    bool domSortDesc_ = true;
    float domainsScroll_ = 0.0f;
    std::size_t domUnresolved_ = 0;  // 未解析域名、不参与聚合的 IP 数
    // 端口页（过滤 + 排序都在视图上做）
    std::vector<const PortRow*> portView_;
    std::uint64_t portViewVer_ = ~0ull;
    std::string portViewSearch_, portViewInc_, portViewExc_;
    int portViewSortCol_ = -1;
    bool portViewSortDesc_ = false;
    // 连接页（含淡出行）
    std::vector<const ConnItem*> connView_;
    std::vector<const FadingConn*> connFadingView_;
    std::uint64_t connViewVer_ = ~0ull;
    std::uint64_t connViewFadingVer_ = ~0ull;
    std::string connViewSearch_;
    std::string connFadingSearch_;
    std::size_t connViewEst_ = 0;
    // 规则页冲突扫描结果（O(n²)，按规则集版本缓存）
    std::uint64_t ruleViewVer_ = ~0ull;
    bool ruleConflictSkipped_ = false;
    std::vector<RuleConflict> ruleConflicts_;
    std::unordered_map<std::uint64_t, std::string> ruleNames_;
    std::unordered_set<std::uint64_t> ruleConflictIds_;
    float appsScroll_ = 0.0f, ipsScroll_ = 0.0f, connsScroll_ = 0.0f, rulesScroll_ = 0.0f,
          setScroll_ = 0.0f, statsScroll_ = 0.0f, portsScroll_ = 0.0f, diagScroll_ = 0.0f;
    float appDetailScroll_ = 0.0f, ipDetailScroll_ = 0.0f;
    int appsSortCol_ = 11;
    bool appsSortDesc_ = true;
    int ipsSortCol_ = 12;
    bool ipsSortDesc_ = true;
    bool ipGroup_ = false;  // IP 页按域名聚合
    std::vector<IpRow> ipGroups_;
    // 图表悬浮提示用的最近一次绘制区域
    bool ovChartValid_ = false;
    float ovGx_ = 0, ovGy_ = 0, ovGw_ = 0, ovGh_ = 0;
    int ovN_ = 0;
    bool stTrendValid_ = false;
    float stTx_ = 0, stTy_ = 0, stTw_ = 0, stTh_ = 0;
    int stTn_ = 0;
    int connsSortCol_ = 7;
    bool connsSortDesc_ = false;
    int portsSortCol_ = 9;
    bool portsSortDesc_ = true;
    int period_ = 4;  // 周期筛选：0 今日 1 本周 2 本月 3 本年 4 全部 5 指定日期（默认全部）
    std::int64_t periodDay_ = 0;  // 指定日期的本地日键（0 表示今天）
    bool calOpen_ = false;        // 日历弹窗
    float calX_ = 0.0f, calY_ = 0.0f;
    int calYm_ = -1;              // 日历当前显示的月份：year*12 + (month-1)
    int calDataYm_ = -999999;     // 已查询过「有数据日期」的月份
    int daysReq_ = 0;             // days_with_data 在途请求号
    std::vector<std::int64_t> calDaysData_;  // 当前月份有流量记录的日键
    std::vector<std::string> netSel_;        // 联网控制页批量选中的程序路径（小写）
    std::string netFocus_;                   // 联网控制页右栏当前查看的程序路径（小写）
    // 行筛选（procmon 风格：仅显示 / 排除）
    std::string appFilterInc_, appFilterExc_;
    std::string ipFilterInc_, ipFilterExc_;
    std::string portFilterInc_, portFilterExc_;
    std::string recentFilter_;
    // 右键菜单
    CtxTarget hoverTarget_;
    CtxTarget ctxTarget_;
    bool ctxOpen_ = false;
    float ctxX_ = 0.0f, ctxY_ = 0.0f;
    // 限速规则集中管理
    std::vector<LimitRow> limitsList_;
    std::uint64_t limitsTick_ = 0;
    // 流量配额集中管理
    std::vector<QuotaRow> quotasList_;
    std::uint64_t quotasTick_ = 0;
    int quotasReq_ = 0;
    // 定时/条件模式集中管理
    std::vector<SchedRow> schedList_;
    std::uint64_t schedsTick_ = 0;
    int schedsReq_ = 0;
    std::string schedMsg_;
    // 配额弹窗
    bool quotaOpen_ = false;
    int quotaKind_ = 0;
    int quotaAction_ = 0;
    bool quotaEnabled_ = true;
    bool quotaNew_ = false;
    std::string quotaKey_, quotaName_, quotaDayBuf_, quotaMonthBuf_;
    // 定时规则弹窗（index < 0 = 新建）
    bool schedOpen_ = false;
    int schedIndex_ = -1;
    int schedModeSel_ = 1;
    std::uint32_t schedDays_ = 0x7F;
    int schedNet_ = 0;
    bool schedEnabled_ = true;
    std::string schedNameBuf_, schedStartBuf_, schedEndBuf_;
    // 联网控制页状态
    std::vector<NetAppRow> netApps_;
    std::vector<NetPolicyRow> netPolicies_;
    std::string netSearch_, netMsg_;
    int netFilter_ = 0;  // 0 全部 1 运行中 2 已自定义 3 已阻止
    float netScroll_ = 0.0f;
    std::uint64_t netAppsTick_ = 0, netPoliciesTick_ = 0;
    int netReq_ = 0;
    bool netAppsLoaded_ = false;
    bool netModalOpen_ = false;
    std::string netModalPath_, netModalName_;
    bool netModalEnabled_ = true, netModalAllowLan_ = true, netModalAllowInternet_ = true;
    std::vector<NetIpRow> netIps_;
    float netIpScroll_ = 0.0f;
    std::string netIpInput_;
    bool netIpAllow_ = true;
    // 历史页状态
    float historyScroll_ = 0.0f;
    // 列宽记忆 + 拖拽状态
    ColWidthTable colApps_, colIps_, colPorts_, colConns_, colDomains_;
    int dragTable_ = 0;
    int dragKey_ = -1;
    int dragKey2_ = -1;  // 右侧相邻列：Excel 式拖拽时反向让出等量宽度
    float dragStartX_ = 0.0f, dragStartW_ = 0.0f, dragStartW2_ = 0.0f;
    // 双击列边界：恢复该列默认（按内容设计的自适应）宽度
    std::uint64_t lastColBoundaryMs_ = 0;
    int lastColBoundaryTable_ = 0, lastColBoundaryKey_ = -1;
    // 表头右键「显示列」菜单
    ColWidthTable* colRegTable_ = nullptr;
    std::vector<ColDef> colRegCols_;
    int colRegFlex_ = -1;
    float colRegX_ = 0.0f, colRegY_ = 0.0f, colRegW_ = 0.0f, colRegH_ = 0.0f;
    bool colMenuOpen_ = false;
    ColWidthTable* colMenuTable_ = nullptr;
    std::vector<ColDef> colMenuCols_;
    int colMenuFlex_ = -1;
    float colMenuX_ = 0.0f, colMenuY_ = 0.0f;
    // 导出筛选：0=全部 1=应用 2=目标 3=端口
    int expScope_ = 0;
    // hover 过渡动画（固定容量，无堆分配）
    struct AnimSlot {
        int id = 0;
        float hover = 0.0f;
    };
    static constexpr int kAnimSlots = 128;
    AnimSlot anim_[kAnimSlots];
    float animStep_ = 0.0f;
    std::uint64_t animFrameMs_ = 0;
    int limitsReq_ = 0;
    int compactReq_ = 0;
    std::string dbCompressMsg_;
    // 界面缩放 / 服务状态 / CSV 目录
    int scalePref_ = 0;  // 0 跟随系统；否则百分比（100/125/150/175/200）
    bool scaleChanged_ = false;
    std::string csvDir_;
    int svcState_ = 0;
    std::uint64_t svcTick_ = 0;
    bool serviceMismatch_ = false;
    std::string serviceVersion_;  // 服务端通过 hello 握手报告的版本
    int serviceProto_ = 0;

    // 详情页卡片排序（列键与各卡片表头一致）
    // 应用详情：目标卡 0 状态 1 IP 2 域名 3 端口 4 接收 5 发送 6 拒绝；端口卡 0 状态 1 端口 2 服务 3 流量
    int appDetIpCol_ = 4;
    bool appDetIpDesc_ = true;
    int appDetPortCol_ = 3;
    bool appDetPortDesc_ = true;
    // 目标详情：应用卡 0 状态 1 名称 2 接收 3 发送 4 拒绝；端口卡 0 状态 1 端口 2 服务 3 流量
    int ipDetAppCol_ = 2;
    bool ipDetAppDesc_ = true;
    int ipDetPortCol_ = 3;
    bool ipDetPortDesc_ = true;

    // 命令面板（Ctrl+K）
    bool paletteOpen_ = false;
    std::string paletteQuery_;
    int paletteSel_ = 0;
    // 限速弹窗（kind: 0 应用 1 目标 IP 2 远端端口）
    bool limitOpen_ = false;
    int limitKind_ = 0;
    std::uint32_t limitHits_ = 0;
    std::string limitKey_, limitName_, limitRxBuf_, limitTxBuf_;
    std::string histExportMsg_;
    std::string histCsvRange_;
    int histExportReq_ = 0;
    std::uint64_t trayTipTick_ = 0;
    std::string lastTrayTip_;  // 托盘提示文本没变就不重复 Shell_NotifyIcon

    // 托盘气泡告警状态：全部基于 now_（毫秒），三类各自独立 5 分钟节流。
    std::uint64_t notifyStart_ = 0;        // 启动时刻（前 10 秒不告警）
    std::uint64_t notifyTick_ = 0;          // 判定节流点
    std::uint64_t lastBackendNotify_ = 0;
    std::uint64_t lastDeniedNotify_ = 0;
    std::uint64_t lastBurstNotify_ = 0;
    bool notifyBaseline_ = false;          // 首帧基线已建立
    bool backendBadPrev_ = false;           // 后端/采集异常：只在 正常→异常 边沿提示
    std::uint64_t deniedBase_ = 0;          // 上次看到的 model_.denied 快照值
    std::uint64_t deniedWindow_ = 0;        // 10 秒窗口内累计拒绝增量
    std::uint64_t deniedWindowStart_ = 0;
    std::uint64_t burstSince_ = 0;          // 速率超阈值起始时刻（0 = 未超）

    // 首次使用引导（onboarded 持久化到 ui.json；demo 模式不自动弹出）
    bool onboarded_ = false;
    bool onboardOpen_ = false;
    int onboardStep_ = 0;  // 0 默认动作 1 后台服务 2 域名解析与完成

    // 偏好与设置
    int theme_ = 0;  // 0 深色 1 浅色
    int lang_ = 0;   // 0 中文 1 English
    std::string ioPath_;
    std::string backupPath_;
    std::string exportPath_;
    std::string setMsg_;
    std::string dataMsg_;
    std::string exportMsg_;
    std::string dataDirInput_;
    std::string dataDirMsg_;
    int dataDirReq_ = 0;
    std::string toast_;
    std::uint64_t toastUntil_ = 0;
    bool autoOn_ = false;
    std::uint64_t autoTick_ = 0;
    std::uint64_t lastModelTick_ = 0;
    std::uint64_t lastConnectTry_ = 0;
    std::uint64_t lastRulesSync_ = 0;
    std::uint64_t now_ = 0;
    std::uint64_t pageEnterTick_ = 0;
    int preSilentMode_ = 1;
    int promptRange_ = 0;
    float modeBtnX_ = 0.0f, modeBtnY_ = 0.0f, modeBtnW_ = 0.0f, modeBtnH_ = 0.0f;
    // 紧凑下拉：当前展开的控件（0 无 / 1 周期 / 2 域名粒度）及其锚点与选项
    int dropOpen_ = 0;
    int dropSel_ = 0;
    float dropX_ = 0.0f, dropY_ = 0.0f, dropW_ = 0.0f, dropH_ = 0.0f;
    std::vector<std::string> dropOpts_, dropSubs_;

    // 诊断页状态（本地立即解析；远程经管道 diagnose 回包，req 递增防串包）
    bool diagLoaded_ = false;
    DiagData diag_;
    std::string diagRaw_;
    std::uint64_t diagTick_ = 0;
    int diagReq_ = 0;
    bool diagPending_ = false;

    // 详情页
    int detailKind_ = 0;  // 0 无 1 应用 2 目标
    std::string detailKey_;
    int detailReq_ = 0;
    int reqSeq_ = 1;
    int backupReq_ = 0;
    int restoreReqId_ = 0;
    bool restoreArmed_ = false;
    std::uint64_t restoreArmUntil_ = 0;
    std::uint64_t detailTick_ = 0;
    // 详情导航栈：每项记录进入下一层详情前所在的详情页（page/kind/key/标签）。
    struct DetailNode {
        int page = 0;
        int kind = 0;
        std::string key;
        std::string label;
    };
    std::vector<DetailNode> detailStack_;
    int detailRootPage_ = 0;  // 详情链起点所在的列表页（返回时回到这里）
    // 详情数据版本：ApplyDetailReply / 打开详情时自增，驱动子列表排序视图缓存。
    std::uint64_t detailVer_ = 0;
    std::vector<DetailPair> appDetIpsView_;
    std::uint64_t appDetIpsVer_ = ~0ull;
    int appDetIpsCol_ = -1;
    bool appDetIpsDesc_ = false;
    std::vector<DetailPort> appDetPortsView_;
    std::uint64_t appDetPortsVer_ = ~0ull;
    int appDetPortsCol_ = -1;
    bool appDetPortsDesc_ = false;
    std::vector<const DetailRecent*> appDetRecentView_;
    std::uint64_t appDetRecentVer_ = ~0ull;
    std::string appDetRecentFilter_;
    std::vector<DetailAppRef> ipDetAppsView_;
    std::uint64_t ipDetAppsVer_ = ~0ull;
    int ipDetAppsCol_ = -1;
    bool ipDetAppsDesc_ = false;
    std::vector<DetailPort> ipDetPortsView_;
    std::uint64_t ipDetPortsVer_ = ~0ull;
    int ipDetPortsCol_ = -1;
    bool ipDetPortsDesc_ = false;
    std::vector<const DetailRecent*> ipDetRecentView_;
    std::uint64_t ipDetRecentVer_ = ~0ull;
    AppDetailData appDetail_;
    IpDetailData ipDetail_;
    PortDetailData portDetail_;
    float portDetailScroll_ = 0.0f;
    // 端口详情：应用卡 0 状态 1 名称 2 流量；目标卡 0 状态 1 IP 2 域名 3 流量；
    // 连接卡 0 应用 1 PID 2 协议 3 远程地址 4 远程端口 5 本地端口 6 状态
    int portDetAppCol_ = 2;
    bool portDetAppDesc_ = true;
    int portDetIpCol_ = 3;
    bool portDetIpDesc_ = true;
    int portDetConnCol_ = 3;
    bool portDetConnDesc_ = true;
    // 刚消失的连接保留短时间做淡出（线性衰减，最多 128 条）
    std::vector<FadingConn> fadingConns_;
    // 悬浮明细状态
    std::unordered_map<std::string, BriefCache> briefCache_;
    int tipKind_ = 0, tipMetric_ = 0;
    std::string pathTip_;  // 悬浮「文件位置」单元格时显示的完整路径
    std::string tipKey_, tipTitle_;
    int briefReq_ = 0;
    std::string briefPendingKey_;
};

}  // namespace ssn
