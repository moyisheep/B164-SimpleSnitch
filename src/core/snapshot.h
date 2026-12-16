#pragma once

// 跨进程快照：后台服务（SYSTEM）→ 界面进程（普通权限）。
// 固定布局 POD，不含指针/STL，管道里直接整块拷贝；两端必须同版本编译。
#include <cstdint>

namespace ssn {

constexpr std::uint32_t kSnapMagic = 0x53534E50u;  // 'SSNP'
constexpr std::uint32_t kSnapVersion = 14u;

// 流量配额状态（按应用 / 按目标 IP 的日、月用量上限）。
constexpr std::uint32_t kQuotaNone = 0;  // 未配置配额
constexpr std::uint32_t kQuotaOk = 1;    // 已配置且未超限
constexpr std::uint32_t kQuotaOver = 2;  // 已超限（按配置动作拦截或告警）

// 当前网络环境（供「定时/条件模式」判定用）。
constexpr std::uint32_t kNetEnvUnknown = 0;
constexpr std::uint32_t kNetEnvWired = 1;
constexpr std::uint32_t kNetEnvWireless = 2;
constexpr std::uint32_t kNetEnvVpn = 3;

constexpr int SNAP_APPS = 512;
constexpr int SNAP_IPS = 512;
constexpr int SNAP_PORTS = 128;
constexpr int SNAP_CONNS = 512;
constexpr int SNAP_PROMPTS = 8;
constexpr int SNAP_HIST = 120;
constexpr int SNAP_SPARK = 24;
constexpr int SNAP_NAME = 64;
constexpr int SNAP_PATH = 260;
constexpr int SNAP_HOST = 128;
constexpr int SNAP_IP = 48;

struct SnapApp {
    char name[SNAP_NAME];
    char path[SNAP_PATH];
    char friendly[SNAP_NAME];  // 程序友好名（PE 版本资源 FileDescription），空=取不到
    std::uint32_t pid;
    std::uint32_t live;   // 该 PID 当前活动 TCP 连接数
    std::uint32_t ips;    // 去重后的远端 IP 数
    std::uint32_t flows;  // 引擎判定过的流数（含放行/拒绝）
    std::uint32_t ports;  // 去重后的远端端口数
    std::uint32_t running;  // 1=进程仍在运行 0=已退出（无 PID 的历史行按路径判定）
    std::uint16_t topPort;   // 流量最大的远端端口
    std::uint16_t topPort2;  // 次大远端端口
    std::uint16_t limitRx;   // 下载限速 KB/s（0=不限）
    std::uint16_t limitTx;   // 上传限速 KB/s（0=不限）
    std::uint32_t limitHits; // 限速触发次数（本次会话）
    std::uint64_t tx;
    std::uint64_t rx;
    std::uint64_t txRate;
    std::uint64_t rxRate;
    std::uint64_t denied;
    std::uint64_t lastTick;
    std::int64_t lastDay;  // 历史库最后活跃日（日键；0=无历史记录）
    std::uint32_t sparkRx[SNAP_SPARK];  // 最近 60 秒下行速率趋势（字节/秒）
    std::uint32_t sparkTx[SNAP_SPARK];
    // 流量配额（字节，rx+tx 合计；0=不限）
    std::uint64_t quotaDayBytes;    // 今日已用
    std::uint64_t quotaMonthBytes;  // 本月已用
    std::uint64_t quotaDayLimit;    // 今日上限
    std::uint64_t quotaMonthLimit;  // 本月上限
    std::uint32_t quotaState;       // kQuotaNone / kQuotaOk / kQuotaOver
    std::uint32_t quotaHits;        // 配额超限触发次数（本次会话）
};

struct SnapIp {
    char ip[SNAP_IP];
    char host[SNAP_HOST];
    char liveApp[SNAP_NAME];  // 当前与该 IP 有活动连接的应用名（空=无活动连接）
    std::uint32_t apps;
    std::uint32_t limitHits;  // 目标限速触发次数
    std::uint32_t live;       // 当前活动连接数（连接表）
    std::uint32_t portCount;  // 去重后的远端端口数
    std::uint32_t running;    // 1=当前有活动连接 0=仅历史
    std::uint16_t topPort;
    std::uint16_t topPort2;
    std::uint64_t tx;
    std::uint64_t rx;
    std::uint64_t txRate;
    std::uint64_t rxRate;
    std::uint64_t denied;
    std::uint64_t lastTick;
    // 流量配额（字节，rx+tx 合计；0=不限）
    std::uint64_t quotaDayBytes;
    std::uint64_t quotaMonthBytes;
    std::uint64_t quotaDayLimit;
    std::uint64_t quotaMonthLimit;
    std::uint32_t quotaState;
    std::uint32_t quotaHits;
};

struct SnapPort {
    std::uint16_t port;
    std::uint16_t pad;
    std::uint32_t apps;  // 使用该端口的应用数
    std::uint32_t ips;   // 使用该端口的远端 IP 数（本次会话）
    std::uint32_t live;  // 当前活动连接数（连接表）
    std::uint32_t pad2;
    std::uint32_t running;    // 1=当前有活动连接 0=仅历史
    char liveApp[SNAP_NAME];  // 当前在该端口上有活动连接的应用名（空=无活动连接）
    std::uint64_t tx;
    std::uint64_t rx;
    std::uint64_t tcpBytes;
    std::uint64_t udpBytes;
    std::uint64_t denied;
    std::uint64_t lastTick;
};

struct SnapConn {
    char name[SNAP_NAME];
    std::uint32_t pid;
    std::uint16_t rport;
    std::uint16_t lport;
    char raddr[SNAP_IP];
    char laddr[SNAP_IP];
    std::uint8_t state;
    std::uint8_t proto;
    std::uint16_t pad;
    std::uint32_t ageSec;  // 首次观测到该连接至今的秒数
};

struct SnapPrompt {
    std::uint64_t token;
    char app[SNAP_NAME];
    char path[SNAP_PATH];
    char host[SNAP_HOST];
    char ip[SNAP_IP];
    std::uint32_t pid;
    std::uint16_t rport;
    std::uint16_t proto;
    std::uint64_t deadlineTick;
};

struct UiSnapshot {
    std::uint32_t magic;
    std::uint32_t version;
    std::int32_t backendState;
    std::int32_t mode;
    std::uint32_t paused;
    std::uint32_t emergencyLeftSec;
    std::uint32_t elevated;
    std::uint32_t serviceMode;
    std::uint32_t demo;
    std::uint32_t appCount;
    std::uint32_t ipCount;
    std::uint32_t portCount;
    std::uint32_t connCount;
    std::uint32_t promptCount;
    std::uint32_t histCount;
    std::uint32_t resolveHostnames;
    std::uint32_t period;  // 当前统计周期（Period 枚举值：0今日 1本周 2本月 3本年 4全部）
    std::uint32_t dbAutoCompress;
    char backendName[32];
    char backendError[SNAP_HOST];
    char trafficName[32];
    char trafficError[SNAP_HOST];
    std::uint64_t allowedFlows;
    std::uint64_t deniedFlows;
    std::uint64_t pending;
    std::uint64_t activeConns;
    std::uint64_t flowsSeen;
    std::uint64_t rxRate;
    std::uint64_t txRate;
    std::uint64_t totalRx;
    std::uint64_t totalTx;
    std::uint64_t trafficDropped;
    std::uint64_t tcpTx;
    std::uint64_t tcpRx;
    std::uint64_t udpTx;
    std::uint64_t udpRx;
    std::uint64_t peakRxRate;
    std::uint64_t peakTxRate;
    std::uint64_t dnsHosts;
    // 长期历史（SQLite）概要
    std::uint64_t histDbBytes;
    std::uint64_t todayRx;
    std::uint64_t todayTx;
    std::uint32_t histDays;
    std::uint32_t histReady;
    std::uint32_t histPad;
    std::uint32_t histDailyCount;
    std::uint64_t histDailyRx[30];  // 最近 30 天每日下行（从旧到新）
    std::uint64_t histDailyTx[30];
    std::int64_t histDailyDay[30];  // 对应日期（本地零点 Unix 秒，用于正确标注日期）
    std::uint64_t weekRx;
    std::uint64_t weekTx;
    std::uint64_t monthRx;
    std::uint64_t monthTx;
    // 长期历史总计（跨重启持久化）
    std::uint64_t histTotalRx;
    std::uint64_t histTotalTx;
    std::uint64_t histTotalDenied;
    std::uint64_t todayDenied;
    // 滚动 7 天 / 30 天的上一个同期（与 week/month 对比）
    std::uint64_t prev7Rx;
    std::uint64_t prev7Tx;
    std::uint64_t prev30Rx;
    std::uint64_t prev30Tx;
    // 历史库各表行数（设置页数据治理展示）
    std::uint32_t histMinuteRows;
    std::uint32_t histHourRows;
    std::uint32_t histAppRows;
    std::uint32_t histTargetRows;
    std::uint32_t histPortRows;
    // 当前统计周期的汇总与 24 小时活跃分布（统计页）
    std::uint64_t periodRx;
    std::uint64_t periodTx;
    std::uint64_t periodDenied;
    std::uint64_t hourRx[24];
    std::uint64_t hourTx[24];
    // 本周 / 上周（自然周，周一为起点）对比
    std::uint64_t thisWeekRx;
    std::uint64_t thisWeekTx;
    std::uint64_t thisWeekDenied;
    std::uint64_t lastWeekRx;
    std::uint64_t lastWeekTx;
    std::uint64_t lastWeekDenied;
    char dataDir[SNAP_PATH];   // 当前实际数据目录（服务/本机）
    char dnsError[SNAP_HOST];  // 最近一次 DNS 缓存轮询错误（空=正常）
    // 流量配额与定时/条件模式摘要
    std::uint32_t quotaCount;   // 已配置配额条数
    std::uint32_t quotaOver;    // 当前已超限条数
    std::uint32_t schedCount;   // 已配置调度规则条数
    std::uint32_t schedActive;  // 1=当前有调度规则生效（模式被调度覆盖）
    std::int32_t schedMode;     // 调度生效的模式（AppMode 值），-1=无
    std::uint32_t netEnv;       // kNetEnv*（当前网络环境）
    char schedName[SNAP_NAME];  // 当前生效的调度规则名（空=无）
    std::uint32_t histRx[SNAP_HIST];
    std::uint32_t histTx[SNAP_HIST];
    SnapPort ports[SNAP_PORTS];
    SnapApp apps[SNAP_APPS];
    SnapIp ips[SNAP_IPS];
    SnapConn conns[SNAP_CONNS];
    SnapPrompt prompts[SNAP_PROMPTS];
};

// 管道消息：先 8 字节头（kind + len），再负载。命名管道为消息模式，一次 WriteFile 一条消息。
constexpr std::uint32_t kPipeSnap = 1;   // 服务 → UI：UiSnapshot
constexpr std::uint32_t kPipeCmd = 2;    // UI → 服务：UTF-8 JSON 命令
constexpr std::uint32_t kPipeRules = 3;  // 服务 → UI：rules JSON（响应 get_rules）
constexpr std::uint32_t kPipeReply = 4;  // 服务 → UI：JSON 应答（req 关联）

struct PipeHdr {
    std::uint32_t kind;
    std::uint32_t len;
};

}  // namespace ssn
