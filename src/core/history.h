#pragma once

// 长期流量历史（SQLite）。设计目标：长期保存，且不自动删除任何历史数据。
//
// 分层聚合（全部为增量 UPSERT，落库失败时保留在内存里重试，提交前不清空）：
//   minute      每分钟一行（约 1440 行/天，增长最快）
//   hour        每小时一行
//   day         每天一行
//   app_day     每天每应用一行
//   target_day  每天每目标 IP 一行
//   port_day    每天每端口一行
//   app_port_day / app_target_day  应用×端口 / 应用×目标 明细
//   conn_log    最近连接（按分钟聚合）
//
// 说明：v0.9 起不再按天数/条数自动裁剪，也不再自动删除；仅在开启“自动压缩”时
// 回收空闲页（incremental_vacuum），或在设置页手动压缩（VACUUM）。
// 聚合查询（应用/目标/端口/24 小时分布/概要）带结果缓存，写库成功后主动失效。
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace ssn {

class TrafficStore;

struct HistoryDayPoint {
    std::int64_t day = 0;
    std::uint64_t rx = 0;
    std::uint64_t tx = 0;
};

struct HistorySummary {
    bool ready = false;
    std::uint64_t dbBytes = 0;
    std::uint32_t days = 0;
    std::uint64_t todayRx = 0, todayTx = 0;
    std::uint64_t weekRx = 0, weekTx = 0;
    std::uint64_t monthRx = 0, monthTx = 0;
    std::uint64_t totalRx = 0, totalTx = 0;
    std::uint64_t todayDenied = 0, totalDenied = 0;
    std::int64_t oldestDay = 0, newestDay = 0;
    std::uint64_t appRows = 0, targetRows = 0, portRows = 0;
    std::uint64_t minuteRows = 0, hourRows = 0;
    std::uint64_t prev7Rx = 0, prev7Tx = 0, prev30Rx = 0, prev30Tx = 0;
};

// 历史库里的累计条目（应用 / 目标 IP），用于应用页与目标页展示跨重启的历史记录。
struct HistoryAppTotal {
    std::string name;
    std::string path;
    std::uint64_t rx = 0, tx = 0, denied = 0;
    std::int64_t lastDay = 0;
    std::uint16_t topPort = 0;
};

struct HistoryTargetTotal {
    std::string ip;
    std::string host;
    std::uint64_t rx = 0, tx = 0, denied = 0;
    std::int64_t lastDay = 0;
    std::uint16_t topPort = 0;
};

// 统计周期（应用页/目标页/详情页筛选按钮）。默认 All（全部）。
enum class Period : std::uint8_t { Today = 0, Week = 1, Month = 2, Year = 3, All = 4, Day = 5 };
constexpr int kPeriodCount = 6;

const char* PeriodName(Period p);                 // "today" / "week" / "month" / "year" / "all" / "day"
Period PeriodFromName(const std::string& s);      // 未知返回 All
std::int64_t PeriodStartDay(Period p, std::int64_t nowSec);

struct HistoryPortTotal {
    std::uint16_t port = 0;
    std::uint32_t apps = 0;
    std::uint64_t rx = 0, tx = 0, denied = 0;
    std::int64_t lastDay = 0;
};

// 应用 → 目标 IP（或目标 IP → 应用）的历史累计行。
struct HistoryPairTotal {
    std::string ip;
    std::string host;
    std::uint64_t rx = 0, tx = 0, denied = 0;
    std::uint16_t topPort = 0;
    std::int64_t lastDay = 0;
};

struct HistoryAppRefTotal {
    std::string name;
    std::string path;
    std::uint64_t rx = 0, tx = 0, denied = 0;
    std::uint16_t topPort = 0;
    std::int64_t lastDay = 0;
};

struct HistoryPortBytes {
    std::uint16_t port = 0;
    std::uint64_t rx = 0, tx = 0, denied = 0;
};

// 最近连接记录（按分钟聚合，保留 30 天）。
struct HistoryRecentConn {
    std::int64_t ts = 0;
    std::string ip, host;
    std::uint16_t port = 0;
    std::uint8_t proto = 6;
    std::uint32_t count = 0;
};

struct HistoryRecentAppConn {
    std::int64_t ts = 0;
    std::string name, path;
    std::uint16_t port = 0;
    std::uint8_t proto = 6;
    std::uint32_t count = 0;
};

// 历史库内部耗时计数（供运行时周期性输出性能日志；单线程使用，取走即清零）。
struct HistoryPerf {
    std::uint64_t flushSumUs = 0, flushMaxUs = 0, flushCount = 0;
    std::uint64_t cacheHits = 0, cacheMisses = 0;
};

// 配额用量查询的输入 / 输出（批量，避免逐 key 重复遍历 pending）。
struct QuotaKey {
    int kind = 0;  // 0=应用（路径或 exe 名） 1=目标 IP
    std::string key;
};

struct QuotaUsage {
    std::uint64_t dayBytes = 0;    // 今日（本地自然日）rx+tx 合计
    std::uint64_t monthBytes = 0;  // 本月（本地自然月）rx+tx 合计
    bool found = false;            // 历史库/未落库增量里是否存在该实体
};

// 导出筛选（procmon 风格，与界面搜索框 / appFilterInc_/appFilterExc_ 语义一致）：
//   - search：多关键词（空格/逗号/分号/中文逗号分隔），大小写不敏感子串，任一关键词命中任一字段即保留；
//   - exc：命中任一关键词即剔除；
//   - inc：非空时必须命中任一关键词才保留。
// 过滤只在 SQL 结果上做，不拼进 SQL（避免注入与聚合缓存失效）。
bool ExportRowKeep(const std::vector<std::string>& fields, const std::string& search,
                   const std::string& inc, const std::string& exc);

class HistoryDb {
public:
    HistoryDb();
    ~HistoryDb();

    HistoryDb(const HistoryDb&) = delete;
    HistoryDb& operator=(const HistoryDb&) = delete;

    bool Open(const std::string& file, std::string* err);
    void Close();
    bool Ready() const { return db_ != nullptr; }
    const std::string& File() const { return file_; }
    const char* Error() const { return err_.c_str(); }

    // 运行时周期调用（建议每 250~500ms；内部按分钟/小时/天切分）。
    // wallSec 仅供测试注入墙上时间（<0 表示使用系统时间），模拟跨小时/跨天边界。
    void Sample(std::uint64_t nowMs, const TrafficStore& traffic, std::int64_t wallSec = -1);
    // 退出前落盘当前分钟/未写出的增量。
    void Flush();

    HistorySummary Summary() const;
    // 最近 days 天（从旧到新，最多 366）。
    bool QueryDays(int days, std::vector<HistoryDayPoint>* out) const;
    // 按应用查询最近 days 天（ident 可为路径或 exe 名）。
    bool QueryAppDays(const std::string& ident, int days, std::vector<HistoryDayPoint>* out) const;
    // 指定日期区间内「有流量记录」的日键（升序）。用于日历标记哪些天有数据。
    bool DaysWithData(std::int64_t fromDay, std::int64_t toDay, std::vector<std::int64_t>* out) const;

    // 历史累计 Top N 应用 / 目标 / 端口（按 rx+tx 降序，按周期过滤）。
    // 会合并尚未落盘的当前分钟增量（今日始终包含在内）。
    bool QueryAppTotals(int limit, Period period, std::vector<HistoryAppTotal>* out);
    bool QueryTargetTotals(int limit, Period period, std::vector<HistoryTargetTotal>* out);
    bool QueryPortTotals(int limit, Period period, std::vector<HistoryPortTotal>* out);
    // 快照热路径用的零拷贝版本：返回内部复用缓冲的引用（已合并 pending、已排序、已截断）。
    // 引用在下一次调用同一方法 / Sample / FlushMinute / 写库后失效，调用方必须立即用完。
    // 缓存与 pending 都没变化时直接返回上次结果，不做 1024 行深拷贝。
    const std::vector<HistoryAppTotal>& AppTotalsView(int limit, Period period, bool* ok);
    const std::vector<HistoryTargetTotal>& TargetTotalsView(int limit, Period period, bool* ok);
    const std::vector<HistoryPortTotal>& PortTotalsView(int limit, Period period, bool* ok);
    // 与 AppTotalsView 结果逐行对应的小写身份键（省掉快照侧每行重新拼串建索引）。
    const std::vector<std::string>& AppTotalsKeys() const { return appOutKeys_; }
    // 端口详情：单个端口在周期内的汇总（含未落盘增量）与使用该端口的应用排行。
    bool QueryPortTotal(std::uint16_t port, Period period, HistoryPortTotal* out);
    bool QueryPortApps(std::uint16_t port, int limit, Period period,
                       std::vector<HistoryAppRefTotal>* out);
    bool QueryAppTotal(const std::string& ident, Period period, HistoryAppTotal* out);
    bool QueryTargetTotal(const std::string& ip, Period period, HistoryTargetTotal* out);

    // 详情页历史明细（跨重启）：应用访问过的 IP、目标被哪些应用访问、各自的端口。
    bool QueryAppTargets(const std::string& ident, int limit, Period period,
                         std::vector<HistoryPairTotal>* out);
    bool QueryTargetApps(const std::string& ip, int limit, Period period,
                         std::vector<HistoryAppRefTotal>* out);
    bool QueryAppPorts(const std::string& ident, int limit, Period period,
                       std::vector<HistoryPortBytes>* out);
    bool QueryTargetPorts(const std::string& ip, int limit, Period period,
                          std::vector<HistoryPortBytes>* out);

    // 自动压缩（只回收空闲页，不删除任何历史数据）。
    void SetAutoCompress(bool on) { autoCompress_ = on; }
    // 手动压缩数据库（VACUUM + incremental_vacuum），返回释放的字节数描述。
    bool Compact(std::string* msg);

    // 用 SQLite 在线备份 API 导出一致性快照（备份用）。
    bool SnapshotTo(const std::string& file, std::string* err) const;

    // 任意日期区间 [fromDay, toDayExclusive) 的总量（含未落盘增量）。
    bool RangeTotals(std::int64_t fromDay, std::int64_t toDayExclusive, std::uint64_t* rx,
                     std::uint64_t* tx, std::uint64_t* denied) const;
    // 回填目标 IP 的域名（解析到新域名时调用，避免每次快照都写库）。
    void UpdateTargetHost(const std::string& ip, const std::string& host);
    // 批量回填：一次事务写完所有 (ip, host)，聚合缓存只失效一次。
    // 快照每 0.5s 可能解析出几十条新域名，逐条 UPDATE + 失效会让 30s 聚合缓存彻底失效。
    void UpdateTargetHosts(const std::vector<std::pair<std::string, std::string>>& items);

    // 指定日期（本地日键）用于 Period::Day；0 表示今天。切换后聚合缓存失效。
    void SetCustomDay(std::int64_t dayKey);
    std::int64_t CustomDayKey() const { return customDay_; }
    // 周期总量（全局 day 表 + 未落盘增量）。
    bool PeriodTotals(Period p, std::uint64_t* rx, std::uint64_t* tx, std::uint64_t* denied) const;
    // 周期内 24 小时活跃分布（本地时间 0~23 时）。
    bool QueryHourly(Period p, std::uint64_t rx[24], std::uint64_t tx[24]) const;

    // 最近连接记录：运行时发现新连接时调用；查询返回最近 limit 条（按时间倒序）。
    void NoteConnection(std::int64_t unixSec, const std::string& appName, const std::string& appPath,
                        const std::string& ip, const std::string& host, std::uint16_t port,
                        std::uint8_t proto);
    bool QueryAppRecentConns(const std::string& ident, int limit,
                             std::vector<HistoryRecentConn>* out) const;
    bool QueryTargetRecentConns(const std::string& ip, int limit,
                                std::vector<HistoryRecentAppConn>* out) const;

    // 导出历史库为 CSV 文件（daily / apps / targets / ports / recent_conns）。
    // fromDay / toDay 为本地日键闭区间；0 表示不设边界。
    // scope："all"（默认，导出全部 5 个文件）| "apps" | "targets" | "ports"；
    // 非 all 时只导出对应的那个文件（daily / recent_conns 不导出）。
    // search / inc / exc 只作用于 apps.csv / targets.csv / ports.csv 的行。
    bool ExportCsv(const std::string& dir, std::string* msg, std::int64_t fromDay = 0,
                   std::int64_t toDay = 0, const std::string& scope = "all",
                   const std::string& search = std::string(),
                   const std::string& inc = std::string(),
                   const std::string& exc = std::string());
    // 配额用量：一次遍历 pending + 每个 key 一条走 (id, day) 索引的聚合 SQL。
    // 今日 = 本地自然日，本月 = 本地自然月，均含尚未落盘的增量；重启后不丢（历史库已有数据）。
    bool QuotaUsageBatch(const std::vector<QuotaKey>& keys, std::vector<QuotaUsage>* out);
    // 把 7 天前的 minute 行折叠进 hour（仅在 hour 缺失对应小时时插入，避免重复计数）并删除旧分钟行。
    void DownsampleMinutes();
    // 取出并清零内部耗时计数（周期性性能日志用）。
    HistoryPerf TakePerf() const;

    static std::int64_t LocalDayKey(std::int64_t unixSec);
    static std::int64_t DayToUnix(std::int64_t dayKey);

private:
    struct Totals {
        std::uint64_t rx = 0, tx = 0, tcpRx = 0, tcpTx = 0, udpRx = 0, udpTx = 0, denied = 0;
    };
    struct EntDelta {
        std::string name;
        std::string path;
        std::string host;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t port = 0;
    };
    struct PairDelta {
        std::string appKey;
        std::string appName;
        std::string appPath;
        std::string ip;
        std::string host;
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t port = 0;
    };
    struct AppPortDelta {
        std::string appKey;
        std::string appName;
        std::string appPath;
        std::uint16_t port = 0;
        std::uint64_t rx = 0, tx = 0, denied = 0;
    };
    struct ConnDelta {
        std::int64_t minute = 0;
        std::string appKey;
        std::string appName;
        std::string appPath;
        std::string ip;
        std::string host;
        std::uint16_t port = 0;
        std::uint8_t proto = 6;
        std::uint32_t count = 0;
        std::int64_t lastTs = 0;
    };

    bool Exec(const char* sql);
    bool CreateSchema();
    // 预编译语句缓存：写入热路径（每分钟 flush、AppId/TargetId 查找）不再逐行 prepare/finalize。
    sqlite3_stmt* CachedStmt(const char* sql);
    // 把 minute/day/hour 表按 ts 增量 UPSERT；返回是否成功（失败时保留 err_）。
    bool UpsertTotals(const char* table, std::int64_t ts, const Totals& d);
    // 返回 false 表示失败：待写数据保留在内存里，下轮重试（force=true 跳过失败退避）。
    bool FlushMinute(bool force);
    void RollDay(std::int64_t newDay);
    void Prune();
    std::int64_t AppId(const std::string& path, const std::string& name);
    std::int64_t TargetId(const std::string& ip, const std::string& host);
    std::int64_t FindAppId(const std::string& ident) const;
    std::int64_t FindTargetId(const std::string& ip) const;
    std::uint64_t FileBytes() const;
    // (应用哈希, 远端 IP 哈希) / (应用哈希, 端口) 的整数键：与 TrafficStore::PairKey 同样的混合方式，
    // 用它替代原来每秒为每一行拼接的 "appKey|ip" 字符串键。
    static std::uint64_t MixPairKey(std::uint64_t appHash, std::uint64_t ipHash) {
        return (appHash * 0x9E3779B97F4A7C15ull) ^ (ipHash * 0xBF58476D1CE4E5B9ull);
    }
    static std::uint64_t MixPortKey(std::uint64_t appHash, std::uint16_t port) {
        return (appHash * 0x9E3779B97F4A7C15ull) + static_cast<std::uint64_t>(port);
    }

    sqlite3* db_ = nullptr;
    std::unordered_map<std::string, sqlite3_stmt*> stmtCache_;
    std::string file_;
    std::string err_;
    bool schemaOk_ = false;
    bool autoCompress_ = true;
    std::int64_t customDay_ = 0;
    std::int64_t QueryFromDay(Period p, std::int64_t sec) const;
    bool PendingIncluded(Period p, std::int64_t sec) const;

    // 当前累计
    bool started_ = false;
    std::int64_t curMinute_ = 0;
    std::int64_t curHour_ = 0;
    std::int64_t curDay_ = 0;
    Totals lastTotals_;
    Totals minDelta_;   // 本分钟尚未写出的增量
    Totals hourDelta_;  // 本小时尚未写出的增量
    std::int64_t lastDownsampleDay_ = 0;
    std::uint64_t sampleMs_ = 0;
    // 落库失败退避：避免磁盘满/被锁时每轮重试空转；失败期间增量保留在内存，不写进错误的桶。
    std::uint64_t nextFlushTryMs_ = 0;
    std::uint64_t flushFails_ = 0;
    mutable std::uint64_t perfFlushSumUs_ = 0;
    mutable std::uint64_t perfFlushMaxUs_ = 0;
    mutable std::uint64_t perfFlushCount_ = 0;
    mutable std::uint64_t perfCacheHits_ = 0;
    mutable std::uint64_t perfCacheMisses_ = 0;

    // ---- 聚合查询缓存 ----
    // 快照每 0.5s 调用这些聚合查询，但 SQL 结果只在 FlushMinute 成功提交后变化；
    // 未落盘的当前分钟增量仍在每次调用时实时合并。写库成功后 InvalidateAggCache() 整体失效，
    // TTL 只是兜底（文件大小等非 SQL 数据）；数据一致性由写库后的主动失效保证，
    // 所以可以给得较长（30s），避免每个 TTL 周期都触发一轮 3 年范围的全量聚合。
    static constexpr std::uint64_t kAggCacheMs = 30000ull;
    mutable bool appCacheValid_ = false;
    mutable std::int64_t appCacheFromDay_ = -1;
    mutable bool appCacheExact_ = false;
    mutable int appCacheLimit_ = 0;
    mutable std::uint64_t appCacheStampMs_ = 0;
    mutable std::vector<HistoryAppTotal> appCache_;
    mutable bool targetCacheValid_ = false;
    mutable std::int64_t targetCacheFromDay_ = -1;
    mutable bool targetCacheExact_ = false;
    mutable int targetCacheLimit_ = 0;
    mutable std::uint64_t targetCacheStampMs_ = 0;
    mutable std::vector<HistoryTargetTotal> targetCache_;
    mutable bool portCacheValid_ = false;
    mutable std::int64_t portCacheFromDay_ = -1;
    mutable bool portCacheExact_ = false;
    mutable int portCacheLimit_ = 0;
    mutable std::uint64_t portCacheStampMs_ = 0;
    mutable std::vector<HistoryPortTotal> portCache_;
    mutable bool hourCacheValid_ = false;
    mutable std::int64_t hourCacheFromHour_ = -1;
    mutable std::int64_t hourCacheToHour_ = -1;
    mutable std::uint64_t hourCacheStampMs_ = 0;
    mutable std::uint64_t hourCacheRx_[24] = {};
    mutable std::uint64_t hourCacheTx_[24] = {};
    mutable bool sumCacheValid_ = false;
    mutable std::int64_t sumCacheToday_ = -1;
    mutable std::uint64_t sumCacheStampMs_ = 0;
    mutable HistorySummary sumCache_;
    void InvalidateAggCache() const {
        appCacheValid_ = false;
        targetCacheValid_ = false;
        portCacheValid_ = false;
        hourCacheValid_ = false;
        sumCacheValid_ = false;
        // 视图输出是「SQL 缓存 + pending」的合并结果，底层变化后必须重建。
        appOutValid_ = false;
        targetOutValid_ = false;
        portOutValid_ = false;
    }

    std::unordered_map<std::string, EntDelta> pendingApps_;
    std::unordered_map<std::string, EntDelta> pendingTargets_;
    std::unordered_map<std::uint16_t, EntDelta> pendingPorts_;
    // (应用, IP) / (应用, 端口) 的键是整数：应用键哈希（TrafficPairFlat::appHash）与 IP/端口的
    // 混合，避免 Sample 每秒为每一行拼 "appKey|ip" 字符串再哈希两遍。
    std::unordered_map<std::uint64_t, PairDelta> pendingPairs_;
    std::unordered_map<std::uint64_t, AppPortDelta> pendingAppPorts_;
    std::unordered_map<std::string, ConnDelta> pendingConns_;
    // pending 变化代数：Sample/落库/重置时自增，视图缓存据此判断是否需要重建合并结果。
    std::uint64_t pendingGen_ = 1;

    // ---- 视图输出缓冲（AppTotalsView 等复用，避免每 0.5s 深拷贝 1024 行）----
    mutable bool appOutValid_ = false;
    mutable std::uint64_t appOutGen_ = 0;
    mutable std::int64_t appOutFromDay_ = -1;
    mutable bool appOutExact_ = false;
    mutable std::int64_t appOutToday_ = -1;
    mutable int appOutLimit_ = 0;
    mutable std::vector<HistoryAppTotal> appOut_;
    mutable std::vector<std::string> appOutKeys_;
    mutable bool targetOutValid_ = false;
    mutable std::uint64_t targetOutGen_ = 0;
    mutable std::int64_t targetOutFromDay_ = -1;
    mutable bool targetOutExact_ = false;
    mutable std::int64_t targetOutToday_ = -1;
    mutable int targetOutLimit_ = 0;
    mutable std::vector<HistoryTargetTotal> targetOut_;
    mutable bool portOutValid_ = false;
    mutable std::uint64_t portOutGen_ = 0;
    mutable std::int64_t portOutFromDay_ = -1;
    mutable bool portOutExact_ = false;
    mutable std::int64_t portOutToday_ = -1;
    mutable int portOutLimit_ = 0;
    mutable std::vector<HistoryPortTotal> portOut_;

    // 上一次看到的累计值（用于计算增量）
    struct LastEnt {
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t port = 0;
    };
    std::unordered_map<std::string, LastEnt> lastApps_;
    std::unordered_map<std::string, LastEnt> lastTargets_;
    std::unordered_map<std::uint16_t, LastEnt> lastPorts_;
    std::unordered_map<std::uint64_t, LastEnt> lastPairs_;
    std::unordered_map<std::uint64_t, LastEnt> lastAppPorts_;
    std::unordered_map<std::string, std::int64_t> appIds_;
    std::unordered_map<std::string, std::int64_t> targetIds_;
};

}  // namespace ssn
