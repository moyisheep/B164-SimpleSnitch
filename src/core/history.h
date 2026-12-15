#pragma once

// 长期流量历史（SQLite）。设计目标：至少保存 10 年以上，且磁盘增长有界。
//
// 分层聚合（全部为增量 UPSERT，崩溃最多丢最近 1 分钟）：
//   minute      每分钟一行，保留 7 天（7*1440 行）
//   hour        每小时一行，保留 730 天（17520 行）
//   day         每天一行，保留 20 年（约 7305 行）
//   app_day     每天每应用一行（当日 Top 64），保留 20 年
//   target_day  每天每目标 IP 一行（当日 Top 64），保留 10 年
//   port_day    每天每端口一行（当日 Top 32），保留 20 年
//
// 最坏情况（每天满额 64 应用 + 64 目标 + 32 端口）20 年总占用约 35~45 MB，
// 实际家庭/办公场景通常 < 5 MB/年；每天结束时裁剪超额行并 incremental_vacuum。
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

struct sqlite3;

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
    void Sample(std::uint64_t nowMs, const TrafficStore& traffic);
    // 退出前落盘当前分钟/未写出的增量。
    void Flush();

    HistorySummary Summary() const;
    // 最近 days 天（从旧到新，最多 366）。
    bool QueryDays(int days, std::vector<HistoryDayPoint>* out) const;
    // 按应用查询最近 days 天（ident 可为路径或 exe 名）。
    bool QueryAppDays(const std::string& ident, int days, std::vector<HistoryDayPoint>* out) const;

    // 历史累计 Top N 应用 / 目标（按 rx+tx 降序）。
    bool QueryAppTotals(int limit, std::vector<HistoryAppTotal>* out) const;
    bool QueryTargetTotals(int limit, std::vector<HistoryTargetTotal>* out) const;

    // 用 SQLite 在线备份 API 导出一致性快照（备份用）。
    bool SnapshotTo(const std::string& file, std::string* err) const;

    static std::int64_t LocalDayKey(std::int64_t unixSec);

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

    bool Exec(const char* sql);
    bool CreateSchema();
    void FlushMinute(bool force);
    void RollDay(std::int64_t newDay);
    void Prune();
    std::int64_t AppId(const std::string& path, const std::string& name);
    std::int64_t TargetId(const std::string& ip, const std::string& host);
    std::uint64_t FileBytes() const;

    sqlite3* db_ = nullptr;
    std::string file_;
    std::string err_;
    bool schemaOk_ = false;

    // 当前累计
    bool started_ = false;
    std::int64_t curMinute_ = 0;
    std::int64_t curHour_ = 0;
    std::int64_t curDay_ = 0;
    Totals lastTotals_;
    Totals minDelta_;   // 本分钟尚未写出的增量
    Totals hourDelta_;  // 本小时尚未写出的增量
    std::uint64_t sampleMs_ = 0;

    std::unordered_map<std::string, EntDelta> pendingApps_;
    std::unordered_map<std::string, EntDelta> pendingTargets_;
    std::unordered_map<std::uint16_t, EntDelta> pendingPorts_;

    // 上一次看到的累计值（用于计算增量）
    struct LastEnt {
        std::uint64_t rx = 0, tx = 0, denied = 0;
        std::uint16_t port = 0;
        std::string name, path, host;
    };
    std::unordered_map<std::string, LastEnt> lastApps_;
    std::unordered_map<std::string, LastEnt> lastTargets_;
    std::unordered_map<std::uint16_t, LastEnt> lastPorts_;
    std::unordered_map<std::string, std::int64_t> appIds_;
    std::unordered_map<std::string, std::int64_t> targetIds_;
};

}  // namespace ssn
