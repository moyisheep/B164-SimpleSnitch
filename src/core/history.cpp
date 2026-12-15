#include "history.h"

#include <sqlite3.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>

#include "traffic.h"

namespace ssn {
namespace {

constexpr int kMinuteKeepDays = 7;
constexpr int kHourKeepDays = 730;
constexpr int kDayKeepYears = 20;
constexpr int kTargetKeepYears = 10;
constexpr int kTopAppsPerDay = 64;
constexpr int kTopTargetsPerDay = 64;
constexpr int kTopPortsPerDay = 32;
constexpr int kConnKeepDays = 30;

struct Stmt {
    sqlite3_stmt* st = nullptr;
    Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) st = nullptr;
    }
    ~Stmt() {
        if (st) sqlite3_finalize(st);
    }
    bool Ok() const { return st != nullptr; }
    void BindI64(int i, std::int64_t v) { sqlite3_bind_int64(st, i, v); }
    void BindText(int i, const std::string& s) {
        sqlite3_bind_text(st, i, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
    }
    bool Step() { return st && sqlite3_step(st) == SQLITE_ROW; }
    bool Done() { return st && sqlite3_step(st) == SQLITE_DONE; }
    std::int64_t ColI64(int i) const { return sqlite3_column_int64(st, i); }
    std::string ColText(int i) const {
        const unsigned char* p = sqlite3_column_text(st, i);
        return p ? std::string(reinterpret_cast<const char*>(p)) : std::string();
    }
};

const char* kSchemaSql =
    "CREATE TABLE IF NOT EXISTS minute(ts INTEGER PRIMARY KEY, rx INTEGER NOT NULL DEFAULT 0,"
    " tx INTEGER NOT NULL DEFAULT 0, tcp_rx INTEGER NOT NULL DEFAULT 0, tcp_tx INTEGER NOT NULL DEFAULT 0,"
    " udp_rx INTEGER NOT NULL DEFAULT 0, udp_tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS hour(ts INTEGER PRIMARY KEY, rx INTEGER NOT NULL DEFAULT 0,"
    " tx INTEGER NOT NULL DEFAULT 0, tcp_rx INTEGER NOT NULL DEFAULT 0, tcp_tx INTEGER NOT NULL DEFAULT 0,"
    " udp_rx INTEGER NOT NULL DEFAULT 0, udp_tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS day(ts INTEGER PRIMARY KEY, rx INTEGER NOT NULL DEFAULT 0,"
    " tx INTEGER NOT NULL DEFAULT 0, tcp_rx INTEGER NOT NULL DEFAULT 0, tcp_tx INTEGER NOT NULL DEFAULT 0,"
    " udp_rx INTEGER NOT NULL DEFAULT 0, udp_tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS app(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',"
    " path TEXT NOT NULL UNIQUE);"
    "CREATE TABLE IF NOT EXISTS app_day(day INTEGER NOT NULL, app_id INTEGER NOT NULL,"
    " rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0,"
    " top_port INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day, app_id));"
    "CREATE INDEX IF NOT EXISTS idx_app_day_app ON app_day(app_id, day);"
    "CREATE TABLE IF NOT EXISTS target(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL UNIQUE,"
    " host TEXT NOT NULL DEFAULT '');"
    "CREATE TABLE IF NOT EXISTS target_day(day INTEGER NOT NULL, target_id INTEGER NOT NULL,"
    " rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0,"
    " top_port INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day, target_id));"
    "CREATE INDEX IF NOT EXISTS idx_target_day_target ON target_day(target_id, day);"
    "CREATE TABLE IF NOT EXISTS port_day(day INTEGER NOT NULL, port INTEGER NOT NULL,"
    " rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0,"
    " apps INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day, port));"
    "CREATE TABLE IF NOT EXISTS app_target_day(day INTEGER NOT NULL, app_id INTEGER NOT NULL,"
    " target_id INTEGER NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    " denied INTEGER NOT NULL DEFAULT 0, top_port INTEGER NOT NULL DEFAULT 0,"
    " PRIMARY KEY(day, app_id, target_id));"
    "CREATE INDEX IF NOT EXISTS idx_atd_app ON app_target_day(app_id, day);"
    "CREATE INDEX IF NOT EXISTS idx_atd_target ON app_target_day(target_id, day);"
    "CREATE TABLE IF NOT EXISTS app_port_day(day INTEGER NOT NULL, app_id INTEGER NOT NULL,"
    " port INTEGER NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
    " denied INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day, app_id, port));"
    "CREATE INDEX IF NOT EXISTS idx_apd_app ON app_port_day(app_id, day);"
    "CREATE TABLE IF NOT EXISTS conn_log(minute INTEGER NOT NULL, app_id INTEGER NOT NULL,"
    " target_id INTEGER NOT NULL, port INTEGER NOT NULL, proto INTEGER NOT NULL,"
    " count INTEGER NOT NULL DEFAULT 1, last_ts INTEGER NOT NULL DEFAULT 0,"
    " PRIMARY KEY(minute, app_id, target_id, port, proto));"
    "CREATE INDEX IF NOT EXISTS idx_conn_app ON conn_log(app_id, last_ts);"
    "CREATE INDEX IF NOT EXISTS idx_conn_target ON conn_log(target_id, last_ts);"
    "PRAGMA user_version=3;";

std::string LowerCopy(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

void LocalTm(std::int64_t unixSec, std::tm* out) {
#ifdef _WIN32
    const std::time_t t = static_cast<std::time_t>(unixSec);
    localtime_s(out, &t);
#else
    const std::time_t t = static_cast<std::time_t>(unixSec);
    localtime_r(&t, out);
#endif
}

// 把 LocalDayKey 还原为本地当天 0 点的 Unix 时间（处理时区偏移非整天的取整误差）。
std::int64_t DayKeyToMidnight(std::int64_t dayKey) {
    std::int64_t guess = dayKey * 86400;
    for (int i = 0; i < 3; ++i) {
        std::tm tm;
        LocalTm(guess, &tm);
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
        tm.tm_isdst = -1;
        guess = static_cast<std::int64_t>(std::mktime(&tm));
        std::tm tm2;
        LocalTm(guess, &tm2);
        tm2.tm_hour = 0;
        tm2.tm_min = 0;
        tm2.tm_sec = 0;
        tm2.tm_isdst = -1;
        const std::int64_t mid = static_cast<std::int64_t>(std::mktime(&tm2));
        if (mid == guess) break;
        guess = mid;
    }
    return guess;
}

std::string DayKeyString(std::int64_t dayKey) {
    std::tm tm;
    LocalTm(DayKeyToMidnight(dayKey), &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d", &tm);
    return std::string(buf);
}

std::string CsvField(const std::string& s) {
    bool need = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') {
            need = true;
            break;
        }
    }
    if (!need) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    out += "\"";
    return out;
}

}  // namespace

const char* PeriodName(Period p) {
    switch (p) {
    case Period::Today: return "today";
    case Period::Week: return "week";
    case Period::Month: return "month";
    case Period::Year: return "year";
    default: return "all";
    }
}

Period PeriodFromName(const std::string& s) {
    if (s == "today") return Period::Today;
    if (s == "week") return Period::Week;
    if (s == "month") return Period::Month;
    if (s == "year") return Period::Year;
    return Period::All;
}

std::int64_t PeriodStartDay(Period p, std::int64_t nowSec) {
    if (p == Period::All) return 0;
    std::tm tm;
    LocalTm(nowSec, &tm);
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    if (p == Period::Today) return static_cast<std::int64_t>(std::mktime(&tm)) / 86400;
    if (p == Period::Week) {
        const int off = (tm.tm_wday + 6) % 7;  // 周一为一周起点
        tm.tm_mday -= off;
    } else if (p == Period::Month) {
        tm.tm_mday = 1;
    } else if (p == Period::Year) {
        tm.tm_mon = 0;
        tm.tm_mday = 1;
    }
    return static_cast<std::int64_t>(std::mktime(&tm)) / 86400;
}

HistoryDb::HistoryDb() = default;
HistoryDb::~HistoryDb() { Close(); }

std::int64_t HistoryDb::LocalDayKey(std::int64_t unixSec) {
    std::tm tm;
    LocalTm(unixSec, &tm);
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    const std::time_t start = std::mktime(&tm);
    return static_cast<std::int64_t>(start) / 86400;
}

bool HistoryDb::Exec(const char* sql) {
    if (!db_) return false;
    char* msg = nullptr;
    const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        err_ = msg ? msg : sqlite3_errmsg(db_);
        if (msg) sqlite3_free(msg);
        return false;
    }
    return true;
}

bool HistoryDb::Open(const std::string& file, std::string* err) {
    Close();
    file_ = file;
    std::error_code ec;
    const std::filesystem::path p(file);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    const int rc = sqlite3_open_v2(file.c_str(), &db_,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                                   nullptr);
    if (rc != SQLITE_OK) {
        err_ = db_ ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        if (err) *err = err_;
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }
    sqlite3_busy_timeout(db_, 3000);
    Exec("PRAGMA auto_vacuum=INCREMENTAL;");
    Exec("PRAGMA journal_mode=WAL;");
    Exec("PRAGMA synchronous=NORMAL;");
    Exec("PRAGMA temp_store=MEMORY;");
    Exec("PRAGMA wal_autocheckpoint=512;");
    schemaOk_ = CreateSchema();
    if (!schemaOk_) {
        if (err) *err = err_;
        return false;
    }
    started_ = false;
    curMinute_ = curHour_ = curDay_ = 0;
    minDelta_ = Totals();
    hourDelta_ = Totals();
    lastTotals_ = Totals();
    pendingApps_.clear();
    pendingTargets_.clear();
    pendingPorts_.clear();
    pendingPairs_.clear();
    pendingAppPorts_.clear();
    pendingConns_.clear();
    lastApps_.clear();
    lastTargets_.clear();
    lastPorts_.clear();
    lastPairs_.clear();
    lastAppPorts_.clear();
    appIds_.clear();
    targetIds_.clear();
    return true;
}

bool HistoryDb::CreateSchema() {
    if (!Exec(kSchemaSql)) return false;
    return true;
}

void HistoryDb::Close() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    schemaOk_ = false;
    started_ = false;
}

std::int64_t HistoryDb::AppId(const std::string& path, const std::string& name) {
    std::string key = path.empty() ? name : path;
    for (char& c : key)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    auto it = appIds_.find(key);
    if (it != appIds_.end()) return it->second;
    std::int64_t id = 0;
    {
        Stmt q(db_, "SELECT id FROM app WHERE path=?1");
        q.BindText(1, key);
        if (q.Step()) id = q.ColI64(0);
    }
    if (id == 0) {
        Stmt ins(db_, "INSERT OR IGNORE INTO app(name,path) VALUES(?1,?2)");
        ins.BindText(1, name);
        ins.BindText(2, key);
        ins.Done();
        Stmt q(db_, "SELECT id FROM app WHERE path=?1");
        q.BindText(1, key);
        if (q.Step()) id = q.ColI64(0);
    }
    if (id != 0) appIds_[key] = id;
    return id;
}

std::int64_t HistoryDb::TargetId(const std::string& ip, const std::string& host) {
    auto it = targetIds_.find(ip);
    if (it != targetIds_.end()) {
        if (!host.empty()) {
            Stmt up(db_, "UPDATE target SET host=?1 WHERE id=?2 AND host<>?1");
            up.BindText(1, host);
            up.BindI64(2, it->second);
            up.Done();
        }
        return it->second;
    }
    std::int64_t id = 0;
    {
        Stmt q(db_, "SELECT id FROM target WHERE ip=?1");
        q.BindText(1, ip);
        if (q.Step()) id = q.ColI64(0);
    }
    if (id == 0) {
        Stmt ins(db_, "INSERT OR IGNORE INTO target(ip,host) VALUES(?1,?2)");
        ins.BindText(1, ip);
        ins.BindText(2, host);
        ins.Done();
        Stmt q(db_, "SELECT id FROM target WHERE ip=?1");
        q.BindText(1, ip);
        if (q.Step()) id = q.ColI64(0);
    } else if (!host.empty()) {
        Stmt up(db_, "UPDATE target SET host=?1 WHERE id=?2 AND host<>?1");
        up.BindText(1, host);
        up.BindI64(2, id);
        up.Done();
    }
    if (id != 0) targetIds_[ip] = id;
    return id;
}

std::int64_t HistoryDb::FindAppId(const std::string& ident) const {
    if (!db_ || !schemaOk_ || ident.empty()) return 0;
    const std::string low = LowerCopy(ident);
    Stmt q(db_, "SELECT id FROM app WHERE lower(path)=?1 OR lower(name)=?1 LIMIT 1");
    q.BindText(1, low);
    return q.Step() ? q.ColI64(0) : 0;
}

std::int64_t HistoryDb::FindTargetId(const std::string& ip) const {
    if (!db_ || !schemaOk_ || ip.empty()) return 0;
    Stmt q(db_, "SELECT id FROM target WHERE ip=?1 LIMIT 1");
    q.BindText(1, ip);
    return q.Step() ? q.ColI64(0) : 0;
}

void HistoryDb::Sample(std::uint64_t nowMs, const TrafficStore& traffic) {
    if (!db_ || !schemaOk_) return;
    // 注意：调用方传入的 nowMs 是单调时钟（开机毫秒），不能用来做日期键；
    // 历史分桶必须使用系统墙上时间，才能跨重启对齐到真实的分钟/小时/天。
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t minuteKey = sec / 60;
    const std::int64_t hourKey = sec / 3600;
    const std::int64_t dayKey = LocalDayKey(sec);

    Totals cur;
    cur.rx = traffic.TotalRx();
    cur.tx = traffic.TotalTx();
    cur.tcpRx = traffic.TcpRx();
    cur.tcpTx = traffic.TcpTx();
    cur.udpRx = traffic.UdpRx();
    cur.udpTx = traffic.UdpTx();
    cur.denied = traffic.DeniedFlows();

    if (!started_) {
        started_ = true;
        curMinute_ = minuteKey;
        curHour_ = hourKey;
        curDay_ = dayKey;
        lastTotals_ = cur;
        sampleMs_ = nowMs;
        return;
    }
    sampleMs_ = nowMs;

    // 周期切换（顺序：分钟 → 小时 → 天；先写出旧周期数据再切换键）。
    if (dayKey != curDay_) {
        FlushMinute(false);
        if (hourDelta_.rx || hourDelta_.tx || hourDelta_.denied) {
            Stmt q(db_, "INSERT INTO hour(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied)"
                        " VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                        " ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                        " tcp_rx=tcp_rx+excluded.tcp_rx, tcp_tx=tcp_tx+excluded.tcp_tx,"
                        " udp_rx=udp_rx+excluded.udp_rx, udp_tx=udp_tx+excluded.udp_tx,"
                        " denied=denied+excluded.denied");
            q.BindI64(1, curHour_);
            q.BindI64(2, static_cast<std::int64_t>(hourDelta_.rx));
            q.BindI64(3, static_cast<std::int64_t>(hourDelta_.tx));
            q.BindI64(4, static_cast<std::int64_t>(hourDelta_.tcpRx));
            q.BindI64(5, static_cast<std::int64_t>(hourDelta_.tcpTx));
            q.BindI64(6, static_cast<std::int64_t>(hourDelta_.udpRx));
            q.BindI64(7, static_cast<std::int64_t>(hourDelta_.udpTx));
            q.BindI64(8, static_cast<std::int64_t>(hourDelta_.denied));
            q.Done();
            hourDelta_ = Totals();
        }
        RollDay(dayKey);
    } else if (hourKey != curHour_) {
        FlushMinute(false);
        if (hourDelta_.rx || hourDelta_.tx || hourDelta_.denied) {
            Stmt q(db_, "INSERT INTO hour(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied)"
                        " VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                        " ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                        " tcp_rx=tcp_rx+excluded.tcp_rx, tcp_tx=tcp_tx+excluded.tcp_tx,"
                        " udp_rx=udp_rx+excluded.udp_rx, udp_tx=udp_tx+excluded.udp_tx,"
                        " denied=denied+excluded.denied");
            q.BindI64(1, curHour_);
            q.BindI64(2, static_cast<std::int64_t>(hourDelta_.rx));
            q.BindI64(3, static_cast<std::int64_t>(hourDelta_.tx));
            q.BindI64(4, static_cast<std::int64_t>(hourDelta_.tcpRx));
            q.BindI64(5, static_cast<std::int64_t>(hourDelta_.tcpTx));
            q.BindI64(6, static_cast<std::int64_t>(hourDelta_.udpRx));
            q.BindI64(7, static_cast<std::int64_t>(hourDelta_.udpTx));
            q.BindI64(8, static_cast<std::int64_t>(hourDelta_.denied));
            q.Done();
            hourDelta_ = Totals();
        }
        curHour_ = hourKey;
    } else if (minuteKey != curMinute_) {
        FlushMinute(false);
        curMinute_ = minuteKey;
    }

    // 总量增量（会话计数器被 Reset 时重新开始计增量，不清历史）。
    const bool reset = (cur.rx < lastTotals_.rx) || (cur.tx < lastTotals_.tx) ||
                       (cur.denied < lastTotals_.denied);
    if (reset) {
        lastApps_.clear();
        lastTargets_.clear();
        lastPorts_.clear();
        lastPairs_.clear();
        lastAppPorts_.clear();
    }
    Totals d;
    auto diff = [](std::uint64_t c, std::uint64_t l) -> std::uint64_t { return c >= l ? c - l : c; };
    d.rx = diff(cur.rx, lastTotals_.rx);
    d.tx = diff(cur.tx, lastTotals_.tx);
    d.tcpRx = diff(cur.tcpRx, lastTotals_.tcpRx);
    d.tcpTx = diff(cur.tcpTx, lastTotals_.tcpTx);
    d.udpRx = diff(cur.udpRx, lastTotals_.udpRx);
    d.udpTx = diff(cur.udpTx, lastTotals_.udpTx);
    d.denied = diff(cur.denied, lastTotals_.denied);
    lastTotals_ = cur;
    minDelta_.rx += d.rx;
    minDelta_.tx += d.tx;
    minDelta_.tcpRx += d.tcpRx;
    minDelta_.tcpTx += d.tcpTx;
    minDelta_.udpRx += d.udpRx;
    minDelta_.udpTx += d.udpTx;
    minDelta_.denied += d.denied;
    hourDelta_.rx += d.rx;
    hourDelta_.tx += d.tx;
    hourDelta_.tcpRx += d.tcpRx;
    hourDelta_.tcpTx += d.tcpTx;
    hourDelta_.udpRx += d.udpRx;
    hourDelta_.udpTx += d.udpTx;
    hourDelta_.denied += d.denied;

    // 应用 / 目标 / 端口增量。
    std::vector<TrafficAppRow> apps;
    traffic.CollectApps(&apps);
    for (const TrafficAppRow& r : apps) {
        const std::string key = r.path.empty() ? r.name : r.path;
        LastEnt& last = lastApps_[key];
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        last.name = r.name;
        last.path = r.path;
        if (r.topPort != 0) last.port = r.topPort;
        if (drx || dtx || dden) {
            EntDelta& e = pendingApps_[key];
            e.name = r.name;
            e.path = r.path;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.topPort != 0) e.port = r.topPort;
        }
    }
    std::vector<TrafficIpRow> ips;
    traffic.CollectIps(&ips);
    for (const TrafficIpRow& r : ips) {
        LastEnt& last = lastTargets_[r.ip];
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        last.host = r.host;
        if (r.topPort != 0) last.port = r.topPort;
        if (drx || dtx || dden) {
            EntDelta& e = pendingTargets_[r.ip];
            e.host = r.host;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.topPort != 0) e.port = r.topPort;
        }
    }
    std::vector<TrafficPortRow> ports;
    traffic.CollectPorts(&ports);
    for (const TrafficPortRow& r : ports) {
        LastEnt& last = lastPorts_[r.port];
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        if (drx || dtx || dden) {
            EntDelta& e = pendingPorts_[r.port];
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            e.port = r.port;
        }
    }
    // (应用, 目标 IP) 增量。
    std::vector<TrafficPairFlat> pairs;
    traffic.CollectPairs(&pairs);
    for (const TrafficPairFlat& r : pairs) {
        const std::string key = r.appKey + "|" + r.ipStr;
        LastEnt& last = lastPairs_[key];
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        last.name = r.appName;
        last.path = r.appPath;
        last.host = r.host;
        if (r.rport != 0) last.port = r.rport;
        if (drx || dtx || dden) {
            PairDelta& e = pendingPairs_[key];
            e.appKey = r.appKey;
            e.appName = r.appName;
            e.appPath = r.appPath;
            e.ip = r.ipStr;
            e.host = r.host;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.rport != 0) e.port = r.rport;
        }
    }
    // (应用, 端口) 增量（字节累计，记入 rx 列）。
    std::vector<TrafficAppPortFlat> aport;
    traffic.CollectAppPorts(&aport);
    for (const TrafficAppPortFlat& r : aport) {
        const std::string key = r.appKey + "|" + std::to_string(r.port);
        LastEnt& last = lastAppPorts_[key];
        const std::uint64_t db = diff(r.bytes, last.rx);
        last.rx = r.bytes;
        last.name = r.appName;
        last.path = r.appPath;
        if (db) {
            AppPortDelta& e = pendingAppPorts_[key];
            e.appKey = r.appKey;
            e.appName = r.appName;
            e.appPath = r.appPath;
            e.port = r.port;
            e.rx += db;
        }
    }
}

void HistoryDb::FlushMinute(bool /*force*/) {
    if (!db_ || !schemaOk_) return;
    if (minDelta_.rx || minDelta_.tx || minDelta_.tcpRx || minDelta_.tcpTx || minDelta_.udpRx ||
        minDelta_.udpTx || minDelta_.denied) {
        auto upsert = [&](const char* table) {
            std::string sql = std::string("INSERT INTO ") + table +
                              "(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied)"
                              " VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                              " ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                              " tcp_rx=tcp_rx+excluded.tcp_rx, tcp_tx=tcp_tx+excluded.tcp_tx,"
                              " udp_rx=udp_rx+excluded.udp_rx, udp_tx=udp_tx+excluded.udp_tx,"
                              " denied=denied+excluded.denied";
            Stmt q(db_, sql.c_str());
            q.BindI64(1, std::string(table) == "minute" ? curMinute_ : curDay_);
            q.BindI64(2, static_cast<std::int64_t>(minDelta_.rx));
            q.BindI64(3, static_cast<std::int64_t>(minDelta_.tx));
            q.BindI64(4, static_cast<std::int64_t>(minDelta_.tcpRx));
            q.BindI64(5, static_cast<std::int64_t>(minDelta_.tcpTx));
            q.BindI64(6, static_cast<std::int64_t>(minDelta_.udpRx));
            q.BindI64(7, static_cast<std::int64_t>(minDelta_.udpTx));
            q.BindI64(8, static_cast<std::int64_t>(minDelta_.denied));
            q.Done();
        };
        upsert("minute");
        upsert("day");
        minDelta_ = Totals();
    }
    if (pendingApps_.empty() && pendingTargets_.empty() && pendingPorts_.empty() &&
        pendingPairs_.empty() && pendingAppPorts_.empty() && pendingConns_.empty())
        return;
    Exec("BEGIN IMMEDIATE;");
    for (const auto& kv : pendingApps_) {
        const std::int64_t id = AppId(kv.second.path, kv.second.name);
        if (id == 0) continue;
        Stmt q(db_, "INSERT INTO app_day(day,app_id,rx,tx,denied,top_port) VALUES(?1,?2,?3,?4,?5,?6)"
                    " ON CONFLICT(day,app_id) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                    " denied=denied+excluded.denied, top_port=excluded.top_port");
        q.BindI64(1, curDay_);
        q.BindI64(2, id);
        q.BindI64(3, static_cast<std::int64_t>(kv.second.rx));
        q.BindI64(4, static_cast<std::int64_t>(kv.second.tx));
        q.BindI64(5, static_cast<std::int64_t>(kv.second.denied));
        q.BindI64(6, kv.second.port);
        q.Done();
    }
    for (const auto& kv : pendingTargets_) {
        const std::int64_t id = TargetId(kv.first, kv.second.host);
        if (id == 0) continue;
        Stmt q(db_, "INSERT INTO target_day(day,target_id,rx,tx,denied,top_port) VALUES(?1,?2,?3,?4,?5,?6)"
                    " ON CONFLICT(day,target_id) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                    " denied=denied+excluded.denied, top_port=excluded.top_port");
        q.BindI64(1, curDay_);
        q.BindI64(2, id);
        q.BindI64(3, static_cast<std::int64_t>(kv.second.rx));
        q.BindI64(4, static_cast<std::int64_t>(kv.second.tx));
        q.BindI64(5, static_cast<std::int64_t>(kv.second.denied));
        q.BindI64(6, kv.second.port);
        q.Done();
    }
    for (const auto& kv : pendingPorts_) {
        Stmt q(db_, "INSERT INTO port_day(day,port,rx,tx,denied,apps) VALUES(?1,?2,?3,?4,?5,?6)"
                    " ON CONFLICT(day,port) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                    " denied=denied+excluded.denied, apps=excluded.apps");
        q.BindI64(1, curDay_);
        q.BindI64(2, static_cast<std::int64_t>(kv.first));
        q.BindI64(3, static_cast<std::int64_t>(kv.second.rx));
        q.BindI64(4, static_cast<std::int64_t>(kv.second.tx));
        q.BindI64(5, static_cast<std::int64_t>(kv.second.denied));
        q.BindI64(6, 1);
        q.Done();
    }
    for (const auto& kv : pendingAppPorts_) {
        const std::int64_t id = AppId(kv.second.appPath, kv.second.appName);
        if (id == 0) continue;
        Stmt q(db_, "INSERT INTO app_port_day(day,app_id,port,rx,tx,denied) VALUES(?1,?2,?3,?4,?5,?6)"
                    " ON CONFLICT(day,app_id,port) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                    " denied=denied+excluded.denied");
        q.BindI64(1, curDay_);
        q.BindI64(2, id);
        q.BindI64(3, static_cast<std::int64_t>(kv.second.port));
        q.BindI64(4, static_cast<std::int64_t>(kv.second.rx));
        q.BindI64(5, static_cast<std::int64_t>(kv.second.tx));
        q.BindI64(6, static_cast<std::int64_t>(kv.second.denied));
        q.Done();
    }
    for (const auto& kv : pendingPairs_) {
        const std::int64_t aid = AppId(kv.second.appPath, kv.second.appName);
        const std::int64_t tid = TargetId(kv.second.ip, kv.second.host);
        if (aid == 0 || tid == 0) continue;
        Stmt q(db_, "INSERT INTO app_target_day(day,app_id,target_id,rx,tx,denied,top_port)"
                    " VALUES(?1,?2,?3,?4,?5,?6,?7)"
                    " ON CONFLICT(day,app_id,target_id) DO UPDATE SET rx=rx+excluded.rx,"
                    " tx=tx+excluded.tx, denied=denied+excluded.denied, top_port=excluded.top_port");
        q.BindI64(1, curDay_);
        q.BindI64(2, aid);
        q.BindI64(3, tid);
        q.BindI64(4, static_cast<std::int64_t>(kv.second.rx));
        q.BindI64(5, static_cast<std::int64_t>(kv.second.tx));
        q.BindI64(6, static_cast<std::int64_t>(kv.second.denied));
        q.BindI64(7, static_cast<std::int64_t>(kv.second.port));
        q.Done();
    }
    for (const auto& kv : pendingConns_) {
        const ConnDelta& e = kv.second;
        const std::int64_t aid = AppId(e.appPath, e.appName);
        const std::int64_t tid = TargetId(e.ip, e.host);
        if (aid == 0 || tid == 0) continue;
        Stmt q(db_, "INSERT INTO conn_log(minute,app_id,target_id,port,proto,count,last_ts)"
                    " VALUES(?1,?2,?3,?4,?5,?6,?7)"
                    " ON CONFLICT(minute,app_id,target_id,port,proto) DO UPDATE SET"
                    " count=count+excluded.count, last_ts=MAX(last_ts,excluded.last_ts)");
        q.BindI64(1, e.minute);
        q.BindI64(2, aid);
        q.BindI64(3, tid);
        q.BindI64(4, e.port);
        q.BindI64(5, e.proto);
        q.BindI64(6, e.count);
        q.BindI64(7, e.lastTs);
        q.Done();
    }
    Exec("COMMIT;");
    pendingApps_.clear();
    pendingTargets_.clear();
    pendingPorts_.clear();
    pendingPairs_.clear();
    pendingAppPorts_.clear();
    pendingConns_.clear();
}

void HistoryDb::RollDay(std::int64_t newDay) {
    if (!db_ || !schemaOk_) return;
    // 对刚结束的一天做 Top-N 裁剪，避免长尾实体无限累积。
    Exec("BEGIN IMMEDIATE;");
    auto trim = [&](const char* table, const char* idCol, int topN) {
        char sql[512];
        std::snprintf(sql, sizeof(sql),
                      "DELETE FROM %s WHERE day=?1 AND %s NOT IN (SELECT %s FROM %s WHERE day=?1"
                      " ORDER BY (rx+tx) DESC LIMIT %d);",
                      table, idCol, idCol, table, topN);
        Stmt q(db_, sql);
        q.BindI64(1, curDay_);
        q.Done();
    };
    trim("app_day", "app_id", kTopAppsPerDay);
    trim("target_day", "target_id", kTopTargetsPerDay);
    trim("port_day", "port", kTopPortsPerDay);
    // 关联表按 (rx+tx) 裁剪：每天最多保留 Top 64 个 (应用,目标) 对与每应用 Top 8 端口。
    {
        Stmt q(db_, "DELETE FROM app_target_day WHERE day=?1 AND (SELECT COUNT(*) FROM app_target_day b"
                    " WHERE b.day=?1 AND (b.rx+b.tx) > (app_target_day.rx+app_target_day.tx)) >= 64");
        q.BindI64(1, curDay_);
        q.Done();
    }
    {
        Stmt q(db_, "DELETE FROM app_port_day WHERE day=?1 AND (SELECT COUNT(*) FROM app_port_day b"
                    " WHERE b.day=?1 AND b.app_id=app_port_day.app_id AND"
                    " (b.rx+b.tx) > (app_port_day.rx+app_port_day.tx)) >= 8");
        q.BindI64(1, curDay_);
        q.Done();
    }
    Exec("COMMIT;");
    curDay_ = newDay;
    Prune();
}

void HistoryDb::Prune() {
    if (!db_ || !schemaOk_) return;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t minuteCut = sec / 60 - static_cast<std::int64_t>(kMinuteKeepDays) * 1440;
    const std::int64_t hourCut = sec / 3600 - static_cast<std::int64_t>(kHourKeepDays) * 24;
    const std::int64_t dayCut20 = curDay_ - static_cast<std::int64_t>(kDayKeepYears) * 365;
    const std::int64_t dayCut10 = curDay_ - static_cast<std::int64_t>(kTargetKeepYears) * 365;
    Exec("BEGIN IMMEDIATE;");
    auto del = [&](const char* sql, std::int64_t cut) {
        Stmt q(db_, sql);
        q.BindI64(1, cut);
        q.Done();
    };
    del("DELETE FROM minute WHERE ts<?1;", minuteCut);
    del("DELETE FROM hour WHERE ts<?1;", hourCut);
    del("DELETE FROM day WHERE ts<?1;", dayCut20);
    del("DELETE FROM app_day WHERE day<?1;", dayCut20);
    del("DELETE FROM target_day WHERE day<?1;", dayCut10);
    del("DELETE FROM port_day WHERE day<?1;", dayCut20);
    del("DELETE FROM app_target_day WHERE day<?1;", dayCut10);
    del("DELETE FROM app_port_day WHERE day<?1;", dayCut10);
    del("DELETE FROM conn_log WHERE minute<?1;",
        sec / 60 - static_cast<std::int64_t>(kConnKeepDays) * 1440);
    // 清理已不再被引用的应用/目标登记项（保留仍被引用的）。
    Exec("DELETE FROM app WHERE id NOT IN (SELECT DISTINCT app_id FROM app_day)"
         " AND id NOT IN (SELECT DISTINCT app_id FROM app_target_day)"
         " AND id NOT IN (SELECT DISTINCT app_id FROM conn_log);");
    Exec("DELETE FROM target WHERE id NOT IN (SELECT DISTINCT target_id FROM target_day)"
         " AND id NOT IN (SELECT DISTINCT target_id FROM app_target_day)"
         " AND id NOT IN (SELECT DISTINCT target_id FROM conn_log);");
    Exec("COMMIT;");
    appIds_.clear();
    targetIds_.clear();
    Exec("PRAGMA incremental_vacuum(200);");
}

void HistoryDb::Flush() {
    if (!db_ || !schemaOk_ || !started_) return;
    FlushMinute(false);
    if (hourDelta_.rx || hourDelta_.tx || hourDelta_.denied) {
        Stmt q(db_, "INSERT INTO hour(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied)"
                    " VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                    " ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
                    " tcp_rx=tcp_rx+excluded.tcp_rx, tcp_tx=tcp_tx+excluded.tcp_tx,"
                    " udp_rx=udp_rx+excluded.udp_rx, udp_tx=udp_tx+excluded.udp_tx,"
                    " denied=denied+excluded.denied");
        q.BindI64(1, curHour_);
        q.BindI64(2, static_cast<std::int64_t>(hourDelta_.rx));
        q.BindI64(3, static_cast<std::int64_t>(hourDelta_.tx));
        q.BindI64(4, static_cast<std::int64_t>(hourDelta_.tcpRx));
        q.BindI64(5, static_cast<std::int64_t>(hourDelta_.tcpTx));
        q.BindI64(6, static_cast<std::int64_t>(hourDelta_.udpRx));
        q.BindI64(7, static_cast<std::int64_t>(hourDelta_.udpTx));
        q.BindI64(8, static_cast<std::int64_t>(hourDelta_.denied));
        q.Done();
        hourDelta_ = Totals();
    }
}

std::uint64_t HistoryDb::FileBytes() const {
    if (file_.empty()) return 0;
    std::error_code ec;
    const auto sz = std::filesystem::file_size(file_, ec);
    return ec ? 0ull : static_cast<std::uint64_t>(sz);
}

HistorySummary HistoryDb::Summary() const {
    HistorySummary s;
    if (!db_ || !schemaOk_) return s;
    s.ready = true;
    s.dbBytes = FileBytes();
    const std::int64_t today = LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
    {
        Stmt q(db_, "SELECT COUNT(*), COALESCE(MIN(ts),0), COALESCE(MAX(ts),0),"
                    " COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0) FROM day");
        if (q.Step()) {
            s.days = static_cast<std::uint32_t>(q.ColI64(0));
            s.oldestDay = q.ColI64(1);
            s.newestDay = q.ColI64(2);
            s.totalRx = static_cast<std::uint64_t>(q.ColI64(3));
            s.totalTx = static_cast<std::uint64_t>(q.ColI64(4));
            s.totalDenied = static_cast<std::uint64_t>(q.ColI64(5));
        }
    }
    auto sumDays = [&](std::int64_t fromDay, std::uint64_t* rx, std::uint64_t* tx) {
        Stmt q(db_, "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM day WHERE ts>=?1");
        q.BindI64(1, fromDay);
        if (q.Step()) {
            *rx = static_cast<std::uint64_t>(q.ColI64(0));
            *tx = static_cast<std::uint64_t>(q.ColI64(1));
        }
    };
    {
        Stmt q(db_, "SELECT rx,tx,denied FROM day WHERE ts=?1");
        q.BindI64(1, today);
        if (q.Step()) {
            s.todayRx = static_cast<std::uint64_t>(q.ColI64(0));
            s.todayTx = static_cast<std::uint64_t>(q.ColI64(1));
            s.todayDenied = static_cast<std::uint64_t>(q.ColI64(2));
        }
    }
    sumDays(today - 6, &s.weekRx, &s.weekTx);
    sumDays(today - 29, &s.monthRx, &s.monthTx);
    // 当前分钟尚未落盘的增量也计入今日/近 7 天/近 30 天，界面无需等满一分钟才显示。
    if (started_ && curDay_ == today && (minDelta_.rx || minDelta_.tx || minDelta_.denied)) {
        s.todayRx += minDelta_.rx;
        s.todayTx += minDelta_.tx;
        s.todayDenied += minDelta_.denied;
        s.weekRx += minDelta_.rx;
        s.weekTx += minDelta_.tx;
        s.monthRx += minDelta_.rx;
        s.monthTx += minDelta_.tx;
        s.totalRx += minDelta_.rx;
        s.totalTx += minDelta_.tx;
        s.totalDenied += minDelta_.denied;
        if (s.newestDay < today) s.days += 1;
    }
    auto cnt = [&](const char* table) -> std::uint64_t {
        Stmt q(db_, (std::string("SELECT COUNT(*) FROM ") + table).c_str());
        return q.Step() ? static_cast<std::uint64_t>(q.ColI64(0)) : 0ull;
    };
    s.appRows = cnt("app_day");
    s.targetRows = cnt("target_day");
    s.portRows = cnt("port_day");
    return s;
}

bool HistoryDb::QueryDays(int days, std::vector<HistoryDayPoint>* out) const {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (days < 1) days = 1;
    if (days > 366) days = 366;
    Stmt q(db_, "SELECT ts,rx,tx FROM day ORDER BY ts DESC LIMIT ?1");
    q.BindI64(1, days);
    while (q.Step()) {
        HistoryDayPoint p;
        p.day = q.ColI64(0);
        p.rx = static_cast<std::uint64_t>(q.ColI64(1));
        p.tx = static_cast<std::uint64_t>(q.ColI64(2));
        out->push_back(p);
    }
    std::reverse(out->begin(), out->end());
    // 今日尚未落盘的增量补成最后一个点，趋势图实时更新。
    const std::int64_t today = LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
    if (started_ && curDay_ == today && (minDelta_.rx || minDelta_.tx)) {
        if (out->empty() || out->back().day < today) {
            out->push_back(HistoryDayPoint{ today, minDelta_.rx, minDelta_.tx });
        } else {
            out->back().rx += minDelta_.rx;
            out->back().tx += minDelta_.tx;
        }
        while (static_cast<int>(out->size()) > days) out->erase(out->begin());
    }
    return true;
}

bool HistoryDb::QueryAppDays(const std::string& ident, int days,
                             std::vector<HistoryDayPoint>* out) const {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_ || ident.empty()) return false;
    if (days < 1) days = 1;
    if (days > 366) days = 366;
    std::string low = ident;
    for (char& c : low)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    std::int64_t id = 0;
    {
        Stmt q(db_, "SELECT id FROM app WHERE lower(path)=?1 OR lower(name)=?1 LIMIT 1");
        q.BindText(1, low);
        if (q.Step()) id = q.ColI64(0);
    }
    if (id == 0) return false;
    Stmt q(db_, "SELECT day,rx,tx FROM app_day WHERE app_id=?1 ORDER BY day DESC LIMIT ?2");
    q.BindI64(1, id);
    q.BindI64(2, days);
    while (q.Step()) {
        HistoryDayPoint p;
        p.day = q.ColI64(0);
        p.rx = static_cast<std::uint64_t>(q.ColI64(1));
        p.tx = static_cast<std::uint64_t>(q.ColI64(2));
        out->push_back(p);
    }
    std::reverse(out->begin(), out->end());
    return true;
}

bool HistoryDb::QueryAppTotals(int limit, Period period, std::vector<HistoryAppTotal>* out) {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (limit < 1) limit = 1;
    if (limit > 1024) limit = 1024;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    Stmt q(db_,
           "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
           " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
           " COALESCE((SELECT d2.top_port FROM app_day d2 WHERE d2.app_id=d.app_id AND d2.day>=?2"
           " ORDER BY d2.day DESC LIMIT 1),0)"
           " FROM app_day d JOIN app a ON a.id=d.app_id WHERE d.day>=?2"
           " GROUP BY d.app_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?1");
    q.BindI64(1, limit);
    q.BindI64(2, fromDay);
    while (q.Step()) {
        HistoryAppTotal t;
        t.name = q.ColText(0);
        t.path = q.ColText(1);
        t.rx = static_cast<std::uint64_t>(q.ColI64(2));
        t.tx = static_cast<std::uint64_t>(q.ColI64(3));
        t.denied = static_cast<std::uint64_t>(q.ColI64(4));
        t.lastDay = q.ColI64(5);
        const std::int64_t port = q.ColI64(6);
        t.topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
        out->push_back(std::move(t));
    }
    // 合并尚未落盘的当前分钟增量。
    for (const auto& kv : pendingApps_) {
        const EntDelta& e = kv.second;
        const std::string key = LowerCopy(e.path.empty() ? e.name : e.path);
        bool found = false;
        for (HistoryAppTotal& t : *out) {
            if (LowerCopy(t.path.empty() ? t.name : t.path) != key) continue;
            t.rx += e.rx;
            t.tx += e.tx;
            t.denied += e.denied;
            if (e.port != 0) t.topPort = e.port;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryAppTotal t;
            t.name = e.name;
            t.path = e.path;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            out->push_back(std::move(t));
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryAppTotal& a, const HistoryAppTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryTargetTotals(int limit, Period period,
                                  std::vector<HistoryTargetTotal>* out) {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (limit < 1) limit = 1;
    if (limit > 1024) limit = 1024;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    Stmt q(db_,
           "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
           " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
           " COALESCE((SELECT d2.top_port FROM target_day d2 WHERE d2.target_id=d.target_id"
           " AND d2.day>=?2 ORDER BY d2.day DESC LIMIT 1),0)"
           " FROM target_day d JOIN target t ON t.id=d.target_id WHERE d.day>=?2"
           " GROUP BY d.target_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?1");
    q.BindI64(1, limit);
    q.BindI64(2, fromDay);
    while (q.Step()) {
        HistoryTargetTotal t;
        t.ip = q.ColText(0);
        t.host = q.ColText(1);
        t.rx = static_cast<std::uint64_t>(q.ColI64(2));
        t.tx = static_cast<std::uint64_t>(q.ColI64(3));
        t.denied = static_cast<std::uint64_t>(q.ColI64(4));
        t.lastDay = q.ColI64(5);
        const std::int64_t port = q.ColI64(6);
        t.topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
        out->push_back(std::move(t));
    }
    for (const auto& kv : pendingTargets_) {
        const EntDelta& e = kv.second;
        bool found = false;
        for (HistoryTargetTotal& t : *out) {
            if (t.ip != kv.first) continue;
            t.rx += e.rx;
            t.tx += e.tx;
            t.denied += e.denied;
            if (e.port != 0) t.topPort = e.port;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryTargetTotal t;
            t.ip = kv.first;
            t.host = e.host;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            out->push_back(std::move(t));
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryTargetTotal& a, const HistoryTargetTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryAppTotal(const std::string& ident, Period period, HistoryAppTotal* out) {
    if (!out || ident.empty()) return false;
    *out = HistoryAppTotal();
    bool found = false;
    if (db_ && schemaOk_) {
        const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
        const std::int64_t fromDay = PeriodStartDay(period, sec);
        const std::int64_t today = LocalDayKey(sec);
        const std::int64_t id = FindAppId(ident);
        if (id != 0) {
            Stmt q(db_,
                   "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
                   " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
                   " COALESCE((SELECT d2.top_port FROM app_day d2 WHERE d2.app_id=a.id AND d2.day>=?2"
                   " ORDER BY d2.day DESC LIMIT 1),0)"
                   " FROM app_day d JOIN app a ON a.id=d.app_id WHERE d.app_id=?1 AND d.day>=?2"
                   " GROUP BY a.id LIMIT 1");
            q.BindI64(1, id);
            q.BindI64(2, fromDay);
            if (q.Step()) {
                out->name = q.ColText(0);
                out->path = q.ColText(1);
                out->rx = static_cast<std::uint64_t>(q.ColI64(2));
                out->tx = static_cast<std::uint64_t>(q.ColI64(3));
                out->denied = static_cast<std::uint64_t>(q.ColI64(4));
                out->lastDay = q.ColI64(5);
                const std::int64_t port = q.ColI64(6);
                out->topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
                found = true;
            }
        }
        const std::string low = LowerCopy(ident);
        for (const auto& kv : pendingApps_) {
            const EntDelta& e = kv.second;
            const std::string pkey = LowerCopy(e.path.empty() ? e.name : e.path);
            if (pkey != low && LowerCopy(e.name) != low) continue;
            if (!found) {
                out->name = e.name;
                out->path = e.path;
                found = true;
            }
            out->rx += e.rx;
            out->tx += e.tx;
            out->denied += e.denied;
            if (e.port != 0) out->topPort = e.port;
            if (out->lastDay < today) out->lastDay = today;
        }
    }
    return found;
}

bool HistoryDb::QueryTargetTotal(const std::string& ip, Period period, HistoryTargetTotal* out) {
    if (!out || ip.empty()) return false;
    *out = HistoryTargetTotal();
    bool found = false;
    if (db_ && schemaOk_) {
        const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
        const std::int64_t fromDay = PeriodStartDay(period, sec);
        const std::int64_t today = LocalDayKey(sec);
        const std::int64_t id = FindTargetId(ip);
        if (id != 0) {
            Stmt q(db_,
                   "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
                   " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
                   " COALESCE((SELECT d2.top_port FROM target_day d2 WHERE d2.target_id=t.id"
                   " AND d2.day>=?2 ORDER BY d2.day DESC LIMIT 1),0)"
                   " FROM target_day d JOIN target t ON t.id=d.target_id"
                   " WHERE d.target_id=?1 AND d.day>=?2 GROUP BY t.id LIMIT 1");
            q.BindI64(1, id);
            q.BindI64(2, fromDay);
            if (q.Step()) {
                out->ip = q.ColText(0);
                out->host = q.ColText(1);
                out->rx = static_cast<std::uint64_t>(q.ColI64(2));
                out->tx = static_cast<std::uint64_t>(q.ColI64(3));
                out->denied = static_cast<std::uint64_t>(q.ColI64(4));
                out->lastDay = q.ColI64(5);
                const std::int64_t port = q.ColI64(6);
                out->topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
                found = true;
            }
        }
        auto it = pendingTargets_.find(ip);
        if (it != pendingTargets_.end()) {
            const EntDelta& e = it->second;
            if (!found) {
                out->ip = ip;
                out->host = e.host;
                found = true;
            }
            out->rx += e.rx;
            out->tx += e.tx;
            out->denied += e.denied;
            if (e.port != 0) out->topPort = e.port;
            if (out->lastDay < today) out->lastDay = today;
        }
    }
    return found;
}

bool HistoryDb::QueryPortTotals(int limit, Period period, std::vector<HistoryPortTotal>* out) {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (limit < 1) limit = 1;
    if (limit > 256) limit = 256;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    Stmt q(db_,
           "SELECT port, COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0),"
           " COALESCE(MAX(day),0),"
           " COALESCE((SELECT COUNT(DISTINCT p.app_id) FROM app_port_day p"
           " WHERE p.port=port_day.port AND p.day>=?2),0)"
           " FROM port_day WHERE day>=?2 GROUP BY port ORDER BY SUM(rx+tx) DESC LIMIT ?1");
    q.BindI64(1, limit);
    q.BindI64(2, fromDay);
    while (q.Step()) {
        HistoryPortTotal t;
        const std::int64_t port = q.ColI64(0);
        t.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
        t.rx = static_cast<std::uint64_t>(q.ColI64(1));
        t.tx = static_cast<std::uint64_t>(q.ColI64(2));
        t.denied = static_cast<std::uint64_t>(q.ColI64(3));
        t.lastDay = q.ColI64(4);
        t.apps = static_cast<std::uint32_t>(q.ColI64(5));
        out->push_back(t);
    }
    for (const auto& kv : pendingPorts_) {
        const EntDelta& e = kv.second;
        bool found = false;
        for (HistoryPortTotal& t : *out) {
            if (t.port != kv.first) continue;
            t.rx += e.rx;
            t.tx += e.tx;
            t.denied += e.denied;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryPortTotal t;
            t.port = kv.first;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.apps = 1;
            t.lastDay = today;
            out->push_back(t);
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryPortTotal& a, const HistoryPortTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryAppTargets(const std::string& ident, int limit, Period period,
                                std::vector<HistoryPairTotal>* out) {
    if (!out) return false;
    out->clear();
    if (ident.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 512) limit = 512;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::int64_t aid = FindAppId(ident);
    if (aid != 0) {
        Stmt q(db_,
               "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
               " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
               " COALESCE((SELECT d2.top_port FROM app_target_day d2 WHERE d2.app_id=d.app_id"
               " AND d2.target_id=d.target_id AND d2.day>=?3 ORDER BY d2.day DESC LIMIT 1),0)"
               " FROM app_target_day d JOIN target t ON t.id=d.target_id"
               " WHERE d.app_id=?1 AND d.day>=?3 GROUP BY d.target_id"
               " ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?2");
        q.BindI64(1, aid);
        q.BindI64(2, limit);
        q.BindI64(3, fromDay);
        while (q.Step()) {
            HistoryPairTotal t;
            t.ip = q.ColText(0);
            t.host = q.ColText(1);
            t.rx = static_cast<std::uint64_t>(q.ColI64(2));
            t.tx = static_cast<std::uint64_t>(q.ColI64(3));
            t.denied = static_cast<std::uint64_t>(q.ColI64(4));
            t.lastDay = q.ColI64(5);
            const std::int64_t port = q.ColI64(6);
            t.topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
            out->push_back(std::move(t));
        }
    }
    const std::string low = LowerCopy(ident);
    for (const auto& kv : pendingPairs_) {
        const PairDelta& e = kv.second;
        if (LowerCopy(e.appPath.empty() ? e.appName : e.appPath) != low &&
            LowerCopy(e.appName) != low && e.appKey != low)
            continue;
        bool found = false;
        for (HistoryPairTotal& t : *out) {
            if (t.ip != e.ip) continue;
            t.rx += e.rx;
            t.tx += e.tx;
            t.denied += e.denied;
            if (e.port != 0) t.topPort = e.port;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryPairTotal t;
            t.ip = e.ip;
            t.host = e.host;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            out->push_back(std::move(t));
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryPairTotal& a, const HistoryPairTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryTargetApps(const std::string& ip, int limit, Period period,
                                std::vector<HistoryAppRefTotal>* out) {
    if (!out) return false;
    out->clear();
    if (ip.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 512) limit = 512;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::int64_t tid = FindTargetId(ip);
    if (tid != 0) {
        Stmt q(db_,
               "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
               " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
               " COALESCE((SELECT d2.top_port FROM app_target_day d2 WHERE d2.app_id=d.app_id"
               " AND d2.target_id=d.target_id AND d2.day>=?3 ORDER BY d2.day DESC LIMIT 1),0)"
               " FROM app_target_day d JOIN app a ON a.id=d.app_id"
               " WHERE d.target_id=?1 AND d.day>=?3 GROUP BY d.app_id"
               " ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?2");
        q.BindI64(1, tid);
        q.BindI64(2, limit);
        q.BindI64(3, fromDay);
        while (q.Step()) {
            HistoryAppRefTotal t;
            t.name = q.ColText(0);
            t.path = q.ColText(1);
            t.rx = static_cast<std::uint64_t>(q.ColI64(2));
            t.tx = static_cast<std::uint64_t>(q.ColI64(3));
            t.denied = static_cast<std::uint64_t>(q.ColI64(4));
            t.lastDay = q.ColI64(5);
            const std::int64_t port = q.ColI64(6);
            t.topPort = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
            out->push_back(std::move(t));
        }
    }
    for (const auto& kv : pendingPairs_) {
        const PairDelta& e = kv.second;
        if (e.ip != ip) continue;
        bool found = false;
        for (HistoryAppRefTotal& t : *out) {
            if (LowerCopy(t.path.empty() ? t.name : t.path) !=
                LowerCopy(e.appPath.empty() ? e.appName : e.appPath))
                continue;
            t.rx += e.rx;
            t.tx += e.tx;
            t.denied += e.denied;
            if (e.port != 0) t.topPort = e.port;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryAppRefTotal t;
            t.name = e.appName;
            t.path = e.appPath;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            out->push_back(std::move(t));
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryAppRefTotal& a, const HistoryAppRefTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryAppPorts(const std::string& ident, int limit, Period period,
                              std::vector<HistoryPortBytes>* out) {
    if (!out) return false;
    out->clear();
    if (ident.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 64) limit = 64;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t aid = FindAppId(ident);
    if (aid != 0) {
        Stmt q(db_,
               "SELECT port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0) FROM app_port_day"
               " WHERE app_id=?1 AND day>=?3 GROUP BY port ORDER BY SUM(rx+tx) DESC LIMIT ?2");
        q.BindI64(1, aid);
        q.BindI64(2, limit);
        q.BindI64(3, fromDay);
        while (q.Step()) {
            HistoryPortBytes t;
            const std::int64_t port = q.ColI64(0);
            t.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
            t.rx = static_cast<std::uint64_t>(q.ColI64(1));
            t.denied = static_cast<std::uint64_t>(q.ColI64(2));
            out->push_back(t);
        }
        // 旧版历史库没有 app_port_day（升级前的数据）：退回用每日主端口 top_port 汇总，
        // 让历史应用也能看到端口记录（字节为对应日总流量的近似值）。
        if (out->empty()) {
            Stmt q2(db_, "SELECT top_port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0) FROM app_day"
                         " WHERE app_id=?1 AND day>=?3 AND top_port<>0"
                         " GROUP BY top_port ORDER BY SUM(rx+tx) DESC LIMIT ?2");
            q2.BindI64(1, aid);
            q2.BindI64(2, limit);
            q2.BindI64(3, fromDay);
            while (q2.Step()) {
                HistoryPortBytes t;
                const std::int64_t port = q2.ColI64(0);
                t.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
                t.rx = static_cast<std::uint64_t>(q2.ColI64(1));
                t.denied = static_cast<std::uint64_t>(q2.ColI64(2));
                if (t.port != 0) out->push_back(t);
            }
        }
    }
    const std::string low = LowerCopy(ident);
    for (const auto& kv : pendingAppPorts_) {
        const AppPortDelta& e = kv.second;
        if (LowerCopy(e.appPath.empty() ? e.appName : e.appPath) != low &&
            LowerCopy(e.appName) != low && e.appKey != low)
            continue;
        bool found = false;
        for (HistoryPortBytes& t : *out) {
            if (t.port != e.port) continue;
            t.rx += e.rx + e.tx;
            t.denied += e.denied;
            found = true;
            break;
        }
        if (!found) {
            HistoryPortBytes t;
            t.port = e.port;
            t.rx = e.rx + e.tx;
            t.denied = e.denied;
            out->push_back(t);
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryPortBytes& a, const HistoryPortBytes& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::QueryTargetPorts(const std::string& ip, int limit, Period period,
                                 std::vector<HistoryPortBytes>* out) {
    if (!out) return false;
    out->clear();
    if (ip.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 64) limit = 64;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(period, sec);
    const std::int64_t tid = FindTargetId(ip);
    if (tid != 0) {
        Stmt q(db_,
               "SELECT top_port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0)"
               " FROM app_target_day WHERE target_id=?1 AND day>=?3 AND top_port<>0"
               " GROUP BY top_port ORDER BY SUM(rx+tx) DESC LIMIT ?2");
        q.BindI64(1, tid);
        q.BindI64(2, limit);
        q.BindI64(3, fromDay);
        while (q.Step()) {
            HistoryPortBytes t;
            const std::int64_t port = q.ColI64(0);
            t.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
            t.rx = static_cast<std::uint64_t>(q.ColI64(1));
            t.denied = static_cast<std::uint64_t>(q.ColI64(2));
            out->push_back(t);
        }
    }
    for (const auto& kv : pendingPairs_) {
        const PairDelta& e = kv.second;
        if (e.ip != ip || e.port == 0) continue;
        bool found = false;
        for (HistoryPortBytes& t : *out) {
            if (t.port != e.port) continue;
            t.rx += e.rx + e.tx;
            t.denied += e.denied;
            found = true;
            break;
        }
        if (!found) {
            HistoryPortBytes t;
            t.port = e.port;
            t.rx = e.rx + e.tx;
            t.denied = e.denied;
            out->push_back(t);
        }
    }
    std::sort(out->begin(), out->end(), [](const HistoryPortBytes& a, const HistoryPortBytes& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(out->size()) > limit) out->resize(static_cast<std::size_t>(limit));
    return true;
}

bool HistoryDb::PeriodTotals(Period p, std::uint64_t* rx, std::uint64_t* tx,
                             std::uint64_t* denied) const {
    if (rx) *rx = 0;
    if (tx) *tx = 0;
    if (denied) *denied = 0;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = PeriodStartDay(p, sec);
    std::uint64_t r = 0, t = 0, d = 0;
    {
        Stmt q(db_, "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0)"
                    " FROM day WHERE ts>=?1");
        q.BindI64(1, fromDay);
        if (q.Step()) {
            r = static_cast<std::uint64_t>(q.ColI64(0));
            t = static_cast<std::uint64_t>(q.ColI64(1));
            d = static_cast<std::uint64_t>(q.ColI64(2));
        }
    }
    if (started_ && curDay_ >= fromDay) {
        r += minDelta_.rx;
        t += minDelta_.tx;
        d += minDelta_.denied;
    }
    if (rx) *rx = r;
    if (tx) *tx = t;
    if (denied) *denied = d;
    return true;
}

bool HistoryDb::QueryHourly(Period p, std::uint64_t rx[24], std::uint64_t tx[24]) const {
    if (!rx || !tx) return false;
    for (int i = 0; i < 24; ++i) {
        rx[i] = 0;
        tx[i] = 0;
    }
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    std::int64_t fromHour = 0;
    if (p != Period::All) {
        const std::int64_t fromDay = PeriodStartDay(p, sec);
        fromHour = DayKeyToMidnight(fromDay) / 3600;
    }
    Stmt q(db_, "SELECT ts, rx, tx FROM hour WHERE ts>=?1 ORDER BY ts");
    q.BindI64(1, fromHour);
    while (q.Step()) {
        const std::int64_t hourTs = q.ColI64(0);
        std::tm tm;
        LocalTm(hourTs * 3600, &tm);
        if (tm.tm_hour >= 0 && tm.tm_hour < 24) {
            rx[tm.tm_hour] += static_cast<std::uint64_t>(q.ColI64(1));
            tx[tm.tm_hour] += static_cast<std::uint64_t>(q.ColI64(2));
        }
    }
    if (started_) {
        const std::int64_t curHour = sec / 3600;
        if (curHour >= fromHour) {
            std::tm tm;
            LocalTm(curHour * 3600, &tm);
            if (tm.tm_hour >= 0 && tm.tm_hour < 24) {
                rx[tm.tm_hour] += hourDelta_.rx;
                tx[tm.tm_hour] += hourDelta_.tx;
            }
        }
    }
    return true;
}

void HistoryDb::NoteConnection(std::int64_t unixSec, const std::string& appName,
                               const std::string& appPath, const std::string& ip,
                               const std::string& host, std::uint16_t port, std::uint8_t proto) {
    if (!db_ || !schemaOk_) return;
    if (ip.empty() || port == 0) return;
    std::string appKey = LowerCopy(appPath.empty() ? appName : appPath);
    if (appKey.empty()) return;
    const std::int64_t minute = unixSec / 60;
    const std::string key = std::to_string(minute) + "|" + appKey + "|" + ip + "|" +
                            std::to_string(port) + "|" + std::to_string(static_cast<int>(proto));
    ConnDelta& e = pendingConns_[key];
    e.minute = minute;
    e.appKey = appKey;
    e.appName = appName.empty() ? appPath : appName;
    e.appPath = appPath;
    e.ip = ip;
    if (!host.empty()) e.host = host;
    e.port = port;
    e.proto = proto;
    if (e.count < 0xFFFFu) ++e.count;
    e.lastTs = unixSec;
    if (pendingConns_.size() > 4096) FlushMinute(false);
}

bool HistoryDb::QueryAppRecentConns(const std::string& ident, int limit,
                                    std::vector<HistoryRecentConn>* out) const {
    if (!out) return false;
    out->clear();
    if (ident.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 100) limit = 100;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t aid = FindAppId(ident);
    if (aid == 0) return false;
    Stmt q(db_,
           "SELECT MAX(c.last_ts), t.ip, t.host, c.port, c.proto, SUM(c.count) FROM conn_log c"
           " JOIN target t ON t.id=c.target_id WHERE c.app_id=?1"
           " GROUP BY t.ip, c.port, c.proto ORDER BY MAX(c.last_ts) DESC LIMIT ?2");
    q.BindI64(1, aid);
    q.BindI64(2, limit);
    while (q.Step()) {
        HistoryRecentConn r;
        r.ts = q.ColI64(0);
        r.ip = q.ColText(1);
        r.host = q.ColText(2);
        const std::int64_t port = q.ColI64(3);
        r.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
        r.proto = static_cast<std::uint8_t>(q.ColI64(4));
        r.count = static_cast<std::uint32_t>(q.ColI64(5));
        out->push_back(std::move(r));
    }
    return true;
}

bool HistoryDb::QueryTargetRecentConns(const std::string& ip, int limit,
                                       std::vector<HistoryRecentAppConn>* out) const {
    if (!out) return false;
    out->clear();
    if (ip.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 100) limit = 100;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t tid = FindTargetId(ip);
    if (tid == 0) return false;
    Stmt q(db_,
           "SELECT MAX(c.last_ts), a.name, a.path, c.port, c.proto, SUM(c.count) FROM conn_log c"
           " JOIN app a ON a.id=c.app_id WHERE c.target_id=?1"
           " GROUP BY a.id, c.port, c.proto ORDER BY MAX(c.last_ts) DESC LIMIT ?2");
    q.BindI64(1, tid);
    q.BindI64(2, limit);
    while (q.Step()) {
        HistoryRecentAppConn r;
        r.ts = q.ColI64(0);
        r.name = q.ColText(1);
        r.path = q.ColText(2);
        const std::int64_t port = q.ColI64(3);
        r.port = (port > 0 && port <= 65535) ? static_cast<std::uint16_t>(port) : 0;
        r.proto = static_cast<std::uint8_t>(q.ColI64(4));
        r.count = static_cast<std::uint32_t>(q.ColI64(5));
        out->push_back(std::move(r));
    }
    return true;
}

bool HistoryDb::ExportCsv(const std::string& dir, std::string* msg) {
    if (!db_ || !schemaOk_) {
        if (msg) *msg = "历史数据库未就绪";
        return false;
    }
    if (dir.empty()) {
        if (msg) *msg = "导出目录为空";
        return false;
    }
    FlushMinute(false);
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        if (msg) *msg = "无法创建目录：" + ec.message();
        return false;
    }
    const std::string bom = "\xEF\xBB\xBF";
    auto writeFile = [&](const char* name, const std::string& body, std::string* err) -> bool {
        const std::string path = (fs::path(dir) / name).string();
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f) {
            if (err) *err = "无法写入 " + path;
            return false;
        }
        f << bom << body;
        f.close();
        if (!f) {
            if (err) *err = "写入不完整 " + path;
            return false;
        }
        return true;
    };
    std::string err;
    // daily.csv
    {
        std::string out = "day,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied\r\n";
        Stmt q(db_, "SELECT ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied FROM day ORDER BY ts");
        while (q.Step()) {
            out += DayKeyString(q.ColI64(0));
            for (int i = 1; i < 8; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
        }
        if (!writeFile("daily.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // apps.csv
    {
        std::string out = "day,app,path,rx,tx,denied,top_port\r\n";
        Stmt q(db_, "SELECT d.day, a.name, a.path, d.rx, d.tx, d.denied, d.top_port"
                    " FROM app_day d JOIN app a ON a.id=d.app_id ORDER BY d.day, (d.rx+d.tx) DESC");
        while (q.Step()) {
            out += DayKeyString(q.ColI64(0));
            out += "," + CsvField(q.ColText(1)) + "," + CsvField(q.ColText(2));
            for (int i = 3; i < 7; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
        }
        if (!writeFile("apps.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // targets.csv
    {
        std::string out = "day,ip,host,rx,tx,denied,top_port\r\n";
        Stmt q(db_, "SELECT d.day, t.ip, t.host, d.rx, d.tx, d.denied, d.top_port"
                    " FROM target_day d JOIN target t ON t.id=d.target_id"
                    " ORDER BY d.day, (d.rx+d.tx) DESC");
        while (q.Step()) {
            out += DayKeyString(q.ColI64(0));
            out += "," + CsvField(q.ColText(1)) + "," + CsvField(q.ColText(2));
            for (int i = 3; i < 7; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
        }
        if (!writeFile("targets.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // ports.csv
    {
        std::string out = "day,port,rx,tx,denied,apps\r\n";
        Stmt q(db_, "SELECT day,port,rx,tx,denied,apps FROM port_day ORDER BY day, (rx+tx) DESC");
        while (q.Step()) {
            out += DayKeyString(q.ColI64(0));
            for (int i = 1; i < 6; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
        }
        if (!writeFile("ports.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // recent_conns.csv
    {
        std::string out = "time,app,path,ip,port,proto,count\r\n";
        Stmt q(db_, "SELECT c.last_ts, a.name, a.path, t.ip, c.port, c.proto, c.count"
                    " FROM conn_log c JOIN app a ON a.id=c.app_id"
                    " JOIN target t ON t.id=c.target_id ORDER BY c.last_ts DESC LIMIT 5000");
        while (q.Step()) {
            std::tm tm;
            LocalTm(q.ColI64(0), &tm);
            char tbuf[32];
            std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M", &tm);
            out += std::string(tbuf) + "," + CsvField(q.ColText(1)) + "," + CsvField(q.ColText(2)) + "," +
                   CsvField(q.ColText(3)) + "," + std::to_string(q.ColI64(4)) + "," +
                   std::to_string(q.ColI64(5)) + "," + std::to_string(q.ColI64(6)) + "\r\n";
        }
        if (!writeFile("recent_conns.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    if (msg) *msg = "已导出历史 CSV 到 " + dir;
    return true;
}

bool HistoryDb::SnapshotTo(const std::string& file, std::string* err) const {
    if (!db_ || !schemaOk_) {
        if (err) *err = "history not ready";
        return false;
    }
    std::error_code ec;
    std::filesystem::remove(file, ec);
    sqlite3* dst = nullptr;
    if (sqlite3_open_v2(file.c_str(), &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) !=
        SQLITE_OK) {
        if (err) *err = dst ? sqlite3_errmsg(dst) : "open dest failed";
        if (dst) sqlite3_close(dst);
        return false;
    }
    sqlite3_backup* bk = sqlite3_backup_init(dst, "main", db_, "main");
    bool ok = false;
    if (bk) {
        const int rc = sqlite3_backup_step(bk, -1);
        sqlite3_backup_finish(bk);
        ok = (rc == SQLITE_DONE);
    }
    if (!ok && err) *err = sqlite3_errmsg(dst);
    sqlite3_close(dst);
    return ok;
}

}  // namespace ssn
