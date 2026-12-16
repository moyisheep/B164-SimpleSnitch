#include "history.h"

#include <sqlite3.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string_view>

#include "log.h"
#include "traffic.h"
#include "win_acl.h"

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
    " path TEXT NOT NULL DEFAULT '', ident TEXT NOT NULL DEFAULT '', UNIQUE(ident));"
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
    "CREATE INDEX IF NOT EXISTS idx_apd_port ON app_port_day(port, day, app_id);"
    "CREATE TABLE IF NOT EXISTS conn_log(minute INTEGER NOT NULL, app_id INTEGER NOT NULL,"
    " target_id INTEGER NOT NULL, port INTEGER NOT NULL, proto INTEGER NOT NULL,"
    " count INTEGER NOT NULL DEFAULT 1, last_ts INTEGER NOT NULL DEFAULT 0,"
    " PRIMARY KEY(minute, app_id, target_id, port, proto));"
    "CREATE INDEX IF NOT EXISTS idx_conn_app ON conn_log(app_id, last_ts);"
    "CREATE INDEX IF NOT EXISTS idx_conn_target ON conn_log(target_id, last_ts);";

// v3 旧库曾把 lower(服务标签名) 当作 key 写进 app.path；迁移时尽力还原为系统目录下的真实
// svchost.exe 路径，供导出 CSV、详情页路径与限速键使用。失败则保留原值（不影响 ident 正确性）。
std::string SystemSvchostPathUtf8() {
    wchar_t buf[MAX_PATH] = {};
    const UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    if (n == 0 || n > MAX_PATH) return std::string();
    const std::wstring w = std::wstring(buf, n) + L"\\svchost.exe";
    const int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0,
                                       nullptr, nullptr);
    if (sz <= 0) return std::string();
    std::string out(static_cast<std::size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), sz, nullptr,
                        nullptr);
    return out;
}

std::string LowerCopy(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::uint64_t SteadyUs() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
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

// 把 LocalDayKey 还原为本地当天 0 点的 Unix 时间。
// 注意：日键 = floor(本地零点 Unix 秒 / 86400)，在 UTC 以东的时区（如东八区）
// dayKey*86400 实际落在本地前一天上午，必须按日历日回退/前进到正确的本地零点。
std::int64_t DayKeyToMidnight(std::int64_t dayKey) {
    auto localMidnightOfDay = [](std::int64_t sec) -> std::int64_t {
        std::tm tm;
        LocalTm(sec, &tm);
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
        tm.tm_isdst = -1;
        return static_cast<std::int64_t>(std::mktime(&tm));
    };
    std::int64_t m = localMidnightOfDay(dayKey * 86400);
    for (int i = 0; i < 3; ++i) {
        const std::int64_t k = HistoryDb::LocalDayKey(m);
        if (k == dayKey) return m;
        std::tm tm;
        LocalTm(m, &tm);
        tm.tm_mday += (k < dayKey) ? 1 : -1;
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
        tm.tm_isdst = -1;
        m = static_cast<std::int64_t>(std::mktime(&tm));
    }
    return m;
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

// 大小写不敏感子串匹配（与界面 TermContains 同语义；空 needle 视为命中）。
bool TermContainsCI(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto low = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    const std::size_t n = needle.size();
    if (n > hay.size()) return false;
    for (std::size_t i = 0; i + n <= hay.size(); ++i) {
        std::size_t k = 0;
        while (k < n && low(hay[i + k]) == low(needle[k])) ++k;
        if (k == n) return true;
    }
    return false;
}

// 多关键词切分：空格 / 逗号 / 分号 / 制表符 / 中文逗号（与界面 SplitTerms 同语义）。
std::vector<std::string> SplitTermsCI(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < s.size();) {
        const unsigned char ch = static_cast<unsigned char>(s[i]);
        const bool fullComma = (i + 2 < s.size() && ch == 0xEF &&
                                static_cast<unsigned char>(s[i + 1]) == 0xBC &&
                                static_cast<unsigned char>(s[i + 2]) == 0x8C);
        if (ch == ',' || ch == ' ' || ch == ';' || ch == '\t' || fullComma) {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
            i += fullComma ? 3 : 1;
            continue;
        }
        cur.push_back(s[i]);
        ++i;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

}  // namespace

bool ExportRowKeep(const std::vector<std::string>& fields, const std::string& search,
                   const std::string& inc, const std::string& exc) {
    auto anyHit = [&fields](const std::vector<std::string>& terms) {
        for (const std::string& t : terms) {
            for (const std::string& f : fields) {
                if (TermContainsCI(f, t)) return true;
            }
        }
        return false;
    };
    // 排除优先：命中任一排除词即剔除。
    if (!exc.empty() && anyHit(SplitTermsCI(exc))) return false;
    const std::vector<std::string> incs = SplitTermsCI(inc);
    if (!incs.empty() && !anyHit(incs)) return false;
    const std::vector<std::string> searches = SplitTermsCI(search);
    if (!searches.empty() && !anyHit(searches)) return false;
    return true;
}

const char* PeriodName(Period p) {
    switch (p) {
    case Period::Today: return "today";
    case Period::Week: return "week";
    case Period::Month: return "month";
    case Period::Year: return "year";
    case Period::Day: return "day";
    default: return "all";
    }
}

Period PeriodFromName(const std::string& s) {
    if (s == "today") return Period::Today;
    if (s == "week") return Period::Week;
    if (s == "month") return Period::Month;
    if (s == "year") return Period::Year;
    if (s == "day") return Period::Day;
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
    if (p == Period::Today || p == Period::Day) return static_cast<std::int64_t>(std::mktime(&tm)) / 86400;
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


std::int64_t HistoryDb::DayToUnix(std::int64_t dayKey) { return DayKeyToMidnight(dayKey); }

void HistoryDb::SetCustomDay(std::int64_t dayKey) {
    if (customDay_ == dayKey) return;
    customDay_ = dayKey;
    InvalidateAggCache();
}

std::int64_t HistoryDb::QueryFromDay(Period p, std::int64_t sec) const {
    if (p == Period::Day) return customDay_ > 0 ? customDay_ : LocalDayKey(sec);
    return PeriodStartDay(p, sec);
}

bool HistoryDb::PendingIncluded(Period p, std::int64_t sec) const {
    if (p != Period::Day) return true;
    return QueryFromDay(p, sec) == LocalDayKey(sec);
}

static std::string DayCmp(Period p, const char* col, int param) {
    return std::string(col) + (p == Period::Day ? "=" : ">=") + "?" + std::to_string(param);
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

sqlite3_stmt* HistoryDb::CachedStmt(const char* sql) {
    if (!db_ || !sql) return nullptr;
    std::string key(sql);
    auto it = stmtCache_.find(key);
    if (it != stmtCache_.end()) return it->second;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
        err_ = sqlite3_errmsg(db_);
        return nullptr;
    }
    stmtCache_.emplace(std::move(key), st);
    return st;
}

bool HistoryDb::Open(const std::string& file, std::string* err) {
    Close();
    file_ = file;
    std::error_code ec;
    const std::filesystem::path p(file);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    const int rc = sqlite3_open_v2(file.c_str(), &db_,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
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
        if (err) *err = err_.empty() ? "历史数据库结构初始化失败" : err_;
        // 结构未就绪时关闭连接：否则 Ready() 仍为 true，诊断与查询会误报「已就绪」却全为 0。
        Close();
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
    nextFlushTryMs_ = 0;
    flushFails_ = 0;
    perfFlushSumUs_ = perfFlushMaxUs_ = perfFlushCount_ = 0;
    perfCacheHits_ = perfCacheMisses_ = 0;
    InvalidateAggCache();
    return true;
}

bool HistoryDb::CreateSchema() {
    if (!Exec(kSchemaSql)) return false;
    // v3 旧库的 app 表为 path UNIQUE、没有 ident 列：原地迁移为新结构（保留 id 以维持
    // app_day 等关联）。旧版曾把 svchost 服务标签名写进 path，逐行重建 ident 并还原真实路径，
    // 使升级后新写入能与旧行复用同一 id，不产生历史分裂。
    bool hasIdent = false;
    {
        Stmt q(db_, "PRAGMA table_info(app)");
        while (q.Step()) {
            if (q.ColText(1) == "ident") {
                hasIdent = true;
                break;
            }
        }
    }
    if (!hasIdent) {
        if (!Exec("BEGIN IMMEDIATE;")) return false;
        bool ok = Exec("ALTER TABLE app RENAME TO app_old_v3;");
        if (ok)
            ok = Exec("CREATE TABLE app(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',"
                      " path TEXT NOT NULL DEFAULT '', ident TEXT NOT NULL DEFAULT '', UNIQUE(ident));");
        if (ok) {
            sqlite3_stmt* ins = nullptr;
            ok = sqlite3_prepare_v2(db_, "INSERT INTO app(id,name,path,ident) VALUES(?1,?2,?3,?4)",
                                    -1, &ins, nullptr) == SQLITE_OK;
            if (ok) {
                Stmt q(db_, "SELECT id,name,path FROM app_old_v3");
                if (!q.Ok()) ok = false;
                while (ok && q.Step()) {
                    const std::int64_t id = q.ColI64(0);
                    const std::string name = q.ColText(1);
                    std::string path = q.ColText(2);
                    if (IsTaggedAppName(name) && path == LowerCopy(name)) {
                        const std::string real = SystemSvchostPathUtf8();
                        if (!real.empty()) path = real;
                    }
                    const std::string ident = LowerCopy(AppIdentityKey(name, path));
                    sqlite3_reset(ins);
                    sqlite3_clear_bindings(ins);
                    sqlite3_bind_int64(ins, 1, id);
                    sqlite3_bind_text(ins, 2, name.c_str(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
                    sqlite3_bind_text(ins, 3, path.c_str(), static_cast<int>(path.size()), SQLITE_TRANSIENT);
                    sqlite3_bind_text(ins, 4, ident.c_str(), static_cast<int>(ident.size()), SQLITE_TRANSIENT);
                    ok = sqlite3_step(ins) == SQLITE_DONE;
                }
            }
            if (ins) sqlite3_finalize(ins);
        }
        if (ok) ok = Exec("DROP TABLE app_old_v3;");
        if (ok) ok = Exec("COMMIT;");
        if (!ok) {
            err_ = sqlite3_errmsg(db_);
            Exec("ROLLBACK;");
            return false;
        }
    }
    // v4→v5：旧版本把回环流量（127.0.0.0/8、::1、::ffff:127.x）按收发双向计入，
    // 导致本机通信流量被放大数倍。升级时一次性从日聚合表扣除回环贡献并清理回环明细行。
    int uv = 4;
    {
        Stmt q(db_, "PRAGMA user_version");
        if (q.Step()) uv = static_cast<int>(q.ColI64(0));
    }
    if (uv < 5) {
        // FormatIp 会把 ::ffff:127.x 压缩成 ::ffff:7f00:1 这类十六进制形式，两种写法都要匹配。
        auto loopCond = [](const char* pfx) {
            const std::string ip = std::string(pfx) + "ip";
            return "(" + ip + " LIKE '127.%' OR " + ip + "='::1' OR lower(" + ip +
                   ") LIKE '::ffff:127.%' OR lower(" + ip + ") LIKE '::ffff:7f%')";
        };
        const std::string kLoop = loopCond("t.");
        const std::string kLoopRaw = loopCond("");
        bool ok = Exec("BEGIN IMMEDIATE;");
        if (ok) {
            auto subAppSql = [&](const char* col) {
                std::string s = col;
                s += "=MAX(0, ";
                s += col;
                s += "-COALESCE((SELECT SUM(at.";
                s += col;
                s += ") FROM app_target_day at JOIN target t ON t.id=at.target_id WHERE at.day=app_day.day AND at.app_id=app_day.app_id AND ";
                s += kLoop;
                s += "),0))";
                return s;
            };
            auto subDaySql = [&](const char* col) {
                std::string s = col;
                s += "=MAX(0, ";
                s += col;
                s += "-COALESCE((SELECT SUM(td.";
                s += col;
                s += ") FROM target_day td JOIN target t ON t.id=td.target_id WHERE td.day=day.ts AND ";
                s += kLoop;
                s += "),0))";
                return s;
            };
            std::string updApp = "UPDATE app_day SET " + subAppSql("rx") + ", " + subAppSql("tx") + ", " +
                                 subAppSql("denied") + ";";
            std::string updDay = "UPDATE day SET " + subDaySql("rx") + ", " + subDaySql("tx") + ", " +
                                 subDaySql("denied") + ";";
            std::string delAt = "DELETE FROM app_target_day WHERE target_id IN (SELECT t.id FROM target t WHERE " + kLoop + ");";
            std::string delTd = "DELETE FROM target_day WHERE target_id IN (SELECT t.id FROM target t WHERE " + kLoop + ");";
            std::string delConn = "DELETE FROM conn_log WHERE target_id IN (SELECT t.id FROM target t WHERE " + kLoop + ");";
            std::string delTarget = "DELETE FROM target WHERE " + kLoopRaw + ";";
            ok = Exec(updApp.c_str()) && Exec(updDay.c_str()) && Exec(delAt.c_str()) && Exec(delTd.c_str()) &&
                 Exec(delConn.c_str()) && Exec(delTarget.c_str()) &&
                 Exec("DELETE FROM app_day WHERE rx=0 AND tx=0 AND denied=0;") &&
                 Exec("DELETE FROM day WHERE rx=0 AND tx=0 AND denied=0;") &&
                 Exec("PRAGMA user_version=5;");
            if (ok) ok = Exec("COMMIT;");
            if (!ok) Exec("ROLLBACK;");
        }
        if (!ok) {
            err_ = sqlite3_errmsg(db_);
            return false;
        }
    }
    // user_version 只在结构确实就绪后提升：迁移失败不会把仍是 v3 表的库标成 v4。
    return Exec("PRAGMA user_version=5;");
}

void HistoryDb::Close() {
    for (auto& kv : stmtCache_) {
        if (kv.second) sqlite3_finalize(kv.second);
    }
    stmtCache_.clear();
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    schemaOk_ = false;
    started_ = false;
}

std::int64_t HistoryDb::AppId(const std::string& path, const std::string& name) {
    // 身份键：普通应用=完整路径；svchost 服务拆分=小写标签名（唯一约束在 ident，
    // 与 v3 旧库把该值写入 path 列的语义一致，保证升级后复用同一行）。
    // path 列始终保留真实 exe 路径，供导出/限速/进程详情使用。
    const std::string ident = LowerCopy(AppIdentityKey(name, path));
    auto it = appIds_.find(ident);
    if (it != appIds_.end()) return it->second;
    std::int64_t id = 0;
    sqlite3_stmt* sel = CachedStmt("SELECT id FROM app WHERE ident=?1");
    if (!sel) return 0;
    sqlite3_reset(sel);
    sqlite3_clear_bindings(sel);
    sqlite3_bind_text(sel, 1, ident.c_str(), static_cast<int>(ident.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(sel) == SQLITE_ROW) id = sqlite3_column_int64(sel, 0);
    sqlite3_reset(sel);
    if (id == 0) {
        sqlite3_stmt* ins = CachedStmt("INSERT OR IGNORE INTO app(name,path,ident) VALUES(?1,?2,?3)");
        if (ins) {
            sqlite3_reset(ins);
            sqlite3_clear_bindings(ins);
            sqlite3_bind_text(ins, 1, name.c_str(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 2, path.c_str(), static_cast<int>(path.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 3, ident.c_str(), static_cast<int>(ident.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(ins) != SQLITE_DONE) err_ = sqlite3_errmsg(db_);
            sqlite3_reset(ins);
        }
        sqlite3_clear_bindings(sel);
        sqlite3_bind_text(sel, 1, ident.c_str(), static_cast<int>(ident.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(sel) == SQLITE_ROW) id = sqlite3_column_int64(sel, 0);
        sqlite3_reset(sel);
    }
    if (id != 0) appIds_[ident] = id;
    return id;
}

std::int64_t HistoryDb::TargetId(const std::string& ip, const std::string& host) {
    sqlite3_stmt* up = host.empty() ? nullptr : CachedStmt("UPDATE target SET host=?1 WHERE id=?2 AND host<>?1");
    auto bumpHost = [&](std::int64_t id) {
        if (!up) return;
        sqlite3_reset(up);
        sqlite3_clear_bindings(up);
        sqlite3_bind_text(up, 1, host.c_str(), static_cast<int>(host.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(up, 2, id);
        sqlite3_step(up);
        sqlite3_reset(up);
    };
    auto it = targetIds_.find(ip);
    if (it != targetIds_.end()) {
        bumpHost(it->second);
        return it->second;
    }
    std::int64_t id = 0;
    sqlite3_stmt* sel = CachedStmt("SELECT id FROM target WHERE ip=?1");
    if (!sel) return 0;
    sqlite3_reset(sel);
    sqlite3_clear_bindings(sel);
    sqlite3_bind_text(sel, 1, ip.c_str(), static_cast<int>(ip.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(sel) == SQLITE_ROW) id = sqlite3_column_int64(sel, 0);
    sqlite3_reset(sel);
    if (id == 0) {
        sqlite3_stmt* ins = CachedStmt("INSERT OR IGNORE INTO target(ip,host) VALUES(?1,?2)");
        if (ins) {
            sqlite3_reset(ins);
            sqlite3_clear_bindings(ins);
            sqlite3_bind_text(ins, 1, ip.c_str(), static_cast<int>(ip.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 2, host.c_str(), static_cast<int>(host.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(ins) != SQLITE_DONE) err_ = sqlite3_errmsg(db_);
            sqlite3_reset(ins);
        }
        sqlite3_clear_bindings(sel);
        sqlite3_bind_text(sel, 1, ip.c_str(), static_cast<int>(ip.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(sel) == SQLITE_ROW) id = sqlite3_column_int64(sel, 0);
        sqlite3_reset(sel);
    } else {
        bumpHost(id);
    }
    if (id != 0) targetIds_[ip] = id;
    return id;
}

std::int64_t HistoryDb::FindAppId(const std::string& ident) const {
    if (!db_ || !schemaOk_ || ident.empty()) return 0;
    const std::string low = LowerCopy(ident);
    // ident 精确优先（避免 svchost 真实路径命中带标签行），其次名称，再次历史路径。
    // 按 path 命中多个 svchost 服务行时，普通应用行（ident==path）优先，再按 id 确定性选取，
    // 避免 LIMIT 1 任意命中某个服务导致详情页串数据。
    Stmt q(db_, "SELECT id FROM app WHERE lower(ident)=?1 OR lower(name)=?1 OR lower(path)=?1"
                " ORDER BY CASE WHEN lower(ident)=?1 THEN 0 WHEN lower(name)=?1 THEN 1 ELSE 2 END,"
                " CASE WHEN lower(ident)=lower(path) THEN 0 ELSE 1 END, id LIMIT 1");
    q.BindText(1, low);
    return q.Step() ? q.ColI64(0) : 0;
}

std::int64_t HistoryDb::FindTargetId(const std::string& ip) const {
    if (!db_ || !schemaOk_ || ip.empty()) return 0;
    Stmt q(db_, "SELECT id FROM target WHERE ip=?1 LIMIT 1");
    q.BindText(1, ip);
    return q.Step() ? q.ColI64(0) : 0;
}

void HistoryDb::Sample(std::uint64_t nowMs, const TrafficStore& traffic, std::int64_t wallSec) {
    if (!db_ || !schemaOk_) return;
    // 注意：调用方传入的 nowMs 是单调时钟（开机毫秒），不能用来做日期键；
    // 历史分桶必须使用系统墙上时间，才能跨重启对齐到真实的分钟/小时/天。
    const std::int64_t sec =
        wallSec >= 0 ? wallSec : static_cast<std::int64_t>(std::time(nullptr));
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
        // 启动后的首个采样就执行每日维护：若只等 curDay_ 变化，白天启动、不过夜的
        // 用户可能永远等不到降采样。DownsampleMinutes 幂等且无旧数据时很快返回。
        if (lastDownsampleDay_ != curDay_) {
            lastDownsampleDay_ = curDay_;
            DownsampleMinutes();
        }
        return;
    }
    sampleMs_ = nowMs;

    // 周期切换：先写出旧周期数据，全部成功后再把 分钟/小时/天 三个键一起推进。
    // 旧实现是 else-if 链且每个分支只更新一个键：整点后的第一个采样点会被写进上一个分钟桶，
    // 午夜后还会把新一天的头几秒记到昨天的小时/分钟行。这里改为全有或全无：
    // 任一步失败就保留旧键与增量，退避后重试，绝不把旧桶数据写进新桶。
    if (dayKey != curDay_ || hourKey != curHour_ || minuteKey != curMinute_) {
        bool ok = FlushMinute(false);
        if (ok && (hourKey != curHour_ || dayKey != curDay_)) {
            if (hourDelta_.rx || hourDelta_.tx || hourDelta_.denied) {
                if (UpsertTotals("hour", curHour_, hourDelta_)) {
                    hourDelta_ = Totals();
                } else {
                    ok = false;
                    SSN_LOGW("history hour flush failed (%s); keeping pending", err_.c_str());
                }
            }
        }
        if (ok) {
            if (dayKey != curDay_) RollDay(dayKey);
            curHour_ = hourKey;
            curMinute_ = minuteKey;
        }
    }
    // 每天首次采样时把 7 天前的分钟行折叠进小时表，控制 minute 表体量且总量不丢。
    if (started_ && lastDownsampleDay_ != curDay_) {
        lastDownsampleDay_ = curDay_;
        DownsampleMinutes();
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
        ++pendingGen_;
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
    bool pendingTouched = false;  // 本轮是否有 pending 变化（决定是否推进 pendingGen_）
    std::vector<TrafficAppRow> apps;
    traffic.CollectApps(&apps);
    for (const TrafficAppRow& r : apps) {
        // 带服务标签的 svchost 行共用 exe 路径，必须按 AppIdentityKey 拆开，
        // 否则同一秒内后一行会覆盖前一行的增量基线，导致历史少记/错记。
        const std::string key = AppIdentityKey(r.name, r.path);
        auto lit = lastApps_.find(key);
        if (lit == lastApps_.end()) lit = lastApps_.emplace(key, LastEnt()).first;
        LastEnt& last = lit->second;
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        if (r.topPort != 0) last.port = r.topPort;
        if (drx || dtx || dden) {
            EntDelta& e = pendingApps_[key];
            e.name = r.name;
            e.path = r.path;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.topPort != 0) e.port = r.topPort;
            pendingTouched = true;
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
        if (r.topPort != 0) last.port = r.topPort;
        if (drx || dtx || dden) {
            EntDelta& e = pendingTargets_[r.ip];
            e.host = r.host;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.topPort != 0) e.port = r.topPort;
            pendingTouched = true;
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
            pendingTouched = true;
        }
    }
    // (应用, 目标 IP) 增量。键用 (应用哈希, IP 哈希) 的整数混合，不再为每行拼字符串。
    std::vector<TrafficPairFlat> pairs;
    traffic.CollectPairs(&pairs);
    for (const TrafficPairFlat& r : pairs) {
        const std::uint64_t pkey = MixPairKey(r.appHash, r.ip.Hash());
        auto lit = lastPairs_.find(pkey);
        if (lit == lastPairs_.end()) lit = lastPairs_.emplace(pkey, LastEnt()).first;
        LastEnt& last = lit->second;
        const std::uint64_t drx = diff(r.rx, last.rx);
        const std::uint64_t dtx = diff(r.tx, last.tx);
        const std::uint64_t dden = diff(r.denied, last.denied);
        last.rx = r.rx;
        last.tx = r.tx;
        last.denied = r.denied;
        if (r.rport != 0) last.port = r.rport;
        if (drx || dtx || dden) {
            PairDelta& e = pendingPairs_[pkey];
            e.appKey = r.appKey;
            e.appName = r.appName;
            e.appPath = r.appPath;
            e.ip = r.ipStr;
            e.host = r.host;
            e.rx += drx;
            e.tx += dtx;
            e.denied += dden;
            if (r.rport != 0) e.port = r.rport;
            pendingTouched = true;
        }
    }
    // (应用, 端口) 增量（字节累计，记入 rx 列）。
    std::vector<TrafficAppPortFlat> aport;
    traffic.CollectAppPorts(&aport);
    for (const TrafficAppPortFlat& r : aport) {
        const std::uint64_t pkey = MixPortKey(r.appHash, r.port);
        auto lit = lastAppPorts_.find(pkey);
        if (lit == lastAppPorts_.end()) lit = lastAppPorts_.emplace(pkey, LastEnt()).first;
        LastEnt& last = lit->second;
        const std::uint64_t db = diff(r.bytes, last.rx);
        last.rx = r.bytes;
        if (db) {
            AppPortDelta& e = pendingAppPorts_[pkey];
            e.appKey = r.appKey;
            e.appName = r.appName;
            e.appPath = r.appPath;
            e.port = r.port;
            e.rx += db;
            pendingTouched = true;
        }
    }
    if (pendingTouched) ++pendingGen_;  // 视图缓存据此判断是否需要重新合并
}

bool HistoryDb::UpsertTotals(const char* table, std::int64_t ts, const Totals& d) {
    const std::string sql =
        std::string("INSERT INTO ") + table +
        "(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
        " ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
        " tcp_rx=tcp_rx+excluded.tcp_rx, tcp_tx=tcp_tx+excluded.tcp_tx,"
        " udp_rx=udp_rx+excluded.udp_rx, udp_tx=udp_tx+excluded.udp_tx,"
        " denied=denied+excluded.denied";
    sqlite3_stmt* st = CachedStmt(sql.c_str());
    if (!st) return false;
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    sqlite3_bind_int64(st, 1, ts);
    sqlite3_bind_int64(st, 2, static_cast<std::int64_t>(d.rx));
    sqlite3_bind_int64(st, 3, static_cast<std::int64_t>(d.tx));
    sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(d.tcpRx));
    sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(d.tcpTx));
    sqlite3_bind_int64(st, 6, static_cast<std::int64_t>(d.udpRx));
    sqlite3_bind_int64(st, 7, static_cast<std::int64_t>(d.udpTx));
    sqlite3_bind_int64(st, 8, static_cast<std::int64_t>(d.denied));
    const int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc != SQLITE_DONE) {
        err_ = sqlite3_errmsg(db_);
        return false;
    }
    return true;
}

bool HistoryDb::FlushMinute(bool force) {
    if (!db_ || !schemaOk_) return false;
    const bool hasMinute = minDelta_.rx || minDelta_.tx || minDelta_.tcpRx || minDelta_.tcpTx ||
                           minDelta_.udpRx || minDelta_.udpTx || minDelta_.denied;
    const bool hasPending = !pendingApps_.empty() || !pendingTargets_.empty() ||
                            !pendingPorts_.empty() || !pendingPairs_.empty() ||
                            !pendingAppPorts_.empty() || !pendingConns_.empty();
    if (!hasMinute && !hasPending) return true;
    if (!force && NowMs() < nextFlushTryMs_) return false;
    const std::uint64_t t0 = SteadyUs();

    auto failed = [&](const char* stage) -> bool {
        ++flushFails_;
        nextFlushTryMs_ = NowMs() + 2000ull;  // 退避 2s 再试，失败期间增量留在内存里
        if (flushFails_ == 1 || flushFails_ % 30 == 1) {
            SSN_LOGW("history flush %s failed (%s); pending kept for retry (fails=%llu)", stage,
                     err_.c_str(), static_cast<unsigned long long>(flushFails_));
        }
        return false;
    };

    if (!Exec("BEGIN IMMEDIATE;")) return failed("begin");

    bool ok = true;
    // 先把分钟/天总量 UPSERT 纳入同一事务：提交成功前不清空任何内存增量。
    if (ok && hasMinute) ok = UpsertTotals("minute", curMinute_, minDelta_);
    if (ok && hasMinute) ok = UpsertTotals("day", curDay_, minDelta_);
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO app_day(day,app_id,rx,tx,denied,top_port) VALUES(?1,?2,?3,?4,?5,?6)"
            " ON CONFLICT(day,app_id) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
            " denied=denied+excluded.denied, top_port=excluded.top_port");
        if (!st) {
            ok = false;
        } else {
            for (const auto& kv : pendingApps_) {
                const std::int64_t id = AppId(kv.second.path, kv.second.name);
                if (id == 0) continue;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, curDay_);
                sqlite3_bind_int64(st, 2, id);
                sqlite3_bind_int64(st, 3, static_cast<std::int64_t>(kv.second.rx));
                sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(kv.second.tx));
                sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(kv.second.denied));
                sqlite3_bind_int64(st, 6, kv.second.port);
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO target_day(day,target_id,rx,tx,denied,top_port) VALUES(?1,?2,?3,?4,?5,?6)"
            " ON CONFLICT(day,target_id) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
            " denied=denied+excluded.denied, top_port=excluded.top_port");
        if (!st) {
            ok = false;
        } else {
            for (const auto& kv : pendingTargets_) {
                const std::int64_t id = TargetId(kv.first, kv.second.host);
                if (id == 0) continue;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, curDay_);
                sqlite3_bind_int64(st, 2, id);
                sqlite3_bind_int64(st, 3, static_cast<std::int64_t>(kv.second.rx));
                sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(kv.second.tx));
                sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(kv.second.denied));
                sqlite3_bind_int64(st, 6, kv.second.port);
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO port_day(day,port,rx,tx,denied,apps) VALUES(?1,?2,?3,?4,?5,?6)"
            " ON CONFLICT(day,port) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
            " denied=denied+excluded.denied, apps=MAX(port_day.apps, excluded.apps)");
        if (!st) {
            ok = false;
        } else {
            // 端口当日去重应用数：pendingAppPorts_ 的键是 (应用, 端口) 唯一对，按端口计数即去重应用数。
            // 落库取 MAX(旧值, 新值)，保证该列单调不减（跨多次 flush 不会把已累计的应用数写小）。
            std::unordered_map<std::uint16_t, std::uint32_t> appCnt;
            appCnt.reserve(pendingPorts_.size() * 2 + 8);
            for (const auto& kv : pendingAppPorts_) ++appCnt[kv.second.port];
            for (const auto& kv : pendingPorts_) {
                std::uint32_t apps = 1;
                const auto ait = appCnt.find(kv.first);
                if (ait != appCnt.end() && ait->second > 1) apps = ait->second;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, curDay_);
                sqlite3_bind_int64(st, 2, static_cast<std::int64_t>(kv.first));
                sqlite3_bind_int64(st, 3, static_cast<std::int64_t>(kv.second.rx));
                sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(kv.second.tx));
                sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(kv.second.denied));
                sqlite3_bind_int64(st, 6, static_cast<std::int64_t>(apps));
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO app_port_day(day,app_id,port,rx,tx,denied) VALUES(?1,?2,?3,?4,?5,?6)"
            " ON CONFLICT(day,app_id,port) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx,"
            " denied=denied+excluded.denied");
        if (!st) {
            ok = false;
        } else {
            for (const auto& kv : pendingAppPorts_) {
                const std::int64_t id = AppId(kv.second.appPath, kv.second.appName);
                if (id == 0) continue;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, curDay_);
                sqlite3_bind_int64(st, 2, id);
                sqlite3_bind_int64(st, 3, static_cast<std::int64_t>(kv.second.port));
                sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(kv.second.rx));
                sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(kv.second.tx));
                sqlite3_bind_int64(st, 6, static_cast<std::int64_t>(kv.second.denied));
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO app_target_day(day,app_id,target_id,rx,tx,denied,top_port)"
            " VALUES(?1,?2,?3,?4,?5,?6,?7)"
            " ON CONFLICT(day,app_id,target_id) DO UPDATE SET rx=rx+excluded.rx,"
            " tx=tx+excluded.tx, denied=denied+excluded.denied, top_port=excluded.top_port");
        if (!st) {
            ok = false;
        } else {
            for (const auto& kv : pendingPairs_) {
                const std::int64_t aid = AppId(kv.second.appPath, kv.second.appName);
                const std::int64_t tid = TargetId(kv.second.ip, kv.second.host);
                if (aid == 0 || tid == 0) continue;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, curDay_);
                sqlite3_bind_int64(st, 2, aid);
                sqlite3_bind_int64(st, 3, tid);
                sqlite3_bind_int64(st, 4, static_cast<std::int64_t>(kv.second.rx));
                sqlite3_bind_int64(st, 5, static_cast<std::int64_t>(kv.second.tx));
                sqlite3_bind_int64(st, 6, static_cast<std::int64_t>(kv.second.denied));
                sqlite3_bind_int64(st, 7, static_cast<std::int64_t>(kv.second.port));
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = CachedStmt(
            "INSERT INTO conn_log(minute,app_id,target_id,port,proto,count,last_ts)"
            " VALUES(?1,?2,?3,?4,?5,?6,?7)"
            " ON CONFLICT(minute,app_id,target_id,port,proto) DO UPDATE SET"
            " count=count+excluded.count, last_ts=MAX(last_ts,excluded.last_ts)");
        if (!st) {
            ok = false;
        } else {
            for (const auto& kv : pendingConns_) {
                const ConnDelta& e = kv.second;
                const std::int64_t aid = AppId(e.appPath, e.appName);
                const std::int64_t tid = TargetId(e.ip, e.host);
                if (aid == 0 || tid == 0) continue;
                sqlite3_reset(st);
                sqlite3_clear_bindings(st);
                sqlite3_bind_int64(st, 1, e.minute);
                sqlite3_bind_int64(st, 2, aid);
                sqlite3_bind_int64(st, 3, tid);
                sqlite3_bind_int64(st, 4, e.port);
                sqlite3_bind_int64(st, 5, e.proto);
                sqlite3_bind_int64(st, 6, e.count);
                sqlite3_bind_int64(st, 7, e.lastTs);
                if (sqlite3_step(st) != SQLITE_DONE) {
                    err_ = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
            }
            sqlite3_reset(st);
        }
    }
    if (!ok) {
        const std::string why = err_;
        Exec("ROLLBACK;");
        err_ = why;
        return failed("write");
    }
    if (!Exec("COMMIT;")) {
        const std::string why = err_;
        Exec("ROLLBACK;");
        err_ = why;
        return failed("commit");
    }
    // 事务提交成功后才清空内存增量与待写队列；失败时一条都不丢，下一轮重试。
    if (hasMinute) minDelta_ = Totals();
    pendingApps_.clear();
    pendingTargets_.clear();
    pendingPorts_.clear();
    pendingPairs_.clear();
    pendingAppPorts_.clear();
    pendingConns_.clear();
    ++pendingGen_;  // pending 已并入库，视图合并结果需要重建
    flushFails_ = 0;
    nextFlushTryMs_ = 0;
    InvalidateAggCache();  // 底层聚合表已变化，缓存的 SQL 结果作废（pending 已并入库）
    const std::uint64_t us = SteadyUs() - t0;
    ++perfFlushCount_;
    perfFlushSumUs_ += us;
    if (us > perfFlushMaxUs_) perfFlushMaxUs_ = us;
    return true;
}

void HistoryDb::DownsampleMinutes() {
    if (!db_ || !schemaOk_) return;
    const std::int64_t todayKey = started_ ? curDay_
                                           : LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
    const std::int64_t cutoffDay = todayKey - 7;
    const std::int64_t cutoffMinute = DayKeyToMidnight(cutoffDay) / 60;
    if (cutoffMinute <= 0) return;
    // 先查有没有需要处理的行，避免每天做空事务。
    {
        Stmt q(db_, "SELECT 1 FROM minute WHERE ts < ?1 LIMIT 1");
        q.BindI64(1, cutoffMinute);
        if (!q.Step()) return;
    }
    if (!Exec("BEGIN IMMEDIATE;")) return;
    bool ok = true;
    {
        // hour 表在整点切换时已经记录了完整小时；只有缺失对应小时的旧分钟数据才补插，防止重复计数。
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "INSERT INTO hour(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied)"
            " SELECT m.ts/60, SUM(m.rx), SUM(m.tx), SUM(m.tcp_rx), SUM(m.tcp_tx),"
            " SUM(m.udp_rx), SUM(m.udp_tx), SUM(m.denied)"
            " FROM minute m WHERE m.ts < ?1"
            " AND NOT EXISTS (SELECT 1 FROM hour h WHERE h.ts = m.ts/60)"
            " GROUP BY m.ts/60";
        if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
            ok = false;
        } else {
            sqlite3_bind_int64(st, 1, cutoffMinute);
            if (sqlite3_step(st) != SQLITE_DONE) ok = false;
            sqlite3_finalize(st);
        }
    }
    if (ok) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, "DELETE FROM minute WHERE ts < ?1", -1, &st, nullptr) != SQLITE_OK) {
            ok = false;
        } else {
            sqlite3_bind_int64(st, 1, cutoffMinute);
            if (sqlite3_step(st) != SQLITE_DONE) ok = false;
            sqlite3_finalize(st);
        }
    }
    if (!ok) {
        err_ = sqlite3_errmsg(db_);
        Exec("ROLLBACK;");
        SSN_LOGW("downsample minutes failed (%s)", err_.c_str());
        return;
    }
    if (!Exec("COMMIT;")) {
        Exec("ROLLBACK;");
        return;
    }
    InvalidateAggCache();
}

void HistoryDb::RollDay(std::int64_t newDay) {
    if (!db_ || !schemaOk_) return;
    // 不自动删除或裁剪任何历史数据；仅在开启自动压缩时回收空闲页。
    curDay_ = newDay;
    if (autoCompress_) Exec("PRAGMA incremental_vacuum(200);");
}

void HistoryDb::Prune() {
    if (!db_ || !schemaOk_) return;
    if (autoCompress_) Exec("PRAGMA incremental_vacuum(200);");
}

bool HistoryDb::Compact(std::string* msg) {
    if (!db_ || !schemaOk_) {
        if (msg) *msg = "历史数据库未就绪";
        return false;
    }
    FlushMinute(true);
    const std::uint64_t before = FileBytes();
    Exec("PRAGMA incremental_vacuum;");
    if (!Exec("VACUUM;")) {
        if (msg) *msg = "压缩失败：" + err_;
        return false;
    }
    Exec("PRAGMA wal_checkpoint(TRUNCATE);");
    const std::uint64_t after = FileBytes();
    if (msg) {
        char buf[128];
        const std::uint64_t freed = before > after ? before - after : 0;
        std::snprintf(buf, sizeof(buf), "数据库已压缩，释放约 %llu KB（当前 %llu KB）",
                      static_cast<unsigned long long>(freed / 1024ull),
                      static_cast<unsigned long long>(after / 1024ull));
        *msg = buf;
    }
    return true;
}

bool HistoryDb::RangeTotals(std::int64_t fromDay, std::int64_t toDayExclusive, std::uint64_t* rx,
                            std::uint64_t* tx, std::uint64_t* denied) const {
    if (rx) *rx = 0;
    if (tx) *tx = 0;
    if (denied) *denied = 0;
    if (!db_ || !schemaOk_) return false;
    std::uint64_t r = 0, t = 0, d = 0;
    Stmt q(db_, "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0)"
                " FROM day WHERE ts>=?1 AND ts<?2");
    q.BindI64(1, fromDay);
    q.BindI64(2, toDayExclusive);
    if (q.Step()) {
        r = static_cast<std::uint64_t>(q.ColI64(0));
        t = static_cast<std::uint64_t>(q.ColI64(1));
        d = static_cast<std::uint64_t>(q.ColI64(2));
    }
    if (started_ && curDay_ >= fromDay && curDay_ < toDayExclusive) {
        r += minDelta_.rx;
        t += minDelta_.tx;
        d += minDelta_.denied;
    }
    if (rx) *rx = r;
    if (tx) *tx = t;
    if (denied) *denied = d;
    return true;
}

void HistoryDb::UpdateTargetHost(const std::string& ip, const std::string& host) {
    if (ip.empty() || host.empty()) return;
    UpdateTargetHosts({ std::make_pair(ip, host) });
}

void HistoryDb::UpdateTargetHosts(const std::vector<std::pair<std::string, std::string>>& items) {
    if (!db_ || !schemaOk_ || items.empty()) return;
    sqlite3_stmt* up = CachedStmt("UPDATE target SET host=?1 WHERE ip=?2 AND host<>?1");
    if (!up) return;
    bool changed = false;
    // 一条事务写完所有回填，聚合缓存只在确实有更新时失效一次。
    const bool inTx = Exec("BEGIN IMMEDIATE;");
    for (const auto& kv : items) {
        if (kv.first.empty() || kv.second.empty()) continue;
        sqlite3_reset(up);
        sqlite3_clear_bindings(up);
        sqlite3_bind_text(up, 1, kv.second.c_str(), static_cast<int>(kv.second.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(up, 2, kv.first.c_str(), static_cast<int>(kv.first.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(up) == SQLITE_DONE && sqlite3_changes(db_) > 0) changed = true;
        sqlite3_reset(up);
    }
    if (inTx && !Exec("COMMIT;")) Exec("ROLLBACK;");
    if (changed) InvalidateAggCache();  // 目标缓存里的 host 可能已过期
}

void HistoryDb::Flush() {
    if (!db_ || !schemaOk_ || !started_) return;
    FlushMinute(true);
    if (hourDelta_.rx || hourDelta_.tx || hourDelta_.denied) {
        if (UpsertTotals("hour", curHour_, hourDelta_)) {
            hourDelta_ = Totals();
            InvalidateAggCache();
        } else {
            SSN_LOGW("history final hour flush failed (%s)", err_.c_str());
        }
    }
}

HistoryPerf HistoryDb::TakePerf() const {
    HistoryPerf p;
    p.flushSumUs = perfFlushSumUs_;
    p.flushMaxUs = perfFlushMaxUs_;
    p.flushCount = perfFlushCount_;
    p.cacheHits = perfCacheHits_;
    p.cacheMisses = perfCacheMisses_;
    perfFlushSumUs_ = perfFlushMaxUs_ = perfFlushCount_ = 0;
    perfCacheHits_ = perfCacheMisses_ = 0;
    return p;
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
    const std::int64_t today = LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
    const std::uint64_t nowMs = NowMs();
    if (sumCacheValid_ && sumCacheToday_ == today && nowMs - sumCacheStampMs_ < kAggCacheMs) {
        ++perfCacheHits_;
    } else {
        ++perfCacheMisses_;
        HistorySummary c;
        c.ready = true;
        c.dbBytes = FileBytes();
        {
            Stmt q(db_, "SELECT COUNT(*), COALESCE(MIN(ts),0), COALESCE(MAX(ts),0),"
                        " COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0) FROM day");
            if (q.Step()) {
                c.days = static_cast<std::uint32_t>(q.ColI64(0));
                c.oldestDay = q.ColI64(1);
                c.newestDay = q.ColI64(2);
                c.totalRx = static_cast<std::uint64_t>(q.ColI64(3));
                c.totalTx = static_cast<std::uint64_t>(q.ColI64(4));
                c.totalDenied = static_cast<std::uint64_t>(q.ColI64(5));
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
                c.todayRx = static_cast<std::uint64_t>(q.ColI64(0));
                c.todayTx = static_cast<std::uint64_t>(q.ColI64(1));
                c.todayDenied = static_cast<std::uint64_t>(q.ColI64(2));
            }
        }
        sumDays(today - 6, &c.weekRx, &c.weekTx);
        sumDays(today - 29, &c.monthRx, &c.monthTx);
        auto sumRange = [&](std::int64_t fromDay, std::int64_t toDayExcl, std::uint64_t* rx,
                            std::uint64_t* tx) {
            Stmt q(db_, "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM day"
                        " WHERE ts>=?1 AND ts<?2");
            q.BindI64(1, fromDay);
            q.BindI64(2, toDayExcl);
            if (q.Step()) {
                *rx = static_cast<std::uint64_t>(q.ColI64(0));
                *tx = static_cast<std::uint64_t>(q.ColI64(1));
            }
        };
        // 上一个滚动周期：前 7 天 / 前 30 天（与 weekRx/monthRx 对应）。
        sumRange(today - 13, today - 6, &c.prev7Rx, &c.prev7Tx);
        sumRange(today - 59, today - 29, &c.prev30Rx, &c.prev30Tx);
        auto cnt = [&](const char* table) -> std::uint64_t {
            Stmt q(db_, (std::string("SELECT COUNT(*) FROM ") + table).c_str());
            return q.Step() ? static_cast<std::uint64_t>(q.ColI64(0)) : 0ull;
        };
        c.appRows = cnt("app_day");
        c.targetRows = cnt("target_day");
        c.portRows = cnt("port_day");
        c.minuteRows = cnt("minute");
        c.hourRows = cnt("hour");
        sumCache_ = c;
        sumCacheValid_ = true;
        sumCacheToday_ = today;
        sumCacheStampMs_ = nowMs;
    }
    s = sumCache_;
    // 当前分钟尚未落盘的增量也计入今日/近 7 天/近 30 天：每次实时合并，不受缓存影响。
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

bool HistoryDb::DaysWithData(std::int64_t fromDay, std::int64_t toDay,
                             std::vector<std::int64_t>* out) const {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (toDay < fromDay) {
        const std::int64_t t = fromDay;
        fromDay = toDay;
        toDay = t;
    }
    Stmt q(db_, "SELECT ts FROM day WHERE ts>=?1 AND ts<=?2 AND (rx>0 OR tx>0 OR denied>0) ORDER BY ts ASC");
    q.BindI64(1, fromDay);
    q.BindI64(2, toDay);
    while (q.Step()) out->push_back(q.ColI64(0));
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
        Stmt q(db_, "SELECT id FROM app WHERE lower(ident)=?1 OR lower(name)=?1 OR lower(path)=?1"
                    " ORDER BY CASE WHEN lower(ident)=?1 THEN 0 WHEN lower(name)=?1 THEN 1 ELSE 2 END,"
                    " CASE WHEN lower(ident)=lower(path) THEN 0 ELSE 1 END, id LIMIT 1");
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

const std::vector<HistoryAppTotal>& HistoryDb::AppTotalsView(int limit, Period period, bool* ok) {
    static const std::vector<HistoryAppTotal> kEmpty;
    if (ok) *ok = false;
    if (!db_ || !schemaOk_) return kEmpty;
    if (limit < 1) limit = 1;
    if (limit > 1024) limit = 1024;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool exact = period == Period::Day;
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::uint64_t nowMs = NowMs();
    // 缓存与 pending 都没变：直接复用上次的合并结果（零拷贝，快照每 0.5s 都走这条路）。
    if (appOutValid_ && appOutGen_ == pendingGen_ && appOutFromDay_ == fromDay &&
        appOutExact_ == exact && appOutLimit_ == limit && appOutToday_ == today) {
        ++perfCacheHits_;
        if (ok) *ok = true;
        return appOut_;
    }
    if (appCacheValid_ && appCacheFromDay_ == fromDay && appCacheExact_ == exact &&
        appCacheLimit_ == limit && nowMs - appCacheStampMs_ < kAggCacheMs) {
        ++perfCacheHits_;
    } else {
        ++perfCacheMisses_;
        appCache_.clear();
        const std::string sql =
            "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
            " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
            " COALESCE((SELECT d2.top_port FROM app_day d2 WHERE d2.app_id=d.app_id AND " +
            DayCmp(period, "d2.day", 2) +
            " ORDER BY d2.day DESC LIMIT 1),0)"
            " FROM app_day d JOIN app a ON a.id=d.app_id WHERE " +
            DayCmp(period, "d.day", 2) +
            " GROUP BY d.app_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?1";
        Stmt q(db_, sql.c_str());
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
            appCache_.push_back(std::move(t));
        }
        if (q.Ok()) {
            appCacheValid_ = true;
            appCacheFromDay_ = fromDay;
            appCacheExact_ = exact;
            appCacheLimit_ = limit;
            appCacheStampMs_ = nowMs;
        }
    }
    // 缓存里是 SQL 原始结果（未合并 pending），合并只写 appOut_，不回写缓存。
    appOut_ = appCache_;
    appOutKeys_.clear();
    appOutKeys_.reserve(appOut_.size() + pendingApps_.size() + 16);
    // 合并尚未落盘的当前分钟增量：索引键用 string_view 指向 appOutKeys_（已预留容量，不会扩容）。
    if (pend && !pendingApps_.empty()) {
        std::unordered_map<std::string_view, std::size_t> idx;
        idx.reserve(appOut_.size() * 2 + 8);
        for (std::size_t i = 0; i < appOut_.size(); ++i) {
            const HistoryAppTotal& t = appOut_[i];
            appOutKeys_.push_back(LowerCopy(AppIdentityKey(t.name, t.path)));
            idx.emplace(std::string_view(appOutKeys_.back()), i);
        }
        for (const auto& kv : pendingApps_) {
            const EntDelta& e = kv.second;
            const std::string key = LowerCopy(AppIdentityKey(e.name, e.path));
            const auto it = idx.find(std::string_view(key));
            if (it != idx.end()) {
                HistoryAppTotal& t = appOut_[it->second];
                t.rx += e.rx;
                t.tx += e.tx;
                t.denied += e.denied;
                if (e.port != 0) t.topPort = e.port;
                if (t.lastDay < today) t.lastDay = today;
                continue;
            }
            HistoryAppTotal t;
            t.name = e.name;
            t.path = e.path;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            appOutKeys_.push_back(key);
            idx.emplace(std::string_view(appOutKeys_.back()), appOut_.size());
            appOut_.push_back(std::move(t));
        }
    }
    std::sort(appOut_.begin(), appOut_.end(), [](const HistoryAppTotal& a, const HistoryAppTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(appOut_.size()) > limit) appOut_.resize(static_cast<std::size_t>(limit));
    // 排序/截断后重排身份键，保证与结果逐行对应（快照侧直接拿它建索引，不再自己拼串）。
    appOutKeys_.clear();
    appOutKeys_.reserve(appOut_.size());
    for (const HistoryAppTotal& t : appOut_)
        appOutKeys_.push_back(LowerCopy(AppIdentityKey(t.name, t.path)));
    appOutValid_ = true;
    appOutGen_ = pendingGen_;
    appOutFromDay_ = fromDay;
    appOutExact_ = exact;
    appOutLimit_ = limit;
    appOutToday_ = today;
    if (ok) *ok = true;
    return appOut_;
}

bool HistoryDb::QueryAppTotals(int limit, Period period, std::vector<HistoryAppTotal>* out) {
    if (!out) return false;
    bool ok = false;
    *out = AppTotalsView(limit, period, &ok);
    return ok;
}

const std::vector<HistoryTargetTotal>& HistoryDb::TargetTotalsView(int limit, Period period, bool* ok) {
    static const std::vector<HistoryTargetTotal> kEmpty;
    if (ok) *ok = false;
    if (!db_ || !schemaOk_) return kEmpty;
    if (limit < 1) limit = 1;
    if (limit > 1024) limit = 1024;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool exact = period == Period::Day;
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::uint64_t nowMs = NowMs();
    if (targetOutValid_ && targetOutGen_ == pendingGen_ && targetOutFromDay_ == fromDay &&
        targetOutExact_ == exact && targetOutLimit_ == limit && targetOutToday_ == today) {
        ++perfCacheHits_;
        if (ok) *ok = true;
        return targetOut_;
    }
    if (targetCacheValid_ && targetCacheFromDay_ == fromDay && targetCacheExact_ == exact &&
        targetCacheLimit_ == limit && nowMs - targetCacheStampMs_ < kAggCacheMs) {
        ++perfCacheHits_;
    } else {
        ++perfCacheMisses_;
        targetCache_.clear();
        const std::string sql =
            "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
            " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
            " COALESCE((SELECT d2.top_port FROM target_day d2 WHERE d2.target_id=d.target_id"
            " AND " + DayCmp(period, "d2.day", 2) +
            " ORDER BY d2.day DESC LIMIT 1),0)"
            " FROM target_day d JOIN target t ON t.id=d.target_id WHERE " +
            DayCmp(period, "d.day", 2) +
            " GROUP BY d.target_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?1";
        Stmt q(db_, sql.c_str());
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
            targetCache_.push_back(std::move(t));
        }
        if (q.Ok()) {
            targetCacheValid_ = true;
            targetCacheFromDay_ = fromDay;
            targetCacheExact_ = exact;
            targetCacheLimit_ = limit;
            targetCacheStampMs_ = nowMs;
        }
    }
    targetOut_ = targetCache_;
    // 预留容量：idx 的键是 targetOut_ 元素的 string_view，扩容会让它们悬空。
    targetOut_.reserve(targetCache_.size() + pendingTargets_.size() + 8);
    if (pend && !pendingTargets_.empty()) {
        std::unordered_map<std::string_view, std::size_t> idx;
        idx.reserve(targetOut_.size() * 2 + 8);
        for (std::size_t i = 0; i < targetOut_.size(); ++i)
            idx.emplace(std::string_view(targetOut_[i].ip), i);
        for (const auto& kv : pendingTargets_) {
            const EntDelta& e = kv.second;
            const auto it = idx.find(std::string_view(kv.first));
            if (it != idx.end()) {
                HistoryTargetTotal& t = targetOut_[it->second];
                t.rx += e.rx;
                t.tx += e.tx;
                t.denied += e.denied;
                if (e.port != 0) t.topPort = e.port;
                if (t.lastDay < today) t.lastDay = today;
                continue;
            }
            HistoryTargetTotal t;
            t.ip = kv.first;
            t.host = e.host;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.topPort = e.port;
            t.lastDay = today;
            idx.emplace(std::string_view(kv.first), targetOut_.size());
            targetOut_.push_back(std::move(t));
        }
    }
    std::sort(targetOut_.begin(), targetOut_.end(),
              [](const HistoryTargetTotal& a, const HistoryTargetTotal& b) {
                  return (a.rx + a.tx) > (b.rx + b.tx);
              });
    if (static_cast<int>(targetOut_.size()) > limit) targetOut_.resize(static_cast<std::size_t>(limit));
    targetOutValid_ = true;
    targetOutGen_ = pendingGen_;
    targetOutFromDay_ = fromDay;
    targetOutExact_ = exact;
    targetOutLimit_ = limit;
    targetOutToday_ = today;
    if (ok) *ok = true;
    return targetOut_;
}

bool HistoryDb::QueryTargetTotals(int limit, Period period, std::vector<HistoryTargetTotal>* out) {
    if (!out) return false;
    bool ok = false;
    *out = TargetTotalsView(limit, period, &ok);
    return ok;
}

bool HistoryDb::QueryAppTotal(const std::string& ident, Period period, HistoryAppTotal* out) {
    if (!out || ident.empty()) return false;
    *out = HistoryAppTotal();
    bool found = false;
    if (db_ && schemaOk_) {
        const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
        const std::int64_t fromDay = QueryFromDay(period, sec);
        const bool pend = PendingIncluded(period, sec);
        const std::int64_t today = LocalDayKey(sec);
        const std::int64_t id = FindAppId(ident);
        if (id != 0) {
            const std::string sql =
                "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
                " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
                " COALESCE((SELECT d2.top_port FROM app_day d2 WHERE d2.app_id=a.id AND " +
                DayCmp(period, "d2.day", 2) +
                " ORDER BY d2.day DESC LIMIT 1),0)"
                " FROM app_day d JOIN app a ON a.id=d.app_id WHERE d.app_id=?1 AND " +
                DayCmp(period, "d.day", 2) + " GROUP BY a.id LIMIT 1";
            Stmt q(db_, sql.c_str());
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
        if (pend) for (const auto& kv : pendingApps_) {
            const EntDelta& e = kv.second;
            const std::string pkey = LowerCopy(AppIdentityKey(e.name, e.path));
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
        const std::int64_t fromDay = QueryFromDay(period, sec);
        const bool pend = PendingIncluded(period, sec);
        const std::int64_t today = LocalDayKey(sec);
        const std::int64_t id = FindTargetId(ip);
        if (id != 0) {
            const std::string sql =
                "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
                " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
                " COALESCE((SELECT d2.top_port FROM target_day d2 WHERE d2.target_id=t.id"
                " AND " + DayCmp(period, "d2.day", 2) +
                " ORDER BY d2.day DESC LIMIT 1),0)"
                " FROM target_day d JOIN target t ON t.id=d.target_id"
                " WHERE d.target_id=?1 AND " + DayCmp(period, "d.day", 2) +
                " GROUP BY t.id LIMIT 1";
            Stmt q(db_, sql.c_str());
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
        auto it = pend ? pendingTargets_.find(ip) : pendingTargets_.end();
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

const std::vector<HistoryPortTotal>& HistoryDb::PortTotalsView(int limit, Period period, bool* ok) {
    static const std::vector<HistoryPortTotal> kEmpty;
    if (ok) *ok = false;
    if (!db_ || !schemaOk_) return kEmpty;
    if (limit < 1) limit = 1;
    if (limit > 256) limit = 256;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool exact = period == Period::Day;
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::uint64_t nowMs = NowMs();
    if (portOutValid_ && portOutGen_ == pendingGen_ && portOutFromDay_ == fromDay &&
        portOutExact_ == exact && portOutLimit_ == limit && portOutToday_ == today) {
        ++perfCacheHits_;
        if (ok) *ok = true;
        return portOut_;
    }
    if (portCacheValid_ && portCacheFromDay_ == fromDay && portCacheExact_ == exact &&
        portCacheLimit_ == limit && nowMs - portCacheStampMs_ < kAggCacheMs) {
        ++perfCacheHits_;
    } else {
        ++perfCacheMisses_;
        portCache_.clear();
        // apps 子查询依赖 idx_apd_port(port, day, app_id) 索引，避免全表扫描 × 端口数。
        const std::string sql =
            "SELECT port, COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0),"
            " COALESCE(MAX(day),0),"
            " COALESCE((SELECT COUNT(DISTINCT p.app_id) FROM app_port_day p"
            " WHERE p.port=port_day.port AND " + DayCmp(period, "p.day", 2) + "),0)"
            " FROM port_day WHERE " + DayCmp(period, "port_day.day", 2) +
            " GROUP BY port ORDER BY SUM(rx+tx) DESC LIMIT ?1";
        Stmt q(db_, sql.c_str());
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
            portCache_.push_back(t);
        }
        if (q.Ok()) {
            portCacheValid_ = true;
            portCacheFromDay_ = fromDay;
            portCacheExact_ = exact;
            portCacheLimit_ = limit;
            portCacheStampMs_ = nowMs;
        }
    }
    portOut_ = portCache_;
    portOut_.reserve(portCache_.size() + pendingPorts_.size() + 8);
    if (pend && !pendingPorts_.empty()) {
        std::unordered_map<std::uint16_t, std::size_t> idx;
        idx.reserve(portOut_.size() * 2 + 8);
        for (std::size_t i = 0; i < portOut_.size(); ++i) idx.emplace(portOut_[i].port, i);
        for (const auto& kv : pendingPorts_) {
            const EntDelta& e = kv.second;
            const auto it = idx.find(kv.first);
            if (it != idx.end()) {
                HistoryPortTotal& t = portOut_[it->second];
                t.rx += e.rx;
                t.tx += e.tx;
                t.denied += e.denied;
                if (t.lastDay < today) t.lastDay = today;
                continue;
            }
            HistoryPortTotal t;
            t.port = kv.first;
            t.rx = e.rx;
            t.tx = e.tx;
            t.denied = e.denied;
            t.apps = 1;
            t.lastDay = today;
            idx.emplace(t.port, portOut_.size());
            portOut_.push_back(t);
        }
    }
    std::sort(portOut_.begin(), portOut_.end(), [](const HistoryPortTotal& a, const HistoryPortTotal& b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    if (static_cast<int>(portOut_.size()) > limit) portOut_.resize(static_cast<std::size_t>(limit));
    portOutValid_ = true;
    portOutGen_ = pendingGen_;
    portOutFromDay_ = fromDay;
    portOutExact_ = exact;
    portOutLimit_ = limit;
    portOutToday_ = today;
    if (ok) *ok = true;
    return portOut_;
}

bool HistoryDb::QueryPortTotals(int limit, Period period, std::vector<HistoryPortTotal>* out) {
    if (!out) return false;
    bool ok = false;
    *out = PortTotalsView(limit, period, &ok);
    return ok;
}

bool HistoryDb::QueryPortTotal(std::uint16_t port, Period period, HistoryPortTotal* out) {
    if (!out) return false;
    *out = HistoryPortTotal();
    out->port = port;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    bool found = false;
    // COUNT(*) 用来区分「库里没有该端口的行」与「有行但字节为 0」：没有数据时必须返回 false，
    // 否则详情页会把零值当成有效结果（恒 ok=true、流量全 0）。
    const std::string sql =
        "SELECT COUNT(*), COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0),"
        " COALESCE(MAX(day),0),"
        " COALESCE((SELECT COUNT(DISTINCT p.app_id) FROM app_port_day p"
        " WHERE p.port=port_day.port AND " + DayCmp(period, "p.day", 2) + "),0)"
        " FROM port_day WHERE port=?1 AND " + DayCmp(period, "port_day.day", 2);
    Stmt q(db_, sql.c_str());
    q.BindI64(1, static_cast<std::int64_t>(port));
    q.BindI64(2, fromDay);
    if (q.Step()) {
        found = q.ColI64(0) > 0;
        out->rx = static_cast<std::uint64_t>(q.ColI64(1));
        out->tx = static_cast<std::uint64_t>(q.ColI64(2));
        out->denied = static_cast<std::uint64_t>(q.ColI64(3));
        out->lastDay = q.ColI64(4);
        out->apps = static_cast<std::uint32_t>(q.ColI64(5));
    }
    const auto pit = pend ? pendingPorts_.find(port) : pendingPorts_.end();
    if (pit != pendingPorts_.end()) {
        out->rx += pit->second.rx;
        out->tx += pit->second.tx;
        out->denied += pit->second.denied;
        if (out->lastDay < today) out->lastDay = today;
        found = true;
    }
    return found;
}

bool HistoryDb::QueryPortApps(std::uint16_t port, int limit, Period period,
                              std::vector<HistoryAppRefTotal>* out) {
    if (!out) return false;
    out->clear();
    if (!db_ || !schemaOk_) return false;
    if (limit < 1) limit = 1;
    if (limit > 64) limit = 64;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    {
        const std::string sql =
            "SELECT a.name, a.path, COALESCE(SUM(d.rx+d.tx),0), COALESCE(MAX(d.day),0)"
            " FROM app_port_day d JOIN app a ON a.id=d.app_id"
            " WHERE d.port=?1 AND " + DayCmp(period, "d.day", 2) + " GROUP BY d.app_id"
            " ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?3";
        Stmt q(db_, sql.c_str());
        q.BindI64(1, static_cast<std::int64_t>(port));
        q.BindI64(2, fromDay);
        q.BindI64(3, limit);
        while (q.Step()) {
            HistoryAppRefTotal t;
            t.name = q.ColText(0);
            t.path = q.ColText(1);
            t.rx = static_cast<std::uint64_t>(q.ColI64(2));
            t.lastDay = q.ColI64(3);
            out->push_back(std::move(t));
        }
    }
    // 合并当前分钟未落盘增量（app_port_day 的字节累计记在 rx 列）。
    if (pend) for (const auto& kv : pendingAppPorts_) {
        const AppPortDelta& e = kv.second;
        if (e.port != port) continue;
        const std::string low = LowerCopy(AppIdentityKey(e.appName, e.appPath));
        bool found = false;
        for (HistoryAppRefTotal& t : *out) {
            if (LowerCopy(AppIdentityKey(t.name, t.path)) != low) continue;
            t.rx += e.rx + e.tx;
            t.denied += e.denied;
            if (t.lastDay < today) t.lastDay = today;
            found = true;
            break;
        }
        if (!found) {
            HistoryAppRefTotal t;
            t.name = e.appName;
            t.path = e.appPath;
            t.rx = e.rx + e.tx;
            t.denied = e.denied;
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

bool HistoryDb::QueryAppTargets(const std::string& ident, int limit, Period period,
                                std::vector<HistoryPairTotal>* out) {
    if (!out) return false;
    out->clear();
    if (ident.empty()) return false;
    if (limit < 1) limit = 1;
    if (limit > 512) limit = 512;
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::int64_t aid = FindAppId(ident);
    if (aid != 0) {
        const std::string sql =
            "SELECT t.ip, t.host, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
            " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
            " COALESCE((SELECT d2.top_port FROM app_target_day d2 WHERE d2.app_id=d.app_id"
            " AND d2.target_id=d.target_id AND " + DayCmp(period, "d2.day", 3) +
            " ORDER BY d2.day DESC LIMIT 1),0)"
            " FROM app_target_day d JOIN target t ON t.id=d.target_id"
            " WHERE d.app_id=?1 AND " + DayCmp(period, "d.day", 3) +
            " GROUP BY d.target_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?2";
        Stmt q(db_, sql.c_str());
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
    if (pend) for (const auto& kv : pendingPairs_) {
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
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t today = LocalDayKey(sec);
    const std::int64_t tid = FindTargetId(ip);
    if (tid != 0) {
        const std::string sql =
            "SELECT a.name, a.path, COALESCE(SUM(d.rx),0), COALESCE(SUM(d.tx),0),"
            " COALESCE(SUM(d.denied),0), COALESCE(MAX(d.day),0),"
            " COALESCE((SELECT d2.top_port FROM app_target_day d2 WHERE d2.app_id=d.app_id"
            " AND d2.target_id=d.target_id AND " + DayCmp(period, "d2.day", 3) +
            " ORDER BY d2.day DESC LIMIT 1),0)"
            " FROM app_target_day d JOIN app a ON a.id=d.app_id"
            " WHERE d.target_id=?1 AND " + DayCmp(period, "d.day", 3) +
            " GROUP BY d.app_id ORDER BY SUM(d.rx+d.tx) DESC LIMIT ?2";
        Stmt q(db_, sql.c_str());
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
    if (pend) for (const auto& kv : pendingPairs_) {
        const PairDelta& e = kv.second;
        if (e.ip != ip) continue;
        bool found = false;
        for (HistoryAppRefTotal& t : *out) {
            if (LowerCopy(AppIdentityKey(t.name, t.path)) !=
                LowerCopy(AppIdentityKey(e.appName, e.appPath)))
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
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t aid = FindAppId(ident);
    if (aid != 0) {
        const std::string sql =
            "SELECT port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0) FROM app_port_day"
            " WHERE app_id=?1 AND " + DayCmp(period, "day", 3) +
            " GROUP BY port ORDER BY SUM(rx+tx) DESC LIMIT ?2";
        Stmt q(db_, sql.c_str());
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
            const std::string sql2 =
                "SELECT top_port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0) FROM app_day"
                " WHERE app_id=?1 AND " + DayCmp(period, "day", 3) + " AND top_port<>0"
                " GROUP BY top_port ORDER BY SUM(rx+tx) DESC LIMIT ?2";
            Stmt q2(db_, sql2.c_str());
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
    if (pend) for (const auto& kv : pendingAppPorts_) {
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
    const std::int64_t fromDay = QueryFromDay(period, sec);
    const bool pend = PendingIncluded(period, sec);
    const std::int64_t tid = FindTargetId(ip);
    if (tid != 0) {
        const std::string sql =
            "SELECT top_port, COALESCE(SUM(rx+tx),0), COALESCE(SUM(denied),0)"
            " FROM app_target_day WHERE target_id=?1 AND " + DayCmp(period, "day", 3) +
            " AND top_port<>0 GROUP BY top_port ORDER BY SUM(rx+tx) DESC LIMIT ?2";
        Stmt q(db_, sql.c_str());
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
    if (pend) for (const auto& kv : pendingPairs_) {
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
    const std::int64_t fromDay = QueryFromDay(p, sec);
    const bool exact = p == Period::Day;
    std::uint64_t r = 0, t = 0, d = 0;
    {
        const std::string sql =
            std::string("SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), COALESCE(SUM(denied),0)"
                        " FROM day WHERE ts") + (exact ? "=?" : ">=?") + "1";
        Stmt q(db_, sql.c_str());
        q.BindI64(1, fromDay);
        if (q.Step()) {
            r = static_cast<std::uint64_t>(q.ColI64(0));
            t = static_cast<std::uint64_t>(q.ColI64(1));
            d = static_cast<std::uint64_t>(q.ColI64(2));
        }
    }
    if (started_ && PendingIncluded(p, sec) && curDay_ >= fromDay) {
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
    const bool exact = p == Period::Day;
    std::int64_t fromHour = 0;
    std::int64_t toHour = 0;
    if (p != Period::All) {
        const std::int64_t fromDay = QueryFromDay(p, sec);
        fromHour = DayKeyToMidnight(fromDay) / 3600;
        if (exact) toHour = DayKeyToMidnight(fromDay + 1) / 3600;
    }
    const std::uint64_t nowMs = NowMs();
    if (hourCacheValid_ && hourCacheFromHour_ == fromHour && hourCacheToHour_ == toHour &&
        nowMs - hourCacheStampMs_ < kAggCacheMs) {
        ++perfCacheHits_;
    } else {
        ++perfCacheMisses_;
        for (int i = 0; i < 24; ++i) {
            hourCacheRx_[i] = 0;
            hourCacheTx_[i] = 0;
        }
        Stmt q(db_, "SELECT ts, rx, tx FROM hour WHERE ts>=?1 ORDER BY ts");
        q.BindI64(1, fromHour);
        while (q.Step()) {
            const std::int64_t hourTs = q.ColI64(0);
            if (exact && hourTs >= toHour) continue;
            std::tm tm;
            LocalTm(hourTs * 3600, &tm);
            if (tm.tm_hour >= 0 && tm.tm_hour < 24) {
                hourCacheRx_[tm.tm_hour] += static_cast<std::uint64_t>(q.ColI64(1));
                hourCacheTx_[tm.tm_hour] += static_cast<std::uint64_t>(q.ColI64(2));
            }
        }
        if (q.Ok()) {
            hourCacheValid_ = true;
            hourCacheFromHour_ = fromHour;
            hourCacheToHour_ = toHour;
            hourCacheStampMs_ = nowMs;
        }
    }
    for (int i = 0; i < 24; ++i) {
        rx[i] = hourCacheRx_[i];
        tx[i] = hourCacheTx_[i];
    }
    // 当前小时尚未落盘的增量每次实时合并，不受缓存影响。
    if (started_ && PendingIncluded(p, sec)) {
        const std::int64_t curHour = sec / 3600;
        if (curHour >= fromHour && (!exact || curHour < toHour)) {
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

bool HistoryDb::QuotaUsageBatch(const std::vector<QuotaKey>& keys, std::vector<QuotaUsage>* out) {
    if (!out) return false;
    out->clear();
    out->resize(keys.size());
    if (!db_ || !schemaOk_) return false;
    const std::int64_t sec = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t today = LocalDayKey(sec);
    const std::int64_t monthStart = PeriodStartDay(Period::Month, sec);
    // pending 的小写身份索引只建一次，避免每个 key 都重新遍历一遍并分配字符串。
    std::unordered_map<std::string, const EntDelta*> pendingAppLow;
    if (!pendingApps_.empty()) {
        pendingAppLow.reserve(pendingApps_.size() * 2 + 8);
        for (const auto& kv : pendingApps_) {
            pendingAppLow.emplace(LowerCopy(AppIdentityKey(kv.second.name, kv.second.path)), &kv.second);
        }
    }
    for (std::size_t i = 0; i < keys.size(); ++i) {
        const QuotaKey& k = keys[i];
        QuotaUsage& u = (*out)[i];
        if (k.key.empty()) continue;
        if (k.kind == 1) {
            const std::int64_t id = FindTargetId(k.key);
            if (id != 0) {
                // 走 idx_target_day_target(target_id, day) 索引，范围最多一个自然月。
                Stmt q(db_,
                       "SELECT COALESCE(SUM(CASE WHEN day>=?3 THEN rx+tx END),0),"
                       " COALESCE(SUM(rx+tx),0) FROM target_day WHERE target_id=?1 AND day>=?2");
                q.BindI64(1, id);
                q.BindI64(2, monthStart);
                q.BindI64(3, today);
                if (q.Step()) {
                    u.dayBytes = static_cast<std::uint64_t>(q.ColI64(0));
                    u.monthBytes = static_cast<std::uint64_t>(q.ColI64(1));
                    u.found = true;
                }
            }
            const auto it = pendingTargets_.find(k.key);
            if (it != pendingTargets_.end()) {
                const std::uint64_t b = it->second.rx + it->second.tx;
                u.dayBytes += b;
                u.monthBytes += b;
                u.found = true;
            }
            continue;
        }
        // 应用：先按唯一索引 ident 精确命中（配额键本身就是小写路径），再退回宽松匹配。
        std::int64_t id = 0;
        {
            Stmt q(db_, "SELECT id FROM app WHERE ident=?1 LIMIT 1");
            q.BindText(1, LowerCopy(k.key));
            if (q.Step()) id = q.ColI64(0);
        }
        if (id == 0) id = FindAppId(k.key);
        if (id != 0) {
            // 走 idx_app_day_app(app_id, day) 索引，范围最多一个自然月。
            Stmt q(db_,
                   "SELECT COALESCE(SUM(CASE WHEN day>=?3 THEN rx+tx END),0),"
                   " COALESCE(SUM(rx+tx),0) FROM app_day WHERE app_id=?1 AND day>=?2");
            q.BindI64(1, id);
            q.BindI64(2, monthStart);
            q.BindI64(3, today);
            if (q.Step()) {
                u.dayBytes = static_cast<std::uint64_t>(q.ColI64(0));
                u.monthBytes = static_cast<std::uint64_t>(q.ColI64(1));
                u.found = true;
            }
        }
        const auto pit = pendingAppLow.find(LowerCopy(k.key));
        if (pit != pendingAppLow.end() && pit->second) {
            const std::uint64_t b = pit->second->rx + pit->second->tx;
            u.dayBytes += b;
            u.monthBytes += b;
            u.found = true;
        }
    }
    return true;
}

bool HistoryDb::ExportCsv(const std::string& dir, std::string* msg, std::int64_t fromDay,
                          std::int64_t toDay, const std::string& scope, const std::string& search,
                          const std::string& inc, const std::string& exc) {
    if (!db_ || !schemaOk_) {
        if (msg) *msg = "历史数据库未就绪";
        return false;
    }
    if (dir.empty()) {
        if (msg) *msg = "导出目录为空";
        return false;
    }
    if (!FlushMinute(true)) {
        if (msg) *msg = "历史数据落库失败，导出已取消（请稍后重试）";
        return false;
    }
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        if (msg) *msg = "无法创建目录：" + ec.message();
        return false;
    }
    const std::string bom = "\xEF\xBB\xBF";
    const std::int64_t dayLo = fromDay > 0 ? fromDay : 0;
    const std::int64_t dayHi = toDay > 0 ? toDay + 1 : 9223372036854775807LL;
    const std::int64_t secLo = fromDay > 0 ? DayKeyToMidnight(fromDay) : 0;
    const std::int64_t secHi = toDay > 0 ? DayKeyToMidnight(toDay + 1) : 9223372036854775807LL;
    // scope：all（默认）导出全部 5 个文件；apps/targets/ports 只导出对应文件。
    std::string sc = scope;
    for (char& c : sc)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    const bool scopeAll = sc.empty() || sc == "all";
    const bool wantApps = scopeAll || sc == "apps";
    const bool wantTargets = scopeAll || sc == "targets";
    const bool wantPorts = scopeAll || sc == "ports";
    if (!scopeAll && !wantApps && !wantTargets && !wantPorts) {
        if (msg) *msg = "导出范围无效（all/apps/targets/ports）";
        return false;
    }
    const bool filterOn = !search.empty() || !inc.empty() || !exc.empty();
    std::size_t nDaily = 0, nApps = 0, nTargets = 0, nPorts = 0, nConns = 0;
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
        // 导出文件含历史流量/应用路径等隐私数据：收紧 ACL，仅本人、管理员与 SYSTEM 可读写。
        if (!HardenFileAcl(path)) SSN_LOGW("harden export acl failed: %s", path.c_str());
        return true;
    };
    std::string err;
    // daily.csv（仅 scope==all 时导出）
    if (scopeAll) {
        std::string out = "day,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied\r\n";
        Stmt q(db_, "SELECT ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied FROM day"
                    " WHERE ts>=?1 AND ts<?2 ORDER BY ts");
        q.BindI64(1, dayLo);
        q.BindI64(2, dayHi);
        while (q.Step()) {
            out += DayKeyString(q.ColI64(0));
            for (int i = 1; i < 8; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
            ++nDaily;
        }
        if (!writeFile("daily.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // apps.csv
    if (wantApps) {
        std::string out = "day,app,path,rx,tx,denied,top_port\r\n";
        Stmt q(db_, "SELECT d.day, a.name, a.path, d.rx, d.tx, d.denied, d.top_port"
                    " FROM app_day d JOIN app a ON a.id=d.app_id"
                    " WHERE d.day>=?1 AND d.day<?2 ORDER BY d.day, (d.rx+d.tx) DESC");
        q.BindI64(1, dayLo);
        q.BindI64(2, dayHi);
        while (q.Step()) {
            const std::string name = q.ColText(1);
            const std::string path = q.ColText(2);
            if (filterOn &&
                !ExportRowKeep({ DayKeyString(q.ColI64(0)), name, path, std::to_string(q.ColI64(6)) },
                               search, inc, exc))
                continue;
            out += DayKeyString(q.ColI64(0));
            out += "," + CsvField(name) + "," + CsvField(path);
            for (int i = 3; i < 7; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
            ++nApps;
        }
        if (!writeFile("apps.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // targets.csv
    if (wantTargets) {
        std::string out = "day,ip,host,rx,tx,denied,top_port\r\n";
        Stmt q(db_, "SELECT d.day, t.ip, t.host, d.rx, d.tx, d.denied, d.top_port"
                    " FROM target_day d JOIN target t ON t.id=d.target_id"
                    " WHERE d.day>=?1 AND d.day<?2 ORDER BY d.day, (d.rx+d.tx) DESC");
        q.BindI64(1, dayLo);
        q.BindI64(2, dayHi);
        while (q.Step()) {
            const std::string ip = q.ColText(1);
            const std::string host = q.ColText(2);
            if (filterOn &&
                !ExportRowKeep({ DayKeyString(q.ColI64(0)), ip, host, std::to_string(q.ColI64(6)) },
                               search, inc, exc))
                continue;
            out += DayKeyString(q.ColI64(0));
            out += "," + CsvField(ip) + "," + CsvField(host);
            for (int i = 3; i < 7; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
            ++nTargets;
        }
        if (!writeFile("targets.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // ports.csv
    if (wantPorts) {
        std::string out = "day,port,rx,tx,denied,apps\r\n";
        Stmt q(db_, "SELECT day,port,rx,tx,denied,apps FROM port_day"
                    " WHERE day>=?1 AND day<?2 ORDER BY day, (rx+tx) DESC");
        q.BindI64(1, dayLo);
        q.BindI64(2, dayHi);
        while (q.Step()) {
            const std::string port = std::to_string(q.ColI64(1));
            if (filterOn && !ExportRowKeep({ DayKeyString(q.ColI64(0)), port }, search, inc, exc))
                continue;
            out += DayKeyString(q.ColI64(0));
            for (int i = 1; i < 6; ++i) out += "," + std::to_string(q.ColI64(i));
            out += "\r\n";
            ++nPorts;
        }
        if (!writeFile("ports.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    // recent_conns.csv（仅 scope==all 时导出）
    if (scopeAll) {
        std::string out = "time,app,path,ip,port,proto,count\r\n";
        Stmt q(db_, "SELECT c.last_ts, a.name, a.path, t.ip, c.port, c.proto, c.count"
                    " FROM conn_log c JOIN app a ON a.id=c.app_id"
                    " JOIN target t ON t.id=c.target_id"
                    " WHERE c.last_ts>=?1 AND c.last_ts<?2 ORDER BY c.last_ts DESC LIMIT 5000");
        q.BindI64(1, secLo);
        q.BindI64(2, secHi);
        while (q.Step()) {
            std::tm tm;
            LocalTm(q.ColI64(0), &tm);
            char tbuf[32];
            std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M", &tm);
            out += std::string(tbuf) + "," + CsvField(q.ColText(1)) + "," + CsvField(q.ColText(2)) + "," +
                   CsvField(q.ColText(3)) + "," + std::to_string(q.ColI64(4)) + "," +
                   std::to_string(q.ColI64(5)) + "," + std::to_string(q.ColI64(6)) + "\r\n";
            ++nConns;
        }
        if (!writeFile("recent_conns.csv", out, &err)) {
            if (msg) *msg = err;
            return false;
        }
    }
    if (msg) {
        *msg = "已导出历史 CSV 到 " + dir;
        if (fromDay > 0 || toDay > 0) {
            *msg += "（范围：" + (fromDay > 0 ? DayKeyString(fromDay) : std::string("最早")) + " ~ " +
                    (toDay > 0 ? DayKeyString(toDay) : std::string("最新")) + "）";
        }
        *msg += " 行数：";
        if (scopeAll) *msg += "daily " + std::to_string(nDaily) + "，";
        if (wantApps) *msg += "apps " + std::to_string(nApps) + "，";
        if (wantTargets) *msg += "targets " + std::to_string(nTargets) + "，";
        if (wantPorts) *msg += "ports " + std::to_string(nPorts) + "，";
        if (scopeAll) *msg += "recent_conns " + std::to_string(nConns) + "，";
        if (!msg->empty() && msg->back() == ',') {
            // 去掉最后一个分隔符（UTF-8 多字节不会等于 ','，按字节判断安全）。
            msg->pop_back();
        }
    }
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
