// 历史库回归测试：验证跨小时/跨天分桶归属、落库失败不丢数据，以及聚合查询缓存与
// pending 合并的数值正确性。通过 CTest 运行（ctest -C Release）。
#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "history.h"
#include "traffic.h"
#include "types.h"

using namespace ssn;

namespace {

int g_fail = 0;

void Check(bool cond, const char* what) {
    std::printf("%s %s\n", cond ? "[PASS]" : "[FAIL]", what);
    if (!cond) ++g_fail;
}

std::int64_t LocalSec(int y, int mon, int day, int h, int mi, int s) {
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = day;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    tm.tm_isdst = -1;
    return static_cast<std::int64_t>(std::mktime(&tm));
}

sqlite3* OpenRaw(const std::string& file) {
    sqlite3* db = nullptr;
    sqlite3_open_v2(file.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    sqlite3_busy_timeout(db, 500);
    return db;
}

std::int64_t Scalar(sqlite3* db, const char* sql, std::int64_t a, std::int64_t b = 0, bool two = false) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return -999999;
    sqlite3_bind_int64(st, 1, a);
    if (two) sqlite3_bind_int64(st, 2, b);
    std::int64_t v = -999999;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

}  // namespace

int main() {
    namespace fs = std::filesystem;
    const std::string dir = (fs::temp_directory_path() / "SimpleSnitchTest_history").string();
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string dbfile = dir + "/history.db";

    HistoryDb h;
    std::string err;
    if (!h.Open(dbfile, &err)) {
        std::printf("[FAIL] open: %s\n", err.c_str());
        return 1;
    }

    TrafficStore store;
    std::uint64_t fakeNow = 100000;
    auto Rx = [&](std::uint32_t bytes) {
        TrafficDelta d;
        d.pid = 100;
        d.proto = 6;
        d.dir = 1;
        d.rport = 443;
        d.raddr = IpAddr::FromV4(0x08080808u);
        d.bytes = bytes;
        store.Record(d, fakeNow);
    };
    auto Tx = [&](std::uint32_t bytes) {
        TrafficDelta d;
        d.pid = 100;
        d.proto = 6;
        d.dir = 0;
        d.rport = 443;
        d.raddr = IpAddr::FromV4(0x08080808u);
        d.bytes = bytes;
        store.Record(d, fakeNow);
    };
    auto Sample = [&](std::int64_t wallSec) {
        fakeNow += 1000;
        h.Sample(fakeNow, store, wallSec);
    };

    // ---------- A. 跨小时边界：10:59:59 -> 11:00:00 ----------
    const std::int64_t t0 = LocalSec(2026, 12, 15, 10, 59, 58);
    const std::int64_t hour10 = t0 / 3600;
    const std::int64_t t1 = LocalSec(2026, 12, 15, 11, 0, 0);
    const std::int64_t hour11 = t1 / 3600;
    const std::int64_t min1059 = (t0 + 1) / 60;
    const std::int64_t min1100 = t1 / 60;
    const std::int64_t day15 = HistoryDb::LocalDayKey(t0);

    Sample(t0);            // 启动：只记录基线
    Rx(1000);
    Sample(t0 + 1);        // 10:59:59 的采样：1000 属于 10:59
    Rx(2000);
    Sample(t1);            // 11:00:00：整点切换，2000 必须计入 11:00
    Rx(4000);
    Sample(t1 + 1);        // 11:00:01 -> 11:00
    Rx(8000);
    Sample(t1 + 2);        // 11:00:02 -> 11:00
    Sample(t1 + 60);       // 11:01:00：分钟切换，落盘 11:00 分钟桶

    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min1059) == 1000,
              "A: minute 10:59 == 1000 (整点后数据未写进上一分钟)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min1100) == 14000,
              "A: minute 11:00 == 14000 (整点后首秒未丢失)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min1100 + 1) == 0,
              "A: minute 11:01 无脏数据");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM day WHERE ts=?", day15) == 15000,
              "A: day == 15000");
        sqlite3_close(raw);
    }
    h.Flush();
    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour WHERE ts=?", hour10) == 1000,
              "A: hour 10:00 == 1000");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour WHERE ts=?", hour11) == 14000,
              "A: hour 11:00 == 14000");
        sqlite3_close(raw);
    }

    // 聚合缓存：先查询一次填充缓存（此时应为 15000），后续写库后必须自动失效。
    {
        HistorySummary s1 = h.Summary();
        std::vector<HistoryAppTotal> a1;
        h.QueryAppTotals(16, Period::All, &a1);
        std::uint64_t appSum = 0;
        for (const auto& r : a1) appSum += r.rx;
        Check(s1.totalRx == 15000 && appSum == 15000, "A: Summary/QueryAppTotals 首次查询 == 15000");
    }

    // ---------- B. 跨天边界：23:59:59 -> 次日 00:00:00 ----------
    const std::int64_t t2 = LocalSec(2026, 12, 15, 23, 59, 58);
    const std::int64_t t3 = LocalSec(2026, 12, 16, 0, 0, 0);
    const std::int64_t day16 = HistoryDb::LocalDayKey(t3);
    const std::int64_t hour23 = t2 / 3600;
    const std::int64_t hour00 = t3 / 3600;
    const std::int64_t min2359 = (t2 + 1) / 60;
    const std::int64_t min0000 = t3 / 60;

    Sample(t2);            // 切到 23:59（无流量）
    Rx(1000);
    Sample(t2 + 1);        // 23:59:59 -> 23:59
    Rx(2000);
    Sample(t3);            // 00:00:00：跨天+跨小时
    Rx(4000);
    Sample(t3 + 1);        // 00:00:01 -> 00:00
    Rx(8000);
    Sample(t3 + 2);        // 00:00:02 -> 00:00
    Sample(t3 + 60);       // 00:01:00：落盘 00:00 分钟桶
    h.Flush();
    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min2359) == 1000,
              "B: minute 23:59 == 1000 (午夜后数据未记到昨天)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min0000) == 14000,
              "B: minute 00:00 == 14000");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour WHERE ts=?", hour23) == 1000,
              "B: hour 23:00 == 1000");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour WHERE ts=?", hour00) == 14000,
              "B: hour 00:00 == 14000 (新一天首小时未记到昨天)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM day WHERE ts=?", day15) == 16000,
              "B: day D == 16000 (15000 + 23:59 的 1000)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM day WHERE ts=?", day16) == 14000,
              "B: day D+1 == 14000");
        sqlite3_close(raw);
    }
    // 缓存失效验证：上一个缓存值是 15000，现在必须是 29000。
    {
        HistorySummary s2 = h.Summary();
        std::vector<HistoryAppTotal> a2;
        h.QueryAppTotals(16, Period::All, &a2);
        std::uint64_t appSum = 0;
        for (const auto& r : a2) appSum += r.rx;
        Check(s2.totalRx == 30000 && appSum == 30000, "B: flush 后聚合缓存自动失效 == 30000");
    }

    // ---------- C. 落库失败保留 pending 并重试（第 9 条） ----------
    const std::int64_t t4 = LocalSec(2026, 12, 16, 0, 1, 59);
    const std::int64_t t5 = LocalSec(2026, 12, 16, 0, 2, 0);
    const std::int64_t min0101 = t4 / 60;
    const std::int64_t min0102 = t5 / 60;

    Rx(1111);
    Sample(t4);            // 00:01:59 -> 累加到分钟 00:01
    Rx(2222);

    sqlite3* lockDb = OpenRaw(dbfile);
    sqlite3_exec(lockDb, "BEGIN EXCLUSIVE;", nullptr, nullptr, nullptr);

    Sample(t5);            // 00:02:00：分钟切换时写库失败（锁冲突，busy_timeout 3s 后返回）
    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min0101) == 0,
              "C: 写库失败时未写入半截数据");
        sqlite3_close(raw);
    }
    sqlite3_exec(lockDb, "ROLLBACK;", nullptr, nullptr, nullptr);
    sqlite3_close(lockDb);

    // 退避 2s 已过，下一轮重试应成功并把失败期间的 1111+2222 都写回 00:01 桶。
    std::this_thread::sleep_for(std::chrono::milliseconds(2100));
    Rx(4444);
    Sample(t5 + 1);        // 00:02:01：重试成功，4444 进入新分钟 00:02
    Sample(t5 + 2);
    Sample(t5 + 60);       // 00:03:00：落盘 00:02
    h.Flush();
    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min0101) == 3333,
              "C: 失败期间的 3333 字节重试后完整落回 00:01 桶");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute WHERE ts=?", min0102) == 4444,
              "C: 重试成功后的 4444 字节进入 00:02 桶");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM day WHERE ts=?", day16) == 21777,
              "C: day D+1 == 21777 (14000+3333+4444)");
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour WHERE ts=?", hour00) == 21777,
              "C: hour 00:00 == 21777 (无丢失无重复)");
        sqlite3_close(raw);
    }
    {
        HistorySummary s3 = h.Summary();
        std::vector<HistoryAppTotal> a3;
        h.QueryAppTotals(16, Period::All, &a3);
        std::uint64_t appSum = 0;
        for (const auto& r : a3) appSum += r.rx;
        Check(s3.totalRx == 37777 && appSum == 37777, "C: Summary/QueryAppTotals == 37777 (无丢失无重复)");
        const HistoryPerf p = h.TakePerf();
        std::printf("[info] flush count=%llu avg=%.2fms max=%.2fms cache hits=%llu misses=%llu\n",
                    static_cast<unsigned long long>(p.flushCount),
                    p.flushCount ? static_cast<double>(p.flushSumUs) / p.flushCount / 1000.0 : 0.0,
                    static_cast<double>(p.flushMaxUs) / 1000.0,
                    static_cast<unsigned long long>(p.cacheHits),
                    static_cast<unsigned long long>(p.cacheMisses));
    }

    // ---------- D. svchost 按服务拆分：共路径不同标签的应用历史不互相覆盖 ----------
    {
        const std::string svcDb = dir + "/svc.db";
        HistoryDb hs;
        Check(hs.Open(svcDb, &err), "D: svchost 测试库打开成功");
        TrafficStore st;
        st.SetProcLookup([](std::uint32_t pid, std::string* path) -> bool {
            if (pid != 200 && pid != 201) return false;
            *path = "C:\\Windows\\System32\\svchost.exe";
            return true;
        });
        st.SetServiceLookup([](std::uint32_t pid) -> std::string {
            if (pid == 200) return "Dnscache";
            if (pid == 201) return "Dhcp";
            return std::string();
        });
        const std::int64_t tw = LocalSec(2026, 12, 15, 12, 0, 0);
        hs.Sample(1000, st, tw);  // 基线
        auto Rec = [&](std::uint32_t pid, std::uint32_t bytes, std::uint64_t now) {
            TrafficDelta d;
            d.pid = pid;
            d.proto = 6;
            d.dir = 1;
            d.rport = 443;
            d.raddr = IpAddr::FromV4(0x08080808u);
            d.bytes = bytes;
            st.Record(d, now);
        };
        Rec(200, 500, 1500);
        Rec(201, 700, 1600);
        hs.Sample(2000, st, tw + 1);
        hs.Flush();
        hs.Close();
        sqlite3* raw = OpenRaw(svcDb);
        Check(Scalar(raw, "SELECT COUNT(*) FROM app_day d JOIN app a ON a.id=d.app_id "
                          "WHERE a.name LIKE 'svchost.exe (%'", 0) == 2,
              "D: 两个 svchost 服务各自落成独立 app_day 行");
        Check(Scalar(raw, "SELECT COALESCE(SUM(d.rx),0) FROM app_day d JOIN app a ON a.id=d.app_id "
                          "WHERE a.name LIKE 'svchost.exe (%'", 0) == 1200,
              "D: svchost 拆分后总流量 500+700=1200 未丢失");
        Check(Scalar(raw, "SELECT COALESCE(SUM(d.rx),0) FROM app_day d JOIN app a ON a.id=d.app_id "
                          "WHERE a.name = 'svchost.exe (Dnscache)'", 0) == 500,
              "D: Dnscache 服务流量单独记 500");
        Check(Scalar(raw, "SELECT COALESCE(SUM(d.rx),0) FROM app_day d JOIN app a ON a.id=d.app_id "
                          "WHERE a.name = 'svchost.exe (Dhcp)'", 0) == 700,
              "D: Dhcp 服务流量单独记 700");
        sqlite3_close(raw);
    }

    // ---------- E. app 身份列 ident：语义、真实 path、CSV 导出、v3 旧库迁移 ----------
    {
        Check(!IsTaggedAppName("foo (1)") && IsTaggedAppName("svchost.exe (Dhcp)"),
              "E1: IsTaggedAppName 仅识别 svchost.exe (...) 前缀");
        Check(AppIdentityKey("foo (1)", "C:\\App\\foo.exe") == "C:\\App\\foo.exe",
              "E1: 普通应用名带 (1) 不被误判为服务标签");
        Check(AppIdentityKey("svchost.exe (Dnscache)", "C:\\Windows\\System32\\svchost.exe") ==
                  "svchost.exe (dnscache)",
              "E1: svchost 拆分行身份键 = 小写标签名（与 v3 旧库 key 对齐）");
    }
    {
        const std::string svcDb = dir + "/svc.db";
        sqlite3* raw = OpenRaw(svcDb);
        bool hasIdent = false;
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(raw, "PRAGMA table_info(app)", -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char* t = sqlite3_column_text(st, 1);
                if (t && std::strcmp(reinterpret_cast<const char*>(t), "ident") == 0) hasIdent = true;
            }
        }
        sqlite3_finalize(st);
        Check(hasIdent, "E2: 新库 app 表含 ident 列");
        Check(Scalar(raw, "SELECT COUNT(*) FROM app WHERE ident='' OR path LIKE 'svchost.exe (%'", 0) == 0,
              "E2: svchost 行 path 为真实 exe 路径且 ident 非空");
        Check(Scalar(raw, "SELECT COUNT(*) FROM app WHERE ident LIKE 'svchost.exe (%'", 0) == 2,
              "E2: 两个服务 ident 各自独立且等于小写标签名");
        sqlite3_close(raw);

        HistoryDb hs2;
        Check(hs2.Open(svcDb, &err), "E2: 重开 svchost 库成功");
        HistoryAppTotal tDns, tDhcp;
        const bool okDns = hs2.QueryAppTotal("svchost.exe (dnscache)", Period::All, &tDns);
        const bool okDhcp = hs2.QueryAppTotal("svchost.exe (dhcp)", Period::All, &tDhcp);
        Check(okDns && okDhcp && tDns.rx == 500 && tDhcp.rx == 700,
              "E2: 按完整 ident 精确区分两个服务，未串到同 exe 路径的其他行");
        std::vector<HistoryDayPoint> hpDns, hpDhcp;
        hs2.QueryAppDays("svchost.exe (Dnscache)", 14, &hpDns);
        hs2.QueryAppDays("svchost.exe (Dhcp)", 14, &hpDhcp);
        Check(hpDns.size() == 1 && hpDns[0].rx == 500 && hpDhcp.size() == 1 && hpDhcp[0].rx == 700,
              "E2: 按标签名查 14 天历史不串到同 exe 路径的其他服务");
        std::string msg;
        const std::string expDir = dir + "/exp_ident";
        Check(hs2.ExportCsv(expDir, &msg), "E2: CSV 导出成功");
        std::ifstream f(expDir + "/apps.csv");
        std::string line, all;
        while (std::getline(f, line)) all += line + "\n";
        f.close();
        Check(all.find("C:\\Windows\\System32\\svchost.exe") != std::string::npos,
              "E2: apps.csv 的 path 列为真实 exe 路径");
        Check(all.find("svchost.exe (Dnscache)") != std::string::npos,
              "E2: apps.csv 的 app 列保留服务标签名");
        hs2.Close();
    }
    {
        const std::string migDb = dir + "/mig_v3.db";
        {
            sqlite3* raw = nullptr;
            sqlite3_open(migDb.c_str(), &raw);
            const char* sql =
                "CREATE TABLE app(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',"
                " path TEXT NOT NULL UNIQUE);"
                "INSERT INTO app(id,name,path) VALUES(7,'chrome.exe','C:\\App\\chrome.exe');"
                "CREATE TABLE app_day(day INTEGER NOT NULL, app_id INTEGER NOT NULL,"
                " rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
                " denied INTEGER NOT NULL DEFAULT 0, top_port INTEGER NOT NULL DEFAULT 0,"
                " PRIMARY KEY(day,app_id));"
                "INSERT INTO app_day(day,app_id,rx) VALUES(20261215,7,4321);"
                "PRAGMA user_version=3;";
            char* em = nullptr;
            Check(sqlite3_exec(raw, sql, nullptr, nullptr, &em) == SQLITE_OK, "E3: 构造 v3 旧库");
            if (em) sqlite3_free(em);
            sqlite3_close(raw);
        }
        HistoryDb hm;
        Check(hm.Open(migDb, &err), "E3: v3 旧库打开并迁移成功");
        std::vector<HistoryAppTotal> totals;
        hm.QueryAppTotals(16, Period::All, &totals);
        Check(totals.size() == 1 && totals[0].path == "C:\\App\\chrome.exe" && totals[0].rx == 4321,
              "E3: 迁移后聚合查询仍读到旧 app_day 数据且 path 为真实路径");
        hm.Close();
        sqlite3* raw = OpenRaw(migDb);
        Check(Scalar(raw, "SELECT COUNT(*) FROM pragma_table_info('app') WHERE name='ident'", 0) == 1,
              "E3: 迁移后 app 表含 ident 列");
        Check(Scalar(raw, "SELECT COUNT(*) FROM app WHERE id=7 AND ident='c:\\app\\chrome.exe'"
                          " AND path='C:\\App\\chrome.exe'", 0) == 1,
              "E3: 旧行 id 保留、ident = lower(path)、path 不变");
        Check(Scalar(raw, "SELECT COUNT(*) FROM sqlite_master WHERE name='app_old_v3'", 0) == 0,
              "E3: 迁移临时表已清理");
        Check(Scalar(raw, "SELECT COUNT(*) FROM app_day WHERE app_id=7 AND rx=4321", 0) == 1,
              "E3: app_day 关联未因 ALTER TABLE 断裂");
        Check(Scalar(raw, "PRAGMA user_version", 0) == 5, "E3: user_version 升到 5");
        sqlite3_close(raw);
        HistoryDb hm2;
        Check(hm2.Open(migDb, &err), "E3: 重复打开已迁移库不报错（迁移幂等）");
        hm2.Close();
        raw = OpenRaw(migDb);
        Check(Scalar(raw, "SELECT COUNT(*) FROM app", 0) == 1 && Scalar(raw, "PRAGMA user_version", 0) == 5,
              "E3: 重复打开未产生重复 app 行");
        sqlite3_close(raw);
    }
    {
        // E4: 55220a7 版本把 lower(服务标签名) 写进 app.path，迁移必须让旧行 ident
        // 与新 AppIdentityKey 对齐，否则升级后同服务会分裂成新旧两行、历史只显示升级前数据。
        const std::string migSvc = dir + "/mig_svc_v3.db";
        const std::int64_t tw = LocalSec(2026, 12, 15, 12, 0, 0);
        const std::int64_t dayKey = HistoryDb::LocalDayKey(tw);
        {
            sqlite3* raw = nullptr;
            sqlite3_open(migSvc.c_str(), &raw);
            std::string sql =
                "CREATE TABLE app(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',"
                " path TEXT NOT NULL UNIQUE);"
                "INSERT INTO app(id,name,path) VALUES(11,'svchost.exe (Dnscache)','svchost.exe (dnscache)');"
                "INSERT INTO app(id,name,path) VALUES(12,'svchost.exe (Dhcp)','svchost.exe (dhcp)');"
                "CREATE TABLE app_day(day INTEGER NOT NULL, app_id INTEGER NOT NULL,"
                " rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,"
                " denied INTEGER NOT NULL DEFAULT 0, top_port INTEGER NOT NULL DEFAULT 0,"
                " PRIMARY KEY(day,app_id));"
                "INSERT INTO app_day(day,app_id,rx) VALUES(";
            sql += std::to_string(dayKey) + ",11,900),(" + std::to_string(dayKey) + ",12,300);"
                   "PRAGMA user_version=3;";
            char* em = nullptr;
            Check(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, &em) == SQLITE_OK,
                  "E4: 构造含 svchost 服务行的 v3 旧库");
            if (em) sqlite3_free(em);
            sqlite3_close(raw);
        }
        HistoryDb hm;
        Check(hm.Open(migSvc, &err), "E4: 含服务行的 v3 旧库迁移成功");
        TrafficStore st;
        st.SetProcLookup([](std::uint32_t pid, std::string* path) -> bool {
            if (pid != 200) return false;
            *path = "C:\\Windows\\System32\\svchost.exe";
            return true;
        });
        st.SetServiceLookup([](std::uint32_t pid) -> std::string {
            return pid == 200 ? "Dnscache" : std::string();
        });
        hm.Sample(1000, st, tw);
        TrafficDelta d;
        d.pid = 200;
        d.proto = 6;
        d.dir = 1;
        d.rport = 443;
        d.raddr = IpAddr::FromV4(0x08080808u);
        d.bytes = 600;
        st.Record(d, 1500);
        hm.Sample(2000, st, tw + 1);
        hm.Flush();
        hm.Close();
        sqlite3* raw = OpenRaw(migSvc);
        Check(Scalar(raw, "SELECT COUNT(*) FROM app", 0) == 2,
              "E4: 升级后写入同服务未产生重复 app 行");
        Check(Scalar(raw, "SELECT COUNT(*) FROM app WHERE ident='svchost.exe (dnscache)'"
                          " AND path NOT LIKE 'svchost.exe (%'", 0) == 1,
              "E4: 旧服务行 ident 与新键一致、path 还原为真实 exe 路径");
        const std::string qDns = "SELECT COALESCE(SUM(rx),0) FROM app_day WHERE app_id=11 AND day=" +
                                 std::to_string(dayKey);
        const std::string qDhcp = "SELECT COALESCE(SUM(rx),0) FROM app_day WHERE app_id=12 AND day=" +
                                  std::to_string(dayKey);
        Check(Scalar(raw, qDns.c_str(), 0) > 900,
              "E4: 升级后新流量继续落到旧 id 的 app_day 行（历史未分裂）");
        Check(Scalar(raw, qDhcp.c_str(), 0) == 300, "E4: 同 exe 路径的另一服务历史未被误改");
        Check(Scalar(raw, "PRAGMA user_version", 0) == 5, "E4: user_version 升到 5");
        Check(Scalar(raw, "SELECT COUNT(*) FROM sqlite_master WHERE name='app_old_v3'", 0) == 0,
              "E4: 迁移临时表已清理");
        sqlite3_close(raw);
    }
    {
        // E5: v4→v5 回环流量清理：日聚合扣除回环贡献，明细与回环目标行被清理，且重复打开不二次扣减。
        const std::string migLoop = dir + "/mig_loop_v4.db";
        const std::int64_t loopDay = HistoryDb::LocalDayKey(LocalSec(2026, 12, 14, 12, 0, 0));
        {
            HistoryDb tmp;
            Check(tmp.Open(migLoop, &err), "E5: 初始化 v4 结构库");
            tmp.Close();
        }
        const std::string ds = std::to_string(loopDay);
        {
            sqlite3* raw = OpenRaw(migLoop);
            std::string sql = "BEGIN;";
            sql += "INSERT INTO app(id,name,path,ident) VALUES(1,'chrome.exe','C:\\App\\chrome.exe',"
                   "'c:\\app\\chrome.exe');";
            sql += "INSERT INTO target(id,ip,host) VALUES(1,'127.0.0.1',''),(2,'8.8.8.8',''),"
                   "(3,'::1',''),(4,'::ffff:7f00:1','');";
            sql += "INSERT INTO day(ts,rx,tx,denied) VALUES(" + ds + ",1000,500,7);";
            sql += "INSERT INTO app_day(day,app_id,rx,tx,denied,top_port) VALUES(" + ds + ",1,1000,500,7,443);";
            sql += "INSERT INTO target_day(day,target_id,rx,tx,denied) VALUES(" + ds + ",1,300,100,3),(" +
                   ds + ",2,600,350,0),(" + ds + ",3,50,20,1),(" + ds + ",4,50,30,3);";
            sql += "INSERT INTO app_target_day(day,app_id,target_id,rx,tx,denied) VALUES(" + ds +
                   ",1,1,300,100,3),(" + ds + ",1,2,600,350,0),(" + ds + ",1,3,50,20,1),(" + ds +
                   ",1,4,50,30,3);";
            sql += "INSERT INTO conn_log(minute,app_id,target_id,port,proto,count,last_ts) VALUES"
                   "(1000,1,1,5000,6,1,1000),(1000,1,2,443,6,1,1000),(1000,1,4,5000,6,1,1000);";
            sql += "PRAGMA user_version=4; COMMIT;";
            char* em = nullptr;
            Check(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, &em) == SQLITE_OK, "E5: 构造含回环数据的 v4 库");
            if (em) sqlite3_free(em);
            sqlite3_close(raw);
        }
        HistoryDb hm;
        Check(hm.Open(migLoop, &err), "E5: v4 旧库打开并迁移成功");
        hm.Close();
        sqlite3* raw = OpenRaw(migLoop);
        const std::string qDay = "SELECT rx FROM day WHERE ts=" + ds;
        const std::string qDayTx = "SELECT tx FROM day WHERE ts=" + ds;
        const std::string qDayDen = "SELECT denied FROM day WHERE ts=" + ds;
        Check(Scalar(raw, qDay.c_str(), 0) == 600 && Scalar(raw, qDayTx.c_str(), 0) == 350 &&
                  Scalar(raw, qDayDen.c_str(), 0) == 0,
              "E5: day 聚合扣除 127.x / ::1 / ::ffff:7f00:1 回环贡献");
        const std::string qAppDay = "SELECT COUNT(*) FROM app_day WHERE day=" + ds +
                                    " AND rx=600 AND tx=350 AND denied=0";
        Check(Scalar(raw, qAppDay.c_str(), 0) == 1, "E5: app_day 聚合扣除回环贡献");
        Check(Scalar(raw, "SELECT COUNT(*) FROM target_day", 0) == 1 &&
                  Scalar(raw, "SELECT COUNT(*) FROM app_target_day", 0) == 1,
              "E5: 回环 target_day / app_target_day 明细已清理");
        Check(Scalar(raw, "SELECT COUNT(*) FROM conn_log WHERE target_id=2", 0) == 1 &&
                  Scalar(raw, "SELECT COUNT(*) FROM conn_log", 0) == 1,
              "E5: 回环 conn_log 已清理，非回环连接保留");
        Check(Scalar(raw, "SELECT COUNT(*) FROM target WHERE ip='8.8.8.8'", 0) == 1 &&
                  Scalar(raw, "SELECT COUNT(*) FROM target", 0) == 1,
              "E5: 回环 target 行已清理");
        Check(Scalar(raw, "PRAGMA user_version", 0) == 5, "E5: user_version 升到 5");
        sqlite3_close(raw);
        HistoryDb hm2;
        Check(hm2.Open(migLoop, &err), "E5: 重复打开已迁移库成功");
        hm2.Close();
        raw = OpenRaw(migLoop);
        Check(Scalar(raw, qDay.c_str(), 0) == 600, "E5: 重复打开不会二次扣减");
        sqlite3_close(raw);
    }
    {
        // F: 回环流量过滤：会话统计不再计入回环地址（含 IPv4-mapped IPv6）。
        {
            IpAddr mapped;
            Check(ParseIp("::ffff:127.0.0.5", &mapped) && mapped.v6 == 1 &&
                      FormatIp(mapped) == "::ffff:7f00:5",
                  "F: IPv6 末尾内嵌 IPv4 的地址可正确解析并压缩格式化");
        }
        TrafficStore fst;
        auto rec = [&](const char* ipText, std::uint32_t bytes, std::uint8_t dir) {
            IpAddr a;
            ParseIp(ipText, &a);
            TrafficDelta d;
            d.pid = 300;
            d.proto = 6;
            d.dir = dir;
            d.rport = 8080;
            d.raddr = a;
            d.bytes = bytes;
            fst.Record(d, 2000);
        };
        rec("127.0.0.1", 1000, 1);
        rec("127.8.9.10", 200, 0);
        rec("::1", 2000, 1);
        rec("::ffff:127.0.0.5", 4000, 1);
        rec("8.8.8.8", 500, 1);
        rec("2001:4860:4860::8888", 300, 0);
        Check(fst.TotalRx() == 500, "F: 回环下行流量未计入总下行");
        Check(fst.TotalTx() == 300, "F: 回环上行流量未计入总上行");
        Check(fst.TcpRx() == 500 && fst.TcpTx() == 300, "F: 协议统计不含回环流量");
        FlowEvent fe;
        fe.path = "C:\TestApp\app.exe";
        fe.flow.pid = 300;
        fe.flow.rport = 443;
        fe.flow.startTick = 2000;
        ParseIp("127.0.0.1", &fe.flow.raddr);
        FlowVerdict denyV;
        denyV.filter = FilterAction::Deny;
        fst.NoteFlow(fe, denyV, 2000);
        ParseIp("8.8.8.8", &fe.flow.raddr);
        fst.NoteFlow(fe, denyV, 2000);
        Check(fst.DeniedFlows() == 1, "F: 回环判定流不计入拒绝统计");
    }

    h.Close();
    // 收尾：用独立连接再核对一次总量。
    {
        sqlite3* raw = OpenRaw(dbfile);
        Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM day", 0) == 37777, "总 day.rx == 37777");
        sqlite3_close(raw);
    }
    std::error_code ec;
    fs::remove_all(dir, ec);
    std::printf(g_fail == 0 ? "ALL PASS\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
