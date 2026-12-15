// 降采样 / CSV 范围导出 / 周期对比字段 / 导出文件 ACL 验证（CTest）。
#include <sqlite3.h>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "history.h"
#include "traffic.h"

using namespace ssn;

static int g_fail = 0;
static void Check(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "[PASS]" : "[FAIL]", what);
    if (!ok) ++g_fail;
}

static std::int64_t LocalSec(int y, int mon, int day, int h, int mi, int s) {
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

static sqlite3* OpenRaw(const std::string& file) {
    sqlite3* db = nullptr;
    sqlite3_open_v2(file.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    sqlite3_busy_timeout(db, 500);
    return db;
}

static std::int64_t Scalar(sqlite3* db, const char* sql) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return -999999;
    std::int64_t v = -999999;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void Exec(sqlite3* db, const char* sql) {
    char* msg = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        std::printf("[SQLERR] %s: %s\n", sql, msg ? msg : "?");
        if (msg) sqlite3_free(msg);
        ++g_fail;
    }
}

int main() {
    namespace fs = std::filesystem;
    const std::string dir = (fs::temp_directory_path() / "SimpleSnitchTest_downsample").string();
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string dbfile = dir + "/history.db";

    HistoryDb h;
    std::string err;
    if (!h.Open(dbfile, &err)) {
        std::printf("[FAIL] open: %s\n", err.c_str());
        return 1;
    }

    const std::int64_t today = HistoryDb::LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
    // 由 LocalDayKey 反推本地零点不方便，直接用 dayKey 关系构造 Unix 时间：
    // 取“8 天前的本地零点”通过 LocalSec 动态构造。
    auto midnightOfDayOffset = [&](int offsetDays) -> std::int64_t {
        const std::time_t now = std::time(nullptr);
        std::tm tm{};
#ifdef _WIN32
        localtime_s(&tm, &now);
#else
        localtime_r(&now, &tm);
#endif
        tm.tm_mday -= offsetDays;
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
        tm.tm_isdst = -1;
        return static_cast<std::int64_t>(std::mktime(&tm));
    };
    const std::int64_t oldMid = midnightOfDayOffset(8);
    const std::int64_t h1Hour = (oldMid + 10 * 3600) / 3600;       // 10:00 整点
    const std::int64_t h2Hour = (oldMid + 11 * 3600) / 3600;       // 11:00 整点（hour 缺失）
    const std::int64_t recentMid = midnightOfDayOffset(2);
    const std::int64_t recentMinute = (recentMid + 9 * 3600) / 60;

    sqlite3* raw = OpenRaw(dbfile);
    {
        char sql[512];
        std::snprintf(sql, sizeof(sql),
                      "INSERT INTO hour(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied) VALUES(%lld,1000,0,1000,0,0,0,0);",
                      static_cast<long long>(h1Hour));
        Exec(raw, sql);
        std::snprintf(sql, sizeof(sql),
                      "INSERT INTO minute(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied) VALUES"
                      "(%lld,400,0,400,0,0,0,0),(%lld,600,0,600,0,0,0,0),"
                      "(%lld,300,0,300,0,0,0,0),(%lld,200,0,200,0,0,0,0),"
                      "(%lld,77,0,77,0,0,0,0);",
                      static_cast<long long>(h1Hour * 60 + 5), static_cast<long long>(h1Hour * 60 + 6),
                      static_cast<long long>(h2Hour * 60 + 5), static_cast<long long>(h2Hour * 60 + 6),
                      static_cast<long long>(recentMinute));
        Exec(raw, sql);
    }
    sqlite3_close(raw);

    h.DownsampleMinutes();
    raw = OpenRaw(dbfile);
    Check(Scalar(raw, "SELECT COUNT(*) FROM minute") == 1, "D: 仅保留 7 天内的 minute 行");
    Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM minute") == 77, "D: 保留的 minute 值不变");
    Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour") == 1500, "D: hour 合计 1000+500=1500（已有小时不重复累加）");
    {
        char sql[256];
        std::snprintf(sql, sizeof(sql), "SELECT rx FROM hour WHERE ts=%lld", static_cast<long long>(h1Hour));
        Check(Scalar(raw, sql) == 1000, "D: 已存在的 H1 hour 保持 1000 不翻倍");
        std::snprintf(sql, sizeof(sql), "SELECT rx FROM hour WHERE ts=%lld", static_cast<long long>(h2Hour));
        Check(Scalar(raw, sql) == 500, "D: 缺失的 H2 hour 由 minute 折叠为 500");
    }
    sqlite3_close(raw);

    // 再跑一次应幂等。
    h.DownsampleMinutes();
    raw = OpenRaw(dbfile);
    Check(Scalar(raw, "SELECT COALESCE(SUM(rx),0) FROM hour") == 1500, "D: 重复执行幂等");
    // 准备导出与对比验证数据。
    const std::int64_t d0 = today - 30;
    const std::int64_t d1 = today - 7;
    const std::int64_t d2 = today - 1;
    {
        char sql[512];
        std::snprintf(sql, sizeof(sql),
                      "INSERT INTO day(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied) VALUES"
                      "(%lld,111,0,111,0,0,0,0),(%lld,222,0,222,0,0,0,0),(%lld,333,0,333,0,0,0,0);",
                      static_cast<long long>(d0), static_cast<long long>(d1), static_cast<long long>(d2));
        Exec(raw, sql);
        std::snprintf(sql, sizeof(sql),
                      "INSERT INTO app(id,name,path) VALUES(1,'a,\"b\".exe','c:\\\\a.exe');"
                      "INSERT INTO app_day(day,app_id,rx,tx,denied,top_port) VALUES(%lld,1,10,0,0,443),(%lld,1,20,0,0,443);",
                      static_cast<long long>(d1), static_cast<long long>(d2));
        Exec(raw, sql);
    }
    sqlite3_close(raw);

    {
        const HistorySummary s = h.Summary();
        Check(s.prev7Rx == 222, "S: prev7Rx == 222（前 7 天区间）");
        Check(s.prev30Rx == 111, "S: prev30Rx == 111（前 30 天区间）");
        Check(s.minuteRows >= 1 && s.hourRows >= 2, "S: 汇总含 minute/hour 行数");
    }
    {
        const std::string fullDir = dir + "/csv_all";
        std::string msg;
        Check(h.ExportCsv(fullDir, &msg), "E: 全量导出成功");
        std::ifstream f(fullDir + "/daily.csv");
        int lines = 0;
        std::string line;
        while (std::getline(f, line)) ++lines;
        Check(lines == 4, "E: 全量 daily.csv = 表头 + 3 行");
        const std::string rangeDir = dir + "/csv_range";
        Check(h.ExportCsv(rangeDir, &msg, d1, d1), "E: 范围导出成功");
        std::ifstream rf(rangeDir + "/daily.csv");
        std::vector<std::string> rows;
        while (std::getline(rf, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            rows.push_back(line);
        }
        Check(rows.size() == 2, "E: 范围 daily.csv = 表头 + 1 行");
        Check(!rows.empty() && rows[0].size() >= 3 && static_cast<unsigned char>(rows[0][0]) == 0xEF &&
                  static_cast<unsigned char>(rows[0][1]) == 0xBB &&
                  static_cast<unsigned char>(rows[0][2]) == 0xBF,
              "E: daily.csv 带 UTF-8 BOM");
        std::ifstream af(rangeDir + "/apps.csv");
        int alines = 0;
        std::string appCsv;
        while (std::getline(af, line)) {
            ++alines;
            appCsv += line;
            appCsv += "\n";
        }
        Check(alines == 2, "E: 范围 apps.csv 只含范围内的 1 行");
        Check(appCsv.find("\"a,\"\"b\"\".exe\"") != std::string::npos,
              "E: apps.csv 含逗号/引号的名称按 CSV 规则转义");
        std::ifstream pf(rangeDir + "/ports.csv");
        int plines = 0;
        while (std::getline(pf, line)) ++plines;
        Check(plines == 1, "E: 范围 ports.csv 只有表头");
    }
    h.Close();

    // D: 启动首个采样自动执行降采样（白天启动、不过夜运行也能回收旧 minute 行）。
    {
        const std::string dir2 = dir + "/startup";
        fs::create_directories(dir2);
        const std::string dbfile2 = dir2 + "/history.db";
        HistoryDb h2;
        Check(h2.Open(dbfile2, &err), "D: 新库打开成功");
        const std::int64_t oldMid2 = midnightOfDayOffset(9);
        const std::int64_t oldMin2 = (oldMid2 + 10 * 3600) / 60;
        const std::int64_t oldHour2 = (oldMid2 + 10 * 3600) / 3600;
        sqlite3* raw2 = OpenRaw(dbfile2);
        {
            char sql[256];
            std::snprintf(sql, sizeof(sql),
                          "INSERT INTO minute(ts,rx,tx,tcp_rx,tcp_tx,udp_rx,udp_tx,denied) VALUES"
                          "(%lld,321,0,321,0,0,0,0);",
                          static_cast<long long>(oldMin2));
            Exec(raw2, sql);
        }
        sqlite3_close(raw2);
        TrafficStore st;
        h2.Sample(1000, st, static_cast<std::int64_t>(std::time(nullptr)));
        raw2 = OpenRaw(dbfile2);
        Check(Scalar(raw2, "SELECT COUNT(*) FROM minute") == 0, "D: 启动降采样清掉 9 天前的 minute 行");
        char sql2[256];
        std::snprintf(sql2, sizeof(sql2), "SELECT COALESCE(rx,0) FROM hour WHERE ts=%lld",
                      static_cast<long long>(oldHour2));
        Check(Scalar(raw2, sql2) == 321, "D: 启动降采样把旧 minute 折叠进 hour");
        sqlite3_close(raw2);
        h2.Close();
    }

    std::error_code ec;
    fs::remove_all(dir, ec);
    std::printf(g_fail == 0 ? "ALL PASS (ds)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
