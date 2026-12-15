// 历史库回归测试：验证跨小时/跨天分桶归属、落库失败不丢数据，以及聚合查询缓存与
// pending 合并的数值正确性。通过 CTest 运行（ctest -C Release）。
#include <sqlite3.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "history.h"
#include "traffic.h"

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
