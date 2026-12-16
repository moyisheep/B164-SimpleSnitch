#include "meta_cache.h"

#include <sqlite3.h>

#include <cctype>
#include <filesystem>
#include <system_error>

namespace ssn {
namespace {

std::string ColText(sqlite3_stmt* st, int i) {
    const unsigned char* t = sqlite3_column_text(st, i);
    if (t == nullptr) return std::string();
    const int n = sqlite3_column_bytes(st, i);
    return std::string(reinterpret_cast<const char*>(t), static_cast<std::size_t>(n));
}

void BindText(sqlite3_stmt* st, int i, const std::string& s) {
    sqlite3_bind_text(st, i, s.data(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
}

constexpr const char* kSelectCols =
    "path,name,friendly,publisher,sig_state,icon_w,icon_h,first_seen,last_seen";

}  // namespace

MetaCache::MetaCache() = default;
MetaCache::~MetaCache() { Close(); }

std::string MetaCache::KeyOf(const std::string& path) {
    std::string k = path;
    for (char& c : k) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        else if (c == '/') c = '\\';
    }
    return k;
}

bool MetaCache::Exec(const char* sql) {
    if (db_ == nullptr) return false;
    char* msg = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err_ = msg != nullptr ? msg : "sqlite3_exec failed";
        if (msg != nullptr) sqlite3_free(msg);
        return false;
    }
    return true;
}

bool MetaCache::Open(const std::string& file, std::string* err) {
    Close();
    file_ = file;
    std::error_code ec;
    const std::filesystem::path p(file);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    const int rc = sqlite3_open_v2(file.c_str(), &db_,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                                   nullptr);
    if (rc != SQLITE_OK) {
        err_ = db_ != nullptr ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        if (err != nullptr) *err = err_;
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }
    sqlite3_busy_timeout(db_, 3000);
    Exec("PRAGMA journal_mode=WAL;");
    Exec("PRAGMA synchronous=NORMAL;");
    const bool ok = Exec("CREATE TABLE IF NOT EXISTS app_meta("
                         "key TEXT PRIMARY KEY,"
                         "path TEXT NOT NULL DEFAULT '',"
                         "name TEXT NOT NULL DEFAULT '',"
                         "friendly TEXT NOT NULL DEFAULT '',"
                         "publisher TEXT NOT NULL DEFAULT '',"
                         "sig_state INTEGER NOT NULL DEFAULT 0,"
                         "icon BLOB,"
                         "icon_w INTEGER NOT NULL DEFAULT 0,"
                         "icon_h INTEGER NOT NULL DEFAULT 0,"
                         "first_seen INTEGER NOT NULL DEFAULT 0,"
                         "last_seen INTEGER NOT NULL DEFAULT 0);") &&
                     Exec("CREATE INDEX IF NOT EXISTS idx_app_meta_last ON app_meta(last_seen DESC);");
    if (!ok) {
        if (err != nullptr) *err = err_.empty() ? "元数据缓存库初始化失败" : err_;
        Close();
        return false;
    }
    return true;
}

void MetaCache::Close() {
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool MetaCache::Get(const std::string& path, AppMeta* out, bool withIcon) {
    if (db_ == nullptr || out == nullptr || path.empty()) return false;
    const std::string sql = std::string("SELECT ") + kSelectCols + (withIcon ? ",icon" : "") +
                            " FROM app_meta WHERE key=?1;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return false;
    BindText(st, 1, KeyOf(path));
    bool found = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        out->path = ColText(st, 0);
        out->name = ColText(st, 1);
        out->friendly = ColText(st, 2);
        out->publisher = ColText(st, 3);
        out->sigState = sqlite3_column_int(st, 4);
        out->iconW = sqlite3_column_int(st, 5);
        out->iconH = sqlite3_column_int(st, 6);
        out->firstSeen = sqlite3_column_int64(st, 7);
        out->lastSeen = sqlite3_column_int64(st, 8);
        out->icon.clear();
        if (withIcon) {
            const int n = sqlite3_column_bytes(st, 9);
            const void* blob = sqlite3_column_blob(st, 9);
            if (blob != nullptr && n > 0) {
                const std::uint8_t* b = static_cast<const std::uint8_t*>(blob);
                out->icon.assign(b, b + n);
            }
        }
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

bool MetaCache::GetIcon(const std::string& path, std::vector<std::uint8_t>* rgba, int* w, int* h) {
    if (db_ == nullptr || rgba == nullptr || path.empty()) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT icon,icon_w,icon_h FROM app_meta WHERE key=?1;", -1, &st,
                           nullptr) != SQLITE_OK) {
        return false;
    }
    BindText(st, 1, KeyOf(path));
    bool found = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const int n = sqlite3_column_bytes(st, 0);
        const void* blob = sqlite3_column_blob(st, 0);
        if (blob != nullptr && n > 0) {
            const std::uint8_t* b = static_cast<const std::uint8_t*>(blob);
            rgba->assign(b, b + n);
            if (w != nullptr) *w = sqlite3_column_int(st, 1);
            if (h != nullptr) *h = sqlite3_column_int(st, 2);
            found = true;
        }
    }
    sqlite3_finalize(st);
    return found;
}

bool MetaCache::Upsert(const AppMeta& m) {
    if (db_ == nullptr || m.path.empty()) return false;
    static const char* const kSql =
        "INSERT INTO app_meta(key,path,name,friendly,publisher,sig_state,icon,icon_w,icon_h,first_seen,"
        "last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"
        " ON CONFLICT(key) DO UPDATE SET"
        " path=CASE WHEN excluded.path<>'' THEN excluded.path ELSE app_meta.path END,"
        " name=CASE WHEN excluded.name<>'' THEN excluded.name ELSE app_meta.name END,"
        " friendly=CASE WHEN excluded.friendly<>'' THEN excluded.friendly ELSE app_meta.friendly END,"
        " publisher=CASE WHEN excluded.publisher<>'' THEN excluded.publisher ELSE app_meta.publisher END,"
        " sig_state=CASE WHEN excluded.sig_state<>0 THEN excluded.sig_state ELSE app_meta.sig_state END,"
        " icon=CASE WHEN excluded.icon IS NOT NULL THEN excluded.icon ELSE app_meta.icon END,"
        " icon_w=CASE WHEN excluded.icon IS NOT NULL THEN excluded.icon_w ELSE app_meta.icon_w END,"
        " icon_h=CASE WHEN excluded.icon IS NOT NULL THEN excluded.icon_h ELSE app_meta.icon_h END,"
        " first_seen=CASE WHEN app_meta.first_seen>0 THEN app_meta.first_seen ELSE excluded.first_seen END,"
        " last_seen=CASE WHEN excluded.last_seen>0 THEN excluded.last_seen ELSE app_meta.last_seen END;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, kSql, -1, &st, nullptr) != SQLITE_OK) return false;
    BindText(st, 1, KeyOf(m.path));
    BindText(st, 2, m.path);
    BindText(st, 3, m.name);
    BindText(st, 4, m.friendly);
    BindText(st, 5, m.publisher);
    sqlite3_bind_int(st, 6, m.sigState);
    if (m.icon.empty()) {
        sqlite3_bind_null(st, 7);
    } else {
        sqlite3_bind_blob(st, 7, m.icon.data(), static_cast<int>(m.icon.size()), SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(st, 8, m.iconW);
    sqlite3_bind_int(st, 9, m.iconH);
    sqlite3_bind_int64(st, 10, m.firstSeen);
    sqlite3_bind_int64(st, 11, m.lastSeen);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool MetaCache::Touch(const std::string& path, std::int64_t nowSec) {
    if (db_ == nullptr || path.empty() || nowSec <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "UPDATE app_meta SET last_seen=?2 WHERE key=?1;", -1, &st, nullptr) !=
        SQLITE_OK) {
        return false;
    }
    BindText(st, 1, KeyOf(path));
    sqlite3_bind_int64(st, 2, nowSec);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::vector<AppMeta> MetaCache::List() {
    std::vector<AppMeta> out;
    if (db_ == nullptr) return out;
    const std::string sql =
        std::string("SELECT ") + kSelectCols + " FROM app_meta ORDER BY last_seen DESC LIMIT 4096;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return out;
    while (sqlite3_step(st) == SQLITE_ROW) {
        AppMeta m;
        m.path = ColText(st, 0);
        m.name = ColText(st, 1);
        m.friendly = ColText(st, 2);
        m.publisher = ColText(st, 3);
        m.sigState = sqlite3_column_int(st, 4);
        m.iconW = sqlite3_column_int(st, 5);
        m.iconH = sqlite3_column_int(st, 6);
        m.firstSeen = sqlite3_column_int64(st, 7);
        m.lastSeen = sqlite3_column_int64(st, 8);
        out.push_back(std::move(m));
    }
    sqlite3_finalize(st);
    return out;
}

std::size_t MetaCache::Count() {
    if (db_ == nullptr) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM app_meta;", -1, &st, nullptr) != SQLITE_OK) return 0;
    std::size_t n = 0;
    if (sqlite3_step(st) == SQLITE_ROW) n = static_cast<std::size_t>(sqlite3_column_int64(st, 0));
    sqlite3_finalize(st);
    return n;
}

std::uint64_t MetaCache::FileBytes() const {
    std::error_code ec;
    const auto sz = std::filesystem::file_size(file_, ec);
    return ec ? 0 : static_cast<std::uint64_t>(sz);
}

}  // namespace ssn
