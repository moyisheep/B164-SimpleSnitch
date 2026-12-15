#include "backup.h"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <system_error>
#include <vector>

#include "win_acl.h"

namespace ssn {
namespace {

namespace fs = std::filesystem;

constexpr char kMagic[8] = { 'S', 'S', 'N', 'B', 'K', '0', '1', '\0' };
constexpr std::uint32_t kVersion = 1u;
constexpr std::uint64_t kMaxArchiveBytes = 512ull * 1024ull * 1024ull;
constexpr std::uint64_t kMaxEntryBytes = 512ull * 1024ull * 1024ull;

std::uint32_t Crc32(const unsigned char* data, std::size_t len, std::uint32_t crc = 0xFFFFFFFFu) {
    // 局部静态初始化由运行时保证线程安全，避免原先 init 标志的无锁竞态。
    static const std::array<std::uint32_t, 256> table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    for (std::size_t i = 0; i < len; ++i) crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return crc;
}

bool ReadFile(const fs::path& p, std::vector<unsigned char>* out, std::string* err) {
    std::FILE* f = std::fopen(p.string().c_str(), "rb");
    if (!f) {
        if (err) *err = "无法打开 " + p.string();
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (sz < 0) {
        std::fclose(f);
        if (err) *err = "读取失败 " + p.string();
        return false;
    }
    out->assign(static_cast<std::size_t>(sz), 0);
    if (sz > 0) {
        const std::size_t rd = std::fread(out->data(), 1, static_cast<std::size_t>(sz), f);
        if (rd != static_cast<std::size_t>(sz)) {
            std::fclose(f);
            if (err) *err = "读取不完整 " + p.string();
            return false;
        }
    }
    std::fclose(f);
    return true;
}

bool WriteFileAtomic(const fs::path& p, const std::vector<unsigned char>& data, std::string* err) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    const fs::path tmp = p.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.string().c_str(), "wb");
    if (!f) {
        if (err) *err = "无法写入 " + p.string();
        return false;
    }
    const std::size_t w = data.empty() ? 0 : std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
    if (w != data.size()) {
        fs::remove(tmp, ec);
        if (err) *err = "写入不完整 " + p.string();
        return false;
    }
    fs::rename(tmp, p, ec);
    if (ec) {
        // 不先删除已有目标：重试失败会丢掉唯一一份数据。改为覆盖式复制。
        std::error_code ec2;
        fs::copy_file(tmp, p, fs::copy_options::overwrite_existing, ec2);
        if (ec2) {
            if (err) *err = "替换失败 " + p.string();
            return false;
        }
        fs::remove(tmp, ec);
    }
    return true;
}

void PutU16(std::vector<unsigned char>& b, std::uint16_t v) {
    b.push_back(static_cast<unsigned char>(v & 0xFF));
    b.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
}
void PutU32(std::vector<unsigned char>& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<unsigned char>((v >> (i * 8)) & 0xFF));
}
void PutU64(std::vector<unsigned char>& b, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<unsigned char>((v >> (i * 8)) & 0xFF));
}
bool GetU16(const std::vector<unsigned char>& b, std::size_t* off, std::uint16_t* v) {
    if (*off + 2 > b.size()) return false;
    *v = static_cast<std::uint16_t>(b[*off] | (b[*off + 1] << 8));
    *off += 2;
    return true;
}
bool GetU32(const std::vector<unsigned char>& b, std::size_t* off, std::uint32_t* v) {
    if (*off + 4 > b.size()) return false;
    std::uint32_t x = 0;
    for (int i = 0; i < 4; ++i) x |= static_cast<std::uint32_t>(b[*off + i]) << (i * 8);
    *off += 4;
    *v = x;
    return true;
}
bool GetU64(const std::vector<unsigned char>& b, std::size_t* off, std::uint64_t* v) {
    if (*off + 8 > b.size()) return false;
    std::uint64_t x = 0;
    for (int i = 0; i < 8; ++i) x |= static_cast<std::uint64_t>(b[*off + i]) << (i * 8);
    *off += 8;
    *v = x;
    return true;
}

// 只允许恢复这些相对路径，防止归档内路径穿越。
bool SafeEntryPath(const std::string& rel) {
    if (rel.empty() || rel.size() > 200) return false;
    if (rel.find("..") != std::string::npos) return false;
    if (rel.find(':') != std::string::npos) return false;
    if (rel[0] == '/' || rel[0] == '\\') return false;
    if (rel == "config.json" || rel == "rules.json" || rel == "deny.log" || rel == "history.db")
        return true;
    if (rel.compare(0, 9, "profiles/") == 0) {
        const std::string name = rel.substr(9);
        if (name.empty() || name.find('/') != std::string::npos ||
            name.find('\\') != std::string::npos)
            return false;
        return name.size() > 5 && name.compare(name.size() - 5, 5, ".json") == 0;
    }
    return false;
}

bool SnapshotDb(const fs::path& src, const fs::path& dst, std::string* err) {
    std::error_code ec;
    fs::remove(dst, ec);
    sqlite3* in = nullptr;
    if (sqlite3_open_v2(src.string().c_str(), &in, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (in) sqlite3_close(in);
        return false;
    }
    sqlite3* out = nullptr;
    if (sqlite3_open_v2(dst.string().c_str(), &out, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                        nullptr) != SQLITE_OK) {
        if (out) sqlite3_close(out);
        sqlite3_close(in);
        return false;
    }
    bool ok = false;
    sqlite3_backup* bk = sqlite3_backup_init(out, "main", in, "main");
    if (bk) {
        const int rc = sqlite3_backup_step(bk, -1);
        sqlite3_backup_finish(bk);
        ok = (rc == SQLITE_DONE);
    }
    if (!ok && err) *err = sqlite3_errmsg(out);
    sqlite3_close(out);
    sqlite3_close(in);
    return ok;
}

}  // namespace

bool Backup::Create(const Paths& paths, const std::string& outFile,
                    const std::string& dbSnapshotFile, std::string* err) {
    if (outFile.empty()) {
        if (err) *err = "输出路径为空";
        return false;
    }
    struct Entry {
        std::string rel;
        fs::path src;
    };
    std::vector<Entry> entries;
    const fs::path root(paths.root);
    auto addIfExists = [&](const std::string& rel, const fs::path& p) {
        std::error_code ec;
        if (fs::exists(p, ec) && fs::is_regular_file(p, ec)) entries.push_back(Entry{ rel, p });
    };
    addIfExists("config.json", fs::path(paths.configFile));
    addIfExists("rules.json", fs::path(paths.rulesFile));
    addIfExists("deny.log", fs::path(paths.denyLogFile));
    {
        std::error_code ec;
        const fs::path pdir(paths.profilesDir);
        if (fs::exists(pdir, ec) && fs::is_directory(pdir, ec)) {
            std::vector<std::string> names;
            for (const auto& de : fs::directory_iterator(pdir, ec)) {
                if (ec) break;
                if (!de.is_regular_file(ec)) continue;
                const std::string fn = de.path().filename().string();
                // 归档内相对路径上限 200 字符；过长名称会产生自身无法恢复的备份包。
                if (fn.size() > 5 && fn.compare(fn.size() - 5, 5, ".json") == 0 &&
                    fn.size() + 9 <= 200)
                    names.push_back(fn);
            }
            std::sort(names.begin(), names.end());
            for (const std::string& fn : names) addIfExists("profiles/" + fn, pdir / fn);
        }
    }
    // 历史库：优先用调用方给的在线快照；否则尝试只读在线备份，失败则退回原始文件。
    fs::path dbTmp;
    {
        std::error_code ec;
        const fs::path liveDb = root / "history.db";
        if (!dbSnapshotFile.empty() && fs::exists(fs::path(dbSnapshotFile), ec)) {
            addIfExists("history.db", fs::path(dbSnapshotFile));
        } else if (fs::exists(liveDb, ec)) {
            dbTmp = fs::path(outFile + ".dbsnap.tmp");
            std::string serr;
            if (SnapshotDb(liveDb, dbTmp, &serr)) addIfExists("history.db", dbTmp);
            else addIfExists("history.db", liveDb);
        }
    }

    std::vector<unsigned char> buf;
    buf.insert(buf.end(), kMagic, kMagic + 8);
    PutU32(buf, kVersion);
    PutU32(buf, static_cast<std::uint32_t>(entries.size()));
    bool ok = true;
    std::string fail;
    for (const Entry& e : entries) {
        std::vector<unsigned char> data;
        if (!ReadFile(e.src, &data, &fail)) {
            ok = false;
            break;
        }
        if (data.size() > kMaxEntryBytes) {
            ok = false;
            fail = "文件过大：" + e.rel;
            break;
        }
        PutU16(buf, static_cast<std::uint16_t>(e.rel.size()));
        buf.insert(buf.end(), e.rel.begin(), e.rel.end());
        PutU64(buf, static_cast<std::uint64_t>(data.size()));
        const std::uint32_t crc = Crc32(data.data(), data.size()) ^ 0xFFFFFFFFu;
        PutU32(buf, crc);
        buf.insert(buf.end(), data.begin(), data.end());
    }
    if (ok) ok = WriteFileAtomic(fs::path(outFile), buf, &fail);
    if (ok) HardenFileAcl(outFile);  // 备份包含配置/规则/历史库，收紧到仅本人与管理员可读写
    if (!dbTmp.empty()) {
        std::error_code ec;
        fs::remove(dbTmp, ec);
    }
    if (!ok && err) *err = fail.empty() ? "备份失败" : fail;
    return ok;
}

bool Backup::Restore(const Paths& paths, const std::string& inFile, std::string* err) {
    std::vector<unsigned char> buf;
    std::string rerr;
    std::error_code ec;
    if (!fs::exists(fs::path(inFile), ec)) {
        if (err) *err = "备份文件不存在";
        return false;
    }
    if (fs::file_size(fs::path(inFile), ec) > kMaxArchiveBytes) {
        if (err) *err = "备份文件过大";
        return false;
    }
    if (!ReadFile(fs::path(inFile), &buf, &rerr)) {
        if (err) *err = rerr;
        return false;
    }
    if (buf.size() < 16 || std::memcmp(buf.data(), kMagic, 8) != 0) {
        if (err) *err = "不是有效的 SimpleSnitch 备份文件";
        return false;
    }
    std::size_t off = 8;
    std::uint32_t ver = 0, count = 0;
    if (!GetU32(buf, &off, &ver) || !GetU32(buf, &off, &count) || ver != kVersion || count > 4096) {
        if (err) *err = "备份文件头无效";
        return false;
    }
    struct Item {
        std::string rel;
        std::vector<unsigned char> data;
    };
    std::vector<Item> items;
    for (std::uint32_t i = 0; i < count; ++i) {
        std::uint16_t plen = 0;
        if (!GetU16(buf, &off, &plen) || plen == 0 || plen > 200 || off + plen > buf.size()) {
            if (err) *err = "备份文件损坏（路径）";
            return false;
        }
        const std::string rel(reinterpret_cast<const char*>(buf.data() + off), plen);
        off += plen;
        std::uint64_t size = 0;
        std::uint32_t crc = 0;
        if (!GetU64(buf, &off, &size) || !GetU32(buf, &off, &crc) || size > kMaxEntryBytes ||
            off + size > buf.size()) {
            if (err) *err = "备份文件损坏（数据）";
            return false;
        }
        if (!SafeEntryPath(rel)) {
            if (err) *err = "备份包含不允许的路径：" + rel;
            return false;
        }
        // 历史库校验 SQLite 文件头：拒绝被替换成任意内容的伪 .db。
        if (rel == "history.db" &&
            (size < 100 || std::memcmp(buf.data() + off, "SQLite format 3\0", 16) != 0)) {
            if (err) *err = "备份中的 history.db 不是有效的 SQLite 数据库";
            return false;
        }
        const std::uint32_t actual = Crc32(buf.data() + off, static_cast<std::size_t>(size)) ^ 0xFFFFFFFFu;
        if (actual != crc) {
            if (err) *err = "校验失败：" + rel;
            return false;
        }
        Item it;
        it.rel = rel;
        it.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(off),
                       buf.begin() + static_cast<std::ptrdiff_t>(off + size));
        off += static_cast<std::size_t>(size);
        items.push_back(std::move(it));
    }
    if (items.empty()) {
        if (err) *err = "备份为空";
        return false;
    }
    // 先全部解到临时目录并校验写入成功，再逐项替换，避免半途失败把现有数据弄坏。
    const fs::path tmpDir = fs::path(paths.root) / ".restore_tmp";
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);
    for (const Item& it : items) {
        const fs::path p = tmpDir / fs::path(it.rel);
        std::string werr;
        if (!WriteFileAtomic(p, it.data, &werr)) {
            fs::remove_all(tmpDir, ec);
            if (err) *err = werr;
            return false;
        }
    }
    const fs::path root(paths.root);
    // 替换历史库前清理 WAL/SHM 残留，防止旧日志回放到新库。
    {
        std::error_code e2;
        fs::remove(root / "history.db-wal", e2);
        fs::remove(root / "history.db-shm", e2);
    }
    bool replaceOk = true;
    std::string replaceErr;
    for (const Item& it : items) {
        const fs::path src = tmpDir / fs::path(it.rel);
        const fs::path dst = root / fs::path(it.rel);
        if (dst.has_parent_path()) fs::create_directories(dst.parent_path(), ec);
        fs::remove(dst, ec);
        fs::rename(src, dst, ec);
        if (ec) {
            std::error_code e3;
            fs::copy_file(src, dst, fs::copy_options::overwrite_existing, e3);
            if (e3) {
                replaceOk = false;
                replaceErr = "替换失败：" + dst.string();
            }
        }
    }
    fs::remove_all(tmpDir, ec);
    if (!replaceOk) {
        if (err) *err = replaceErr;
        return false;
    }
    return true;
}

}  // namespace ssn
