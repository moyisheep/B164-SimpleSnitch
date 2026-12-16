#pragma once

// 程序元数据缓存（独立 SQLite 库 meta.db，由界面进程读写）。
//
// 作用：把「程序图标 / 友好名 / 发布者」持久化下来。程序卸载或文件被删之后，
// 历史记录与规则里仍然要显示它的图标与名称，缓存库保证这些信息不随文件消失。
// 与历史库（history.db，服务进程持有）分开：界面即使以普通权限连接后台服务，
// 也能在自己的数据目录里独立读写这份缓存。
#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace ssn {

struct AppMeta {
    std::string path;       // 原始路径（保留大小写，用于展示与下发）
    std::string name;       // exe 基名
    std::string friendly;   // PE 版本资源里的友好名（FileDescription）
    std::string publisher;  // 签名发布者
    int sigState = 0;       // 0 未签名/未知 1 签名有效 2 签名无效
    int iconW = 0, iconH = 0;
    std::vector<std::uint8_t> icon;  // RGBA（自上而下，直通 alpha）
    std::int64_t firstSeen = 0, lastSeen = 0;  // unix 秒
};

class MetaCache {
public:
    MetaCache();
    ~MetaCache();
    MetaCache(const MetaCache&) = delete;
    MetaCache& operator=(const MetaCache&) = delete;

    bool Open(const std::string& file, std::string* err);
    void Close();
    bool Ready() const { return db_ != nullptr; }
    const std::string& File() const { return file_; }

    // 按路径查询（内部按小写匹配）。withIcon=false 时不读图标 BLOB（列表场景省内存）。
    bool Get(const std::string& path, AppMeta* out, bool withIcon);
    bool GetIcon(const std::string& path, std::vector<std::uint8_t>* rgba, int* w, int* h);
    // 写入或更新：已存在时保留 first_seen；icon 为空不覆盖已有图标；名称类字段非空才覆盖。
    bool Upsert(const AppMeta& m);
    // 只刷新 last_seen（应用仍在运行时周期调用）。
    bool Touch(const std::string& path, std::int64_t nowSec);
    // 全部条目（不含图标），按 last_seen 倒序。
    std::vector<AppMeta> List();
    std::size_t Count();
    std::uint64_t FileBytes() const;

    static std::string KeyOf(const std::string& path);

private:
    bool Exec(const char* sql);

    sqlite3* db_ = nullptr;
    std::string file_;
    std::string err_;
};

}  // namespace ssn
