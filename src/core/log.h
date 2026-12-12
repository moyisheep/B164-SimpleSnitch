#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

enum class LogLevel : std::uint8_t { Trace = 0, Info = 1, Warn = 2, Error = 3 };

constexpr std::size_t SSN_LOG_CAP = 1024;

const char* LogLevelName(LogLevel l);

struct LogRec {
    std::uint64_t tick = 0;
    LogLevel level = LogLevel::Info;
    char msg[SSN_MAX_MSG];
};

// 固定容量环形日志：满则覆盖最老，不动态增长、不写盘。
// 内部持锁，允许后端线程与 UI 线程同时写。
class Log {
public:
    static Log& Get();

    void Write(LogLevel level, const char* fmt, ...);
    void VWrite(LogLevel level, const char* fmt, std::va_list ap);
    void WriteStr(LogLevel level, const std::string& s);

    std::size_t Count() const;
    std::uint64_t Total() const;
    bool At(std::size_t fromNewest, LogRec* out) const;
    void Clear();
    void SetLevel(LogLevel min);
    LogLevel MinLevel() const;
    void SetFile(const char* path);  // 诊断用：日志同时落到文件（--log 参数）
    std::size_t Capacity() const { return SSN_LOG_CAP; }

private:
    Log();
    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    void PushLocked(LogLevel level, const char* msg);

    mutable std::mutex mu_;
    std::vector<LogRec> buf_;
    std::size_t write_;
    std::size_t count_;
    std::uint64_t total_;
    LogLevel minLevel_;
    void* file_ = nullptr;
};

}  // namespace ssn

#define SSN_LOGT(...) ssn::Log::Get().Write(ssn::LogLevel::Trace, __VA_ARGS__)
#define SSN_LOGI(...) ssn::Log::Get().Write(ssn::LogLevel::Info, __VA_ARGS__)
#define SSN_LOGW(...) ssn::Log::Get().Write(ssn::LogLevel::Warn, __VA_ARGS__)
#define SSN_LOGE(...) ssn::Log::Get().Write(ssn::LogLevel::Error, __VA_ARGS__)
