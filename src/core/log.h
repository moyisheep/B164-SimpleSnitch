#pragma once

#include <cstdarg>
#include <cstdint>
#include <mutex>

#include "types.h"

namespace ssn {

enum class LogLevel : std::uint8_t { Trace = 0, Info = 1, Warn = 2, Error = 3 };

// 进程级日志：写调试输出，可选同时落文件（--log 参数）。
// 内部持锁，允许后端线程与 UI 线程同时写。
class Log {
public:
    static Log& Get();

    void Write(LogLevel level, const char* fmt, ...);
    void VWrite(LogLevel level, const char* fmt, std::va_list ap);

    void SetLevel(LogLevel min);
    void SetFile(const char* path);  // 诊断用：日志同时落到文件（--log 参数）

private:
    Log();
    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    void PushLocked(LogLevel level, const char* msg);

    mutable std::mutex mu_;
    LogLevel minLevel_;
    void* file_ = nullptr;
};

}  // namespace ssn

#define SSN_LOGI(...) ssn::Log::Get().Write(ssn::LogLevel::Info, __VA_ARGS__)
#define SSN_LOGW(...) ssn::Log::Get().Write(ssn::LogLevel::Warn, __VA_ARGS__)
#define SSN_LOGE(...) ssn::Log::Get().Write(ssn::LogLevel::Error, __VA_ARGS__)
