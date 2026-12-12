#include "log.h"

#include <cstdio>
#include <cstring>

#include "ring.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace ssn {
namespace {

const char* const kLevelName[] = { "trace", "info", "warn", "error" };

void DebugOut(const char* line) {
#ifdef _WIN32
    OutputDebugStringA(line);
#else
    (void)line;
#endif
}

}  // namespace

const char* LogLevelName(LogLevel l) {
    const int i = static_cast<int>(l);
    return (i >= 0 && i < 4) ? kLevelName[i] : "?";
}

Log::Log()
    : buf_(SSN_LOG_CAP), write_(0), count_(0), total_(0), minLevel_(LogLevel::Info) {}

Log& Log::Get() {
    static Log inst;
    return inst;
}

void Log::SetLevel(LogLevel min) {
    std::lock_guard<std::mutex> lk(mu_);
    minLevel_ = min;
}

LogLevel Log::MinLevel() const {
    std::lock_guard<std::mutex> lk(mu_);
    return minLevel_;
}

void Log::Write(LogLevel level, const char* fmt, ...) {
    std::va_list ap;
    va_start(ap, fmt);
    VWrite(level, fmt, ap);
    va_end(ap);
}

void Log::WriteStr(LogLevel level, const std::string& s) {
    char msg[SSN_MAX_MSG];
    msg[0] = '\0';
    std::strncpy(msg, s.c_str(), SSN_MAX_MSG - 1);
    msg[SSN_MAX_MSG - 1] = '\0';
    std::lock_guard<std::mutex> lk(mu_);
    PushLocked(level, msg);
}

void Log::VWrite(LogLevel level, const char* fmt, std::va_list ap) {
    if (!fmt) return;
    char msg[SSN_MAX_MSG];
    msg[0] = '\0';
    const int n = std::vsnprintf(msg, sizeof(msg), fmt, ap);
    if (n < 0) return;
    msg[SSN_MAX_MSG - 1] = '\0';

    std::lock_guard<std::mutex> lk(mu_);
    PushLocked(level, msg);
}

void Log::SetFile(const char* path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (file_) { std::fclose(static_cast<FILE*>(file_)); file_ = nullptr; }
    if (path && path[0]) { file_ = std::fopen(path, "ab"); }
}

void Log::PushLocked(LogLevel level, const char* msg) {
    if (static_cast<int>(level) < static_cast<int>(minLevel_)) return;
    LogRec& slot = buf_[write_];
    slot.tick = NowMs();
    slot.level = level;
    std::memset(slot.msg, 0, sizeof(slot.msg));
    std::memcpy(slot.msg, msg, SSN_MAX_MSG);
    ++write_;
    if (write_ >= SSN_LOG_CAP) write_ = 0;
    if (count_ < SSN_LOG_CAP) ++count_;
    ++total_;

    char line[SSN_MAX_MSG + 64];
    std::snprintf(line, sizeof(line), "[ssn:%s] %s\n", LogLevelName(level), msg);
    DebugOut(line);
    if (file_) { std::fwrite(line, 1, std::strlen(line), static_cast<FILE*>(file_)); std::fflush(static_cast<FILE*>(file_)); }
}

std::size_t Log::Count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return count_;
}

std::uint64_t Log::Total() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_;
}

bool Log::At(std::size_t fromNewest, LogRec* out) const {
    if (!out) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (fromNewest >= count_) return false;
    const std::size_t idx = (write_ + SSN_LOG_CAP - 1 - fromNewest) % SSN_LOG_CAP;
    *out = buf_[idx];
    return true;
}

void Log::Clear() {
    std::lock_guard<std::mutex> lk(mu_);
    write_ = 0;
    count_ = 0;
    total_ = 0;
}

}  // namespace ssn
