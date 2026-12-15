#include "log.h"

#include <cstdio>
#include <cstring>
#include <filesystem>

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

const char* LevelName(LogLevel l) {
    const int i = static_cast<int>(l);
    return (i >= 0 && i < 4) ? kLevelName[i] : "?";
}

void DebugOut(const char* line) {
#ifdef _WIN32
    OutputDebugStringA(line);
#else
    (void)line;
#endif
}

}  // namespace

Log::Log() : minLevel_(LogLevel::Info) {}

Log& Log::Get() {
    static Log inst;
    return inst;
}

void Log::SetLevel(LogLevel min) {
    std::lock_guard<std::mutex> lk(mu_);
    minLevel_ = min;
}

void Log::Write(LogLevel level, const char* fmt, ...) {
    std::va_list ap;
    va_start(ap, fmt);
    VWrite(level, fmt, ap);
    va_end(ap);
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
    filePath_.clear();
    fileBytes_ = 0;
    if (path && path[0]) {
        filePath_ = path;
        std::error_code ec;
        const auto sz = std::filesystem::file_size(filePath_, ec);
        if (!ec) fileBytes_ = static_cast<std::size_t>(sz);
        file_ = std::fopen(path, "ab");
    }
}

void Log::PushLocked(LogLevel level, const char* msg) {
    if (static_cast<int>(level) < static_cast<int>(minLevel_)) return;

    char line[SSN_MAX_MSG + 64];
    std::snprintf(line, sizeof(line), "[ssn:%s] %s\n", LevelName(level), msg);
    DebugOut(line);
    if (file_) {
        const std::size_t n = std::fwrite(line, 1, std::strlen(line), static_cast<FILE*>(file_));
        std::fflush(static_cast<FILE*>(file_));
        fileBytes_ += n;
        // 轮转：关掉当前文件、改名 .old、重新开新文件。失败也不影响后续日志（file_ 置空仅丢文件输出）。
        if (fileBytes_ >= maxFileBytes_ && !filePath_.empty()) {
            std::fclose(static_cast<FILE*>(file_));
            file_ = nullptr;
            std::error_code ec;
            const std::string oldPath = filePath_ + ".old";
            std::filesystem::remove(oldPath, ec);
            std::filesystem::rename(filePath_, oldPath, ec);
            file_ = std::fopen(filePath_.c_str(), "wb");
            fileBytes_ = 0;
        }
    }
}

}  // namespace ssn
