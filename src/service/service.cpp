#include "service.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <aclapi.h>
#include <shlobj.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "nlohmann/json.hpp"
#include "log.h"
#include "ring.h"
#include "runtime.h"
#include "win_acl.h"
#include "win_apps.h"
#include "win_netenv.h"
#include "win_pe.h"

namespace ssn {
std::string g_svcHomeOverride;
namespace {

constexpr wchar_t kSvcName[] = L"SimpleSnitch";
constexpr DWORD kPipeOutBuf = 1024 * 1024;
constexpr DWORD kPipeInBuf = 64 * 1024;
constexpr std::uint64_t kSnapIntervalMs = 500ull;

std::string ServiceHome() {
    wchar_t* raw = nullptr;
    std::string out;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &raw)) && raw) {
        char buf[512];
        buf[0] = '\0';
        WideCharToMultiByte(CP_UTF8, 0, raw, -1, buf, sizeof(buf), nullptr, nullptr);
        CoTaskMemFree(raw);
        out = buf;
    }
    if (out.empty()) out = "C:\\ProgramData";
    return out + "\\SimpleSnitch";
}

std::wstring Widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

// 校验管道客户端：必须是某个“活跃交互会话”里的进程（session != 0 且状态 WTSActive）。
// 配合管道 DACL 只放行交互用户（IU），阻止其他登录会话/非交互令牌操控 SYSTEM 服务。
// 校验通过时输出客户端 PID 与用户 SID，用于命令审计日志。
bool ClientAllowed(HANDLE pipe, std::uint32_t* outPid, std::string* outSid) {
    if (outPid) *outPid = 0;
    if (outSid) outSid->clear();
    ULONG pid = 0;
    if (!GetNamedPipeClientProcessId(pipe, &pid) || pid == 0) return false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return false;
    HANDLE tok = nullptr;
    DWORD sessionId = 0;
    DWORD retLen = 0;
    bool ok = false;
    if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenSessionId, &sessionId, sizeof(sessionId), &retLen) &&
            sessionId != 0) {
            LPWSTR info = nullptr;
            DWORD bytes = 0;
            if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSConnectState, &info,
                                            &bytes) &&
                info != nullptr) {
                ok = (*reinterpret_cast<WTS_CONNECTSTATE_CLASS*>(info) == WTSActive);
                WTSFreeMemory(info);
            }
        }
        if (ok && outSid) {
            unsigned char sidBuf[512];
            DWORD sidLen = 0;
            if (GetTokenInformation(tok, TokenUser, sidBuf, sizeof(sidBuf), &sidLen)) {
                const PTOKEN_USER tu = reinterpret_cast<const PTOKEN_USER>(sidBuf);
                LPSTR s = nullptr;
                if (ConvertSidToStringSidA(tu->User.Sid, &s)) {
                    if (s) {
                        *outSid = s;
                        LocalFree(s);
                    }
                }
            }
        }
        CloseHandle(tok);
    }
    CloseHandle(proc);
    if (ok && outPid) *outPid = static_cast<std::uint32_t>(pid);
    return ok;
}

// 命令审计日志：追加写入服务数据目录的 audit.log（写入失败忽略，不影响命令执行）。
void AppendPipeAudit(const std::string& dir, std::uint32_t pid, const std::string& sid,
                     const std::string& cmd, const std::string& detail) {
    std::error_code ec;
    if (!dir.empty()) std::filesystem::create_directories(dir, ec);
    const std::string path = (std::filesystem::path(dir) / "audit.log").string();
    if (std::filesystem::exists(path, ec) && std::filesystem::file_size(path, ec) > (4ull << 20)) {
        const std::string old = path + ".old";
        std::filesystem::remove(old, ec);
        std::filesystem::rename(path, old, ec);
    }
    std::ofstream f(path, std::ios::app | std::ios::binary);
    if (!f) return;
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    std::string clean = detail;
    for (char& c : clean) {
        if (c == '\n' || c == '\r') c = ' ';
    }
    f << buf << " | pid=" << pid << " | sid=" << (sid.empty() ? "-" : sid) << " | " << cmd
      << " | " << clean << "\n";
    f.close();
    HardenFileAcl(path);  // 审计日志含 SID/操作细节：仅 SYSTEM/Administrators 等可读
}

// 收紧目录 ACL：仅 SYSTEM 与 Administrators 完全控制，普通用户只读+执行，禁止继承写入。
bool HardenDirAcl(const std::wstring& dir) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)", SDDL_REVISION_1, &sd, nullptr) ||
        !sd)
        return false;
    BOOL present = FALSE;
    PACL dacl = nullptr;
    BOOL defaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(sd);
    return ok;
}

std::string Narrow(const std::wstring& s) {
    if (s.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0,
                                      nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n, nullptr,
                        nullptr);
    return out;
}

// 复制文件并在共享冲突时重试：旧服务进程可能刚收到停止命令但尚未完全释放 exe/DLL。
bool CopyFileRetry(const std::wstring& src, const std::wstring& dst, DWORD* err) {
    for (int i = 0; i < 25; ++i) {
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) return true;
        const DWORD e = GetLastError();
        if (err) *err = e;
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_LOCK_VIOLATION && e != ERROR_ACCESS_DENIED)
            return false;
        Sleep(200);
    }
    return false;
}

class PipeServer {
public:
    PipeServer() {
        // 服务以 SYSTEM 运行时默认 DACL 只允许 SYSTEM/管理员访问；显式放开交互式登录用户
        // （IU，而非 AU 全部已认证用户），连接后还会再校验客户端会话是否活跃（见 ClientAllowed）。
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", SDDL_REVISION_1, &sd_, nullptr) && sd_) {
            sa_.nLength = sizeof(sa_);
            sa_.lpSecurityDescriptor = sd_;
            sa_.bInheritHandle = FALSE;
        }
        evConnect_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        evRead_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        evWrite_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        rxBuf_.resize(kPipeInBuf);
        RecreatePipe();
    }
    ~PipeServer() {
        if (pipe_ != INVALID_HANDLE_VALUE) CloseHandle(pipe_);
        if (evConnect_) CloseHandle(evConnect_);
        if (evRead_) CloseHandle(evRead_);
        if (evWrite_) CloseHandle(evWrite_);
        if (sd_) LocalFree(sd_);
    }

    bool Ok() const { return pipe_ != INVALID_HANDLE_VALUE; }

    void Loop(Runtime* rt, HANDLE stopEvent) {
        std::uint64_t lastSnap = 0;
        while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
            // 客户端抢在 ConnectNamedPipe 之前连上时 ERROR_PIPE_CONNECTED 不会触发 evConnect_，
            // 必须在此补做权限校验与 ArmRead，否则该连接绕过 ClientAllowed 且永远读不到命令。
            if (immediateConnect_) {
                immediateConnect_ = false;
                OnConnected(rt);
            }
            const std::uint64_t now = NowMs();
            rt->Tick(now);
            HANDLE waits[4] = { evConnect_, evRead_, evWrite_, stopEvent };
            const DWORD w = WaitForMultipleObjects(4, waits, FALSE, 40);
            if (w == WAIT_OBJECT_0 + 3) break;
            if (w == WAIT_OBJECT_0) {
                DWORD n = 0;
                if (GetOverlappedResult(pipe_, &ovConnect_, &n, FALSE)) OnConnected(rt);
                else if (GetLastError() != ERROR_IO_PENDING) RecreatePipe();
            } else if (w == WAIT_OBJECT_0 + 1) {
                DWORD n = 0;
                if (GetOverlappedResult(pipe_, &ovRead_, &n, FALSE)) OnRead(n, rt);
                else if (GetLastError() != ERROR_IO_PENDING) RecreatePipe();
            } else if (w == WAIT_OBJECT_0 + 2) {
                DWORD n = 0;
                if (GetOverlappedResult(pipe_, &ovWrite_, &n, FALSE)) {
                    writing_ = false;
                    ResetEvent(evWrite_);  // 必须复位，否则下一轮 Wait 立刻返回造成忙等
                } else if (GetLastError() != ERROR_IO_PENDING) {
                    RecreatePipe();
                }
            }
            if (connected_ && !writing_) {
                if (!pendingReplies_.empty()) {
                    const std::string r = std::move(pendingReplies_.front());
                    pendingReplies_.pop_front();
                    SendRaw(kPipeReply, r.data(), r.size());
                } else if (!pendingRules_.empty()) {
                    const std::string r = std::move(pendingRules_);
                    pendingRules_.clear();
                    SendRaw(kPipeRules, r.data(), r.size());
                } else if (now - lastSnap >= kSnapIntervalMs) {
                    lastSnap = now;
                    SendSnap(rt, now);
                }
            }
        }
    }

private:
    void RecreatePipe() {
        connected_ = false;
        connecting_ = false;
        reading_ = false;
        writing_ = false;
        if (pipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(pipe_);
            pipe_ = INVALID_HANDLE_VALUE;
        }
        // 新句柄必须配套全新的重叠结构与事件：残留的 evRead_/evWrite_ 信号或旧 OVERLAPPED
        // 会令 Loop 拿新句柄去取旧结果，反复触发重建。旧客户端待发数据也不应发给新连接。
        ResetEvent(evConnect_);
        ResetEvent(evRead_);
        ResetEvent(evWrite_);
        std::memset(&ovConnect_, 0, sizeof(ovConnect_));
        std::memset(&ovRead_, 0, sizeof(ovRead_));
        std::memset(&ovWrite_, 0, sizeof(ovWrite_));
        ovConnect_.hEvent = evConnect_;
        ovRead_.hEvent = evRead_;
        ovWrite_.hEvent = evWrite_;
        pendingReplies_.clear();
        pendingRules_.clear();
        pipe_ = CreateNamedPipeW(kPipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 PIPE_UNLIMITED_INSTANCES, kPipeOutBuf, kPipeInBuf, 0,
                                 sd_ ? &sa_ : nullptr);
        if (pipe_ == INVALID_HANDLE_VALUE) {
            SSN_LOGE("CreateNamedPipe failed rc=%lu", static_cast<unsigned long>(GetLastError()));
            return;
        }
        const BOOL ok = ConnectNamedPipe(pipe_, &ovConnect_);
        connecting_ = true;
        if (ok || GetLastError() == ERROR_PIPE_CONNECTED) {
            connecting_ = false;
            // 不在此直接置 connected_：交给 OnConnected 做 ClientAllowed 校验与 ArmRead。
            // 构造函数无 Runtime 指针，由 Loop 首轮补做。
            immediateConnect_ = true;
        }
    }

    void OnConnected(Runtime* rt) {
        connecting_ = false;
        ResetEvent(evConnect_);  // 事件保持信号会导致每轮 Wait 立刻返回
        if (!ClientAllowed(pipe_, &clientPid_, &clientSid_)) {
            SSN_LOGW("pipe client rejected (not an active interactive session)");
            clientPid_ = 0;
            clientSid_.clear();
            RecreatePipe();
            return;
        }
        connected_ = true;
        clientPeriod_ = static_cast<int>(Period::All);  // 新连接从默认周期开始，等客户端自己的 period 命令
        clientDay_ = 0;
        rt->SetCustomDay(0);
        SSN_LOGI("pipe client connected pid=%u", static_cast<unsigned>(clientPid_));
        ArmRead(rt);
    }

    void ArmRead(Runtime* rt) {
        if (!connected_) return;
        ResetEvent(evRead_);
        std::memset(&ovRead_, 0, sizeof(ovRead_));
        ovRead_.hEvent = evRead_;
        DWORD n = 0;
        const BOOL ok = ReadFile(pipe_, rxBuf_.data(), kPipeInBuf, &n, &ovRead_);
        reading_ = true;
        if (ok) OnRead(n, rt);
        else if (GetLastError() != ERROR_IO_PENDING) RecreatePipe();
    }

    void OnRead(DWORD n, Runtime* rt) {
        if (!connected_) return;
        if (n < sizeof(PipeHdr)) {
            RecreatePipe();
            return;
        }
        PipeHdr h;
        std::memcpy(&h, rxBuf_.data(), sizeof(h));
        if (h.kind == kPipeCmd && n >= sizeof(PipeHdr) + h.len) {
            std::string json(reinterpret_cast<const char*>(rxBuf_.data()) + sizeof(PipeHdr), h.len);
            HandleCmd(json, rt);
        }
        ArmRead(rt);
    }

    void HandleCmd(const std::string& json, Runtime* rt) {
        try {
            const nlohmann::json j = nlohmann::json::parse(json);
            const std::string cmd = j.value("cmd", std::string());
            const int req = j.value("req", 0);
            auto reply = [&](const std::string& kind, bool ok, const std::string& msg) {
                nlohmann::json r;
                r["req"] = req;
                r["kind"] = kind;
                r["ok"] = ok;
                r["msg"] = msg;
                pendingReplies_.push_back(r.dump());
            };
            auto replyJson = [&](const std::string& raw) {
                try {
                    nlohmann::json r = nlohmann::json::parse(raw);
                    r["req"] = req;
                    pendingReplies_.push_back(r.dump());
                } catch (...) {
                }
            };
            auto audit = [&](const std::string& detail) {
                const std::string base = g_svcHomeOverride.empty() ? ServiceHome() : g_svcHomeOverride;
                AppendPipeAudit(base, clientPid_, clientSid_, cmd, detail);
            };
            if (cmd == "hello") {
                // 版本握手：界面/服务互相报告协议与版本，避免只靠快照长度猜版本。
                nlohmann::json r;
                r["req"] = req;
                r["kind"] = "hello";
                r["ok"] = true;
                r["proto"] = kSnapVersion;
                r["version"] = kAppVersion;
                pendingReplies_.push_back(r.dump());
            } else if (cmd == "answer") {
                const std::uint64_t tok = j.value("token", 0ull);
                const int act = j.value("action", 1);
                const int kind = j.value("kind", 0);
                const std::uint64_t ttl = j.value("ttl", 0ull);
                const bool narrow = j.value("narrow", false);
                audit("token=" + std::to_string(tok) + " action=" + std::to_string(act) +
                      " kind=" + std::to_string(kind) + " ttl=" + std::to_string(ttl) +
                      " narrow=" + (narrow ? "1" : "0"));
                rt->Answer(tok, static_cast<FilterAction>(act), static_cast<DecisionKind>(kind), ttl,
                           narrow);
            } else if (cmd == "mode") {
                const int mv = j.value("mode", 1);
                audit("mode=" + std::to_string(mv));
                rt->SetMode(static_cast<AppMode>(mv));
            } else if (cmd == "pause") {
                const bool on = j.value("on", 0) != 0;
                audit(std::string("on=") + (on ? "1" : "0"));
                rt->SetPaused(on);
            } else if (cmd == "emergency") {
                audit("toggle");
                rt->ToggleEmergency(NowMs());
            } else if (cmd == "reset") {
                audit("stats");
                rt->ResetStats();
            } else if (cmd == "set_resolve") {
                const bool on = j.value("on", 1) != 0;
                audit(std::string("on=") + (on ? "1" : "0"));
                rt->SetResolveHostnames(on);
            } else if (cmd == "set_observe") {
                const bool on = j.value("on", 0) != 0;
                audit(std::string("on=") + (on ? "1" : "0"));
                rt->SetObserveOnly(on);
            } else if (cmd == "period") {
                const int pv = j.value("period", 4);
                clientPeriod_ = (pv >= 0 && pv < kPeriodCount) ? pv : 4;
                clientDay_ = j.value("day", clientDay_);
                rt->SetCustomDay(clientDay_);
                rt->SetPeriod(static_cast<Period>(clientPeriod_));
            } else if (cmd == "set_limit") {
                std::string msg;
                const int kind = j.value("kind", 0);
                const std::string key = j.value("key", std::string());
                const bool ok = rt->SetLimit(kind, key, j.value("rx", 0u), j.value("tx", 0u), &msg);
                audit("kind=" + std::to_string(kind) + " key=" + key +
                      " rx=" + std::to_string(j.value("rx", 0u)) +
                      " tx=" + std::to_string(j.value("tx", 0u)) + (ok ? " ok" : " fail"));
                reply("limit", ok, msg);
            } else if (cmd == "export_history") {
                std::string msg;
                const std::string edir = j.value("dir", std::string());
                const std::string scope = j.value("scope", std::string("all"));
                const std::string search = j.value("search", std::string());
                const std::string inc = j.value("inc", std::string());
                const std::string exc = j.value("exc", std::string());
                bool ok = false;
                if (!SafeDataDir(edir, &msg)) {
                    audit("dir=" + edir + " rejected");
                } else {
                    if (j.contains("day")) rt->SetCustomDay(j.value("day", static_cast<std::int64_t>(0)));
                    ok = rt->ExportHistoryCsv(edir, &msg, j.value("period", 4),
                                              j.value("range", std::string()), scope, search, inc, exc);
                    audit("dir=" + edir + " period=" + std::to_string(j.value("period", 4)) +
                          " range=" + j.value("range", std::string()) + " scope=" + scope +
                          (ok ? " ok" : " fail"));
                }
                reply("history_export", ok, msg);
            } else if (cmd == "set_quota") {
                std::string msg;
                const int kind = j.value("kind", 0);
                const std::string key = j.value("key", std::string());
                const std::uint64_t day = j.value("day", 0ull);
                const std::uint64_t month = j.value("month", 0ull);
                const int action = j.value("action", 0);
                const bool enabled = j.value("enabled", true);
                const bool ok = rt->SetQuota(kind, key, day, month, action, enabled, &msg);
                audit("kind=" + std::to_string(kind) + " key=" + key + " day=" + std::to_string(day) +
                      " month=" + std::to_string(month) + " action=" + std::to_string(action) +
                      " enabled=" + (enabled ? "1" : "0") + (ok ? " ok" : " fail"));
                reply("quota", ok, msg);
            } else if (cmd == "get_quotas") {
                replyJson(rt->QuotasJson());
            } else if (cmd == "set_net_policy") {
                std::string msg;
                const std::string path = j.value("path", std::string());
                const bool enabled = j.value("enabled", true);
                const bool allowLan = j.value("allowLan", true);
                const bool allowInternet = j.value("allowInternet", true);
                std::vector<PolicyIpRule> ips;
                if (j.contains("ips") && j["ips"].is_array()) {
                    for (const auto& x : j["ips"]) {
                        if (!x.is_object()) continue;
                        PolicyIpRule r;
                        r.ip = x.value("ip", std::string());
                        r.allow = x.value("allow", true);
                        ips.push_back(std::move(r));
                    }
                }
                const bool ok = rt->SetNetPolicy(path, enabled, allowLan, allowInternet, ips, &msg);
                audit("path=" + path + " enabled=" + (enabled ? "1" : "0") +
                      " lan=" + (allowLan ? "1" : "0") + " inet=" + (allowInternet ? "1" : "0") +
                      " ips=" + std::to_string(ips.size()) + (ok ? " ok" : " fail " + msg));
                reply("netPolicy", ok, msg);
            } else if (cmd == "remove_net_policy") {
                std::string msg;
                const std::string path = j.value("path", std::string());
                const bool ok = rt->RemoveNetPolicy(path, &msg);
                audit("path=" + path + (ok ? " ok" : " fail " + msg));
                reply("netPolicy", ok, msg);
            } else if (cmd == "get_net_policies") {
                replyJson(rt->NetPoliciesJson());
            } else if (cmd == "replace_net_policies") {
                std::string err;
                const std::string pj = j.value("json", std::string());
                const bool ok = rt->ReplaceNetPoliciesJson(pj, &err);
                audit(std::string("bytes=") + std::to_string(pj.size()) + (ok ? " ok" : " fail " + err));
                reply("netPolicy", ok, err);
            } else if (cmd == "list_apps") {
                nlohmann::json r;
                r["req"] = req;
                r["kind"] = "apps";
                r["ok"] = true;
                nlohmann::json items = nlohmann::json::array();
                for (const InstalledApp& a : EnumerateApps()) {
                    items.push_back(nlohmann::json({ { "name", a.name },
                                                     { "path", a.path },
                                                     { "publisher", a.publisher },
                                                     { "running", a.running } }));
                }
                r["items"] = std::move(items);
                pendingReplies_.push_back(r.dump());
            } else if (cmd == "get_schedules") {
                replyJson(rt->SchedulesJson());
            } else if (cmd == "set_schedules") {
                std::string err;
                const std::string sj = j.value("json", std::string());
                const bool ok = rt->ReplaceSchedulesJson(sj, &err);
                audit(std::string("bytes=") + std::to_string(sj.size()) + (ok ? " ok" : " fail " + err));
                if (!ok) SSN_LOGW("set_schedules failed: %s", err.c_str());
                reply("schedules", ok, ok ? err : err);
            } else if (cmd == "compact_db") {
                std::string msg;
                const bool ok = rt->CompactHistoryDb(&msg);
                audit(ok ? "ok" : "fail");
                reply("compact", ok, msg);
            } else if (cmd == "get_limits") {
                replyJson(rt->LimitsJson());
            } else if (cmd == "diagnose") {
                // 诊断与自检：只读，不写审计日志。
                replyJson(rt->DiagnosticsJson());
            } else if (cmd == "set_db_compress") {
                const bool on = j.value("on", 1) != 0;
                audit(std::string("on=") + (on ? "1" : "0"));
                rt->SetDbAutoCompress(on);
                reply("dbcompress", true, "");
            } else if (cmd == "set_rules") {
                std::string err;
                const std::string rj = j.value("json", std::string());
                const bool ok = rt->ReplaceRulesJson(rj, &err);
                audit(std::string("bytes=") + std::to_string(rj.size()) + (ok ? " ok" : " fail " + err));
                if (!ok) SSN_LOGW("set_rules failed: %s", err.c_str());
            } else if (cmd == "get_rules") {
                pendingRules_ = rt->RulesJson();
            } else if (cmd == "backup") {
                std::string msg;
                const std::string bpath = j.value("path", std::string());
                const bool ok = rt->BackupTo(bpath, &msg);
                audit("path=" + bpath + (ok ? " ok" : " fail"));
                reply("backup", ok, msg);
            } else if (cmd == "restore") {
                std::string msg;
                const std::string rpath = j.value("path", std::string());
                const bool ok = rt->RestoreFrom(rpath, &msg);
                audit("path=" + rpath + (ok ? " ok" : " fail"));
                reply("restore", ok, msg);
                if (ok) pendingRules_ = rt->RulesJson();
            } else if (cmd == "app_detail") {
                const int pv = j.value("period", clientPeriod_);
                const Period p = (pv >= 0 && pv < kPeriodCount) ? static_cast<Period>(pv) : Period::All;
                if (j.contains("day")) rt->SetCustomDay(j.value("day", static_cast<std::int64_t>(0)));
                replyJson(rt->AppDetailJson(j.value("ident", std::string()), p));
            } else if (cmd == "ip_detail") {
                const int pv = j.value("period", clientPeriod_);
                const Period p = (pv >= 0 && pv < kPeriodCount) ? static_cast<Period>(pv) : Period::All;
                if (j.contains("day")) rt->SetCustomDay(j.value("day", static_cast<std::int64_t>(0)));
                replyJson(rt->IpDetailJson(j.value("ip", std::string()), p));
            } else if (cmd == "port_detail") {
                const int pv = j.value("period", clientPeriod_);
                const Period p = (pv >= 0 && pv < kPeriodCount) ? static_cast<Period>(pv) : Period::All;
                if (j.contains("day")) rt->SetCustomDay(j.value("day", static_cast<std::int64_t>(0)));
                const int port = j.value("port", 0);
                replyJson(rt->PortDetailJson(
                    static_cast<std::uint16_t>(port > 0 && port <= 65535 ? port : 0), p));
            } else if (cmd == "brief") {
                const int pv = j.value("period", clientPeriod_);
                const Period p = (pv >= 0 && pv < kPeriodCount) ? static_cast<Period>(pv) : Period::All;
                if (j.contains("day")) rt->SetCustomDay(j.value("day", static_cast<std::int64_t>(0)));
                replyJson(rt->BriefJson(j.value("kind", 0), j.value("key", std::string()), p));
            } else if (cmd == "history") {
                replyJson(rt->HistorySummaryJson());
            } else if (cmd == "days_with_data") {
                replyJson(rt->DaysWithDataJson(j.value("from", static_cast<std::int64_t>(0)),
                                                j.value("to", static_cast<std::int64_t>(0))));
            } else if (cmd == "set_data_dir") {
                std::string dir = j.value("dir", std::string());
                const std::string base = g_svcHomeOverride.empty() ? ServiceHome() : g_svcHomeOverride;
                if (dir.empty()) dir = base;
                std::string msg;
                const bool ok = SafeDataDir(dir, &msg) && rt->ChangeDataDir(dir, &msg);
                audit("dir=" + dir + (ok ? " ok" : " fail"));
                if (ok) {
                    const std::string norm = rt->PathsRef().root;
                    WriteDataDirPointer(base, norm == base ? std::string() : norm);
                }
                nlohmann::json r;
                r["req"] = req;
                r["kind"] = "datadir";
                r["ok"] = ok;
                r["msg"] = msg;
                r["dir"] = rt->PathsRef().root;
                pendingReplies_.push_back(r.dump());
            }
        } catch (...) {
            // 命令处理抛异常时也必须回包，否则界面侧按 req 等待的请求永远悬着。
            SSN_LOGW("bad pipe command");
            int req = 0;
            try {
                req = nlohmann::json::parse(json).value("req", 0);
            } catch (...) {
            }
            nlohmann::json r;
            r["req"] = req;
            r["kind"] = "error";
            r["ok"] = false;
            r["msg"] = "命令处理失败";
            pendingReplies_.push_back(r.dump());
        }
    }

    bool SendRaw(std::uint32_t kind, const void* data, std::size_t len) {
        if (!connected_ || writing_) return false;
        txBuf_.resize(sizeof(PipeHdr) + len);
        PipeHdr h;
        h.kind = kind;
        h.len = static_cast<std::uint32_t>(len);
        std::memcpy(txBuf_.data(), &h, sizeof(h));
        if (len) std::memcpy(txBuf_.data() + sizeof(h), data, len);
        ResetEvent(evWrite_);
        std::memset(&ovWrite_, 0, sizeof(ovWrite_));
        ovWrite_.hEvent = evWrite_;
        DWORD n = 0;
        const BOOL ok = WriteFile(pipe_, txBuf_.data(), static_cast<DWORD>(txBuf_.size()), &n, &ovWrite_);
        if (ok) {
            writing_ = false;
            return true;
        }
        if (GetLastError() == ERROR_IO_PENDING) {
            writing_ = true;
            return true;
        }
        RecreatePipe();
        return false;
    }

    void SendSnap(Runtime* rt, std::uint64_t now) {
        if (!snap_) snap_.reset(new UiSnapshot());
        // 按当前连接自己的统计周期取数：不再用 Runtime 全局周期，避免多客户端互相覆盖。
        rt->SetCustomDay(clientDay_);
        rt->FillSnapshot(snap_.get(), now, static_cast<Period>(clientPeriod_));
        snap_->serviceMode = 1;
        SendRaw(kPipeSnap, snap_.get(), sizeof(UiSnapshot));
    }

    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    HANDLE evConnect_ = nullptr;
    HANDLE evRead_ = nullptr;
    HANDLE evWrite_ = nullptr;
    OVERLAPPED ovConnect_{};
    OVERLAPPED ovRead_{};
    OVERLAPPED ovWrite_{};
    bool connected_ = false;
    bool connecting_ = false;
    bool reading_ = false;
    bool writing_ = false;
    bool immediateConnect_ = false;  // ERROR_PIPE_CONNECTED：Loop 首轮补做 OnConnected
    std::vector<unsigned char> rxBuf_;
    std::vector<unsigned char> txBuf_;
    PSECURITY_DESCRIPTOR sd_ = nullptr;
    SECURITY_ATTRIBUTES sa_{};
    std::unique_ptr<UiSnapshot> snap_;
    std::uint32_t clientPid_ = 0;
    int clientPeriod_ = static_cast<int>(Period::All);  // 当前连接请求的统计周期（连接级，不写回全局）
    std::int64_t clientDay_ = 0;                        // 指定日期（Period::Day 生效）
    std::string clientSid_;
    std::string pendingRules_;
    std::deque<std::string> pendingReplies_;
};

// 初始化 Runtime 并服务管道。initOk 区分「初始化失败」与「正常停止/管道异常」，
// 只有前者才允许 HostMain 回退到默认数据目录重试。
bool RunHost(const std::string& home, HANDLE stopEvent, bool* initOk) {
    if (initOk) *initOk = false;
    Runtime rt;
    if (!rt.Init(home, false)) return false;
    // 注入网络环境探测（core 层不调用 Win32 API，由装配处提供）。
    rt.SetNetEnvProbe([]() -> std::uint32_t { return DetectNetEnv(); });
    if (initOk) *initOk = true;
    SSN_LOGI("service host running home=%s", home.c_str());
    bool ok = true;
    {
        PipeServer server;
        if (!server.Ok()) {
            SSN_LOGE("pipe server init failed");
            ok = false;
        } else {
            server.Loop(&rt, stopEvent);
        }
    }
    rt.Shutdown();
    SSN_LOGI("service host stopped ok=%d", ok ? 1 : 0);
    return ok;
}

bool HostMain(HANDLE stopEvent) {
    const std::string baseHome = g_svcHomeOverride.empty() ? ServiceHome() : g_svcHomeOverride;
    CreateDirectoryA(baseHome.c_str(), nullptr);
    Log::Get().SetFile((baseHome + "\\service.log").c_str());
    // 数据目录指针文件允许用户把数据迁移到其它磁盘/目录，服务重启后仍生效。
    const std::string ptr = ReadDataDirPointer(baseHome);
    const std::string home = ptr.empty() ? baseHome : ptr;
    CreateDirectoryA(home.c_str(), nullptr);
    SSN_LOGI("service host starting home=%s base=%s", home.c_str(), baseHome.c_str());
    bool initOk = false;
    bool ok = RunHost(home, stopEvent, &initOk);
    if (!initOk && home != baseHome) {
        // 自定义数据目录不可用（被删除 / 无权限 / 磁盘脱机）时回退到服务默认目录，
        // 避免整个后台服务起不来；指针文件保留，目录修复后重启即恢复原设置。
        SSN_LOGE("runtime init failed on %s; fallback to base dir %s", home.c_str(), baseHome.c_str());
        ok = RunHost(baseHome, stopEvent, &initOk);
    }
    if (!initOk) SSN_LOGE("service runtime init failed");
    return ok;
}

SERVICE_STATUS_HANDLE g_ssh = nullptr;
SERVICE_STATUS g_status{};
HANDLE g_svcStop = nullptr;
HANDLE g_consoleStop = nullptr;

DWORD WINAPI SvcCtrl(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_ssh, &g_status);
        if (g_svcStop) SetEvent(g_svcStop);
    } else if (ctrl == SERVICE_CONTROL_INTERROGATE) {
        SetServiceStatus(g_ssh, &g_status);
    }
    return NO_ERROR;
}

void WINAPI SvcMain(DWORD, LPWSTR*) {
    g_ssh = RegisterServiceCtrlHandlerExW(kSvcName, SvcCtrl, nullptr);
    if (!g_ssh) return;
    std::memset(&g_status, 0, sizeof(g_status));
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwCurrentState = SERVICE_START_PENDING;
    SetServiceStatus(g_ssh, &g_status);
    g_svcStop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_ssh, &g_status);
    const bool ok = HostMain(g_svcStop);
    g_status.dwCurrentState = SERVICE_STOPPED;
    if (!ok) {
        // 让 SCM/事件查看器能看出「服务启动后立刻退出」而不是正常停止。
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = 1;
    }
    SetServiceStatus(g_ssh, &g_status);
}

BOOL WINAPI ConsoleCtrl(DWORD) {
    if (g_consoleStop) SetEvent(g_consoleStop);
    return TRUE;
}

}  // namespace

int RunServiceHost(bool consoleMode, const std::string& homeOverride) {
    g_svcHomeOverride = homeOverride;
    // 在 StartServiceCtrlDispatcher 之前就落日志：服务启动阶段失败（缺运行库、目录权限、
    // 非 SCM 拉起）时才有线索可查，否则只能看到事件查看器里一句「等待连接超时」。
    {
        const std::string base = g_svcHomeOverride.empty() ? ServiceHome() : g_svcHomeOverride;
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        Log::Get().SetFile((base + "\\service.log").c_str());
    }
    if (consoleMode) {
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        g_consoleStop = stop;
        SetConsoleCtrlHandler(ConsoleCtrl, TRUE);
        return HostMain(stop) ? 0 : 1;
    }
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kSvcName), SvcMain },
        { nullptr, nullptr },
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        SSN_LOGE("StartServiceCtrlDispatcher failed rc=%lu", static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    return 0;
}

// 把界面用户目录下的数据（配置/规则/历史库/数据目录指针）迁移到服务数据目录。
// 只在服务目录还没有历史库时执行一次，避免覆盖服务已有数据。
static void MigrateUserDataToServiceBase(const std::string& baseHome) {
    namespace fs = std::filesystem;
    const std::string userRoot = ResolveConfigRoot(std::string());
    if (userRoot.empty()) return;
    std::error_code ec;
    const fs::path from(userRoot);
    const fs::path to(baseHome);
    if (from.lexically_normal() == to.lexically_normal()) return;
    fs::create_directories(to, ec);
    if (ec) return;
    // 用户自定义数据目录指针优先迁移（服务据此使用与界面相同的数据目录）。
    const std::string ptr = ReadDataDirPointer(userRoot);
    const fs::path ptrDst = to / kDataDirPointerName;
    if (!ptr.empty() && !fs::exists(ptrDst, ec)) {
        WriteDataDirPointer(baseHome, ptr);
    }
    const fs::path dbDst = to / "history.db";
    if (fs::exists(dbDst, ec)) return;  // 服务已有历史数据，不覆盖
    const char* const files[] = { kConfigName, kRulesName, kDenyLogName, "history.db",
                                  "history.db-wal", "history.db-shm" };
    for (const char* name : files) {
        const fs::path src = from / name;
        const fs::path dst = to / name;
        if (!fs::exists(src, ec) || ec) continue;
        if (fs::exists(dst, ec) && !ec) continue;
        ec.clear();
        fs::copy_file(src, dst, fs::copy_options::none, ec);
        if (ec) SSN_LOGW("migrate %s failed: %s", name, ec.message().c_str());
    }
    const fs::path pfrom = from / "profiles";
    const fs::path pto = to / "profiles";
    if (fs::exists(pfrom, ec) && !ec && fs::is_directory(pfrom, ec) && !fs::exists(pto, ec)) {
        fs::copy(pfrom, pto, fs::copy_options::recursive, ec);
    }
}

int QueryServiceState() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 4;
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD e = GetLastError();
        CloseServiceHandle(scm);
        return (e == ERROR_SERVICE_DOES_NOT_EXIST) ? 0 : 4;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD need = 0;
    int state = 4;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                             sizeof(ssp), &need)) {
        if (ssp.dwCurrentState == SERVICE_RUNNING) state = 2;
        else if (ssp.dwCurrentState == SERVICE_STOPPED) state = 1;
        else if (ssp.dwCurrentState == SERVICE_START_PENDING || ssp.dwCurrentState == SERVICE_STOP_PENDING ||
                 ssp.dwCurrentState == SERVICE_CONTINUE_PENDING || ssp.dwCurrentState == SERVICE_PAUSE_PENDING)
            state = 3;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return state;
}

bool InstallService(std::string* err) {
    wchar_t exe[MAX_PATH] = { 0 };
    if (GetModuleFileNameW(nullptr, exe, MAX_PATH) == 0) {
        if (err) *err = "GetModuleFileName 失败";
        return false;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        if (err) *err = "需要管理员权限（OpenSCManager 被拒绝）";
        return false;
    }
    // 服务程序不直接指向当前 exe（可能位于用户可写的构建/下载目录，替换文件即 SYSTEM 提权），
    // 而是复制到 ProgramData\SimpleSnitch\bin（仅管理员可写）后再注册服务。
    const std::string baseHome = ServiceHome();
    const std::wstring binDir = Widen(baseHome + "\\bin");
    const std::wstring dstExe = binDir + L"\\SimpleSnitch.exe";
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_ALL_ACCESS);
    const DWORD openErr = svc ? ERROR_SUCCESS : GetLastError();
    if (!svc && openErr != ERROR_SERVICE_DOES_NOT_EXIST) {
        if (err) {
            if (openErr == ERROR_SERVICE_MARKED_FOR_DELETE)
                *err = "旧服务正在删除中（刚卸载过），请等待几秒后重试安装";
            else if (openErr == ERROR_ACCESS_DENIED)
                *err = "打开已有服务被拒绝（需要管理员权限）rc=" + std::to_string(openErr);
            else
                *err = "OpenService 失败 rc=" + std::to_string(openErr);
        }
        CloseServiceHandle(scm);
        return false;
    }
    if (svc) {
        // 已有旧服务：先停掉并等待退出，避免旧 exe 占用导致无法覆盖。
        SERVICE_STATUS st{};
        if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
            for (int i = 0; i < 60; ++i) {
                SERVICE_STATUS_PROCESS ssp{};
                DWORD need = 0;
                if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                          sizeof(ssp), &need) ||
                    ssp.dwCurrentState == SERVICE_STOPPED)
                    break;
                Sleep(100);
            }
        }
    }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(binDir), ec);
    if (ec) {
        if (err) *err = "创建服务目录失败：" + ec.message();
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return false;
    }
    if (!HardenDirAcl(binDir)) {
        // 目录可写时 SYSTEM 服务二进制可被普通用户替换提权：ACL 收紧失败必须中止安装。
        const DWORD ae = GetLastError();
        SSN_LOGE("harden %s ACL failed rc=%lu", baseHome.c_str(), static_cast<unsigned long>(ae));
        if (err) *err = "收紧服务目录权限失败 rc=" + std::to_string(ae);
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return false;
    }
    auto fail = [&](const std::string& msg) {
        if (err) *err = msg;
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return false;
    };
    // 源目录 = 当前 exe 所在目录。服务 exe 必须连同运行期 DLL 一起落到 bin：只复制 exe 时
    // 服务进程因缺 SDL3/sqlite3 等依赖在加载阶段就失败，SCM 只能报「等待服务连接超时」，
    // 安装看似成功但服务永远起不来（历史故障：事件 7009）。
    std::wstring srcDir(exe);
    const std::size_t slash = srcDir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) srcDir.resize(slash);
    const bool sameDir = (_wcsicmp(srcDir.c_str(), binDir.c_str()) == 0);
    const bool samePath = (_wcsicmp(exe, dstExe.c_str()) == 0);
    if (!samePath) {
        DWORD ce = 0;
        if (!CopyFileRetry(exe, dstExe, &ce))
            return fail("复制服务程序到 " + baseHome + "\\bin 失败 rc=" + std::to_string(ce));
    }
    if (!sameDir) {
        // 复制全部运行期 DLL：exe 只直接依赖 SDL3/SDL3_ttf/sqlite3，而 SDL3_ttf 还二级依赖
        // freetype/libpng/brotli/bz2/zlib，只按导入表复制会漏掉后者。
        std::error_code dec;
        int copied = 0;
        for (std::filesystem::directory_iterator it(srcDir, dec), end; !dec && it != end;
             it.increment(dec)) {
            std::error_code fec;
            if (!it->is_regular_file(fec) || fec) continue;
            const std::wstring fn = it->path().filename().wstring();
            if (fn.size() < 5 || _wcsicmp(fn.c_str() + fn.size() - 4, L".dll") != 0) continue;
            DWORD ce = 0;
            if (!CopyFileRetry(it->path().wstring(), binDir + L"\\" + fn, &ce))
                return fail("复制运行库 " + Narrow(fn) + " 失败 rc=" + std::to_string(ce));
            ++copied;
        }
        if (dec) return fail("读取程序目录失败：" + dec.message());
        SSN_LOGI("installed %d runtime dll(s) into %s", copied, baseHome.c_str());
    }
    // 依赖校验：递归闭包。exe 只直接依赖 SDL3/SDL3_ttf/sqlite3，而 SDL3_ttf 还依赖
    // freetype/libpng/brotli/bz2/zlib；任何一环缺失都会让服务进程在加载阶段失败。
    {
        std::vector<std::wstring> queue{ dstExe };
        std::set<std::wstring> visited;
        std::set<std::string> missingSet;
        while (!queue.empty()) {
            const std::wstring cur = queue.back();
            queue.pop_back();
            for (const std::wstring& d : PeImportDlls(cur)) {
                if (IsApiSetName(d) || SystemDllExists(d)) continue;
                const std::wstring p = binDir + L"\\" + d;
                if (GetFileAttributesW(p.c_str()) == INVALID_FILE_ATTRIBUTES) {
                    missingSet.insert(Narrow(d));
                    continue;
                }
                if (visited.insert(d).second) queue.push_back(p);
            }
        }
        if (!missingSet.empty()) {
            std::string missing;
            for (const std::string& m : missingSet) {
                if (!missing.empty()) missing += ", ";
                missing += m;
            }
            return fail("服务程序缺少运行库：" + missing +
                        "（请从包含全部 DLL 的构建/发布目录重新运行安装）");
        }
    }
    const std::wstring cmd = L"\"" + dstExe + L"\" --svc";
    if (!svc) {
        svc = CreateServiceW(scm, kSvcName, L"SimpleSnitch 网络流量防护", SERVICE_ALL_ACCESS,
                             SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                             cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) {
            const DWORD e = GetLastError();
            if (err) *err = "CreateService 失败 rc=" + std::to_string(e);
            CloseServiceHandle(scm);
            return false;
        }
    } else {
        ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                             cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr,
                             L"SimpleSnitch 网络流量防护");
    }
    MigrateUserDataToServiceBase(baseHome);
    const BOOL started = StartServiceW(svc, 0, nullptr);
    const DWORD se = started ? ERROR_SUCCESS : GetLastError();
    // 必须确认真正进入 RUNNING：进程缺 DLL 或初始化失败时 SCM 会在 30s 后判定超时，
    // 只看 StartService 返回值会让安装「假成功」，用户看到服务永远处于已停止。
    bool running = false;
    DWORD lastState = 0;
    for (int i = 0; i < 320; ++i) {  // 最多约 32 秒
        SERVICE_STATUS_PROCESS ssp{};
        DWORD need = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                 sizeof(ssp), &need)) {
            lastState = ssp.dwCurrentState;
            if (ssp.dwCurrentState == SERVICE_RUNNING) {
                running = true;
                break;
            }
            if (ssp.dwCurrentState == SERVICE_STOPPED && i > 10) break;  // 进程已退出
        }
        Sleep(100);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!started && se != ERROR_SERVICE_ALREADY_RUNNING) {
        if (err) *err = "StartService 失败 rc=" + std::to_string(se);
        return false;
    }
    if (!running) {
        if (err)
            *err = "服务已注册但未能进入运行状态（state=" + std::to_string(lastState) +
                   "）。请查看 " + baseHome + "\\service.log 与事件查看器；常见原因：运行库缺失、" +
                   "ProgramData 目录权限异常、后台初始化失败。";
        return false;
    }
    return true;
}

bool UninstallService(std::string* err) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (err) *err = "需要管理员权限";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_STOP | DELETE);
    if (!svc) {
        if (err) *err = "服务未安装";
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    const BOOL ok = DeleteService(svc);
    const DWORD e = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) {
        if (err) *err = "DeleteService 失败 rc=" + std::to_string(e);
        return false;
    }
    // 等 SCM 真正移除服务：DeleteService 只是打标记，紧接着重装会撞上
    // ERROR_SERVICE_MARKED_FOR_DELETE 而失败。
    for (int i = 0; i < 50; ++i) {
        SC_HANDLE s2 = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!s2) break;
        SC_HANDLE h2 = OpenServiceW(s2, kSvcName, SERVICE_QUERY_STATUS);
        const DWORD e2 = h2 ? ERROR_SUCCESS : GetLastError();
        if (h2) CloseServiceHandle(h2);
        CloseServiceHandle(s2);
        if (e2 == ERROR_SERVICE_DOES_NOT_EXIST) break;
        Sleep(100);
    }
    return true;
}

// ---------------- 客户端（界面进程） ----------------

ServiceClient::ServiceClient() = default;
ServiceClient::~ServiceClient() { Close(); }

bool ServiceClient::Connected() const {
    return pipe_ != nullptr && pipe_ != INVALID_HANDLE_VALUE;
}

void ServiceClient::Close() {
    if (Connected()) CloseHandle(static_cast<HANDLE>(pipe_));
    pipe_ = nullptr;
}

bool ServiceClient::Connect(int waitMs) {
    Close();
    const std::uint64_t deadline = NowMs() + static_cast<std::uint64_t>(waitMs < 0 ? 0 : waitMs);
    for (;;) {
        HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0,
                               nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            if (!SetNamedPipeHandleState(h, &mode, nullptr, nullptr)) {
                CloseHandle(h);
                return false;
            }
            pipe_ = h;
            buf_.resize(kPipeOutBuf + 16);
            return true;
        }
        const DWORD e = GetLastError();
        if (e == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(kPipeName, 50);
        } else if (e != ERROR_FILE_NOT_FOUND) {
            return false;
        }
        if (NowMs() >= deadline) return false;
        Sleep(15);
    }
}

int ServiceClient::Poll(UiSnapshot* snap, std::string* rules, std::string* reply) {
    if (!Connected()) return -1;
    DWORD avail = 0;
    if (!PeekNamedPipe(static_cast<HANDLE>(pipe_), nullptr, 0, nullptr, &avail, nullptr)) {
        Close();
        return -1;
    }
    if (avail == 0) return 0;
    if (buf_.empty()) buf_.resize(kPipeOutBuf + 16);
    DWORD n = 0;
    if (!ReadFile(static_cast<HANDLE>(pipe_), buf_.data(), static_cast<DWORD>(buf_.size()), &n, nullptr)) {
        Close();
        return -1;
    }
    if (n < sizeof(PipeHdr)) return 0;
    PipeHdr h;
    std::memcpy(&h, buf_.data(), sizeof(h));
    if (h.kind == kPipeSnap) {
        if (h.len != sizeof(UiSnapshot)) return -2;  // 服务与界面版本不一致
        if (n >= sizeof(PipeHdr) + h.len) {
            if (snap) std::memcpy(snap, buf_.data() + sizeof(PipeHdr), sizeof(UiSnapshot));
            return kPipeSnap;
        }
        return 0;
    }
    if (h.kind == kPipeRules && n >= sizeof(PipeHdr) + h.len) {
        if (rules) rules->assign(reinterpret_cast<const char*>(buf_.data()) + sizeof(PipeHdr), h.len);
        return kPipeRules;
    }
    if (h.kind == kPipeReply && n >= sizeof(PipeHdr) + h.len) {
        if (reply) reply->assign(reinterpret_cast<const char*>(buf_.data()) + sizeof(PipeHdr), h.len);
        return kPipeReply;
    }
    return 0;
}

bool ServiceClient::Send(const std::string& json) {
    if (!Connected()) return false;
    // 服务端输入缓冲为 kPipeInBuf，超长消息会读不完整并触发反复重建管道。
    if (json.size() > kPipeInBuf - sizeof(PipeHdr)) return false;
    std::vector<unsigned char> msg(sizeof(PipeHdr) + json.size());
    PipeHdr h;
    h.kind = kPipeCmd;
    h.len = static_cast<std::uint32_t>(json.size());
    std::memcpy(msg.data(), &h, sizeof(h));
    if (!json.empty()) std::memcpy(msg.data() + sizeof(h), json.data(), json.size());
    DWORD n = 0;
    if (!WriteFile(static_cast<HANDLE>(pipe_), msg.data(), static_cast<DWORD>(msg.size()), &n, nullptr)) {
        Close();
        return false;
    }
    return true;
}

}  // namespace ssn
