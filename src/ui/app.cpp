#include "app.h"

#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <unordered_set>

#include "conntab.h"
#include "i18n.h"
#include "log.h"
#include "nlohmann/json.hpp"
#include "store.h"
#include "style.h"
#include "transfer.h"
#include "win_appicon.h"
#include "win_autostart.h"
#include "win_apps.h"

namespace ssn {
namespace {

constexpr int kPromptWindowMs = 20000;

// 托盘气泡告警阈值：判定节流、启动预热、各类独立最小间隔与触发条件。
constexpr std::uint64_t kNotifyCheckMs = 500;
constexpr std::uint64_t kNotifyWarmupMs = 10000;
constexpr std::uint64_t kNotifyGapMs = 300000;  // 5 分钟
constexpr std::uint64_t kDeniedWindowMs = 10000;
constexpr std::uint64_t kDeniedLimit = 20;
constexpr std::uint64_t kDeniedMaxDelta = 1000;  // 单个判定周期内不可能的跳变视为数据源切换
constexpr std::uint64_t kBurstRate = 10ull * 1024 * 1024;
constexpr std::uint64_t kBurstHoldMs = 3000;

// 侧栏导航顺序：域名页（id 9）排在 IP 页之后，其余页面 id 保持不变（避免改动既有页面编号）。
constexpr int kPageCount = 12;
constexpr int kNavOrder[kPageCount] = { 0, 1, 2, 3, 9, 4, 5, 10, 6, 11, 7, 8 };

int NavStep(int page, int dir) {
    for (int i = 0; i < kPageCount; ++i) {
        if (kNavOrder[i] == page) return kNavOrder[(i + dir + kPageCount) % kPageCount];
    }
    return kNavOrder[0];
}

std::wstring ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

}  // namespace

App::App() : snap_(new UiSnapshot()) {}
App::~App() { Shutdown(); }

bool App::Init(const std::string& cliHome, bool demo, bool minimized) {
    (void)minimized;
    cliHome_ = cliHome;
    demo_ = demo;
    defaultRoot_ = ResolveConfigRoot(cliHome);
    std::string effectiveRoot = ReadDataDirPointer(defaultRoot_);
    if (effectiveRoot.empty()) effectiveRoot = defaultRoot_;
    uiPaths_ = BuildPaths(effectiveRoot);
    std::string err;
    if (!EnsureRootDirs(uiPaths_, &err)) {
        // 自定义数据目录不可用（磁盘移除/无权限）时回退默认目录，避免启动失败。
        effectiveRoot = defaultRoot_;
        uiPaths_ = BuildPaths(effectiveRoot);
        EnsureRootDirs(uiPaths_, &err);
    }
    now_ = NowMs();
    LoadUiPrefs();
    ReopenMetaCache();
    // 首次使用（含已有用户升级后首次启动）自动弹出三步引导；演示模式不弹，避免干扰演示/自动化。
    if (!onboarded_ && !demo_) {
        onboardOpen_ = true;
        onboardStep_ = 0;
        pressId_ = 0;
    }
    {
        std::time_t t = std::time(nullptr);
        std::tm tm;
#ifdef _WIN32
        localtime_s(&tm, &t);
#else
        localtime_r(&t, &tm);
#endif
        char stamp[32];
        std::strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M", &tm);
        const std::filesystem::path root(uiPaths_.root);
        backupPath_ = (root / (std::string("backup_") + stamp + ".ssnbak")).string();
        exportPath_ = (root / (std::string("stats_") + stamp + ".csv")).string();
        dataDirInput_ = uiPaths_.root;
    }

    if (demo_) {
        runtime_.reset(new Runtime());
        localInit_ = runtime_->Init(effectiveRoot, true);
    } else {
        if (client_.Connect(120)) {
            remote_ = true;
            nlohmann::json hj;
            hj["cmd"] = "hello";
            hj["proto"] = kSnapVersion;
            hj["version"] = kAppVersion;
            client_.Send(hj.dump());
            client_.Send("{\"cmd\":\"get_rules\"}");
            SSN_LOGI("connected to background service (pipe), running in client mode");
        } else {
            SSN_LOGI("background service not reachable, running local runtime");
            runtime_.reset(new Runtime());
            localInit_ = runtime_->Init(effectiveRoot, false);
        }
    }
    if (localInit_ && runtime_) {
        runtime_->SetCustomDay(periodDay_);
        runtime_->SetPeriod(static_cast<Period>(period_));
        uiRules_.ResetAll();
        const LoadReport rep = Store::RulesFromJson(runtime_->RulesJson(), &uiRules_);
        rulesSynced_ = rep.ok;
        ++rulesVersion_;  // 规则集变化：规则页冲突扫描缓存失效
    }
    trayOk_ = tray_.Create(GetModuleHandleW(nullptr), "SimpleSnitch", &err);
    if (!trayOk_) SSN_LOGW("tray unavailable: %s", err.c_str());
    lastModelTick_ = 0;
    return true;
}

void App::Shutdown() {
    if (!cliHome_.empty()) SaveUiPrefs();  // 退出前保存筛选与排序等界面状态
    for (auto& kv : icons_) {
        if (kv.second.tex != nullptr && p_ != nullptr) p_->DestroyImage(kv.second.tex);
    }
    icons_.clear();
    meta_.Close();
    tray_.Destroy();
    trayOk_ = false;
    client_.Close();
    if (runtime_) {
        runtime_->Shutdown();
        runtime_.reset();
    }
}

void App::HandleTray() {
    if (!trayOk_) return;
    const TrayIcon::Action a = tray_.Take();
    if (a == TrayIcon::Show) {
        restoreReq_ = true;
    } else if (a == TrayIcon::Quit) {
        quit_ = true;
    } else if (a == TrayIcon::ToggleSilent) {
        ToggleSilent();
    } else if (a == TrayIcon::TogglePause) {
        TogglePause();
    } else if (a == TrayIcon::Emergency) {
        Emergency();
    } else if (a == TrayIcon::OpenStats) {
        restoreReq_ = true;
        SwitchPage(1);
    }
}

void App::OnWindowClose() {
    if (trayOk_) hideReq_ = true;
    else quit_ = true;
}

void App::Tick() {
    now_ = NowMs();
    // 服务模式下服务的 DNS 缓存是 SYSTEM 的，可能缺少用户会话的解析记录；
    // 界面进程额外轮询本机用户 DNS 缓存作为补充（同样只读缓存，不联网）。
    if (remote_ && !demo_ && model_.resolveHostnames &&
        (uiDnsTick_ == 0 || now_ - uiDnsTick_ >= 3000ull)) {
        uiDnsTick_ = now_;
        uiDns_.Poll(now_);
    }
    if (remote_) {
        // 连接断开时放弃未完成的诊断请求，重连后下一轮自动重发。
        if (!client_.Connected()) diagPending_ = false;
        if (!client_.Connected()) {
            if (now_ - lastConnectTry_ >= 1500ull) {
                lastConnectTry_ = now_;
                if (client_.Connect(0)) {
                    rulesSynced_ = false;
                    diagPending_ = false;
                    // 服务重启后旧请求号永远等不到回包：清掉 detailReq_ 让详情页重新发请求，
                    // 否则 RequestDetail 只在 detailReq_ == 0 时发送，详情页会永久停更。
                    detailReq_ = 0;
                    detailTick_ = 0;
                    nlohmann::json hj;
                    hj["cmd"] = "hello";
                    hj["proto"] = kSnapVersion;
                    hj["version"] = kAppVersion;
                    client_.Send(hj.dump());
                    client_.Send("{\"cmd\":\"get_rules\"}");
                    nlohmann::json pj;
                    pj["cmd"] = "period";
                    pj["period"] = period_;
                    pj["day"] = periodDay_;
                    client_.Send(pj.dump());
                }
            }
        }
        if (client_.Connected()) {
            for (int i = 0; i < 16; ++i) {
                std::string reply;
                const int r = client_.Poll(snap_.get(), &rulesTmp_, &reply);
                if (r == -2) {
                    // 服务端快照版本与界面不一致（旧服务进程仍在运行）：提示用户重装/重启服务。
                    serviceMismatch_ = true;
                    client_.Close();
                    break;
                }
                if (r <= 0) break;
                if (r == static_cast<int>(kPipeSnap)) {
                    FromSnapshot(*snap_);
                } else if (r == static_cast<int>(kPipeRules)) {
                    ApplyRulesText(rulesTmp_);
                } else if (r == static_cast<int>(kPipeReply)) {
                    try {
                        const nlohmann::json j = nlohmann::json::parse(reply);
                        const int req = j.value("req", 0);
                        const std::string kind = j.value("kind", std::string());
                        const std::string msg = j.value("msg", std::string());
                        if (req != 0 && req == detailReq_) {
                            detailReq_ = 0;
                            ApplyDetailReply(reply);
                        } else if (kind == "diagnostics" && req != 0 && req == diagReq_) {
                            // 诊断回包：req 与 detailReq_ 共用 reqSeq_ 生成，不会互相误吞。
                            diagPending_ = false;
                            ApplyDiagnosticsJson(reply);
                        } else if (kind == "brief") {
                            ApplyBriefJson(reply);
                        } else if (kind == "hello") {
                            serviceProto_ = j.value("proto", 0);
                            serviceVersion_ = j.value("version", std::string());
                            const bool mismatch = (serviceProto_ != static_cast<int>(kSnapVersion)) ||
                                                  (serviceVersion_ != kAppVersion);
                            serviceMismatch_ = mismatch;
                            SSN_LOGI("service hello proto=%d version=%s ui=%s mismatch=%d", serviceProto_,
                                     serviceVersion_.c_str(), kAppVersion, mismatch ? 1 : 0);
                        } else if (kind == "backup" && req == backupReq_) {
                            backupReq_ = 0;
                            dataMsg_ = msg;
                            Toast(msg);
                        } else if (kind == "restore" && req == restoreReqId_) {
                            restoreReqId_ = 0;
                            dataMsg_ = msg;
                            Toast(msg);
                            if (j.value("ok", false)) {
                                rulesSynced_ = false;
                                lastRulesSync_ = 0;
                                client_.Send("{\"cmd\":\"get_rules\"}");
                            }
                        } else if (kind == "datadir" && req != 0 && req == dataDirReq_) {
                            dataDirReq_ = 0;
                            const bool ok = j.value("ok", false);
                            const std::string dir = j.value("dir", dataDirInput_);
                            OnDataDirChanged(dir, ok, msg);
                        } else if (kind == "history_export" && req != 0 && req == histExportReq_) {
                            histExportReq_ = 0;
                            histExportMsg_ = msg;
                            Toast(msg);
                        } else if (kind == "compact" && req != 0 && req == compactReq_) {
                            compactReq_ = 0;
                            dbCompressMsg_ = msg;
                            Toast(msg);
                        } else if (kind == "limits") {
                            limitsList_.clear();
                            if (j.contains("items") && j.at("items").is_array()) {
                                for (const auto& x : j.at("items")) {
                                    LimitRow lr;
                                    lr.kind = x.value("kind", 0);
                                    lr.key = x.value("key", std::string());
                                    lr.rx = x.value("rx", 0u);
                                    lr.tx = x.value("tx", 0u);
                                    lr.hits = x.value("hits", 0u);
                                    limitsList_.push_back(std::move(lr));
                                }
                            }
                        } else if (kind == "quotas") {
                            quotasReq_ = 0;
                            ApplyQuotasJson(reply);
                        } else if (kind == "netPolicies") {
                            ApplyNetPoliciesJson(reply);
                        } else if (kind == "netPolicy") {
                            if (!msg.empty()) {
                                netMsg_ = msg;
                                Toast(msg);
                            }
                            netPoliciesTick_ = 0;
                            netAppsTick_ = 0;
                        } else if (kind == "apps") {
                            if (req == 0 || req == netReq_) {
                                netReq_ = 0;
                                ApplyNetAppsJson(reply);
                            }
                        } else if (kind == "daysData") {
                            if (req == 0 || req == daysReq_) {
                                daysReq_ = 0;
                                calDaysData_.clear();
                                if (j.contains("days") && j.at("days").is_array()) {
                                    for (const auto& x : j.at("days"))
                                        calDaysData_.push_back(x.get<std::int64_t>());
                                }
                            }
                        } else if (kind == "quota") {
                            quotasReq_ = 0;
                            if (!msg.empty()) Toast(msg);
                            quotasTick_ = 0;  // 下一轮立即刷新配额列表
                        } else if (kind == "schedules") {
                            schedsReq_ = 0;
                            // get_schedules 回包带 items；set_schedules 的应答（reply）只有 ok/msg。
                            if (j.contains("items")) {
                                ApplySchedulesJson(reply);
                            } else {
                                if (!msg.empty()) {
                                    schedMsg_ = msg;
                                    Toast(msg);
                                }
                                schedsTick_ = 0;  // 下一轮立即刷新调度列表
                            }
                        }
                    } catch (...) {
                    }
                }
            }
        }
    } else if (runtime_) {
        runtime_->Tick(now_);
        if (lastModelTick_ == 0 || now_ - lastModelTick_ >= 250ull) {
            lastModelTick_ = now_;
            runtime_->SetCustomDay(periodDay_);
            runtime_->FillSnapshot(snap_.get(), now_, static_cast<Period>(period_));
            FromSnapshot(*snap_);
        }
    }
    // 详情页数据刷新（本地直接查询，远程走管道）。
    // 每次刷新服务端要跑 5~6 条未缓存 SQL + 线性扫 4096 pairs，间隔放宽到 2.5s；
    // 切换详情对象 / 改周期 / 改限速时 detailTick_ 归零，仍会立即刷新一次。
    if (detailKind_ != 0 && (detailTick_ == 0 || now_ - detailTick_ >= 2500ull)) {
        detailTick_ = now_;
        if (remote_) {
            if (detailReq_ == 0 && client_.Connected()) {
                nlohmann::json j;
                if (detailKind_ == 1) {
                    j["cmd"] = "app_detail";
                    j["ident"] = detailKey_;
                } else if (detailKind_ == 2) {
                    j["cmd"] = "ip_detail";
                    j["ip"] = detailKey_;
                } else {
                    j["cmd"] = "port_detail";
                    j["port"] = std::atoi(detailKey_.c_str());
                }
                j["period"] = period_;
                j["day"] = periodDay_;
                j["req"] = ++reqSeq_;
                detailReq_ = reqSeq_;
                SendCmd(j.dump());
            }
        } else if (runtime_) {
            const Period pp = static_cast<Period>(period_);
            runtime_->SetCustomDay(periodDay_);
            if (detailKind_ == 1) ApplyDetailReply(runtime_->AppDetailJson(detailKey_, pp));
            else if (detailKind_ == 2) ApplyDetailReply(runtime_->IpDetailJson(detailKey_, pp));
            else ApplyDetailReply(runtime_->PortDetailJson(
                     static_cast<std::uint16_t>(std::atoi(detailKey_.c_str())), pp));
        }
    }
    // 规则页停留时定期同步命中计数。
    if (page_ == 6 && detailKind_ == 0 && rulesSynced_ && now_ - lastRulesSync_ >= 2000ull) {
        lastRulesSync_ = now_;
        if (remote_) {
            if (client_.Connected()) SendCmd("{\"cmd\":\"get_rules\"}");
        } else if (runtime_) {
            ApplyRulesText(runtime_->RulesJson());
        }
    }
    // 诊断页停留时每约 3 秒自动刷新一次自检信息；进入页面（diagTick_==0）立即触发。
    if (page_ == 8 && (diagTick_ == 0 || now_ - diagTick_ >= 3000ull)) {
        diagTick_ = now_;
        RequestDiagnostics();
    }
    // 限速规则列表只在可见处（设置页 / 右键菜单 / 限速弹窗）刷新；服务状态只在设置页轮询。
    const bool needLimits = (page_ == 7) || ctxOpen_ || limitOpen_;
    if (needLimits && now_ - limitsTick_ >= 2000ull) {
        limitsTick_ = now_;
        DoGetLimits();
    }
    // 配额 / 调度列表同样只在可见处（设置页或对应弹窗）刷新。
    const bool needQuotas = (page_ == 7) || quotaOpen_;
    if (needQuotas && now_ - quotasTick_ >= 2000ull) {
        quotasTick_ = now_;
        DoGetQuotas();
    }
    const bool needScheds = (page_ == 7) || schedOpen_;
    if (needScheds && now_ - schedsTick_ >= 2000ull) {
        schedsTick_ = now_;
        DoGetSchedules();
    }
    const bool needNet = (page_ == 10) || netModalOpen_;
    if (needNet && now_ - netPoliciesTick_ >= 2000ull) {
        netPoliciesTick_ = now_;
        DoGetNetPolicies();
    }
    if (page_ == 10 && (netAppsTick_ == 0 || now_ - netAppsTick_ >= 30000ull)) {
        netAppsTick_ = now_;
        DoGetNetApps();
    }
    // 后台服务安装/运行状态（仅设置页或引导弹窗可见时，2 秒轮询一次）。
    if ((page_ == 7 || onboardOpen_) && now_ - svcTick_ >= 2000ull) {
        svcTick_ = now_;
        svcState_ = QueryServiceState();
    }
    if (!fadingConns_.empty()) {
        fadingConns_.erase(std::remove_if(fadingConns_.begin(), fadingConns_.end(),
                                          [this](const FadingConn& f) { return now_ - f.goneAt >= 900ull; }),
                           fadingConns_.end());
        ++fadingVersion_;  // 连接页淡出行视图失效
    }
    HandleTray();
    // 托盘气泡告警：model_ 本帧已更新，内部按 500ms 节流判定，同一时刻最多弹一条。
    CheckNotifications();
    // 托盘提示动态显示实时上下载速率（约 1.5 秒刷新一次；文本未变化不发 Shell_NotifyIcon）。
    if (trayOk_ && now_ - trayTipTick_ >= 1500ull) {
        trayTipTick_ = now_;
        tray_.SetPaused(model_.paused);
        std::string tip = "SimpleSnitch";
        if (model_.rxRate != 0 || model_.txRate != 0) {
            tip += "  ↓" + FmtRate(model_.rxRate) + " ↑" + FmtRate(model_.txRate);
        }
        if (model_.todayRx != 0 || model_.todayTx != 0) {
            tip += "  " + TR("今日 ↓") + FmtBytes(model_.todayRx) + " ↑" + FmtBytes(model_.todayTx);
        }
        if (model_.paused) tip += TR("（已暂停）");
        if (silent_) tip += TR("（静默）");
        if (tip != lastTrayTip_) {
            lastTrayTip_ = tip;
            tray_.SetTip(tip);
        }
    }
    if (now_ - autoTick_ >= 2000ull) {
        autoTick_ = now_;
        autoOn_ = AutostartEnabled();
    }
}

void App::CheckNotifications() {
    // 轻量判定：每帧只做时间戳比较，到 500ms 节流点才读快照、累计窗口。
    if (notifyStart_ == 0) notifyStart_ = now_;
    if (notifyTick_ != 0 && now_ - notifyTick_ < kNotifyCheckMs) return;
    notifyTick_ = now_;

    // 累计值基线：首帧只取值；计数回绕/服务重连后变小也只重置基线，不计增量；
    // 单个周期内异常巨大的跳变视为切换数据源，忽略以免误报。
    std::uint64_t deniedDelta = 0;
    if (!notifyBaseline_) {
        notifyBaseline_ = true;
        deniedBase_ = model_.denied;
    } else if (model_.denied >= deniedBase_) {
        deniedDelta = model_.denied - deniedBase_;
        deniedBase_ = model_.denied;
        if (deniedDelta > kDeniedMaxDelta) deniedDelta = 0;
    } else {
        deniedBase_ = model_.denied;
    }

    // backendState == 0 为就绪；只在「正常 → 异常」边沿提示，持续异常不重复弹。
    const bool backendBad = model_.backendState != 0 || !model_.backendError.empty() ||
                             !model_.trafficError.empty();
    const bool backendEdge = backendBad && !backendBadPrev_;
    backendBadPrev_ = backendBad;

    const bool enabled = trayOk_ && now_ - notifyStart_ >= kNotifyWarmupMs && !demo_ &&
                         !model_.demo && !model_.paused && !silent_;
    if (!enabled) {
        // 抑制期间照常维护状态，恢复防护后不会把停用期的累计值/持续时间算进来。
        deniedWindow_ = 0;
        deniedWindowStart_ = now_;
        burstSince_ = 0;
        return;
    }

    // 10 秒固定窗口累计拒绝增量：窗口过期即清零重开，避免每帧做复杂滑动统计。
    if (deniedWindowStart_ == 0 || now_ - deniedWindowStart_ >= kDeniedWindowMs) {
        deniedWindowStart_ = now_;
        deniedWindow_ = 0;
    }
    deniedWindow_ += deniedDelta;

    // 流量突增：上下载合计速率需连续超阈值至少 3 秒。
    const std::uint64_t rate = model_.rxRate + model_.txRate;
    if (rate > kBurstRate) {
        if (burstSince_ == 0) burstSince_ = now_;
    } else {
        burstSince_ = 0;
    }
    const bool burstReady = burstSince_ != 0 && now_ - burstSince_ >= kBurstHoldMs;

    // 按优先级最多发一条；每类各自 5 分钟最小间隔，绝不连续刷屏。
    if (backendEdge && (lastBackendNotify_ == 0 || now_ - lastBackendNotify_ >= kNotifyGapMs)) {
        lastBackendNotify_ = now_;
        std::string text = TR("拦截后端或流量采集状态异常，请在诊断页查看详情。") + " " +
                           BackendHint(model_.backendState);
        if (!model_.backendError.empty()) text += " · " + model_.backendError;
        if (!model_.trafficError.empty()) text += " · " + model_.trafficError;
        tray_.Notify(TR("后端/采集异常"), text, true);
        return;
    }
    if (deniedWindow_ > kDeniedLimit &&
        (lastDeniedNotify_ == 0 || now_ - lastDeniedNotify_ >= kNotifyGapMs)) {
        lastDeniedNotify_ = now_;
        deniedWindow_ = 0;
        deniedWindowStart_ = now_;
        tray_.Notify(TR("大量连接被拒绝"),
                     TR("10 秒内拒绝连接超过 20 次，请检查规则与应用行为。"), true);
        return;
    }
    if (burstReady && (lastBurstNotify_ == 0 || now_ - lastBurstNotify_ >= kNotifyGapMs)) {
        lastBurstNotify_ = now_;
        burstSince_ = 0;  // 重新计时，同一波持续高峰只提示一次
        tray_.Notify(TR("流量突增"), TR("上下载合计速率持续超过 10 MB/s，请留意异常传输。"),
                     false);
    }
}

void App::ReopenMetaCache() {
    for (auto& kv : icons_) {
        if (kv.second.tex != nullptr && p_ != nullptr) p_->DestroyImage(kv.second.tex);
    }
    icons_.clear();
    iconQueue_.clear();
    metaSynced_.clear();
    meta_.Close();
    std::string err;
    const std::string file = (std::filesystem::path(uiPaths_.root) / "meta.db").string();
    if (!meta_.Open(file, &err)) SSN_LOGW("meta cache unavailable: %s", err.c_str());
}

void App::PumpIcons() {
    if (p_ == nullptr || iconQueue_.empty()) return;
    // 单次抽取约几毫秒：每帧限量处理，避免一次抽几十个图标造成掉帧。
    int budget = 3;
    while (budget-- > 0 && !iconQueue_.empty()) {
        const std::string key = iconQueue_.back();
        iconQueue_.pop_back();
        auto it = icons_.find(key);
        if (it == icons_.end() || it->second.ready) continue;
        it->second.ready = true;
        std::vector<std::uint8_t> rgba;
        int w = 0, h = 0;
        if (!meta_.GetIcon(key, &rgba, &w, &h)) {
            // 文件还在才抽取；已卸载的程序沿用旧缓存（没有就只显示字母图标）。
            std::error_code ec;
            if (std::filesystem::exists(it->second.path, ec) && !ec &&
                ExtractAppIconRgba(it->second.path, 48, &rgba, &w, &h)) {
                AppMeta m;
                m.path = it->second.path;
                m.icon = rgba;
                m.iconW = w;
                m.iconH = h;
                m.lastSeen = static_cast<std::int64_t>(now_ / 1000);
                meta_.Upsert(m);
            } else {
                rgba.clear();
            }
        }
        if (!rgba.empty() && w > 0 && h > 0) it->second.tex = p_->CreateImage(rgba.data(), w, h);
    }
}

void App::SyncAppMeta(AppRow& r) {
    if (r.path.empty() || !meta_.Ready()) return;
    const std::string key = MetaCache::KeyOf(r.path);
    if (metaSynced_.count(key) != 0) return;
    metaSynced_.insert(key);
    AppMeta m;
    const bool have = meta_.Get(r.path, &m, false);
    if (have && r.friendly.empty() && !m.friendly.empty()) r.friendly = m.friendly;
    const std::int64_t nowSec = static_cast<std::int64_t>(now_ / 1000);
    if (!have || m.name != r.name || m.friendly != r.friendly) {
        AppMeta up;
        up.path = r.path;
        up.name = r.name;
        up.friendly = r.friendly;
        up.firstSeen = have && m.firstSeen > 0 ? m.firstSeen : nowSec;
        up.lastSeen = nowSec;
        meta_.Upsert(up);
    } else {
        meta_.Touch(r.path, nowSec);
    }
}

void App::FromSnapshot(const UiSnapshot& s) {
    if (s.magic != kSnapMagic || s.version != kSnapVersion) return;
    Model m;
    m.backendState = s.backendState;
    m.backendName = s.backendName;
    m.backendError = s.backendError;
    m.mode = s.mode;
    m.paused = s.paused != 0;
    m.elevated = s.elevated != 0;
    m.serviceMode = s.serviceMode != 0 || remote_;
    m.demo = s.demo != 0;
    m.resolveHostnames = s.resolveHostnames != 0;
    m.dbAutoCompress = s.dbAutoCompress != 0;
    m.emergencyLeftSec = static_cast<int>(s.emergencyLeftSec);
    m.trafficName = s.trafficName;
    m.trafficError = s.trafficError;
    m.allowed = s.allowedFlows;
    m.denied = s.deniedFlows;
    m.pending = s.pending;
    m.activeConns = s.activeConns;
    m.flowsSeen = s.flowsSeen;
    m.rxRate = s.rxRate;
    m.txRate = s.txRate;
    m.totalRx = s.totalRx;
    m.totalTx = s.totalTx;
    m.tcpTx = s.tcpTx;
    m.tcpRx = s.tcpRx;
    m.udpTx = s.udpTx;
    m.udpRx = s.udpRx;
    m.peakRx = s.peakRxRate;
    m.peakTx = s.peakTxRate;
    m.trafficDropped = s.trafficDropped;
    m.dnsHosts = s.dnsHosts;
    m.histReady = s.histReady != 0;
    m.histDbBytes = s.histDbBytes;
    m.histDays = s.histDays;
    m.todayRx = s.todayRx;
    m.todayTx = s.todayTx;
    m.weekRx = s.weekRx;
    m.weekTx = s.weekTx;
    m.monthRx = s.monthRx;
    m.monthTx = s.monthTx;
    m.histTotalRx = s.histTotalRx;
    m.histTotalTx = s.histTotalTx;
    m.histTotalDenied = s.histTotalDenied;
    m.todayDenied = s.todayDenied;
    m.prev7Rx = s.prev7Rx;
    m.prev7Tx = s.prev7Tx;
    m.prev30Rx = s.prev30Rx;
    m.prev30Tx = s.prev30Tx;
    m.histMinuteRows = s.histMinuteRows;
    m.histHourRows = s.histHourRows;
    m.histAppRows = s.histAppRows;
    m.histTargetRows = s.histTargetRows;
    m.histPortRows = s.histPortRows;
    m.periodRx = s.periodRx;
    m.periodTx = s.periodTx;
    m.periodDenied = s.periodDenied;
    m.thisWeekRx = s.thisWeekRx;
    m.thisWeekTx = s.thisWeekTx;
    m.thisWeekDenied = s.thisWeekDenied;
    m.lastWeekRx = s.lastWeekRx;
    m.lastWeekTx = s.lastWeekTx;
    m.lastWeekDenied = s.lastWeekDenied;
    m.hourRx.assign(s.hourRx, s.hourRx + 24);
    m.hourTx.assign(s.hourTx, s.hourTx + 24);
    m.dataDir = s.dataDir;
    m.dnsError = s.dnsError;
    m.quotaCount = s.quotaCount;
    m.quotaOver = s.quotaOver;
    m.schedCount = s.schedCount;
    m.schedActive = s.schedActive;
    m.schedMode = s.schedMode;
    m.netEnv = s.netEnv;
    m.schedName = s.schedName;
    {
        const int dn = static_cast<int>(s.histDailyCount < 30 ? s.histDailyCount : 30);
        m.histDailyRx.assign(s.histDailyRx, s.histDailyRx + dn);
        m.histDailyTx.assign(s.histDailyTx, s.histDailyTx + dn);
        m.histDailyDay.assign(s.histDailyDay, s.histDailyDay + dn);
    }
    const int hn = static_cast<int>(s.histCount < SNAP_HIST ? s.histCount : SNAP_HIST);
    m.histRx.assign(s.histRx, s.histRx + hn);
    m.histTx.assign(s.histTx, s.histTx + hn);

    m.apps.reserve(s.appCount < SNAP_APPS ? s.appCount : SNAP_APPS);
    for (std::uint32_t i = 0; i < s.appCount && i < SNAP_APPS; ++i) {
        const SnapApp& a = s.apps[i];
        AppRow r;
        r.name = a.name;
        r.path = a.path;
        r.friendly = a.friendly;
        r.pid = a.pid;
        r.live = a.live;
        r.running = a.running != 0;
        r.ips = a.ips;
        r.flows = a.flows;
        r.ports = a.ports;
        r.topPort = a.topPort;
        r.topPort2 = a.topPort2;
        r.tx = a.tx;
        r.rx = a.rx;
        r.txRate = a.txRate;
        r.rxRate = a.rxRate;
        r.denied = a.denied;
        r.lastTick = a.lastTick;
        r.lastDay = a.lastDay;
        r.limitRx = a.limitRx;
        r.limitTx = a.limitTx;
        r.limitHits = a.limitHits;
        r.quotaDayBytes = a.quotaDayBytes;
        r.quotaMonthBytes = a.quotaMonthBytes;
        r.quotaDayLimit = a.quotaDayLimit;
        r.quotaMonthLimit = a.quotaMonthLimit;
        r.quotaState = a.quotaState;
        r.quotaHits = a.quotaHits;
        for (int k = 0; k < SNAP_SPARK; ++k) {
            r.sparkRx[k] = a.sparkRx[k];
            r.sparkTx[k] = a.sparkTx[k];
        }
        SyncAppMeta(r);
        m.apps.push_back(std::move(r));
    }
    m.ips.reserve(s.ipCount < SNAP_IPS ? s.ipCount : SNAP_IPS);
    for (std::uint32_t i = 0; i < s.ipCount && i < SNAP_IPS; ++i) {
        const SnapIp& a = s.ips[i];
        IpRow r;
        r.ip = a.ip;
        r.host = a.host;
        r.liveApp = a.liveApp;
        r.apps = a.apps;
        r.live = a.live;
        r.running = a.running != 0;
        r.portCount = a.portCount;
        r.topPort = a.topPort;
        r.topPort2 = a.topPort2;
        r.tx = a.tx;
        r.rx = a.rx;
        r.txRate = a.txRate;
        r.rxRate = a.rxRate;
        r.denied = a.denied;
        r.limitHits = a.limitHits;
        r.lastTick = a.lastTick;
        r.quotaDayBytes = a.quotaDayBytes;
        r.quotaMonthBytes = a.quotaMonthBytes;
        r.quotaDayLimit = a.quotaDayLimit;
        r.quotaMonthLimit = a.quotaMonthLimit;
        r.quotaState = a.quotaState;
        r.quotaHits = a.quotaHits;
        if (!r.host.empty() && !r.ip.empty()) m.ipHost.emplace(r.ip, r.host);
        m.ips.push_back(std::move(r));
    }
    if (remote_ && !demo_ && m.resolveHostnames) {
        const std::uint64_t localHosts = static_cast<std::uint64_t>(uiDns_.Count());
        if (localHosts > m.dnsHosts) m.dnsHosts = localHosts;
        for (IpRow& r : m.ips) {
            if (!r.host.empty() || r.ip.empty()) continue;
            IpAddr a;
            if (!ParseIp(r.ip, &a)) continue;
            const std::string h = uiDns_.Lookup(a);
            if (!h.empty()) {
                r.host = h;
                m.ipHost.emplace(r.ip, h);
            }
        }
    }
    m.ports.reserve(s.portCount < SNAP_PORTS ? s.portCount : SNAP_PORTS);
    for (std::uint32_t i = 0; i < s.portCount && i < SNAP_PORTS; ++i) {
        const SnapPort& a = s.ports[i];
        PortRow r;
        r.port = a.port;
        r.liveApp = a.liveApp;
        r.apps = a.apps;
        r.ips = a.ips;
        r.live = a.live;
        r.running = a.running != 0;
        r.tx = a.tx;
        r.rx = a.rx;
        r.tcpBytes = a.tcpBytes;
        r.udpBytes = a.udpBytes;
        r.denied = a.denied;
        r.lastTick = a.lastTick;
        m.ports.push_back(r);
    }
    m.conns.reserve(s.connCount < SNAP_CONNS ? s.connCount : SNAP_CONNS);
    for (std::uint32_t i = 0; i < s.connCount && i < SNAP_CONNS; ++i) {
        const SnapConn& c = s.conns[i];
        ConnItem r;
        r.name = c.name;
        r.pid = c.pid;
        r.rport = c.rport;
        r.lport = c.lport;
        r.raddr = c.raddr;
        r.laddr = c.laddr;
        r.state = c.state;
        r.proto = c.proto;
        r.ageSec = c.ageSec;
        m.conns.push_back(std::move(r));
    }
    m.prompts.reserve(s.promptCount < SNAP_PROMPTS ? s.promptCount : SNAP_PROMPTS);
    for (std::uint32_t i = 0; i < s.promptCount && i < SNAP_PROMPTS; ++i) {
        const SnapPrompt& q = s.prompts[i];
        PromptItem r;
        r.token = q.token;
        r.app = q.app;
        r.path = q.path;
        r.host = q.host;
        r.ip = q.ip;
        r.pid = q.pid;
        r.rport = q.rport;
        r.proto = q.proto;
        r.deadline = q.deadlineTick;
        m.prompts.push_back(std::move(r));
    }
    const bool hasPrompts = !m.prompts.empty();
    if (hasPrompts && !hadPrompts_ && !silent_) attention_ = true;
    hadPrompts_ = hasPrompts;

    // 连接淡出：上一帧还在、本帧消失的连接保留最多 900ms（线性淡出），重新出现则取消淡出。
    {
        std::unordered_set<std::uint64_t> nowSet;
        nowSet.reserve(m.conns.size() * 2 + 8);
        for (const ConnItem& c : m.conns) nowSet.insert(ConnIdent(c));
        for (const ConnItem& c : model_.conns) {
            const std::uint64_t id = ConnIdent(c);
            if (nowSet.count(id) != 0) continue;
            bool already = false;
            for (const FadingConn& f : fadingConns_) {
                if (ConnIdent(f.item) == id) {
                    already = true;
                    break;
                }
            }
            if (!already && fadingConns_.size() < 128) fadingConns_.push_back(FadingConn{ c, now_ });
        }
        fadingConns_.erase(std::remove_if(fadingConns_.begin(), fadingConns_.end(),
                                          [&](const FadingConn& f) {
                                              return nowSet.count(ConnIdent(f.item)) != 0 ||
                                                     now_ - f.goneAt >= 900ull;
                                          }),
                           fadingConns_.end());
        ++fadingVersion_;  // 连接页淡出行视图失效
    }
    model_ = std::move(m);
    SortModel();
    RebuildDomains();
}

void App::RebuildIpGroups() {
    ipGroups_.clear();
    ++modelVersion_;  // 聚合行内容与顺序变化：目标页视图缓存失效
    if (!ipGroup_) return;
    std::unordered_map<std::string, std::size_t> idx;
    idx.reserve(model_.ips.size() * 2 + 8);
    std::vector<std::uint64_t> mainBytes;  // 每组当前主 IP 自身的流量（不能用组累计值比较）
    mainBytes.reserve(model_.ips.size());
    for (const IpRow& r : model_.ips) {
        std::string key;
        if (!r.host.empty()) {
            key = r.host;
            for (char& ch : key)
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        } else {
            key = r.ip;
        }
        auto it = idx.find(key);
        if (it == idx.end()) {
            IpRow g = r;
            g.groupIps = 1;
            g.members.clear();
            if (!r.ip.empty()) g.members.push_back(r.ip);
            idx.emplace(std::move(key), ipGroups_.size());
            ipGroups_.push_back(std::move(g));
            mainBytes.push_back(r.rx + r.tx);
            continue;
        }
        IpRow& g = ipGroups_[it->second];
        const std::uint64_t rBytes = r.rx + r.tx;
        if (rBytes > mainBytes[it->second]) {
            g.ip = r.ip;
            g.topPort = r.topPort;
            g.topPort2 = r.topPort2;
            mainBytes[it->second] = rBytes;
        }
        if (!r.ip.empty()) g.members.push_back(r.ip);
        g.rx += r.rx;
        g.tx += r.tx;
        g.rxRate += r.rxRate;
        g.txRate += r.txRate;
        g.denied += r.denied;
        g.live += r.live;
        g.limitHits += r.limitHits;
        // 配额按组聚合：用量累加，上限取组内最大（0=不限时不覆盖），状态取最严重。
        g.quotaDayBytes += r.quotaDayBytes;
        g.quotaMonthBytes += r.quotaMonthBytes;
        if (r.quotaDayLimit > g.quotaDayLimit) g.quotaDayLimit = r.quotaDayLimit;
        if (r.quotaMonthLimit > g.quotaMonthLimit) g.quotaMonthLimit = r.quotaMonthLimit;
        if (r.quotaState > g.quotaState) g.quotaState = r.quotaState;
        g.quotaHits += r.quotaHits;
        if (r.apps > g.apps) g.apps = r.apps;
        if (r.portCount > g.portCount) g.portCount = r.portCount;
        if (r.lastTick > g.lastTick) g.lastTick = r.lastTick;
        if (r.running) {
            g.running = true;  // 组内任一 IP 有活动连接即视为活动中
            if (g.liveApp.empty()) g.liveApp = r.liveApp;
        }
        ++g.groupIps;
    }
    auto cmpv = [](auto x, auto y) { return (x < y) ? -1 : (x > y ? 1 : 0); };
    const int ic = ipsSortCol_;
    const bool idesc = ipsSortDesc_;
    std::sort(ipGroups_.begin(), ipGroups_.end(), [ic, idesc, &cmpv](const IpRow& a, const IpRow& b) {
        int cmp = 0;
        switch (ic) {
        case 0: {
            const std::string& ha = a.host.empty() ? a.ip : a.host;
            const std::string& hb = b.host.empty() ? b.ip : b.host;
            cmp = ha.compare(hb);
            break;
        }
        case 1: cmp = cmpv(a.groupIps, b.groupIps); break;
        case 2: cmp = cmpv(a.topPort, b.topPort); break;
        case 3: cmp = cmpv(a.apps, b.apps); break;
        case 4: cmp = cmpv(a.rxRate, b.rxRate); break;
        case 5: cmp = cmpv(a.txRate, b.txRate); break;
        case 7: cmp = cmpv(a.tx, b.tx); break;
        case 8: cmp = cmpv(a.denied, b.denied); break;
        case 9: cmp = cmpv(a.lastTick, b.lastTick); break;
        case 10: cmp = cmpv(a.live, b.live); break;
        case 11: cmp = cmpv(a.portCount, b.portCount); break;
        case 12: cmp = cmpv(static_cast<int>(a.running), static_cast<int>(b.running)); break;
        default: cmp = cmpv(a.rx, b.rx); break;
        }
        return idesc ? (cmp > 0) : (cmp < 0);
    });
}

std::uint64_t App::ConnIdent(const ConnItem& c) {
    std::uint64_t h = 1469598103934665603ull;
    auto mix = [&h](std::uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            h ^= (v >> (i * 8)) & 0xFFull;
            h *= 1099511628211ull;
        }
    };
    mix(c.pid);
    mix(c.proto);
    mix(c.rport);
    mix(c.lport);
    for (unsigned char ch : c.raddr) mix(ch);
    for (unsigned char ch : c.laddr) mix(ch);
    for (unsigned char ch : c.name) mix(ch);
    return h == 0 ? 1ull : h;
}

namespace {

template <typename T>
int CmpNum(T a, T b) {
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

}  // namespace

void App::SortModel() {
    const int c = appsSortCol_;
    const bool desc = appsSortDesc_;
    std::sort(model_.apps.begin(), model_.apps.end(), [c, desc](const AppRow& a, const AppRow& b) {
        int cmp = 0;
        switch (c) {
        case 0: {
            // 应用列按显示名排序：友好名优先，取不到才用 exe 名。
            const std::string& ta = a.friendly.empty() ? a.name : a.friendly;
            const std::string& tb = b.friendly.empty() ? b.name : b.friendly;
            cmp = ta.compare(tb);
            break;
        }
        case 1: cmp = CmpNum(a.live, b.live); break;
        case 2: cmp = CmpNum(a.ips, b.ips); break;
        case 3: cmp = CmpNum(a.ports, b.ports); break;
        case 4: cmp = CmpNum(a.rxRate, b.rxRate); break;
        case 5: cmp = CmpNum(a.txRate, b.txRate); break;
        case 7: cmp = CmpNum(a.tx, b.tx); break;
        case 8: cmp = CmpNum(a.denied, b.denied); break;
        case 9: cmp = CmpNum(a.lastTick, b.lastTick); break;
        case 10: cmp = CmpNum(a.rxRate + a.txRate, b.rxRate + b.txRate); break;
        case 11: cmp = CmpNum(static_cast<int>(a.running), static_cast<int>(b.running)); break;
        case 12: cmp = a.path.compare(b.path); break;
        case 13: cmp = CmpNum(a.pid, b.pid); break;
        case 14: cmp = CmpNum(a.rx + a.tx, b.rx + b.tx); break;
        default: cmp = CmpNum(a.rx, b.rx); break;
        }
        return desc ? (cmp > 0) : (cmp < 0);
    });
    const int ic = ipsSortCol_;
    const bool idesc = ipsSortDesc_;
    std::sort(model_.ips.begin(), model_.ips.end(), [ic, idesc](const IpRow& a, const IpRow& b) {
        int cmp = 0;
        switch (ic) {
        case 0: {
            const std::string& ha = a.host.empty() ? a.ip : a.host;
            const std::string& hb = b.host.empty() ? b.ip : b.host;
            cmp = ha.compare(hb);
            break;
        }
        case 1: cmp = a.ip.compare(b.ip); break;
        case 2: cmp = CmpNum(a.topPort, b.topPort); break;
        case 3: cmp = CmpNum(a.apps, b.apps); break;
        case 4: cmp = CmpNum(a.rxRate, b.rxRate); break;
        case 5: cmp = CmpNum(a.txRate, b.txRate); break;
        case 7: cmp = CmpNum(a.tx, b.tx); break;
        case 8: cmp = CmpNum(a.denied, b.denied); break;
        case 9: cmp = CmpNum(a.lastTick, b.lastTick); break;
        case 10: cmp = CmpNum(a.live, b.live); break;
        case 11: cmp = CmpNum(a.portCount, b.portCount); break;
        case 12: cmp = CmpNum(static_cast<int>(a.running), static_cast<int>(b.running)); break;
        default: cmp = CmpNum(a.rx, b.rx); break;
        }
        return idesc ? (cmp > 0) : (cmp < 0);
    });
    const int cc = connsSortCol_;
    const bool cdesc = connsSortDesc_;
    std::sort(model_.conns.begin(), model_.conns.end(), [cc, cdesc](const ConnItem& a, const ConnItem& b) {
        int cmp = 0;
        switch (cc) {
        case 1: cmp = CmpNum(a.pid, b.pid); break;
        case 2: cmp = CmpNum(a.proto, b.proto); break;
        case 3: cmp = a.raddr.compare(b.raddr); break;
        case 4: cmp = CmpNum(a.rport, b.rport); break;
        case 5: cmp = CmpNum(a.lport, b.lport); break;
        case 6: cmp = CmpNum(a.ageSec, b.ageSec); break;
        case 7: cmp = CmpNum(a.state, b.state); break;
        default: cmp = a.name.compare(b.name); break;
        }
        if (cmp == 0 && cc != 0) cmp = a.name.compare(b.name);
        return cdesc ? (cmp > 0) : (cmp < 0);
    });
    ++modelVersion_;  // 行顺序变化：各页视图缓存失效
    if (ipGroup_) RebuildIpGroups();
}

// 取域名的聚合键：mode 0 完整域名 1 主域名（顶级域名+1） 2 顶级域名；统一小写并去掉末尾根点。
std::string App::DomainKey(const std::string& host, int mode) {
    std::string h = host;
    for (char& ch : h)
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (mode == 0 || h.empty()) return h;
    const std::size_t last = h.rfind('.');
    if (last == std::string::npos) return h;  // 单标签（localhost 等）没有可聚合的后缀
    if (mode == 2) return h.substr(last + 1);
    const std::size_t prev = (last > 0) ? h.rfind('.', last - 1) : std::string::npos;
    if (prev == std::string::npos) return h;  // 只有两级：example.com
    // 常见两级公共后缀（com.cn / co.uk 等）主域名取三级，其余取两级。
    static const char* const kTwoLevel[] = {
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "com.hk", "com.tw", "com.au",
        "net.au", "org.au", "co.uk",  "org.uk", "ac.uk",  "gov.uk", "co.jp", "ne.jp",  "or.jp",
        "co.kr",  "co.in",  "com.br", "com.sg", "com.mx", "com.ar", "com.tr", "co.nz",  "co.za",
    };
    const std::string tail2 = h.substr(prev + 1);
    bool two = false;
    for (const char* s : kTwoLevel) {
        if (tail2 == s) {
            two = true;
            break;
        }
    }
    if (!two) return h.substr(prev + 1);
    const std::size_t prev2 = (prev > 0) ? h.rfind('.', prev - 1) : std::string::npos;
    return prev2 == std::string::npos ? h : h.substr(prev2 + 1);
}

// 域名页聚合：把 model_.ips 按域名归并（流量累加、计数取最大、状态取任一活动）。
void App::RebuildDomains() {
    domains_.clear();
    domUnresolved_ = 0;
    ++modelVersion_;  // 域名行内容与顺序变化：域名页视图缓存失效
    std::unordered_map<std::string, std::size_t> idx;
    idx.reserve(model_.ips.size() * 2 + 8);
    std::vector<std::uint64_t> mainBytes;  // 每组当前主 IP 自身的流量（不能用组累计值比较）
    mainBytes.reserve(model_.ips.size());
    for (const IpRow& r : model_.ips) {
        const std::string key = DomainKey(r.host, domMode_);
        if (key.empty()) {
            ++domUnresolved_;  // 未解析域名的 IP 不参与域名聚合
            continue;
        }
        const std::string full = DomainKey(r.host, 0);
        auto it = idx.find(key);
        if (it == idx.end()) {
            DomainRow g;
            g.domain = key;
            g.mainIp = r.ip;
            g.liveApp = r.liveApp;
            g.running = r.running;
            g.ips = 1;
            g.hostCount = 1;
            g.hostNames.push_back(full);
            if (!r.ip.empty()) g.members.push_back(r.ip);
            g.apps = r.apps;
            g.ports = r.portCount;
            g.live = r.live;
            g.rx = r.rx;
            g.tx = r.tx;
            g.rxRate = r.rxRate;
            g.txRate = r.txRate;
            g.denied = r.denied;
            g.lastTick = r.lastTick;
            idx.emplace(key, domains_.size());
            domains_.push_back(std::move(g));
            mainBytes.push_back(r.rx + r.tx);
            continue;
        }
        DomainRow& g = domains_[it->second];
        if (r.rx + r.tx > mainBytes[it->second]) {
            g.mainIp = r.ip;
            mainBytes[it->second] = r.rx + r.tx;
        }
        if (!r.ip.empty()) g.members.push_back(r.ip);
        if (std::find(g.hostNames.begin(), g.hostNames.end(), full) == g.hostNames.end()) {
            g.hostNames.push_back(full);
            ++g.hostCount;
        }
        ++g.ips;
        g.rx += r.rx;
        g.tx += r.tx;
        g.rxRate += r.rxRate;
        g.txRate += r.txRate;
        g.denied += r.denied;
        g.live += r.live;
        if (r.apps > g.apps) g.apps = r.apps;
        if (r.portCount > g.ports) g.ports = r.portCount;
        if (r.lastTick > g.lastTick) g.lastTick = r.lastTick;
        if (r.running) {
            g.running = true;
            if (g.liveApp.empty()) g.liveApp = r.liveApp;
        }
    }
    const int c = domSortCol_;
    const bool desc = domSortDesc_;
    std::sort(domains_.begin(), domains_.end(), [c, desc](const DomainRow& a, const DomainRow& b) {
        int cmp = 0;
        switch (c) {
        case 0: cmp = a.domain.compare(b.domain); break;
        case 1: cmp = CmpNum(a.ips, b.ips); break;
        case 2: cmp = CmpNum(a.hostCount, b.hostCount); break;
        case 3: cmp = CmpNum(a.apps, b.apps); break;
        case 4: cmp = CmpNum(a.ports, b.ports); break;
        case 5: cmp = CmpNum(a.live, b.live); break;
        case 7: cmp = CmpNum(a.tx, b.tx); break;
        case 8: cmp = CmpNum(a.denied, b.denied); break;
        case 9: cmp = CmpNum(a.lastTick, b.lastTick); break;
        case 10: cmp = CmpNum(a.rxRate, b.rxRate); break;
        case 11: cmp = CmpNum(a.txRate, b.txRate); break;
        case 12: cmp = CmpNum(static_cast<int>(a.running), static_cast<int>(b.running)); break;
        default: cmp = CmpNum(a.rx, b.rx); break;
        }
        if (cmp == 0) cmp = a.domain.compare(b.domain);
        return desc ? (cmp > 0) : (cmp < 0);
    });
}

void App::ApplyRulesText(const std::string& json) {
    RuleSet tmp;
    const LoadReport rep = Store::RulesFromJson(json, &tmp);
    if (!rep.ok) {
        SSN_LOGW("rules sync failed: %s", rep.error.c_str());
        return;
    }
    uiRules_ = tmp;
    rulesSynced_ = true;
    ++rulesVersion_;  // 规则集变化：规则页冲突扫描缓存失效
}

void App::PushRules() {
    const std::string json = Store::RulesJson(uiRules_);
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_rules";
        j["json"] = json;
        SendCmd(j.dump());
    } else if (runtime_) {
        std::string err;
        if (!runtime_->ReplaceRulesJson(json, &err)) Toast(TR("规则保存失败：") + err);
    }
}

void App::SendCmd(const std::string& json) {
    if (remote_ && client_.Connected()) client_.Send(json);
}

void App::DoSetMode(int mode) {
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "mode";
        j["mode"] = mode;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetMode(static_cast<AppMode>(mode));
    }
    model_.mode = mode;
    // 切换模式后明确告知影响范围，避免“以为在拦截其实只放行”的误解。
    static const char* const kDesc[5] = {
        "未命中规则的连接弹窗询问；命中的规则按规则执行",
        "未命中规则的连接默认放行；命中的规则按规则执行",
        "未命中规则的连接默认拒绝；命中的规则按规则执行",
        "只统计不拦截，所有连接按放行处理",
        "不拦截任何连接，仅保留流量统计",
    };
    if (mode >= 0 && mode < 5) Toast(ModeName(mode) + " · " + TR(kDesc[mode]));
}

void App::DoPause(bool on) {
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "pause";
        j["on"] = on ? 1 : 0;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetPaused(on);
    }
    model_.paused = on;
}

void App::DoEmergency() {
    if (remote_) SendCmd("{\"cmd\":\"emergency\"}");
    else if (runtime_) runtime_->ToggleEmergency(NowMs());
}

void App::DoReset() {
    if (remote_) SendCmd("{\"cmd\":\"reset\"}");
    else if (runtime_) runtime_->ResetStats();
    Toast(TR("统计已清空"));
}

void App::DoSetResolve(bool on) {
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_resolve";
        j["on"] = on ? 1 : 0;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetResolveHostnames(on);
    }
    model_.resolveHostnames = on;
    if (!on) model_.ipHost.clear();
    Toast(on ? TR("已开启域名解析") : TR("已关闭域名解析，仅显示 IP"));
}

void App::DoSetObserve(bool on) {
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_observe";
        j["on"] = on ? 1 : 0;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetObserveOnly(on);
    }
    Toast(on ? TR("已开启只观察（拒绝降级为放行）") : TR("已关闭只观察"));
}

void App::LoadUiPrefs() {
    std::string text, err;
    // 界面偏好固定保存在默认根目录的 ui.json，数据目录切换后依然能读到。
    const std::string file = (std::filesystem::path(defaultRoot_) / "ui.json").string();
    if (Store::ReadText(file, &text, &err)) {
        try {
            const nlohmann::json j = nlohmann::json::parse(text);
            theme_ = j.value("theme", 0) == 1 ? 1 : 0;
            const std::string l = j.value("lang", std::string("zh"));
            lang_ = (l == "en") ? 1 : 0;
            const int pv = j.value("period", 4);
            period_ = (pv >= 0 && pv < kPeriodCount) ? pv : 4;
            periodDay_ = j.value("periodDay", static_cast<std::int64_t>(0));
            const int sv = j.value("scale", 0);
            scalePref_ = (sv == 0 || (sv >= 80 && sv <= 250)) ? sv : 0;
            csvDir_ = j.value("csvDir", std::string());
            // 筛选条件与表格排序偏好（多关键词用空格/逗号分隔）
            appFilterInc_ = j.value("appFilterInc", std::string());
            appFilterExc_ = j.value("appFilterExc", std::string());
            ipFilterInc_ = j.value("ipFilterInc", std::string());
            ipFilterExc_ = j.value("ipFilterExc", std::string());
            portFilterInc_ = j.value("portFilterInc", std::string());
            portFilterExc_ = j.value("portFilterExc", std::string());
            recentFilter_ = j.value("recentFilter", std::string());
            searchApps_ = j.value("searchApps", std::string());
            searchIps_ = j.value("searchIps", std::string());
            searchPorts_ = j.value("searchPorts", std::string());
            searchConns_ = j.value("searchConns", std::string());
            searchDomains_ = j.value("searchDomains", std::string());
            const int sortVer = j.value("sortVersion", 1);
            if (sortVer >= 2) {
                appsSortCol_ = std::clamp(j.value("appsSortCol", appsSortCol_), 0, 14);
                appsSortDesc_ = j.value("appsSortDesc", appsSortDesc_);
                ipsSortCol_ = std::clamp(j.value("ipsSortCol", ipsSortCol_), 0, 12);
                ipsSortDesc_ = j.value("ipsSortDesc", ipsSortDesc_);
                connsSortCol_ = std::clamp(j.value("connsSortCol", connsSortCol_), 0, 7);
                connsSortDesc_ = j.value("connsSortDesc", connsSortDesc_);
                portsSortCol_ = std::clamp(j.value("portsSortCol", portsSortCol_), 0, 9);
                portsSortDesc_ = j.value("portsSortDesc", portsSortDesc_);
            } else {
                // 旧偏好迁移：默认改为按状态排序（活跃项在前），并清空旧列宽缓存。
                appsSortCol_ = 11;
                appsSortDesc_ = true;
                ipsSortCol_ = 12;
                ipsSortDesc_ = true;
                connsSortCol_ = 7;
                connsSortDesc_ = false;
                portsSortCol_ = 9;
                portsSortDesc_ = true;
                colApps_.Clear();
                colIps_.Clear();
                colPorts_.Clear();
                colConns_.Clear();
                colDomains_.Clear();
            }
            histCsvRange_ = j.value("histCsvRange", std::string());
            ipGroup_ = j.value("ipGroup", ipGroup_);
            domMode_ = std::clamp(j.value("domMode", domMode_), 0, 2);
            domSortCol_ = std::clamp(j.value("domSortCol", domSortCol_), 0, 12);
            domSortDesc_ = j.value("domSortDesc", domSortDesc_);
            expScope_ = std::clamp(j.value("expScope", 0), 0, 3);
            onboarded_ = j.value("onboarded", false);
            // 列宽记忆：[排序键, 宽度] 数组；非法项忽略。
            auto loadCols = [](const nlohmann::json& jj, const char* name, ColWidthTable& t) {
                t.Clear();
                if (!jj.contains(name) || !jj.at(name).is_array()) return;
                for (const auto& e : jj.at(name)) {
                    if (!e.is_array() || e.size() != 2) continue;
                    const int k = e[0].get<int>();
                    const float w = e[1].get<float>();
                    if (k < 0 || w < 30.0f || w > 2000.0f) continue;
                    t.Set(k, w);
                }
            };
            if (sortVer >= 2) {
                loadCols(j, "colApps", colApps_);
                loadCols(j, "colIps", colIps_);
                loadCols(j, "colPorts", colPorts_);
                loadCols(j, "colConns", colConns_);
                loadCols(j, "colDomains", colDomains_);
                auto loadHidden = [](const nlohmann::json& jj, const char* name, const char* visName,
                                     ColWidthTable& t) {
                    if (jj.contains(name) && jj.at(name).is_array()) {
                        for (const auto& e : jj.at(name)) {
                            if (!e.is_number_integer()) continue;
                            const int k = e.get<int>();
                            if (k >= 0) t.SetHidden(k, true);
                        }
                    }
                    // visCustom 无条件读取（旧 ui.json 缺隐藏数组时也不丢用户自定义标记）。
                    t.visCustom = jj.value(visName, false);
                };
                loadHidden(j, "colAppsHidden", "colAppsVis", colApps_);
                loadHidden(j, "colIpsHidden", "colIpsVis", colIps_);
                loadHidden(j, "colPortsHidden", "colPortsVis", colPorts_);
                loadHidden(j, "colConnsHidden", "colConnsVis", colConns_);
                loadHidden(j, "colDomainsHidden", "colDomainsVis", colDomains_);
            }
        } catch (...) {
        }
    }
    ApplyDefaultHiddenCols();
    ui::SetTheme(theme_);
    SetLang(lang_ == 1 ? Lang::En : Lang::Zh);
}

void App::SaveUiPrefs() {
    nlohmann::json j;
    j["theme"] = theme_;
    j["lang"] = lang_ == 1 ? "en" : "zh";
    j["sortVersion"] = 2;
    j["period"] = period_;
    j["periodDay"] = periodDay_;
    j["scale"] = scalePref_;
    j["csvDir"] = csvDir_;
    j["appFilterInc"] = appFilterInc_;
    j["appFilterExc"] = appFilterExc_;
    j["ipFilterInc"] = ipFilterInc_;
    j["ipFilterExc"] = ipFilterExc_;
    j["portFilterInc"] = portFilterInc_;
    j["portFilterExc"] = portFilterExc_;
    j["recentFilter"] = recentFilter_;
    j["searchApps"] = searchApps_;
    j["searchIps"] = searchIps_;
    j["searchPorts"] = searchPorts_;
    j["searchConns"] = searchConns_;
    j["searchDomains"] = searchDomains_;
    j["appsSortCol"] = appsSortCol_;
    j["appsSortDesc"] = appsSortDesc_;
    j["ipsSortCol"] = ipsSortCol_;
    j["ipsSortDesc"] = ipsSortDesc_;
    j["connsSortCol"] = connsSortCol_;
    j["connsSortDesc"] = connsSortDesc_;
    j["histCsvRange"] = histCsvRange_;
    j["ipGroup"] = ipGroup_;
    j["portsSortCol"] = portsSortCol_;
    j["portsSortDesc"] = portsSortDesc_;
    j["domMode"] = domMode_;
    j["domSortCol"] = domSortCol_;
    j["domSortDesc"] = domSortDesc_;
    j["expScope"] = expScope_;
    j["onboarded"] = onboarded_;
    {
        auto dumpCols = [](ColWidthTable& t) {
            nlohmann::json a = nlohmann::json::array();
            for (int i = 0; i < t.n; ++i) a.push_back({ t.key[i], t.w[i] });
            return a;
        };
        auto dumpHidden = [](ColWidthTable& t) {
            nlohmann::json a = nlohmann::json::array();
            for (int i = 0; i < t.nHidden; ++i) a.push_back(t.hidden[i]);
            return a;
        };
        j["colApps"] = dumpCols(colApps_);
        j["colIps"] = dumpCols(colIps_);
        j["colPorts"] = dumpCols(colPorts_);
        j["colConns"] = dumpCols(colConns_);
        j["colDomains"] = dumpCols(colDomains_);
        j["colAppsHidden"] = dumpHidden(colApps_);
        j["colIpsHidden"] = dumpHidden(colIps_);
        j["colPortsHidden"] = dumpHidden(colPorts_);
        j["colConnsHidden"] = dumpHidden(colConns_);
        j["colDomainsHidden"] = dumpHidden(colDomains_);
        j["colAppsVis"] = colApps_.visCustom;
        j["colIpsVis"] = colIps_.visCustom;
        j["colPortsVis"] = colPorts_.visCustom;
        j["colConnsVis"] = colConns_.visCustom;
        j["colDomainsVis"] = colDomains_.visCustom;
    }
    std::string err;
    Store::AtomicWrite((std::filesystem::path(defaultRoot_) / "ui.json").string(), j.dump(2), &err);
}

std::string App::TrimStr(const std::string& s) { return TrimPathText(s); }

std::string App::CurrentDataDir() const {
    if (remote_ && !model_.dataDir.empty()) return model_.dataDir;
    return uiPaths_.root;
}

void App::DoSetDataDir() {
    std::string dir = TrimStr(dataDirInput_);
    if (dir.empty()) dir = defaultRoot_;
    std::error_code ec;
    std::filesystem::path np(dir);
    if (!np.is_absolute()) {
        dataDirMsg_ = TR("请输入绝对路径");
        Toast(dataDirMsg_);
        return;
    }
    dir = np.lexically_normal().string();
    if (!dir.empty() && (dir.back() == '\\' || dir.back() == '/') && dir.size() > 3) dir.pop_back();
    dataDirInput_ = dir;
    const std::string cur = CurrentDataDir();
    if (dir == cur) {
        dataDirMsg_ = TR("数据位置未变化");
        Toast(dataDirMsg_);
        return;
    }
    if (remote_) {
        if (!client_.Connected()) {
            dataDirMsg_ = TR("后台服务未连接");
            Toast(dataDirMsg_);
            return;
        }
        nlohmann::json j;
        j["cmd"] = "set_data_dir";
        j["dir"] = dir;
        j["req"] = ++reqSeq_;
        dataDirReq_ = reqSeq_;
        SendCmd(j.dump());
        dataDirMsg_ = TR("正在迁移数据…");
        Toast(dataDirMsg_);
        return;
    }
    if (!runtime_) {
        dataDirMsg_ = TR("当前没有可用的数据源");
        Toast(dataDirMsg_);
        return;
    }
    std::string msg;
    const bool ok = runtime_->ChangeDataDir(dir, &msg);
    OnDataDirChanged(ok ? runtime_->PathsRef().root : cur, ok, msg);
}

void App::OnDataDirChanged(const std::string& newRoot, bool ok, const std::string& msg) {
    if (!ok) {
        dataDirMsg_ = std::string(TR("更改数据位置失败：")) + msg;
        Toast(dataDirMsg_);
        return;
    }
    const std::string oldRoot = CurrentDataDir();
    const bool isDefault = (newRoot == defaultRoot_);
    WriteDataDirPointer(defaultRoot_, isDefault ? std::string() : newRoot);
    uiPaths_ = BuildPaths(newRoot);
    ReopenMetaCache();  // 元数据缓存跟着数据目录走
    auto repath = [&](std::string& p) {
        if (p.empty() || oldRoot.empty()) return;
        if (p.rfind(oldRoot, 0) == 0) p = newRoot + p.substr(oldRoot.size());
    };
    repath(backupPath_);
    repath(exportPath_);
    repath(ioPath_);
    dataDirInput_ = newRoot;
    dataDirMsg_ = isDefault ? TR("已恢复默认数据位置：") + newRoot
                            : TR("数据位置已更改为：") + newRoot;
    Toast(dataDirMsg_);
    rulesSynced_ = false;
    lastRulesSync_ = 0;
    if (remote_) {
        if (client_.Connected()) client_.Send("{\"cmd\":\"get_rules\"}");
    } else if (runtime_) {
        ApplyRulesText(runtime_->RulesJson());
    }
    model_.dataDir = newRoot;
}

void App::ApplyPeriod(int p, std::int64_t dayKey) {
    if (p < 0) p = 0;
    if (p >= kPeriodCount) p = kPeriodCount - 1;
    if (dayKey < 0) dayKey = 0;
    if (p == period_ && dayKey == periodDay_) return;
    period_ = p;
    periodDay_ = dayKey;
    appsScroll_ = ipsScroll_ = statsScroll_ = portsScroll_ = domainsScroll_ = 0.0f;
    briefCache_.clear();  // 悬浮简报按周期取数，换周期后旧缓存立即作废
    briefReq_ = 0;        // 在途的旧周期简报回包同样作废
    briefPendingKey_.clear();
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "period";
        j["period"] = p;
        j["day"] = periodDay_;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetCustomDay(periodDay_);
        runtime_->SetPeriod(static_cast<Period>(p));
    }
    if (detailKind_ != 0) {
        detailReq_ = 0;
        detailTick_ = 0;
        RequestDetail(true);
    }
    lastModelTick_ = 0;
    SaveUiPrefs();  // 周期偏好持久化到 ui.json
}

void App::DoSetPeriod(int p) { ApplyPeriod(p, periodDay_); }

void App::DoSetPeriodDay(std::int64_t dayKey) { ApplyPeriod(5, dayKey); }

void App::SwitchPage(int p) {
    if (p < 0) p = 0;
    if (p > 11) p = 11;
    if (p == page_ && detailKind_ == 0) return;
    page_ = p;
    detailKind_ = 0;
    detailStack_.clear();
    ++detailVer_;
    focusId_ = 0;
    modeOpen_ = false;
    dropOpen_ = 0;
    limitOpen_ = false;
    quotaOpen_ = false;
    schedOpen_ = false;
    netModalOpen_ = false;
    ctxOpen_ = false;
    calOpen_ = false;      // 日历弹窗：切页时关闭，否则会卡在旧坐标并屏蔽整页输入
    colMenuOpen_ = false;  // 表头「显示列」菜单同理
    pageEnterTick_ = now_;
    dragTable_ = 0;
    dragKey_ = -1;
    if (p == 7) {
        svcTick_ = 0;    // 进入设置页立即查询服务状态与限速列表
        limitsTick_ = 0;
        quotasTick_ = 0;
        schedsTick_ = 0;
    }
    if (p == 8) {
        diagTick_ = 0;  // 进入诊断页立即刷新自检信息
    }
    if (p == 10) {
        netAppsTick_ = 0;
        netPoliciesTick_ = 0;
        netAppsLoaded_ = false;
        netScroll_ = 0.0f;
    }
    if (p == 11) historyScroll_ = 0.0f;
}

void App::DoSetScale(int pref) {
    if (pref != 0 && (pref < 80 || pref > 250)) pref = 0;
    if (pref == scalePref_) return;
    scalePref_ = pref;
    scaleChanged_ = true;
    SaveUiPrefs();
    Toast(TR("已切换界面缩放"));
}

void App::DoSetDbCompress(bool on) {
    model_.dbAutoCompress = on;
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_db_compress";
        j["on"] = on ? 1 : 0;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->SetDbAutoCompress(on);
    }
    dbCompressMsg_ = on ? TR("已开启自动压缩数据库（不删除任何数据）")
                        : TR("已关闭自动压缩数据库");
    Toast(dbCompressMsg_);
}

void App::DoCompactDb() {
    dbCompressMsg_ = TR("正在压缩数据库…");
    Toast(dbCompressMsg_);
    if (remote_) {
        if (!client_.Connected()) {
            dbCompressMsg_ = TR("后台服务未连接");
            return;
        }
        nlohmann::json j;
        j["cmd"] = "compact_db";
        j["req"] = ++reqSeq_;
        compactReq_ = reqSeq_;
        SendCmd(j.dump());
        return;
    }
    if (runtime_) {
        std::string msg;
        runtime_->CompactHistoryDb(&msg);
        dbCompressMsg_ = msg;
        Toast(msg);
    }
}

void App::DoGetLimits() {
    if (remote_) {
        if (client_.Connected()) SendCmd("{\"cmd\":\"get_limits\"}");
        return;
    }
    limitsList_.clear();
    if (!runtime_) return;
    const auto parse = [&](const std::string& js) {
        try {
            const nlohmann::json j = nlohmann::json::parse(js);
            if (!j.contains("items") || !j.at("items").is_array()) return;
            for (const auto& x : j.at("items")) {
                LimitRow lr;
                lr.kind = x.value("kind", 0);
                lr.key = x.value("key", std::string());
                lr.rx = x.value("rx", 0u);
                lr.tx = x.value("tx", 0u);
                lr.hits = x.value("hits", 0u);
                limitsList_.push_back(std::move(lr));
            }
        } catch (...) {
        }
    };
    parse(runtime_->LimitsJson());
}

// ---------------- 流量配额 ----------------

void App::DoGetQuotas() {
    if (remote_) {
        if (client_.Connected()) {
            nlohmann::json j;
            j["cmd"] = "get_quotas";
            j["req"] = ++reqSeq_;
            quotasReq_ = reqSeq_;
            SendCmd(j.dump());
        }
        return;
    }
    if (!runtime_) return;
    ApplyQuotasJson(runtime_->QuotasJson());
}

void App::ApplyQuotasJson(const std::string& raw) {
    quotasList_.clear();
    if (raw.empty()) return;
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        if (!j.contains("items") || !j.at("items").is_array()) return;
        quotasList_.reserve(j.at("items").size());
        for (const auto& x : j.at("items")) {
            QuotaRow q;
            q.kind = x.value("kind", 0);
            q.key = x.value("key", std::string());
            q.day = x.value("day", std::uint64_t(0));
            q.month = x.value("month", std::uint64_t(0));
            q.action = x.value("action", 0);
            q.enabled = x.value("enabled", true);
            q.usedDay = x.value("usedDay", std::uint64_t(0));
            q.usedMonth = x.value("usedMonth", std::uint64_t(0));
            q.state = x.value("state", 0);
            q.hits = x.value("hits", 0u);
            quotasList_.push_back(std::move(q));
        }
    } catch (...) {
    }
}

void App::DoSetQuota(int kind, const std::string& key, std::uint64_t dayBytes, std::uint64_t monthBytes,
                     int action, bool enabled) {
    if (key.empty()) {
        Toast(TR("请先填写配额对象"));
        return;
    }
    if (remote_ && !client_.Connected()) {
        Toast(TR("后台服务未连接"));
        return;
    }
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_quota";
        j["req"] = ++reqSeq_;
        j["kind"] = kind;
        j["key"] = key;
        j["day"] = dayBytes;
        j["month"] = monthBytes;
        j["action"] = action;
        j["enabled"] = enabled;
        SendCmd(j.dump());
        Toast(TR("配额已保存"));
    } else if (runtime_) {
        std::string msg;
        const bool ok = runtime_->SetQuota(kind, key, dayBytes, monthBytes, action, enabled, &msg);
        Toast(ok ? (std::string(TR("配额已保存")) + (msg.empty() ? std::string() : " · " + msg))
                 : std::string(TR("配额设置失败：")) + msg);
    }
    quotasTick_ = 0;
    lastModelTick_ = 0;
}

void App::OpenQuotaDialog(int kind, const std::string& key, const std::string& name, std::uint64_t dayBytes,
                          std::uint64_t monthBytes, int action, bool enabled) {
    quotaOpen_ = true;
    quotaNew_ = key.empty();
    quotaKind_ = kind;
    quotaKey_ = key;
    quotaName_ = name.empty() ? key : name;
    quotaAction_ = action;
    quotaEnabled_ = enabled;
    // 输入以 MB 为单位（字节口径，1 MB = 1048576），0 / 留空 = 不限。
    auto toMb = [](std::uint64_t b) -> std::string {
        if (b == 0) return std::string();
        return std::to_string(b / (1024ull * 1024ull));
    };
    quotaDayBuf_ = toMb(dayBytes);
    quotaMonthBuf_ = toMb(monthBytes);
    focusId_ = quotaNew_ ? ui::kIdQuotaKey : ui::kIdQuotaDay;
}

// ---------------- 联网控制 ----------------

void App::DoGetNetPolicies() {
    if (remote_) {
        if (client_.Connected()) {
            nlohmann::json j;
            j["cmd"] = "get_net_policies";
            j["req"] = ++reqSeq_;
            SendCmd(j.dump());
        }
        return;
    }
    if (!runtime_) return;
    ApplyNetPoliciesJson(runtime_->NetPoliciesJson());
}

void App::ApplyNetPoliciesJson(const std::string& raw) {
    netPolicies_.clear();
    if (raw.empty()) return;
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        if (!j.contains("items") || !j.at("items").is_array()) return;
        netPolicies_.reserve(j.at("items").size());
        for (const auto& x : j.at("items")) {
            NetPolicyRow p;
            p.path = x.value("path", std::string());
            p.enabled = x.value("enabled", true);
            p.allowLan = x.value("allowLan", true);
            p.allowInternet = x.value("allowInternet", true);
            if (x.contains("ips") && x["ips"].is_array()) {
                for (const auto& r : x["ips"]) {
                    NetIpRow ir;
                    ir.ip = r.value("ip", std::string());
                    ir.allow = r.value("allow", true);
                    if (!ir.ip.empty()) p.ips.push_back(std::move(ir));
                }
            }
            if (!p.path.empty()) netPolicies_.push_back(std::move(p));
        }
    } catch (...) {
    }
}

void App::DoGetNetApps() {
    // 先立即用本机枚举填充（旧版服务未实现 list_apps 时也不会一直停在“正在加载”）。
    netApps_.clear();
    for (const InstalledApp& a : EnumerateApps()) {
        NetAppRow r;
        r.name = a.name;
        r.path = a.path;
        r.publisher = a.publisher;
        r.running = a.running;
        netApps_.push_back(std::move(r));
    }
    netAppsLoaded_ = true;
    if (remote_) {
        if (client_.Connected()) {
            nlohmann::json j;
            j["cmd"] = "list_apps";
            j["req"] = ++reqSeq_;
            netReq_ = reqSeq_;
            SendCmd(j.dump());
        }
    }
}

void App::DoGetDaysWithData(std::int64_t fromDay, std::int64_t toDay) {
    if (remote_) {
        if (!client_.Connected()) return;
        nlohmann::json j;
        j["cmd"] = "days_with_data";
        j["from"] = fromDay;
        j["to"] = toDay;
        j["req"] = ++reqSeq_;
        daysReq_ = reqSeq_;
        SendCmd(j.dump());
        return;
    }
    if (!runtime_) return;
    calDaysData_.clear();
    try {
        const nlohmann::json j = nlohmann::json::parse(runtime_->DaysWithDataJson(fromDay, toDay));
        if (j.contains("days") && j.at("days").is_array()) {
            for (const auto& x : j.at("days")) calDaysData_.push_back(x.get<std::int64_t>());
        }
    } catch (...) {
    }
}

void App::ApplyNetAppsJson(const std::string& raw) {
    netApps_.clear();
    netAppsLoaded_ = true;
    if (raw.empty()) return;
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        if (!j.contains("items") || !j.at("items").is_array()) return;
        netApps_.reserve(j.at("items").size());
        for (const auto& x : j.at("items")) {
            NetAppRow r;
            r.name = x.value("name", std::string());
            r.path = x.value("path", std::string());
            r.publisher = x.value("publisher", std::string());
            r.running = x.value("running", false);
            if (!r.path.empty()) netApps_.push_back(std::move(r));
        }
    } catch (...) {
    }
}

void App::DoSetNetPolicy(const std::string& path, bool enabled, bool allowLan, bool allowInternet,
                         const std::vector<NetIpRow>& ips) {
    if (path.empty()) {
        Toast(TR("程序路径为空"));
        return;
    }
    if (remote_ && !client_.Connected()) {
        Toast(TR("后台服务未连接"));
        return;
    }
    // 乐观更新本地列表：旧版后台服务未实现该命令时开关也能立即反映界面状态。
    {
        const std::string low = Lower(path);
        const bool isDefault = enabled && allowLan && allowInternet && ips.empty();
        bool found = false;
        for (auto it = netPolicies_.begin(); it != netPolicies_.end();) {
            if (Lower(it->path) != low) {
                ++it;
                continue;
            }
            if (isDefault) {
                it = netPolicies_.erase(it);
            } else {
                it->path = path;
                it->enabled = enabled;
                it->allowLan = allowLan;
                it->allowInternet = allowInternet;
                it->ips = ips;
                ++it;
            }
            found = true;
        }
        if (!found && !isDefault) {
            NetPolicyRow p;
            p.path = path;
            p.enabled = enabled;
            p.allowLan = allowLan;
            p.allowInternet = allowInternet;
            p.ips = ips;
            netPolicies_.push_back(std::move(p));
        }
    }
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_net_policy";
        j["req"] = ++reqSeq_;
        j["path"] = path;
        j["enabled"] = enabled;
        j["allowLan"] = allowLan;
        j["allowInternet"] = allowInternet;
        nlohmann::json arr = nlohmann::json::array();
        for (const NetIpRow& r : ips) arr.push_back(nlohmann::json({ { "ip", r.ip }, { "allow", r.allow } }));
        j["ips"] = std::move(arr);
        SendCmd(j.dump());
    } else if (runtime_) {
        std::vector<PolicyIpRule> rules;
        rules.reserve(ips.size());
        for (const NetIpRow& r : ips) {
            PolicyIpRule pr;
            pr.ip = r.ip;
            pr.allow = r.allow;
            rules.push_back(std::move(pr));
        }
        std::string msg;
        const bool ok = runtime_->SetNetPolicy(path, enabled, allowLan, allowInternet, rules, &msg);
        Toast(ok ? (std::string(TR("联网策略已保存")) + (msg.empty() ? std::string() : " · " + msg))
                 : std::string(TR("联网策略保存失败：")) + msg);
    }
    netPoliciesTick_ = 0;
    lastModelTick_ = 0;  // 联网策略已变，触发一次模型重建；程序列表无需重枚举（重枚举开销大）
}

void App::DoRemoveNetPolicy(const std::string& path) {
    if (remote_ && !client_.Connected()) {
        Toast(TR("后台服务未连接"));
        return;
    }
    {
        const std::string low = Lower(path);
        netPolicies_.erase(std::remove_if(netPolicies_.begin(), netPolicies_.end(),
                                          [&](const NetPolicyRow& p) { return Lower(p.path) == low; }),
                           netPolicies_.end());
    }
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "remove_net_policy";
        j["req"] = ++reqSeq_;
        j["path"] = path;
        SendCmd(j.dump());
    } else if (runtime_) {
        std::string msg;
        runtime_->RemoveNetPolicy(path, &msg);
        Toast(TR("已恢复默认联网权限"));
    }
    netPoliciesTick_ = 0;
    lastModelTick_ = 0;  // 联网策略已变，触发一次模型重建；程序列表无需重枚举（重枚举开销大）
}

void App::OpenNetIpDialog(const std::string& path, const std::string& name, bool enabled, bool allowLan,
                          bool allowInternet, const std::vector<NetIpRow>& ips) {
    netModalOpen_ = true;
    netModalPath_ = path;
    netModalName_ = name.empty() ? path : name;
    netModalEnabled_ = enabled;
    netModalAllowLan_ = allowLan;
    netModalAllowInternet_ = allowInternet;
    netIps_ = ips;
    netIpScroll_ = 0.0f;
    netIpInput_.clear();
    netIpAllow_ = true;
    focusId_ = ui::kIdNetIpInput;
}

// ---------------- 定时 / 条件模式 ----------------

void App::DoGetSchedules() {
    if (remote_) {
        if (client_.Connected()) {
            nlohmann::json j;
            j["cmd"] = "get_schedules";
            j["req"] = ++reqSeq_;
            schedsReq_ = reqSeq_;
            SendCmd(j.dump());
        }
        return;
    }
    if (!runtime_) return;
    ApplySchedulesJson(runtime_->SchedulesJson());
}

void App::ApplySchedulesJson(const std::string& raw) {
    schedList_.clear();
    if (raw.empty()) return;
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        if (!j.contains("items") || !j.at("items").is_array()) return;
        schedList_.reserve(j.at("items").size());
        for (const auto& x : j.at("items")) {
            SchedRow s;
            s.name = x.value("name", std::string());
            s.enabled = x.value("enabled", true);
            s.mode = x.value("mode", 1);
            s.days = x.value("days", 0x7Fu);
            s.startMin = x.value("start", 0);
            s.endMin = x.value("end", 0);
            s.net = x.value("net", 0);
            s.active = x.value("active", false);
            schedList_.push_back(std::move(s));
        }
    } catch (...) {
    }
}

void App::PushSchedules() {
    // 整表替换：与 SchedulesJson() 同构（{"ok":true,"kind":"schedules","items":[...]}）。
    nlohmann::json root;
    root["ok"] = true;
    root["kind"] = "schedules";
    nlohmann::json items = nlohmann::json::array();
    for (const SchedRow& s : schedList_) {
        nlohmann::json x;
        x["name"] = s.name;
        x["enabled"] = s.enabled;
        x["mode"] = s.mode;
        x["days"] = s.days;
        x["start"] = s.startMin;
        x["end"] = s.endMin;
        x["net"] = s.net;
        items.push_back(std::move(x));
    }
    root["items"] = std::move(items);
    const std::string json = root.dump();
    if (remote_ && !client_.Connected()) {
        Toast(TR("后台服务未连接"));
        return;
    }
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_schedules";
        j["req"] = ++reqSeq_;
        j["json"] = json;
        SendCmd(j.dump());
        Toast(TR("定时规则已保存"));
    } else if (runtime_) {
        std::string err;
        if (runtime_->ReplaceSchedulesJson(json, &err)) {
            Toast(TR("定时规则已保存"));
        } else {
            Toast(std::string(TR("定时规则保存失败：")) + err);
        }
    }
    schedsTick_ = 0;
    lastModelTick_ = 0;
}

void App::OpenSchedDialog(int index) {
    schedOpen_ = true;
    schedIndex_ = index;
    if (index >= 0 && index < static_cast<int>(schedList_.size())) {
        const SchedRow& s = schedList_[static_cast<std::size_t>(index)];
        schedNameBuf_ = s.name;
        schedModeSel_ = s.mode;
        schedDays_ = s.days;
        schedNet_ = s.net;
        schedEnabled_ = s.enabled;
        auto hm = [](int m) {
            char b[16];
            std::snprintf(b, sizeof(b), "%02d:%02d", m / 60, m % 60);
            return std::string(b);
        };
        schedStartBuf_ = hm(s.startMin);
        schedEndBuf_ = hm(s.endMin);
    } else {
        schedIndex_ = -1;
        schedNameBuf_.clear();
        schedModeSel_ = 1;
        schedDays_ = 0x7F;
        schedNet_ = 0;
        schedEnabled_ = true;
        schedStartBuf_ = "09:00";
        schedEndBuf_ = "18:00";
    }
    focusId_ = ui::kIdSchedName;
}

// ---------------- 列宽拖拽与记忆 ----------------

// 把用户覆盖的列宽套进基础布局，并保证总宽等于 inner（超宽按比例压缩，欠宽补给弹性列）。
void App::FitCols(ColWidthTable& t, int n, const int* keys, float* cw, float inner, int flex) {
    if (n <= 0 || inner <= 0.0f) return;
    float sum = 0.0f;
    for (int i = 0; i < n; ++i) {
        const float ow = t.Get(keys[i]);
        if (ow > 0.0f) cw[i] = ow;
        if (cw[i] < 32.0f) cw[i] = 32.0f;
        sum += cw[i];
    }
    if (sum > inner) {
        // 等比压缩到 inner，同时不低于最小列宽（压缩后若仍超宽则接受溢出，由裁剪区截断）。
        const float k = inner / sum;
        for (int i = 0; i < n; ++i) cw[i] = std::max(32.0f, cw[i] * k);
        return;
    }
    // 弹性列只有在用户没拖过时才吃掉富余宽度；否则拖拽结果会被立刻加回去，等于拖不动。
    const bool flexFixed = (flex >= 0 && flex < n && t.Get(keys[flex]) > 0.0f);
    if (flex >= 0 && flex < n && !flexFixed) cw[flex] += inner - sum;
}

// 表头分隔线拖拽：命中返回 true（调用方须跳过同帧的表头排序点击）。
bool App::DragCols(ColWidthTable& t, int tableId, int n, const int* keys, const float* colX, const float* cw,
                   float hdrY, float hdrH) {
    const bool dragging = (dragTable_ == tableId && dragKey_ >= 0);
    if (in_.pressed && !dragging && in_.my >= hdrY && in_.my <= hdrY + hdrH) {
        for (int i = 0; i + 1 <= n; ++i) {
            const float bx = colX[i + 1];
            if (in_.mx < bx - 4.0f || in_.mx > bx + 4.0f) continue;
            // 双击边界：清除该列的用户宽度覆盖，恢复按内容设计的默认列宽。
            const std::uint64_t nowMs = GetTickCount64();
            const bool dbl = (lastColBoundaryTable_ == tableId && lastColBoundaryKey_ == keys[i] &&
                              nowMs - lastColBoundaryMs_ <= 400);
            lastColBoundaryMs_ = nowMs;
            lastColBoundaryTable_ = tableId;
            lastColBoundaryKey_ = keys[i];
            if (dbl) {
                t.Set(keys[i], 0.0f);
                SaveUiPrefs();
                pressId_ = ui::kIdColDrag;
                return true;
            }
            dragTable_ = tableId;
            dragKey_ = keys[i];
            dragStartX_ = in_.mx;
            dragStartW_ = cw[i];
            if (i + 1 < n) {
                dragKey2_ = keys[i + 1];
                dragStartW2_ = cw[i + 1];
            } else {
                dragKey2_ = -1;
                dragStartW2_ = 0.0f;
            }
            pressId_ = ui::kIdColDrag;  // 吞掉本次按下，避免触发表头排序或行点击
            return true;
        }
    }
    if (!dragging && in_.my >= hdrY && in_.my <= hdrY + hdrH) {
        for (int i = 0; i + 1 <= n; ++i) {
            if (in_.mx >= colX[i + 1] - 4.0f && in_.mx <= colX[i + 1] + 4.0f) {
                resize_ = true;  // 分隔线可拖拽：横向缩放光标
                colHotX_ = colX[i + 1];
                break;
            }
        }
    }
    if (dragging) {
        resize_ = true;
        colHotX_ = in_.mx;  // 拖拽中分隔线跟随光标
        if (in_.mouseDown && !in_.released) {
            constexpr float kMin = 32.0f;  // 与 FitCols 的列宽下限一致，拖拽不会出现「拖到 36 又被压回 32」的手感差
            float nw = dragStartW_ + (in_.mx - dragStartX_);
            if (dragKey2_ >= 0) {
                // Excel 式：右侧相邻列反向让出等量宽度，总宽不变，两列都不低于最小宽度。
                const float maxW = std::max(kMin, dragStartW_ + dragStartW2_ - kMin);
                nw = std::clamp(nw, kMin, maxW);
                t.Set(dragKey_, nw);
                t.Set(dragKey2_, std::max(kMin, dragStartW_ + dragStartW2_ - nw));
            } else {
                nw = std::clamp(nw, kMin, 2000.0f);
                t.Set(dragKey_, nw);
            }
            return true;
        }
        dragTable_ = 0;
        dragKey_ = -1;
        dragKey2_ = -1;
        SaveUiPrefs();  // 松手即持久化
    }
    return false;
}

int App::BuildVisibleCols(const ColDef* all, const bool* opt, int nAll, const ColWidthTable& t, float inner,
                          int flexIdx, float flexMin, int flexKey, ColDef* cols, float* cw, int* keys,
                          int* flexOut) {
    constexpr int kMax = 32;
    bool vis[kMax] = {};
    float fixed = 0.0f;
    const bool showAll = t.visCustom;
    for (int i = 0; i < nAll && i < kMax; ++i) {
        if (i == flexIdx) {
            vis[i] = true;  // 主列（弹性列）始终显示
            continue;
        }
        if (opt[i] && !showAll && inner - (fixed + all[i].w) < flexMin) continue;
        if (t.IsHidden(all[i].key)) continue;
        vis[i] = true;
        fixed += all[i].w;
    }
    int nc = 0;
    int flex = -1;
    for (int i = 0; i < nAll && i < kMax; ++i) {
        if (!vis[i]) continue;
        cols[nc] = all[i];
        if (i == flexIdx) {
            cw[nc] = std::max(flexMin, inner - fixed);
            keys[nc] = flexKey;
            flex = nc;
        } else {
            cw[nc] = all[i].w;
            keys[nc] = all[i].key;
        }
        ++nc;
    }
    if (flexOut) *flexOut = flex;
    return nc;
}

void App::RegisterCols(ColWidthTable* t, const ColDef* all, int nAll, int flexIdx, float hx, float hy, float hw,
                       float hh) {
    colRegTable_ = t;
    colRegCols_.assign(all, all + nAll);
    colRegFlex_ = flexIdx;
    colRegX_ = hx;
    colRegY_ = hy;
    colRegW_ = hw;
    colRegH_ = hh;
}

void App::ApplyDefaultHiddenCols() {
    // 应用页默认不显示的列：文件位置（路径改由「应用」列悬浮提示）、IP 数、端口数。
    // 仅在用户未自定义显示项时生效；用户一旦在右键菜单里改过，就以用户选择为准。
    if (!colApps_.visCustom) {
        colApps_.HideDefault(12);  // 文件位置
        colApps_.HideDefault(2);   // IP 数
        colApps_.HideDefault(3);   // 端口数
    }
}

void App::RenderColMenu(Painter& p) {
    if (!colMenuOpen_ || !colMenuTable_ || colMenuCols_.empty()) return;
    ColWidthTable& t = *colMenuTable_;
    const float rowH = 30.0f;
    const float mw = 220.0f;
    const int n = static_cast<int>(colMenuCols_.size());
    const float totalH = 6.0f + static_cast<float>(n) * rowH + 9.0f + rowH * 2.0f + 6.0f;
    float mx = colMenuX_;
    float my = colMenuY_;
    if (mx + mw > w_ - 8.0f) mx = w_ - mw - 8.0f;
    if (my + totalH > h_ - 8.0f) my = h_ - totalH - 8.0f;
    if (mx < 8.0f) mx = 8.0f;
    if (my < 8.0f) my = 8.0f;
    if (in_.pressed && !Hover(mx, my, mw, totalH)) {
        colMenuOpen_ = false;
        pressId_ = ui::kIdColMenuSwallow;  // 吞掉这次按下，避免同时触发下层行点击
        return;
    }
    p.FillRoundRect(mx, my + 3.0f, mw, totalH, 10.0f, kShadow);
    p.FillRoundRect(mx, my, mw, totalH, 10.0f, kCard);
    p.StrokeRoundRect(mx, my, mw, totalH, 10.0f, 1.0f, kBorderHi);
    float ry = my + 6.0f;
    for (int i = 0; i < n; ++i) {
        const ColDef& c = colMenuCols_[static_cast<std::size_t>(i)];
        const bool locked = (i == colMenuFlex_);
        const bool hidden = t.IsHidden(c.key);
        const bool hit = !locked && Hover(mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f);
        if (hit) p.FillRoundRect(mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f, 7.0f, kSurface2);
        const float bx = mx + 14.0f;
        const float by = ry + (rowH - 14.0f) * 0.5f;
        p.StrokeRoundRect(bx, by, 14.0f, 14.0f, 4.0f, 1.0f, hidden ? kBorder : kAccent);
        if (!hidden) p.FillRoundRect(bx + 3.0f, by + 3.0f, 8.0f, 8.0f, 2.0f, kAccent);
        std::string lab = TR(c.title);
        if (locked) lab += TR("（主列）");
        p.DrawText(Font::Small, p.Fit(Font::Small, lab, mw - 52.0f), mx + 38.0f,
                   ry + (rowH - p.TextHeight(Font::Small)) * 0.5f, locked ? kFaint : (hidden ? kDim : kText));
        if (!locked && Clickable(ui::kIdColMenu + i, mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f)) {
            t.SetHidden(c.key, !hidden);
            SaveUiPrefs();
        }
        ry += rowH;
    }
    p.FillRect(mx + 12.0f, ry + 4.0f, mw - 24.0f, 1.0f, WithA(kBorder, 170));
    ry += 9.0f;
    if (Clickable(ui::kIdColMenuAll, mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f)) {
        t.nHidden = 0;
        t.visCustom = true;
        SaveUiPrefs();
    }
    p.DrawText(Font::Small, TR("全部显示"), mx + 14.0f, ry + (rowH - p.TextHeight(Font::Small)) * 0.5f, kText);
    ry += rowH;
    if (Clickable(ui::kIdColMenuReset, mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f)) {
        t.Clear();
        ApplyDefaultHiddenCols();  // 恢复默认时重新套用默认隐藏列
        SaveUiPrefs();
    }
    p.DrawText(Font::Small, TR("恢复默认列宽与显示项"), mx + 14.0f,
               ry + (rowH - p.TextHeight(Font::Small)) * 0.5f, kDim);
}

void App::DoDenyRule(const CtxTarget& t) {
    Rule r;
    r.name = std::string(TR("禁止联网")) + " · " + t.label;
    r.filter = FilterAction::Deny;
    r.enabled = true;
    r.source = RuleSource::User;
    r.spec.direction = Direction::Out;
    if (t.kind == 1) {
        const std::string pat = t.path.empty() ? t.label : t.path;
        r.spec.procPattern = pat;
        r.name = std::string(TR("禁止联网")) + " · " + (t.label.empty() ? pat : t.label);
    } else if (t.kind == 2) {
        IpAddr ip;
        if (!ParseIp(t.key, &ip)) {
            Toast(TR("目标地址无效"));
            return;
        }
        if (ip.v6) {
            r.spec.netKind = NetKind::Ipv6Exact;
            std::memcpy(r.spec.net6, ip.b, 16);
            r.spec.net6Prefix = 128;
            r.spec.netValue = t.key;
        } else {
            r.spec.netKind = NetKind::Ipv4Exact;
            r.spec.net.addr = ip.V4();
            r.spec.net.mask = 0xFFFFFFFFu;
            r.spec.netValue = t.key;
        }
        r.name = std::string(TR("禁止访问")) + " · " + t.label;
    } else if (t.kind == 3) {
        PortRange pr;
        pr.lo = t.port;
        pr.hi = t.port;
        r.spec.ports.push_back(pr);
        r.name = std::string(TR("禁止端口")) + " · " + std::to_string(t.port);
    } else {
        return;
    }
    // 去重：已有同动作、同方向、同匹配对象的规则时不再重复添加。
    for (const Rule& e : uiRules_.Rules()) {
        if (e.filter != r.filter || e.spec.direction != r.spec.direction) continue;
        if (e.spec.procPattern != r.spec.procPattern) continue;
        if (e.spec.netKind != r.spec.netKind || e.spec.netValue != r.spec.netValue) continue;
        if (e.spec.ports.size() != r.spec.ports.size()) continue;
        bool samePorts = true;
        for (std::size_t i = 0; i < e.spec.ports.size(); ++i) {
            if (e.spec.ports[i].lo != r.spec.ports[i].lo || e.spec.ports[i].hi != r.spec.ports[i].hi) {
                samePorts = false;
                break;
            }
        }
        if (samePorts) {
            Toast(TR("已存在相同规则"));
            return;
        }
    }
    uiRules_.AddRule(r);
    ++rulesVersion_;  // 规则集变化：规则页冲突扫描缓存失效
    PushRules();
    Toast(std::string(TR("已添加禁止规则：")) + r.name);
}

void App::DoAllowRule(const CtxTarget& t) {
    Rule r;
    r.name = std::string(TR("允许联网")) + " · " + t.label;
    r.filter = FilterAction::Allow;
    r.enabled = true;
    r.source = RuleSource::User;
    r.spec.direction = Direction::Out;
    if (t.kind == 1) {
        const std::string pat = t.path.empty() ? t.label : t.path;
        r.spec.procPattern = pat;
        r.name = std::string(TR("允许联网")) + " · " + (t.label.empty() ? pat : t.label);
    } else if (t.kind == 2) {
        IpAddr ip;
        if (!ParseIp(t.key, &ip)) {
            Toast(TR("目标地址无效"));
            return;
        }
        if (ip.v6) {
            r.spec.netKind = NetKind::Ipv6Exact;
            std::memcpy(r.spec.net6, ip.b, 16);
            r.spec.net6Prefix = 128;
            r.spec.netValue = t.key;
        } else {
            r.spec.netKind = NetKind::Ipv4Exact;
            r.spec.net.addr = ip.V4();
            r.spec.net.mask = 0xFFFFFFFFu;
            r.spec.netValue = t.key;
        }
        r.name = std::string(TR("允许访问")) + " · " + t.label;
    } else if (t.kind == 3) {
        PortRange pr;
        pr.lo = t.port;
        pr.hi = t.port;
        r.spec.ports.push_back(pr);
        r.name = std::string(TR("允许端口")) + " · " + std::to_string(t.port);
    } else {
        return;
    }
    // 去重：已有同动作、同方向、同匹配对象的规则时不再重复添加。
    for (const Rule& e : uiRules_.Rules()) {
        if (e.filter != r.filter || e.spec.direction != r.spec.direction) continue;
        if (e.spec.procPattern != r.spec.procPattern) continue;
        if (e.spec.netKind != r.spec.netKind || e.spec.netValue != r.spec.netValue) continue;
        if (e.spec.ports.size() != r.spec.ports.size()) continue;
        bool samePorts = true;
        for (std::size_t i = 0; i < e.spec.ports.size(); ++i) {
            if (e.spec.ports[i].lo != r.spec.ports[i].lo || e.spec.ports[i].hi != r.spec.ports[i].hi) {
                samePorts = false;
                break;
            }
        }
        if (samePorts) {
            Toast(TR("已存在相同规则"));
            return;
        }
    }
    uiRules_.AddRule(r);
    ++rulesVersion_;  // 规则集变化：规则页冲突扫描缓存失效
    PushRules();
    Toast(std::string(TR("已添加允许规则：")) + r.name);
}

void App::OpenCtxMenu() {
    if (hoverTarget_.kind == 0) return;
    ctxTarget_ = hoverTarget_;
    ctxOpen_ = true;
    ctxX_ = in_.mx;
    ctxY_ = in_.my;
    // 右键菜单要显示限速命中次数：打开时按需刷新一次（节流 500ms）。
    if (now_ - limitsTick_ >= 500ull) {
        limitsTick_ = now_;
        DoGetLimits();
    }
}

void App::OnRightClick(float x, float y) {
    in_.mx = x;
    in_.my = y;
    if (OnboardingActive()) return;  // 引导弹窗打开时不打开/关闭下层右键菜单
    if (colMenuOpen_) {
        colMenuOpen_ = false;
        return;
    }
    if (ctxOpen_) {
        ctxOpen_ = false;
        return;
    }
    if (colRegTable_ != nullptr && !colRegCols_.empty() && x >= colRegX_ && x <= colRegX_ + colRegW_ &&
        y >= colRegY_ && y <= colRegY_ + colRegH_) {
        colMenuOpen_ = true;
        colMenuTable_ = colRegTable_;
        colMenuCols_ = colRegCols_;
        colMenuFlex_ = colRegFlex_;
        colMenuX_ = x;
        colMenuY_ = y;
        return;
    }
    OpenCtxMenu();
}

void App::OpenLimitDialog(int kind, const std::string& key, const std::string& name,
                          std::uint32_t rxKBps, std::uint32_t txKBps, std::uint32_t hits) {
    if (key.empty()) return;
    limitOpen_ = true;
    limitKind_ = kind;
    limitKey_ = key;
    limitName_ = name.empty() ? key : name;
    limitHits_ = hits;
    limitRxBuf_ = rxKBps > 0 ? std::to_string(rxKBps) : std::string();
    limitTxBuf_ = txKBps > 0 ? std::to_string(txKBps) : std::string();
    focusId_ = ui::kIdLimitRx;
}

void App::DoSetLimit(int kind, const std::string& key, std::uint32_t rxKBps, std::uint32_t txKBps) {
    if (key.empty()) return;
    if (remote_ && !client_.Connected()) {
        Toast(TR("后台服务未连接"));  // SendCmd 会静默丢弃，不能再提示「已保存」
        return;
    }
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "set_limit";
        j["kind"] = kind;
        j["key"] = key;
        j["rx"] = rxKBps;
        j["tx"] = txKBps;
        SendCmd(j.dump());
        Toast(TR("限速已保存"));
    } else if (runtime_) {
        std::string msg;
        const bool ok = runtime_->SetLimit(kind, key, rxKBps, txKBps, &msg);
        Toast(ok ? TR("限速已保存") : std::string(TR("限速设置失败：")) + msg);
    }
    lastModelTick_ = 0;
    detailTick_ = 0;
    limitsTick_ = 0;  // 触发设置页刷新限速列表
}

void App::DoExportHistory() { DoExportHistoryEx(false); }

void App::DoExportHistoryFiltered() { DoExportHistoryEx(true); }

void App::DoExportHistoryEx(bool filtered) {
    std::string dir = TrimStr(csvDir_);
    if (dir.empty()) {
        dir = CurrentDataDir();
        if (dir.empty()) {
            Toast(TR("当前没有可用的数据源"));
            return;
        }
        if (dir.back() != '\\' && dir.back() != '/') dir += "\\";
        dir += "history_csv";
    }
    // 按筛选导出：scope 与 search / inc / exc 取自当前选定的列表页。
    std::string scope = "all", search, inc, exc;
    if (filtered) {
        const int sc = (expScope_ >= 1 && expScope_ <= 3) ? expScope_ : 0;
        if (sc == 1) {
            scope = "apps";
            search = searchApps_;
            inc = appFilterInc_;
            exc = appFilterExc_;
        } else if (sc == 2) {
            scope = "targets";
            search = searchIps_;
            inc = ipFilterInc_;
            exc = ipFilterExc_;
        } else if (sc == 3) {
            scope = "ports";
            search = searchPorts_;
            inc = portFilterInc_;
            exc = portFilterExc_;
        }
    }
    histExportMsg_ = filtered ? TR("正在按当前筛选导出 CSV…") : TR("正在导出历史 CSV…");
    SaveUiPrefs();  // 记住导出目录与导出范围
    if (remote_) {
        if (!client_.Connected()) {
            histExportMsg_ = TR("后台服务未连接");
            Toast(histExportMsg_);
            return;
        }
        nlohmann::json j;
        j["cmd"] = "export_history";
        j["dir"] = dir;
        j["period"] = period_;
        j["day"] = periodDay_;
        j["range"] = histCsvRange_;
        j["scope"] = scope;
        j["search"] = search;
        j["inc"] = inc;
        j["exc"] = exc;
        j["req"] = ++reqSeq_;
        histExportReq_ = reqSeq_;
        SendCmd(j.dump());
        Toast(histExportMsg_);
        return;
    }
    if (!runtime_) {
        histExportMsg_ = TR("当前没有可用的数据源");
        Toast(histExportMsg_);
        return;
    }
    std::string msg;
    runtime_->SetCustomDay(periodDay_);
    const bool ok = runtime_->ExportHistoryCsv(dir, &msg, period_, histCsvRange_, scope, search, inc, exc);
    histExportMsg_ = msg;
    Toast(histExportMsg_);
}

void App::DoSetTheme(int theme) {
    theme_ = (theme == 1) ? 1 : 0;
    ui::SetTheme(theme_);
    themeChanged_ = true;
    SaveUiPrefs();
    Toast(theme_ == 1 ? TR("已切换到浅色主题") : TR("已切换到深色主题"));
}

void App::DoSetLang(int lang) {
    lang_ = (lang == 1) ? 1 : 0;
    SetLang(lang_ == 1 ? Lang::En : Lang::Zh);
    SaveUiPrefs();
    Toast(lang_ == 1 ? TR("Language: English") : TR("语言：简体中文"));
}

void App::DoBackup() {
    if (backupPath_.empty()) {
        Toast(TR("请先填写备份文件路径"));
        return;
    }
    dataMsg_ = TR("正在备份…");
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "backup";
        j["path"] = backupPath_;
        j["req"] = ++reqSeq_;
        backupReq_ = reqSeq_;
        SendCmd(j.dump());
    } else if (runtime_) {
        std::string msg;
        runtime_->BackupTo(backupPath_, &msg);
        dataMsg_ = msg;
        Toast(msg);
    } else {
        dataMsg_ = TR("当前没有可用的数据源");
    }
}

void App::DoRestore() {
    if (backupPath_.empty()) {
        Toast(TR("请先填写备份文件路径"));
        return;
    }
    if (!restoreArmed_ || now_ > restoreArmUntil_) {
        restoreArmed_ = true;
        restoreArmUntil_ = now_ + 6000ull;
        Toast(TR("再次点击「恢复」确认：将覆盖当前配置、规则与历史数据"));
        return;
    }
    restoreArmed_ = false;
    dataMsg_ = TR("正在恢复…");
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "restore";
        j["path"] = backupPath_;
        j["req"] = ++reqSeq_;
        restoreReqId_ = reqSeq_;
        SendCmd(j.dump());
    } else if (runtime_) {
        std::string msg;
        runtime_->RestoreFrom(backupPath_, &msg);
        dataMsg_ = msg;
        Toast(msg);
        rulesSynced_ = false;
        lastRulesSync_ = 0;
        LoadUiPrefs();
    } else {
        dataMsg_ = TR("当前没有可用的数据源");
    }
}

void App::DoExport(bool json) {
    std::string path = exportPath_;
    if (path.empty()) {
        Toast(TR("请先填写导出文件路径"));
        return;
    }
    {
        // 扩展名自动校正：CSV/JSON 各自匹配，避免 JSON 内容写进 .csv 文件。
        const std::size_t dot = path.find_last_of('.');
        const std::size_t slash = path.find_last_of("/\\");
        const bool hasExt = dot != std::string::npos && (slash == std::string::npos || dot > slash);
        if (!json) {
            if (!hasExt) path += ".csv";
            else if (path.compare(dot, path.size() - dot, ".json") == 0) path = path.substr(0, dot) + ".csv";
        } else {
            if (!hasExt) path += ".json";
            else if (path.compare(dot, path.size() - dot, ".csv") == 0) path = path.substr(0, dot) + ".json";
        }
    }
    const std::string bom = "\xEF\xBB\xBF";
    std::string out;
    if (json) {
        nlohmann::json j;
        j["format"] = "simplesnitch-stats";
        j["version"] = 1;
        j["generatedAt"] = static_cast<std::uint64_t>(std::time(nullptr));
        nlohmann::json sum;
        sum["rxRate"] = model_.rxRate;
        sum["txRate"] = model_.txRate;
        sum["totalRx"] = model_.totalRx;
        sum["totalTx"] = model_.totalTx;
        sum["tcpRx"] = model_.tcpRx;
        sum["tcpTx"] = model_.tcpTx;
        sum["udpRx"] = model_.udpRx;
        sum["udpTx"] = model_.udpTx;
        sum["allowedFlows"] = model_.allowed;
        sum["deniedFlows"] = model_.denied;
        sum["pending"] = model_.pending;
        sum["activeConns"] = model_.activeConns;
        sum["peakRxRate"] = model_.peakRx;
        sum["peakTxRate"] = model_.peakTx;
        sum["todayRx"] = model_.todayRx;
        sum["todayTx"] = model_.todayTx;
        sum["weekRx"] = model_.weekRx;
        sum["weekTx"] = model_.weekTx;
        sum["monthRx"] = model_.monthRx;
        sum["monthTx"] = model_.monthTx;
        sum["histTotalRx"] = model_.histTotalRx;
        sum["histTotalTx"] = model_.histTotalTx;
        sum["histTotalDenied"] = model_.histTotalDenied;
        sum["todayDenied"] = model_.todayDenied;
        j["summary"] = sum;
        nlohmann::json apps = nlohmann::json::array();
        for (const AppRow& a : model_.apps) {
            nlohmann::json x;
            x["name"] = a.name;
            x["path"] = a.path;
            x["pid"] = a.pid;
            x["rx"] = a.rx;
            x["tx"] = a.tx;
            x["rxRate"] = a.rxRate;
            x["txRate"] = a.txRate;
            x["denied"] = a.denied;
            x["connections"] = a.live;
            x["targets"] = a.ips;
            x["topPort"] = a.topPort;
            apps.push_back(x);
        }
        j["apps"] = apps;
        nlohmann::json ips = nlohmann::json::array();
        for (const IpRow& a : model_.ips) {
            nlohmann::json x;
            x["ip"] = a.ip;
            x["host"] = a.host;
            x["rx"] = a.rx;
            x["tx"] = a.tx;
            x["denied"] = a.denied;
            x["apps"] = a.apps;
            x["topPort"] = a.topPort;
            ips.push_back(x);
        }
        j["targets"] = ips;
        nlohmann::json ports = nlohmann::json::array();
        for (const PortRow& a : model_.ports) {
            nlohmann::json x;
            x["port"] = a.port;
            x["apps"] = a.apps;
            x["rx"] = a.rx;
            x["tx"] = a.tx;
            x["tcpBytes"] = a.tcpBytes;
            x["udpBytes"] = a.udpBytes;
            x["denied"] = a.denied;
            ports.push_back(x);
        }
        j["ports"] = ports;
        nlohmann::json conns = nlohmann::json::array();
        for (const ConnItem& c : model_.conns) {
            nlohmann::json x;
            x["program"] = c.name;
            x["pid"] = c.pid;
            x["proto"] = c.proto == 17 ? "UDP" : "TCP";
            x["remoteAddress"] = c.raddr;
            x["remotePort"] = c.rport;
            x["localAddress"] = c.laddr;
            x["localPort"] = c.lport;
            x["state"] = TR(TcpStateName(c.state));
            conns.push_back(x);
        }
        j["connections"] = conns;
        out = j.dump(2);
    } else {
        out = bom;
        auto row = [&](const std::string& a, const std::string& b, const std::string& c) {
            out += a + "," + b + "," + c + "\r\n";
        };
        auto q = [](const std::string& s) {
            std::string r = "\"";
            for (char c : s) {
                if (c == '"') r += "\"\"";
                else r += c;
            }
            r += "\"";
            return r;
        };
        out += "section,metric,value\r\n";
        row("summary", "totalRx", std::to_string(model_.totalRx));
        row("summary", "totalTx", std::to_string(model_.totalTx));
        row("summary", "rxRate", std::to_string(model_.rxRate));
        row("summary", "txRate", std::to_string(model_.txRate));
        row("summary", "tcpRx", std::to_string(model_.tcpRx));
        row("summary", "tcpTx", std::to_string(model_.tcpTx));
        row("summary", "udpRx", std::to_string(model_.udpRx));
        row("summary", "udpTx", std::to_string(model_.udpTx));
        row("summary", "allowedFlows", std::to_string(model_.allowed));
        row("summary", "deniedFlows", std::to_string(model_.denied));
        row("summary", "activeConns", std::to_string(model_.activeConns));
        row("summary", "todayRx", std::to_string(model_.todayRx));
        row("summary", "todayTx", std::to_string(model_.todayTx));
        row("summary", "weekRx", std::to_string(model_.weekRx));
        row("summary", "weekTx", std::to_string(model_.weekTx));
        row("summary", "monthRx", std::to_string(model_.monthRx));
        row("summary", "monthTx", std::to_string(model_.monthTx));
        row("summary", "histTotalRx", std::to_string(model_.histTotalRx));
        row("summary", "histTotalTx", std::to_string(model_.histTotalTx));
        row("summary", "histTotalDenied", std::to_string(model_.histTotalDenied));
        out += "\r\n";
        out += "program,path,pid,rx,tx,rxRate,txRate,denied,connections,targets,topPort\r\n";
        for (const AppRow& a : model_.apps) {
            out += q(a.name) + "," + q(a.path) + "," + std::to_string(a.pid) + "," + std::to_string(a.rx) +
                   "," + std::to_string(a.tx) + "," + std::to_string(a.rxRate) + "," +
                   std::to_string(a.txRate) + "," + std::to_string(a.denied) + "," +
                   std::to_string(a.live) + "," + std::to_string(a.ips) + "," +
                   std::to_string(a.topPort) + "\r\n";
        }
        out += "\r\n";
        out += "ip,host,rx,tx,denied,apps,topPort\r\n";
        for (const IpRow& a : model_.ips) {
            out += q(a.ip) + "," + q(a.host) + "," + std::to_string(a.rx) + "," + std::to_string(a.tx) +
                   "," + std::to_string(a.denied) + "," + std::to_string(a.apps) + "," +
                   std::to_string(a.topPort) + "\r\n";
        }
        out += "\r\n";
        out += "port,apps,rx,tx,tcpBytes,udpBytes,denied\r\n";
        for (const PortRow& a : model_.ports) {
            out += std::to_string(a.port) + "," + std::to_string(a.apps) + "," + std::to_string(a.rx) + "," +
                   std::to_string(a.tx) + "," + std::to_string(a.tcpBytes) + "," +
                   std::to_string(a.udpBytes) + "," + std::to_string(a.denied) + "\r\n";
        }
        out += "\r\n";
        out += "program,pid,proto,remoteAddress,remotePort,localAddress,localPort,state\r\n";
        for (const ConnItem& c : model_.conns) {
            out += q(c.name) + "," + std::to_string(c.pid) + "," + (c.proto == 17 ? "UDP" : "TCP") + "," +
                   q(c.raddr) + "," + std::to_string(c.rport) + "," + q(c.laddr) + "," +
                   std::to_string(c.lport) + "," + q(TR(TcpStateName(c.state))) + "\r\n";
        }
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        exportMsg_ = TR("导出失败：无法写入 ") + path;
        Toast(exportMsg_);
        return;
    }
    f.write(out.data(), static_cast<std::streamsize>(out.size()));
    f.close();
    if (!f) {
        exportMsg_ = TR("导出失败：写入不完整");
        Toast(exportMsg_);
        return;
    }
    exportMsg_ = TR("已导出到 ") + path;
    Toast(exportMsg_);
}

// 连接表只带 exe 基名（svchost.exe），按 PID 找回按服务拆分后的带标签应用名，
// 避免点连接行打开应用详情时找不到拆分后的条目。
std::string App::AppIdentForConn(const std::string& name, std::uint32_t pid) const {
    if (pid != 0) {
        for (const AppRow& a : model_.apps) {
            if (a.pid != pid) continue;
            if (IsTaggedAppName(a.name)) return a.name;
        }
    }
    return name;
}

void App::OpenAppDetail(const std::string& ident) {
    PushDetailNode();
    page_ = 2;
    detailKind_ = 1;
    detailKey_ = ident;
    detailReq_ = 0;
    detailTick_ = 0;
    ++detailVer_;
    appDetail_ = AppDetailData();
    appDetailScroll_ = 0.0f;
    recentFilter_.clear();
    RequestDetail(true);
}

void App::OpenIpDetail(const std::string& ip) {
    PushDetailNode();
    page_ = 3;
    detailKind_ = 2;
    detailKey_ = ip;
    detailReq_ = 0;
    detailTick_ = 0;
    ++detailVer_;
    ipDetail_ = IpDetailData();
    ipDetailScroll_ = 0.0f;
    RequestDetail(true);
}

void App::OpenPortDetail(int port) {
    PushDetailNode();
    page_ = 4;
    detailKind_ = 3;
    detailKey_ = std::to_string(port);
    detailReq_ = 0;
    detailTick_ = 0;
    ++detailVer_;
    portDetail_ = PortDetailData();
    portDetailScroll_ = 0.0f;
    RequestDetail(true);
}

// 进入下一层详情前压栈：从列表页进入时清空旧链路并记下起点页，
// 从详情进入时把当前详情压入栈（面包屑据此显示，返回按钮据此一次回到列表）。
void App::PushDetailNode() {
    if (detailKind_ == 0) {
        detailStack_.clear();
        detailRootPage_ = page_;
        return;
    }
    DetailNode n;
    n.page = page_;
    n.kind = detailKind_;
    n.key = detailKey_;
    n.label = DetailLabel(detailKind_, detailKey_);
    if (!detailStack_.empty() && detailStack_.back().kind == n.kind && detailStack_.back().key == n.key) return;
    detailStack_.push_back(std::move(n));
    if (detailStack_.size() > 8) detailStack_.erase(detailStack_.begin());
}

// 返回按钮 / Esc：一次回到详情链起点的列表页（不必逐层点返回）。
void App::GoBackDetail() {
    detailKind_ = 0;
    detailStack_.clear();
    page_ = detailRootPage_;
    detailReq_ = 0;
    detailTick_ = 0;
    ++detailVer_;
}

// 面包屑跳转：depth=0 回到列表；1..N 跳到栈中第 depth 层详情（其后的层级丢弃）。
void App::JumpDetail(std::size_t depth) {
    if (depth == 0 || detailStack_.empty()) {
        GoBackDetail();
        return;
    }
    if (depth > detailStack_.size()) depth = detailStack_.size();
    const DetailNode n = detailStack_[depth - 1];
    detailStack_.resize(depth - 1);
    page_ = n.page;
    detailKind_ = n.kind;
    detailKey_ = n.key;
    detailReq_ = 0;
    detailTick_ = 0;
    ++detailVer_;
    appDetail_ = AppDetailData();
    ipDetail_ = IpDetailData();
    portDetail_ = PortDetailData();
    appDetailScroll_ = 0.0f;
    ipDetailScroll_ = 0.0f;
    portDetailScroll_ = 0.0f;
    RequestDetail(true);
}

// 详情条目标签（面包屑与返回栈共用）：应用取名称基名，目标取 IP，端口带前缀。
std::string App::DetailLabel(int kind, const std::string& key) const {
    if (kind == 1) {
        std::string nm = (detailKind_ == 1 && !appDetail_.name.empty()) ? appDetail_.name : key;
        const std::size_t pos = nm.find_last_of("\\/");
        if (pos != std::string::npos && pos + 1 < nm.size()) nm = nm.substr(pos + 1);
        return nm;
    }
    if (kind == 3) return std::string(TR("端口 ")) + key;
    return key;
}

// 详情页标题区：返回按钮（一次回到列表）+ 面包屑（点击任意层级直达）+ 周期说明。
bool App::DrawDetailNav(Painter& p, float x, float y, float w, const std::string& curLabel) {
    const bool deep = !detailStack_.empty();
    const float bw = deep ? 104.0f : 86.0f;
    if (Button(p, ui::kIdBack, x, y, bw, 32.0f, deep ? TR("← 返回列表") : TR("← 返回"), kSurface2, kText)) {
        GoBackDetail();
        return true;
    }
    static const char* const kTitles[kPageCount] = { "概览", "统计", "应用", "IP",  "端口",
                                                     "连接", "规则", "设置", "诊断", "域名",
                                                     "联网控制", "历史" };
    const float ty = y + (32.0f - p.TextHeight(Font::Small)) * 0.5f;
    const float maxX = x + w - 190.0f;  // 右侧留给限速按钮
    float cx = x + bw + 12.0f;
    // 面包屑各段：起点列表页 + 栈中各层 + 当前层；点击即跳转。
    const std::size_t total = detailStack_.size() + 2;
    for (std::size_t i = 0; i < total; ++i) {
        std::string label;
        if (i == 0) {
            const int rp = (detailRootPage_ >= 0 && detailRootPage_ < kPageCount) ? detailRootPage_ : page_;
            label = TR(kTitles[rp]);
        } else if (i < total - 1) {
            label = detailStack_[i - 1].label;
        } else {
            label = curLabel;
        }
        const bool current = (i + 1 == total);
        const float lw = p.TextWidth(Font::Small, label);
        if (cx + lw > maxX) break;  // 放不下就不再画后面的层级
        if (!current) {
            const bool hit = Hover(cx, y, lw, 32.0f);
            if (Clickable(ui::kIdCrumb + static_cast<int>(i), cx, y, lw, 32.0f)) {
                JumpDetail(i);
                return true;
            }
            p.DrawText(Font::Small, label, cx, ty, hit ? kAccent : kDim);
        } else {
            p.DrawText(Font::Small, label, cx, ty, kText);
        }
        cx += lw + 6.0f;
        if (!current) {
            p.DrawText(Font::Small, "›", cx, ty, kFaint);
            cx += p.TextWidth(Font::Small, "›") + 6.0f;
        }
    }
    static const char* const kPeriods[kPeriodCount] = { "今日", "本周", "本月", "本年", "全部", "指定日期" };
    const int pi = period_ < 0 ? 0 : (period_ >= kPeriodCount ? kPeriodCount - 1 : period_);
    const std::string tail = std::string(TR(" · 周期：")) +
                             (pi == 5 ? DayKeyText(periodDay_ > 0 ? periodDay_ : TodayDayKey())
                                      : std::string(TR(kPeriods[pi])));
    if (cx + p.TextWidth(Font::Small, tail) < maxX) p.DrawText(Font::Small, tail, cx, ty, kFaint);
    return false;
}

void App::RequestDetail(bool force) {
    (void)force;
    if (detailKind_ == 0) return;
    detailTick_ = 0;
    if (remote_) {
        if (detailReq_ == 0 && client_.Connected()) {
            nlohmann::json j;
            if (detailKind_ == 1) {
                j["cmd"] = "app_detail";
                j["ident"] = detailKey_;
            } else if (detailKind_ == 2) {
                j["cmd"] = "ip_detail";
                j["ip"] = detailKey_;
            } else {
                j["cmd"] = "port_detail";
                j["port"] = std::atoi(detailKey_.c_str());
            }
            j["period"] = period_;
            j["day"] = periodDay_;
            j["req"] = ++reqSeq_;
            detailReq_ = reqSeq_;
            SendCmd(j.dump());
        }
    } else if (runtime_) {
        const Period pp = static_cast<Period>(period_);
        runtime_->SetCustomDay(periodDay_);
        if (detailKind_ == 1) ApplyDetailReply(runtime_->AppDetailJson(detailKey_, pp));
        else if (detailKind_ == 2) ApplyDetailReply(runtime_->IpDetailJson(detailKey_, pp));
        else ApplyDetailReply(runtime_->PortDetailJson(
                 static_cast<std::uint16_t>(std::atoi(detailKey_.c_str())), pp));
    }
}

void App::ApplyDetailReply(const std::string& json) {
    try {
        const nlohmann::json j = nlohmann::json::parse(json);
        const std::string kind = j.value("kind", std::string());
        if (kind == "app_detail") {
            AppDetailData d;
            d.ok = j.value("ok", false);
            d.name = j.value("name", std::string());
            d.path = j.value("path", std::string());
            d.pid = j.value("pid", 0u);
            d.live = j.value("live", 0u);
            d.tx = j.value("tx", 0ull);
            d.rx = j.value("rx", 0ull);
            d.txRate = j.value("txRate", 0ull);
            d.rxRate = j.value("rxRate", 0ull);
            d.denied = j.value("denied", 0ull);
            d.flows = j.value("flows", 0ull);
            d.active = j.value("active", false);
            d.limitRx = j.value("limitRx", 0u);
            d.limitTx = j.value("limitTx", 0u);
            d.limitHits = j.value("limitHits", 0u);
            d.publisher = j.value("publisher", std::string());
            d.sigState = j.value("sigState", 0);
            d.parent = j.value("parent", std::string());
            d.cmdline = j.value("cmdline", std::string());
            d.services = j.value("services", std::string());
            if (j.contains("ips") && j.at("ips").is_array()) {
                for (const auto& x : j.at("ips")) {
                    DetailPair p;
                    p.ip = x.value("ip", std::string());
                    p.host = x.value("host", std::string());
                    p.rx = x.value("rx", 0ull);
                    p.tx = x.value("tx", 0ull);
                    p.denied = x.value("denied", 0ull);
                    p.rport = static_cast<std::uint16_t>(x.value("rport", 0));
                    p.active = x.value("active", false);
                    d.ips.push_back(std::move(p));
                }
            }
            if (j.contains("ports") && j.at("ports").is_array()) {
                for (const auto& x : j.at("ports")) {
                    DetailPort p;
                    p.port = static_cast<std::uint16_t>(x.value("port", 0));
                    p.bytes = x.value("bytes", 0ull);
                    p.active = x.value("active", false);
                    p.limitRx = x.value("limitRx", 0u);
                    p.limitTx = x.value("limitTx", 0u);
                    p.limitHits = x.value("limitHits", 0u);
                    d.ports.push_back(p);
                }
            }
            if (j.contains("recent") && j.at("recent").is_array()) {
                for (const auto& x : j.at("recent")) {
                    DetailRecent r;
                    r.ts = x.value("ts", static_cast<std::int64_t>(0));
                    r.ip = x.value("ip", std::string());
                    r.host = x.value("host", std::string());
                    r.port = static_cast<std::uint16_t>(x.value("port", 0));
                    r.proto = static_cast<std::uint8_t>(x.value("proto", 6));
                    r.count = x.value("count", 0u);
                    d.recent.push_back(std::move(r));
                }
            }
            if (j.contains("conns") && j.at("conns").is_array()) {
                for (const auto& x : j.at("conns")) {
                    DetailConn c;
                    c.raddr = x.value("raddr", std::string());
                    c.rport = static_cast<std::uint16_t>(x.value("rport", 0));
                    c.lport = static_cast<std::uint16_t>(x.value("lport", 0));
                    c.proto = static_cast<std::uint8_t>(x.value("proto", 0));
                    c.state = static_cast<std::uint8_t>(x.value("state", 0));
                    d.conns.push_back(std::move(c));
                }
            }
            if (j.contains("history") && j.at("history").is_array()) {
                for (const auto& x : j.at("history")) {
                    d.hist.emplace_back(x.value("rx", 0ull), x.value("tx", 0ull));
                }
            }
            appDetail_ = std::move(d);
            // 发布者与签名状态随详情回包拿到，顺手写进元数据缓存（卸载后详情页仍可显示）。
            if (!appDetail_.path.empty() && !appDetail_.publisher.empty() && meta_.Ready()) {
                AppMeta m;
                m.path = appDetail_.path;
                m.name = appDetail_.name;
                m.publisher = appDetail_.publisher;
                m.sigState = appDetail_.sigState;
                m.lastSeen = static_cast<std::int64_t>(now_ / 1000);
                meta_.Upsert(m);
            }
        } else if (kind == "ip_detail") {
            IpDetailData d;
            d.ok = j.value("ok", false);
            d.ip = j.value("ip", std::string());
            d.host = j.value("host", std::string());
            d.tx = j.value("tx", 0ull);
            d.rx = j.value("rx", 0ull);
            d.txRate = j.value("txRate", 0ull);
            d.rxRate = j.value("rxRate", 0ull);
            d.denied = j.value("denied", 0ull);
            d.active = j.value("active", false);
            d.limitRx = j.value("limitRx", 0u);
            d.limitTx = j.value("limitTx", 0u);
            d.limitHits = j.value("limitHits", 0u);
            if (j.contains("apps") && j.at("apps").is_array()) {
                for (const auto& x : j.at("apps")) {
                    DetailAppRef a;
                    a.name = x.value("name", std::string());
                    a.path = x.value("path", std::string());
                    a.rx = x.value("rx", 0ull);
                    a.tx = x.value("tx", 0ull);
                    a.denied = x.value("denied", 0ull);
                    a.active = x.value("active", false);
                    d.apps.push_back(std::move(a));
                }
            }
            if (j.contains("ports") && j.at("ports").is_array()) {
                for (const auto& x : j.at("ports")) {
                    DetailPort p;
                    p.port = static_cast<std::uint16_t>(x.value("port", 0));
                    p.bytes = x.value("bytes", 0ull);
                    p.active = x.value("active", false);
                    p.limitRx = x.value("limitRx", 0u);
                    p.limitTx = x.value("limitTx", 0u);
                    p.limitHits = x.value("limitHits", 0u);
                    d.ports.push_back(p);
                }
            }
            if (j.contains("recent") && j.at("recent").is_array()) {
                for (const auto& x : j.at("recent")) {
                    DetailRecent r;
                    r.ts = x.value("ts", static_cast<std::int64_t>(0));
                    r.name = x.value("name", std::string());
                    r.path = x.value("path", std::string());
                    r.port = static_cast<std::uint16_t>(x.value("port", 0));
                    r.proto = static_cast<std::uint8_t>(x.value("proto", 6));
                    r.count = x.value("count", 0u);
                    d.recent.push_back(std::move(r));
                }
            }
            if (j.contains("conns") && j.at("conns").is_array()) {
                for (const auto& x : j.at("conns")) {
                    DetailConn c;
                    c.name = x.value("name", std::string());
                    c.pid = x.value("pid", 0u);
                    c.rport = static_cast<std::uint16_t>(x.value("rport", 0));
                    c.lport = static_cast<std::uint16_t>(x.value("lport", 0));
                    c.proto = static_cast<std::uint8_t>(x.value("proto", 0));
                    c.state = static_cast<std::uint8_t>(x.value("state", 0));
                    d.conns.push_back(std::move(c));
                }
            }
            ipDetail_ = std::move(d);
        } else if (kind == "port_detail") {
            PortDetailData d;
            d.ok = j.value("ok", false);
            d.port = static_cast<std::uint16_t>(j.value("port", 0));
            d.rx = j.value("rx", 0ull);
            d.tx = j.value("tx", 0ull);
            d.denied = j.value("denied", 0ull);
            d.rxRate = j.value("rxRate", 0ull);
            d.txRate = j.value("txRate", 0ull);
            d.active = j.value("active", false);
            d.limitRx = j.value("limitRx", 0u);
            d.limitTx = j.value("limitTx", 0u);
            d.limitHits = j.value("limitHits", 0u);
            if (j.contains("apps") && j.at("apps").is_array()) {
                for (const auto& x : j.at("apps")) {
                    PortDetailData::AppRef a;
                    a.name = x.value("name", std::string());
                    a.path = x.value("path", std::string());
                    a.bytes = x.value("bytes", 0ull);
                    d.apps.push_back(std::move(a));
                }
            }
            if (j.contains("ips") && j.at("ips").is_array()) {
                for (const auto& x : j.at("ips")) {
                    PortDetailData::IpRef p2;
                    p2.ip = x.value("ip", std::string());
                    p2.bytes = x.value("bytes", 0ull);
                    d.ips.push_back(std::move(p2));
                }
            }
            if (j.contains("conns") && j.at("conns").is_array()) {
                for (const auto& x : j.at("conns")) {
                    PortDetailData::Conn c;
                    c.name = x.value("name", std::string());
                    c.pid = x.value("pid", 0u);
                    c.raddr = x.value("raddr", std::string());
                    c.laddr = x.value("laddr", std::string());
                    c.rport = static_cast<std::uint16_t>(x.value("rport", 0));
                    c.lport = static_cast<std::uint16_t>(x.value("lport", 0));
                    c.proto = static_cast<std::uint8_t>(x.value("proto", 0));
                    c.state = static_cast<std::uint8_t>(x.value("state", 0));
                    d.conns.push_back(std::move(c));
                }
            }
            portDetail_ = std::move(d);
        }
        ++detailVer_;  // 详情数据换新：子列表排序视图据此失效重建
    } catch (...) {
    }
}

// ---------------- 诊断 ----------------

void App::RequestDiagnostics() {
    if (remote_) {
        if (!client_.Connected()) {
            // 未连接后台服务：明确提示失败，重连后由 Tick 定时刷新自动恢复。
            if (!diagPending_) {
                diagLoaded_ = true;
                diag_ = DiagData();
                diag_.ok = false;
                diagRaw_.clear();  // 连接断开后不允许再复制上一份过期诊断 JSON
                diag_.msg = "后台服务未连接，无法获取诊断信息";
            }
            return;
        }
        if (diagPending_) return;  // 上一请求未回包时不重复堆积
        nlohmann::json j;
        j["cmd"] = "diagnose";
        // 与详情页共用 reqSeq_ 分配，保证回包 req 全局唯一，不会被 detailReq_ 分支误吞。
        j["req"] = ++reqSeq_;
        diagReq_ = reqSeq_;
        diagPending_ = true;
        SendCmd(j.dump());
        return;
    }
    if (runtime_) {
        diagPending_ = false;
        ApplyDiagnosticsJson(runtime_->DiagnosticsJson());
    }
}

void App::ApplyDiagnosticsJson(const std::string& raw) {
    diagLoaded_ = true;
    diagRaw_ = raw;
    DiagData d;
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        d.ok = j.value("ok", false);
        d.msg = j.value("msg", std::string());
        if (d.ok) {
            d.version = j.value("version", std::string());
            d.snapshotVersion = j.value("snapshotVersion", 0);
            d.demo = j.value("demo", false);
            d.elevated = j.value("elevated", false);
            d.paused = j.value("paused", false);
            d.observeOnly = j.value("observeOnly", false);
            d.mode = j.value("mode", 0);
            d.modeName = j.value("modeName", std::string());
            auto subObj = [&j](const char* key) -> nlohmann::json {
                if (j.contains(key) && j.at(key).is_object()) return j.at(key);
                return nlohmann::json::object();
            };
            {
                const nlohmann::json bj = subObj("backend");
                d.backendName = bj.value("name", std::string());
                d.backendState = bj.value("state", 0);
                d.backendStateText = bj.value("stateText", std::string());
                d.backendRunning = bj.value("running", false);
                d.backendPkts = bj.value("pkts", 0ull);
                d.backendFlows = bj.value("flows", 0ull);
                d.backendHeld = bj.value("held", 0ull);
                d.backendDropped = bj.value("dropped", 0ull);
                d.backendError = bj.value("error", std::string());
                if (bj.contains("caps") && bj.at("caps").is_object()) {
                    const nlohmann::json& cj = bj.at("caps");
                    d.canBlock = cj.value("canBlock", false);
                    d.canHoldSyn = cj.value("canHoldSyn", false);
                    d.promptMode = cj.value("promptMode", 0);
                    d.hasPidAtDecision = cj.value("hasPidAtDecision", false);
                    d.hasRemoteHostname = cj.value("hasRemoteHostname", false);
                    d.canPauseFlow = cj.value("canPauseFlow", false);
                    d.canObserveOnly = cj.value("canObserveOnly", false);
                    d.needsElevation = cj.value("needsElevation", false);
                }
            }
            {
                const nlohmann::json tj = subObj("traffic");
                d.trafficSource = tj.value("sourceName", std::string());
                d.trafficRunning = tj.value("running", false);
                d.trafficError = tj.value("error", std::string());
                d.trafficDropped = tj.value("dropped", 0ull);
                d.trafficRx = tj.value("rx", 0ull);
                d.trafficTx = tj.value("tx", 0ull);
                d.trafficDenied = tj.value("denied", 0ull);
            }
            {
                const nlohmann::json rj = subObj("rules");
                d.rulesTotal = rj.value("total", 0ull);
                d.rulesEnabled = rj.value("enabled", 0ull);
                d.rulesAllow = rj.value("allow", 0ull);
                d.rulesDeny = rj.value("deny", 0ull);
                d.rulesAsk = rj.value("ask", 0ull);
                d.rulesConflicts = rj.value("conflicts", 0ull);
                d.rulesConflictScanSkipped = rj.value("conflictScanSkipped", false);
                d.groups = rj.value("groups", 0ull);
                d.groupsEnabled = rj.value("groupsEnabled", 0ull);
            }
            {
                const nlohmann::json lj = subObj("limits");
                d.limitApp = lj.value("app", 0ull);
                d.limitIp = lj.value("ip", 0ull);
                d.limitPort = lj.value("port", 0ull);
                d.limitHits = lj.value("hits", 0ull);
            }
            {
                const nlohmann::json hj = subObj("history");
                d.histReady = hj.value("ready", false);
                d.histPath = hj.value("path", std::string());
                d.histBytes = hj.value("bytes", 0ull);
                d.histDays = hj.value("days", 0ull);
                d.histMinuteRows = hj.value("minuteRows", 0ull);
                d.histHourRows = hj.value("hourRows", 0ull);
                d.histAppRows = hj.value("appRows", 0ull);
                d.histTargetRows = hj.value("targetRows", 0ull);
                d.histPortRows = hj.value("portRows", 0ull);
                d.histAutoCompress = hj.value("autoCompress", false);
            }
            {
                const nlohmann::json pj = subObj("paths");
                d.pathRoot = pj.value("root", std::string());
                d.pathConfig = pj.value("config", std::string());
                d.pathRules = pj.value("rules", std::string());
            }
            {
                const nlohmann::json aj = subObj("audit");
                d.auditPath = aj.value("path", std::string());
                d.auditBytes = aj.value("bytes", 0ull);
            }
            if (j.contains("selfTest") && j.at("selfTest").is_array()) {
                for (const auto& c : j.at("selfTest")) {
                    if (!c.is_object()) continue;
                    DiagCheck ck;
                    ck.id = c.value("id", std::string());
                    ck.level = c.value("level", std::string("ok"));
                    ck.title = c.value("title", std::string());
                    ck.detail = c.value("detail", std::string());
                    d.checks.push_back(std::move(ck));
                }
            }
        }
    } catch (...) {
        d = DiagData();
        d.ok = false;
        // 统一存中文原文，由绘制处 TR 一次；避免切换语言后残留旧语言文本。
        d.msg = "诊断信息解析失败";
    }
    diag_ = std::move(d);
}

void App::DoAnswer(std::uint64_t token, int action, int kind, std::uint64_t ttl, bool narrow) {
    // token 0 只用于演示询问；无论是否处于 demo 模式，答复后都应关闭，否则
    // --demo-prompt 单独使用时会永久遮住首次使用引导。
    if (token == 0) demoPrompt_ = false;
    if (remote_) {
        nlohmann::json j;
        j["cmd"] = "answer";
        j["token"] = token;
        j["action"] = action;
        j["kind"] = kind;
        j["ttl"] = ttl;
        j["narrow"] = narrow;
        SendCmd(j.dump());
    } else if (runtime_) {
        runtime_->Answer(token, static_cast<FilterAction>(action), static_cast<DecisionKind>(kind), ttl,
                         narrow);
    }
    for (std::size_t i = 0; i < model_.prompts.size(); ++i) {
        if (model_.prompts[i].token == token) {
            model_.prompts.erase(model_.prompts.begin() + static_cast<std::ptrdiff_t>(i));
            break;
        }
    }
}

void App::TogglePause() { DoPause(!model_.paused); }
void App::Emergency() { DoEmergency(); }

void App::SetSilent(bool on) {
    if (on == silent_) return;
    silent_ = on;
    if (trayOk_) {
        tray_.SetSilent(on);
        trayTipTick_ = 0;  // 下一 Tick 立即刷新托盘提示（含静默标记与当前速率）
    }
    if (on) {
        preSilentMode_ = model_.mode;
        DoSetMode(static_cast<int>(AppMode::SilentAllow));
    } else {
        DoSetMode(preSilentMode_);
    }
}

void App::ToggleSilent() { SetSilent(!silent_); }

void App::Toast(const std::string& msg) {
    toast_ = msg;
    toastUntil_ = NowMs() + 3200ull;
}

void App::LaunchElevated(const wchar_t* args) {
    const std::wstring exe = ToWide(ExePathUtf8());
    if (exe.empty()) {
        Toast(TR("找不到程序路径"));
        return;
    }
    const HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe.c_str(), args, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<std::intptr_t>(r) <= 32) {
        Toast(TR("已取消或缺少管理员权限"));
    } else {
        serviceBusy_ = true;
        Toast(TR("已请求管理员操作，请在弹出的窗口确认"));
    }
}

std::string* App::FocusedText() {
    switch (focusId_) {
    case ui::kIdPalette: return &paletteQuery_;
    case ui::kIdSearchApps: return &searchApps_;
    case ui::kIdSearchIps: return &searchIps_;
    case ui::kIdSearchConns: return &searchConns_;
    case ui::kIdIoPath: return &ioPath_;
    case ui::kIdBackupPath: return &backupPath_;
    case ui::kIdExportPath: return &exportPath_;
    case ui::kIdDataDir: return &dataDirInput_;
    case ui::kIdLimitRx: return &limitRxBuf_;
    case ui::kIdLimitTx: return &limitTxBuf_;
    case ui::kIdSearchPorts: return &searchPorts_;
    case ui::kIdSearchDomains: return &searchDomains_;
    case ui::kIdRecentFilter: return &recentFilter_;
    case ui::kIdCsvDir: return &csvDir_;
    case ui::kIdHistRange: return &histCsvRange_;
    case ui::kIdQuotaKey: return &quotaKey_;
    case ui::kIdQuotaDay: return &quotaDayBuf_;
    case ui::kIdQuotaMonth: return &quotaMonthBuf_;
    case ui::kIdSchedName: return &schedNameBuf_;
    case ui::kIdSchedStart: return &schedStartBuf_;
    case ui::kIdSchedEnd: return &schedEndBuf_;
    case ui::kIdNetSearch: return &netSearch_;
    case ui::kIdNetIpInput: return &netIpInput_;
    default: return nullptr;
    }
}

void App::OnMouseMove(float x, float y) {
    in_.mx = x;
    in_.my = y;
}

void App::OnMouseDown(float x, float y) {
    in_.mx = x;
    in_.my = y;
    in_.mouseDown = true;
    in_.pressed = true;
}

void App::OnMouseUp(float x, float y) {
    in_.mx = x;
    in_.my = y;
    in_.mouseDown = false;
    in_.released = true;
}

void App::OnWheel(float dy) {
    if (OnboardingActive()) return;
    in_.wheel += dy;
}

void App::OnText(const char* utf8) {
    if (!utf8 || OnboardingActive()) return;  // 引导弹窗没有输入框，屏蔽文字输入
    std::string* s = FocusedText();
    if (!s) return;
    if (focusId_ == ui::kIdLimitRx || focusId_ == ui::kIdLimitTx) {
        // 限速输入框只接受数字，最多 7 位。
        for (const char* c = utf8; *c; ++c) {
            if (*c >= '0' && *c <= '9' && s->size() < 7) s->push_back(*c);
        }
        return;
    }
    if (focusId_ == ui::kIdQuotaDay || focusId_ == ui::kIdQuotaMonth) {
        // 配额上限以 MB 输入：只接受数字，最多 9 位（约 1 PiB）。
        for (const char* c = utf8; *c; ++c) {
            if (*c >= '0' && *c <= '9' && s->size() < 9) s->push_back(*c);
        }
        return;
    }
    if (focusId_ == ui::kIdSchedStart || focusId_ == ui::kIdSchedEnd) {
        // 起止时间：HH:MM，只接受数字与冒号，最多 5 字符。
        for (const char* c = utf8; *c; ++c) {
            if ((*c >= '0' && *c <= '9') || *c == ':') {
                if (s->size() < 5) s->push_back(*c);
            }
        }
        return;
    }
    s->append(utf8);
    if (s->size() > 240) s->resize(240);
    if (focusId_ == ui::kIdPalette) paletteSel_ = 0;  // 输入变化后回到第一条结果
}

void App::OnKey(int sdlKey, bool ctrl, bool shift) {
    // 首次使用引导：拦截全部按键（含 Ctrl+K / Tab / 方向键切页 / 数字键 / Esc 返回），
    // 只保留引导自身的快捷键：Esc 跳过，Enter/→ 下一步（末步完成），← 上一步。
    if (OnboardingActive()) {
        (void)ctrl;
        (void)shift;
        if (sdlKey == SDLK_ESCAPE) {
            FinishOnboarding(true);
            return;
        }
        if (sdlKey == SDLK_RETURN || sdlKey == SDLK_KP_ENTER || sdlKey == SDLK_RIGHT) {
            if (onboardStep_ >= 2) FinishOnboarding(false);
            else if (onboardStep_ < 0) onboardStep_ = 0;
            else ++onboardStep_;
            return;
        }
        if (sdlKey == SDLK_LEFT) {
            if (onboardStep_ > 0) --onboardStep_;
            return;
        }
        return;
    }
    // 引导会话仍在但被询问弹窗暂缓：屏蔽 Ctrl+K / 切页等按键，避免命令面板盖住询问。
    if (onboardOpen_) return;
    // 命令面板：Ctrl+K 开关；打开时拦截方向键/回车/Esc，其余按键交给文本框
    if (ctrl && sdlKey == SDLK_K) {
        if (paletteOpen_) ClosePalette();
        else OpenPalette();
        return;
    }
    if (paletteOpen_) {
        const std::vector<PaletteItem> items = PaletteItems();
        const int n = static_cast<int>(items.size());
        if (sdlKey == SDLK_ESCAPE) {
            ClosePalette();
            return;
        }
        if (sdlKey == SDLK_UP) {
            if (n > 0) paletteSel_ = (paletteSel_ + n - 1) % n;
            return;
        }
        if (sdlKey == SDLK_DOWN) {
            if (n > 0) paletteSel_ = (paletteSel_ + 1) % n;
            return;
        }
        if (sdlKey == SDLK_RETURN) {
            if (paletteSel_ >= 0 && paletteSel_ < n) {
                const PaletteItem it = items[static_cast<std::size_t>(paletteSel_)];
                ClosePalette();
                RunPaletteItem(it);
            }
            return;
        }
    }
    if (focusId_ == 0) {
        if (sdlKey == SDLK_ESCAPE) {
            if (ctxOpen_) {
                ctxOpen_ = false;
                return;
            }
            if (limitOpen_) {
                limitOpen_ = false;
                return;
            }
            if (quotaOpen_) {
                quotaOpen_ = false;
                return;
            }
            if (schedOpen_) {
                schedOpen_ = false;
                return;
            }
            if (modeOpen_) {
                modeOpen_ = false;
                return;
            }
            if (dropOpen_ != 0) {
                dropOpen_ = 0;
                return;
            }
            if (detailKind_ != 0) {
                GoBackDetail();
                return;
            }
            return;
        }
        if (limitOpen_ || quotaOpen_ || schedOpen_ || modeOpen_ || ctxOpen_) return;
        // 键盘导航：Tab / ←→ 切页，数字键 1-9、0 直达，Home/End/PageUp/PageDown 滚动当前列表。
        if (sdlKey == SDLK_TAB) {
            SwitchPage(NavStep(page_, shift ? -1 : 1));
            return;
        }
        if (sdlKey == SDLK_RIGHT) {
            SwitchPage(NavStep(page_, 1));
            return;
        }
        if (sdlKey == SDLK_LEFT) {
            SwitchPage(NavStep(page_, -1));
            return;
        }
        if (sdlKey >= SDLK_1 && sdlKey <= SDLK_9) {
            SwitchPage(kNavOrder[sdlKey - SDLK_1]);
            return;
        }
        if (sdlKey == SDLK_0) {
            SwitchPage(kNavOrder[kPageCount - 1]);
            return;
        }
        float* sc = nullptr;
        if (page_ == 1) sc = &statsScroll_;
        else if (page_ == 2) sc = (detailKind_ == 1) ? &appDetailScroll_ : &appsScroll_;
        else if (page_ == 3) sc = (detailKind_ == 2) ? &ipDetailScroll_ : &ipsScroll_;
        else if (page_ == 4) sc = (detailKind_ == 3) ? &portDetailScroll_ : &portsScroll_;
        else if (page_ == 5) sc = &connsScroll_;
        else if (page_ == 6) sc = &rulesScroll_;
        else if (page_ == 7) sc = &setScroll_;
        else if (page_ == 8) sc = &diagScroll_;
        else if (page_ == 9) sc = &domainsScroll_;
        else if (page_ == 10) sc = &netScroll_;
        else if (page_ == 11) sc = &historyScroll_;
        if (sc) {
            if (sdlKey == SDLK_HOME) *sc = 0.0f;
            else if (sdlKey == SDLK_END) *sc = 1000000.0f;
            else if (sdlKey == SDLK_PAGEUP) {
                *sc -= 320.0f;
                if (*sc < 0.0f) *sc = 0.0f;
            } else if (sdlKey == SDLK_PAGEDOWN) {
                *sc += 320.0f;
            }
        }
        return;
    }
    std::string* s = FocusedText();
    if (!s) {
        focusId_ = 0;
        return;
    }
    if (sdlKey == SDLK_BACKSPACE) {
        if (!s->empty()) {
            std::size_t i = s->size() - 1;
            while (i > 0 && (static_cast<unsigned char>((*s)[i]) & 0xC0) == 0x80) --i;
            s->erase(i);
        }
    } else if (sdlKey == SDLK_RETURN || sdlKey == SDLK_ESCAPE) {
        focusId_ = 0;
        if (sdlKey == SDLK_ESCAPE) {
            if (limitOpen_) limitOpen_ = false;
            if (quotaOpen_) quotaOpen_ = false;
            if (schedOpen_) schedOpen_ = false;
            if (netModalOpen_) netModalOpen_ = false;
        }
    }
}

// ---------------- 格式化 ----------------

std::string App::FmtBytes(std::uint64_t v) {
    char out[32];
    FormatBytes(v, out, sizeof(out));
    return std::string(out);
}

std::string App::FmtRate(std::uint64_t v) {
    if (v == 0) return "-";
    char buf[32];
    FormatBytes(v, buf, sizeof(buf));
    return std::string(buf) + "/s";
}

std::string App::FmtNum(std::uint64_t v) {
    char raw[32];
    std::snprintf(raw, sizeof(raw), "%llu", static_cast<unsigned long long>(v));
    const std::size_t n = std::strlen(raw);
    if (n <= 3) return std::string(raw);
    std::string out;
    out.reserve(n + (n - 1) / 3);
    for (std::size_t i = 0; i < n; ++i) {
        if (i != 0 && (n - i) % 3 == 0) out += ',';
        out += raw[i];
    }
    return out;
}

std::string App::FmtAgo(std::uint64_t tick, std::uint64_t now) {
    if (tick == 0 || now <= tick) return "-";
    const std::uint64_t s = (now - tick) / 1000ull;
    if (s < 60ull) return std::to_string(s) + TR(" 秒前");
    if (s < 3600ull) return std::to_string(s / 60ull) + TR(" 分钟前");
    if (s < 86400ull) return std::to_string(s / 3600ull) + TR(" 小时前");
    return std::to_string(s / 86400ull) + TR(" 天前");
}

std::string App::Lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool App::Contains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    return Lower(hay).find(Lower(needle)) != std::string::npos;
}

std::string App::ModeName(int m) {
    static const char* const k[5] = { "弹窗询问", "静默放行", "静默拒绝", "只观察", "关闭" };
    return (m >= 0 && m < 5) ? TR(k[m]) : std::string("?");
}

const char* App::NetEnvLabel(int env) {
    switch (env) {
    case 1: return "有线";
    case 2: return "无线";
    case 3: return "VPN";
    default: return "不限";
    }
}

std::string App::BackendHint(int state) {
    switch (state) {
    case 0: return TR("拦截工作中");
    case 1: return TR("需要管理员权限才能拦截");
    case 2: return TR("后端组件缺失");
    case 3: return TR("后端初始化失败");
    case 4: return TR("驱动未通过签名策略");
    case 5: return TR("已有实例占用");
    default: return TR("已停止");
    }
}

const char* App::PortService(std::uint16_t port) {
    switch (port) {
    case 20: case 21: return "FTP";
    case 22: return "SSH";
    case 23: return "Telnet";
    case 25: return "SMTP";
    case 37: return "Time";
    case 43: return "WHOIS";
    case 49: return "TACACS+";
    case 53: return "DNS";
    case 67: case 68: return "DHCP";
    case 69: return "TFTP";
    case 80: return "HTTP";
    case 88: return "Kerberos";
    case 110: return "POP3";
    case 111: return "RPC";
    case 119: return "NNTP";
    case 123: return "NTP";
    case 135: return "RPC";
    case 137: case 138: case 139: return "NetBIOS";
    case 143: return "IMAP";
    case 161: case 162: return "SNMP";
    case 179: return "BGP";
    case 389: return "LDAP";
    case 427: return "SLP";
    case 443: return "HTTPS";
    case 445: return "SMB";
    case 465: return "SMTPS";
    case 500: return "IKE";
    case 514: return "Syslog";
    case 515: return "LPD";
    case 548: return "AFP";
    case 554: return "RTSP";
    case 587: return "SMTP";
    case 631: return "IPP";
    case 636: return "LDAPS";
    case 853: return "DNS-over-TLS";
    case 873: return "rsync";
    case 902: return "VMware";
    case 989: case 990: return "FTPS";
    case 993: return "IMAPS";
    case 995: return "POP3S";
    case 1080: return "SOCKS";
    case 1194: return "OpenVPN";
    case 1433: return "SQL Server";
    case 1521: return "Oracle";
    case 1723: return "PPTP";
    case 1883: return "MQTT";
    case 1900: return "SSDP";
    case 2049: return "NFS";
    case 2375: case 2376: return "Docker";
    case 3000: return "Dev/HTTP";
    case 3128: return "HTTP-Proxy";
    case 3260: return "iSCSI";
    case 3306: return "MySQL";
    case 3389: return "RDP";
    case 3478: return "STUN/TURN";
    case 3690: return "SVN";
    case 4444: return "Custom";
    case 5000: return "UPnP/HTTP";
    case 5060: case 5061: return "SIP";
    case 5222: return "XMPP";
    case 5228: case 5229: case 5230: return "GCM";
    case 5353: return "mDNS";
    case 5432: return "PostgreSQL";
    case 5555: return "ADB";
    case 5672: return "AMQP";
    case 5900: return "VNC";
    case 5938: return "TeamViewer";
    case 6379: return "Redis";
    case 6443: return "K8s API";
    case 6881: return "BitTorrent";
    case 8080: return "HTTP-Alt";
    case 8081: return "HTTP-Alt";
    case 8443: return "HTTPS-Alt";
    case 8888: return "HTTP-Proxy";
    case 9000: return "HTTP-Alt";
    case 9090: return "Prometheus";
    case 9200: return "Elasticsearch";
    case 9418: return "Git";
    case 11211: return "Memcached";
    case 27015: return "Source";
    case 27017: return "MongoDB";
    case 25565: return "Minecraft";
    case 51820: return "WireGuard";
    default: return "";
    }
}

// ---------------- 小部件 ----------------

bool App::Hover(float x, float y, float w, float h) const {
    return in_.mx >= x && in_.mx <= x + w && in_.my >= y && in_.my <= y + h;
}

bool App::Clickable(int id, float x, float y, float w, float h) {
    const bool hit = Hover(x, y, w, h);
    if (hit) {
        hoverId_ = id;
        hand_ = true;
    }
    if (in_.pressed && hit) pressId_ = id;
    return in_.released && pressId_ == id && hit;
}

// hover 过渡进度（0..1，120ms 线性）。固定容量开放寻址表：只在控件被绘制的帧里更新，
// 不分配内存、不做全表扫描；只用于背景色插值（文本色保持常量，避免每帧新增文本纹理）。
float App::AnimHover(int id, bool hovered) {
    if (id == 0) return hovered ? 1.0f : 0.0f;
    const std::uint32_t h = (static_cast<std::uint32_t>(id) * 2654435761u) % static_cast<std::uint32_t>(kAnimSlots);
    auto step = [this, hovered](AnimSlot& s) {
        if (hovered) {
            s.hover += animStep_;
            if (s.hover > 1.0f) s.hover = 1.0f;
        } else {
            s.hover -= animStep_;
            if (s.hover < 0.0f) s.hover = 0.0f;
        }
        return s.hover;
    };
    int idle = -1;  // 探测途中记下第一个已归零的槽位，表满时淘汰它，避免新控件拿不到过渡
    for (int i = 0; i < kAnimSlots; ++i) {
        const int si = static_cast<int>((h + static_cast<std::uint32_t>(i)) % static_cast<std::uint32_t>(kAnimSlots));
        AnimSlot& s = anim_[si];
        if (s.id == id) return step(s);
        if (s.id == 0) {
            s.id = id;
            s.hover = 0.0f;
            return step(s);
        }
        if (idle < 0 && s.hover <= 0.0f) idle = si;
    }
    if (idle >= 0) {
        AnimSlot& s = anim_[idle];
        s.id = id;
        s.hover = 0.0f;
        return step(s);
    }
    return hovered ? 1.0f : 0.0f;
}

bool App::Button(Painter& p, int id, float x, float y, float w, float h, const std::string& label,
                 Color bg, Color fg, bool ghost) {
    const bool hit = Hover(x, y, w, h);
    const bool down = hit && in_.mouseDown && pressId_ == id;
    const bool clicked = Clickable(id, x, y, w, h);
    const float hv = AnimHover(id, hit);
    if (ghost) {
        if (hv > 0.0f) p.FillRoundRect(x, y, w, h, 8.0f, WithA(bg, static_cast<int>(22.0f * hv)));
        p.StrokeRoundRect(x, y, w, h, 8.0f, 1.0f, WithA(bg, static_cast<int>(95.0f + 95.0f * hv)));
    } else {
        Color fill = bg;
        if (down) fill = Mix(bg, Rgba(0, 0, 0, 255), 0.18f);
        else if (hv > 0.0f) fill = Mix(bg, Rgba(255, 255, 255, 255), 0.09f * hv);
        p.FillRoundRect(x, y, w, h, 8.0f, fill);
    }
    const float ty = y + (h - p.TextHeight(Font::Medium)) * 0.5f;
    p.DrawTextCenter(Font::Medium, label, x + w * 0.5f, ty, fg);
    return clicked;
}

void App::Card(Painter& p, float x, float y, float w, float h) {
    p.FillRoundRect(x, y, w, h, 14.0f, kCard);
    p.StrokeRoundRect(x, y, w, h, 14.0f, 1.0f, kBorder);
}

void App::Toggle(Painter& p, int id, float x, float y, bool on, bool* changed) {
    const float w = 34.0f, h = 18.0f;
    const bool clicked = Clickable(id, x - 4.0f, y - 4.0f, w + 8.0f, h + 8.0f);
    p.FillRoundRect(x, y, w, h, h * 0.5f, on ? kAccent : kToggleOff);
    const float kx = on ? (x + w - h + 2.0f) : (x + 2.0f);
    p.FillCircle(kx + h * 0.5f - 2.0f, y + h * 0.5f, h * 0.5f - 2.2f, Hex(0xFFFFFF));
    if (clicked && changed) *changed = true;
}

// 联网控制页的权限开关：比通用 Toggle 更大，授权为绿（kAllow）、关闭为灰，带悬停描边与滑块投影。
void App::NetSwitch(Painter& p, int id, float x, float y, bool on, bool* changed) {
    const float w = 40.0f, h = 22.0f;
    const bool hov = Hover(x - 3.0f, y - 3.0f, w + 6.0f, h + 6.0f);
    if (hov) {
        hoverId_ = id;
        hand_ = true;
    }
    const bool clicked = Clickable(id, x - 3.0f, y - 3.0f, w + 6.0f, h + 6.0f);
    p.FillRoundRect(x, y, w, h, h * 0.5f, on ? kAllow : kToggleOff);
    if (hov) p.StrokeRoundRect(x, y, w, h, h * 0.5f, 1.0f, on ? kAllow : kBorderHi);
    const float kr = h * 0.5f - 3.0f;
    const float kx = on ? (x + w - h * 0.5f) : (x + h * 0.5f);
    const float ky = y + h * 0.5f;
    p.FillCircle(kx, ky + 1.0f, kr, WithA(kShadow, 110));
    p.FillCircle(kx, ky, kr, Hex(0xFFFFFF));
    if (clicked && changed) *changed = true;
}

void App::TextField(Painter& p, int id, float x, float y, float w, float h, std::string* text,
                    const std::string& hint, bool clearable) {
    const bool hit = Hover(x, y, w, h);
    if (hit) {
        hoverId_ = id;
        hand_ = true;
    }
    if (in_.pressed) {
        if (hit) {
            focusId_ = id;
            pressId_ = id;
        } else if (focusId_ == id) {
            focusId_ = 0;
        }
    }
    const bool focused = (focusId_ == id);
    const bool showClear = clearable && !text->empty();
    const float clearX = x + w - 26.0f;
    if (showClear) {
        if (Clickable(id + 7000, clearX, y + 4.0f, 22.0f, h - 8.0f)) {
            text->clear();
            focusId_ = id;
            p.FillRoundRect(x, y, w, h, 9.0f, kSurface2);
            p.StrokeRoundRect(x, y, w, h, 9.0f, 1.0f, kAccent);
            return;
        }
    }
    p.FillRoundRect(x, y, w, h, 9.0f, kSurface2);
    p.StrokeRoundRect(x, y, w, h, 9.0f, 1.0f, focused ? kAccent : (hit ? kBorderHi : kBorder));
    const float ix = x + 14.0f, iy = y + h * 0.5f - 1.0f;
    p.Ring(ix, iy, 4.5f, 1.4f, focused ? kAccent : kFaint);
    p.Line(ix + 3.2f, iy + 3.2f, ix + 6.5f, iy + 6.5f, 1.6f, focused ? kAccent : kFaint);
    const float ty = y + (h - p.TextHeight(Font::Body)) * 0.5f;
    const float tx = x + 28.0f;
    const float avail = w - 40.0f - (showClear ? 22.0f : 0.0f);
    if (text->empty()) {
        p.DrawText(Font::Body, p.Fit(Font::Body, hint, w - 40.0f), tx, ty, kFaint);
    } else {
        const std::string shown = p.Fit(Font::Body, *text, avail);
        const float tw = p.DrawText(Font::Body, shown, tx, ty, kText);
        if (focused && shown == *text && (now_ % 1000ull) < 620ull) {
            p.FillRect(tx + tw + 1.5f, y + 8.0f, 1.5f, h - 16.0f, kAccent);
        }
    }
    if (showClear) {
        const float cx = clearX + 11.0f, cy = y + h * 0.5f;
        const bool ch = Hover(clearX, y + 4.0f, 22.0f, h - 8.0f);
        p.FillCircle(cx, cy, 8.0f, ch ? kSurface2 : WithA(kBorderHi, 90));
        p.Line(cx - 3.2f, cy - 3.2f, cx + 3.2f, cy + 3.2f, 1.5f, ch ? kText : kDim);
        p.Line(cx + 3.2f, cy - 3.2f, cx - 3.2f, cy + 3.2f, 1.5f, ch ? kText : kDim);
    }
}

void App::StatCard(Painter& p, float x, float y, float w, float h, const std::string& label,
                   const std::string& value, const std::string& sub, Color dot) {
    Card(p, x, y, w, h);
    p.FillCircle(x + 18.0f, y + 19.0f, 3.2f, dot);
    p.DrawText(Font::Small, p.Fit(Font::Small, label, w - 44.0f), x + 28.0f, y + 11.0f, kDim);
    p.DrawText(Font::Hero, p.Fit(Font::Hero, value, w - 32.0f), x + 16.0f, y + 30.0f, kText);
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, w - 32.0f), x + 16.0f, y + h - 24.0f, kFaint);
}

void App::Scrollbar(Painter& p, float x, float y, float h, float content, float view, float scroll) {
    if (content <= view || view <= 0.0f) return;
    // x 为滚动条轨道左边缘：调用方把轨道放在卡片右侧预留的留白内，避免压住卡片边框与内容。
    p.FillRoundRect(x, y, 4.0f, h, 2.0f, WithA(kBorder, 160));
    float th = h * (view / content);
    if (th < 18.0f) th = 18.0f;
    if (th > h) th = h;
    const float maxScroll = content - view;
    const float ty = y + (h - th) * (maxScroll > 0.0f ? (scroll / maxScroll) : 0.0f);
    p.FillRoundRect(x, ty, 4.0f, th, 2.0f, kBorderHi);
}

// ---------------- 图标 ----------------

void App::DrawIcon(Painter& p, int which, float cx, float cy, Color c) {
    switch (which) {
    case 0:
        p.FillRoundRect(cx - 7.0f, cy - 7.0f, 6.0f, 6.0f, 1.6f, c);
        p.FillRoundRect(cx + 1.0f, cy - 7.0f, 6.0f, 6.0f, 1.6f, c);
        p.FillRoundRect(cx - 7.0f, cy + 1.0f, 6.0f, 6.0f, 1.6f, c);
        p.FillRoundRect(cx + 1.0f, cy + 1.0f, 6.0f, 6.0f, 1.6f, c);
        break;
    case 1:
        // 统计：柱状图
        p.FillRoundRect(cx - 7.5f, cy + 1.0f, 4.0f, 6.5f, 1.2f, c);
        p.FillRoundRect(cx - 2.0f, cy - 3.5f, 4.0f, 11.0f, 1.2f, c);
        p.FillRoundRect(cx + 3.5f, cy - 7.0f, 4.0f, 14.5f, 1.2f, c);
        break;
    case 2:
        p.StrokeRoundRect(cx - 7.0f, cy - 7.0f, 14.0f, 14.0f, 3.5f, 1.5f, c);
        p.FillRoundRect(cx - 2.4f, cy - 2.4f, 4.8f, 4.8f, 1.4f, c);
        break;
    case 3:
        p.Ring(cx, cy, 7.0f, 1.4f, c);
        p.Line(cx - 6.6f, cy, cx + 6.6f, cy, 1.3f, c);
        p.Ring(cx, cy, 3.0f, 1.2f, c);
        break;
    case 4:
        // 端口：网口插槽
        p.StrokeRoundRect(cx - 7.0f, cy - 5.5f, 14.0f, 11.0f, 3.0f, 1.4f, c);
        p.FillCircle(cx - 4.2f, cy, 1.5f, c);
        p.FillCircle(cx, cy, 1.5f, c);
        p.FillCircle(cx + 4.2f, cy, 1.5f, c);
        break;
    case 5:
        p.FillCircle(cx - 5.0f, cy - 3.2f, 2.7f, c);
        p.FillCircle(cx + 5.0f, cy + 3.2f, 2.7f, c);
        p.Line(cx - 3.0f, cy - 1.8f, cx + 3.0f, cy + 1.8f, 1.4f, c);
        break;
    case 6: {
        std::vector<SDL_FPoint> pts = {
            { cx, cy - 8.0f }, { cx + 7.0f, cy - 5.0f }, { cx + 7.0f, cy + 1.0f },
            { cx, cy + 8.0f }, { cx - 7.0f, cy + 1.0f }, { cx - 7.0f, cy - 5.0f },
        };
        p.FillPolygon(pts, c);
        p.Line(cx - 3.0f, cy - 0.5f, cx - 0.8f, cy + 2.0f, 1.5f, kSidebar);
        p.Line(cx - 0.8f, cy + 2.0f, cx + 3.4f, cy - 2.6f, 1.5f, kSidebar);
        break;
    }
    case 8:
        // 诊断：心率/脉搏折线（盾牌感圆环 + 心跳）
        p.Ring(cx, cy, 7.2f, 1.4f, c);
        p.Line(cx - 4.6f, cy, cx - 2.2f, cy, 1.4f, c);
        p.Line(cx - 2.2f, cy, cx - 0.8f, cy - 3.2f, 1.4f, c);
        p.Line(cx - 0.8f, cy - 3.2f, cx + 1.0f, cy + 3.0f, 1.4f, c);
        p.Line(cx + 1.0f, cy + 3.0f, cx + 2.4f, cy, 1.4f, c);
        p.Line(cx + 2.4f, cy, cx + 4.6f, cy, 1.4f, c);
        break;
    case 9:
        // 域名：地球仪（经线 + 赤道 + 两条纬线）
        p.Ring(cx, cy, 7.2f, 1.4f, c);
        p.StrokeRoundRect(cx - 3.2f, cy - 7.0f, 6.4f, 14.0f, 3.2f, 1.2f, c);
        p.Line(cx - 6.6f, cy, cx + 6.6f, cy, 1.2f, c);
        p.Line(cx - 5.2f, cy - 3.6f, cx + 5.2f, cy - 3.6f, 1.1f, c);
        p.Line(cx - 5.2f, cy + 3.6f, cx + 5.2f, cy + 3.6f, 1.1f, c);
        break;
    case 10:
        // 联网控制：盾牌内网络节点
        p.StrokeRoundRect(cx - 6.5f, cy - 7.0f, 13.0f, 14.0f, 3.5f, 1.4f, c);
        p.FillCircle(cx, cy, 1.8f, c);
        p.Line(cx - 4.0f, cy, cx - 1.8f, cy, 1.1f, c);
        p.Line(cx + 1.8f, cy, cx + 4.0f, cy, 1.1f, c);
        p.Line(cx, cy - 4.0f, cx, cy - 1.8f, 1.1f, c);
        p.Line(cx, cy + 1.8f, cx, cy + 4.0f, 1.1f, c);
        break;
    case 11:
        // 历史：时钟 + 回环箭头
        p.Ring(cx, cy, 7.2f, 1.4f, c);
        p.Line(cx, cy - 4.2f, cx, cy, 1.4f, c);
        p.Line(cx, cy, cx + 3.2f, cy + 1.8f, 1.4f, c);
        break;
    default:
        for (int i = 0; i < 3; ++i) {
            const float y = cy - 5.0f + i * 5.0f;
            p.Line(cx - 7.0f, y, cx + 7.0f, y, 1.4f, c);
            const float kx = cx + (i == 0 ? -2.5f : (i == 1 ? 3.0f : -0.5f));
            p.FillCircle(kx, y, 2.3f, c);
        }
        break;
    }
}

// ---------------- 侧栏 / 顶栏 ----------------

void App::RenderSidebar(Painter& p, float w, float h) {
    (void)w;
    p.FillRect(0, 0, ui::kSidebarW, h, kSidebar);
    p.FillRect(ui::kSidebarW - 1.0f, 0, 1.0f, h, kBorder);

    // 应用图标：深灰圆角底 + 蓝色盾牌 + 白色流量脉冲线，与界面配色一致。
    {
        const float lx = 18.0f, ly = 20.0f, ls = 32.0f;
        p.FillRoundRect(lx, ly, ls, ls, 8.0f, kSurface2);
        p.StrokeRoundRect(lx, ly, ls, ls, 8.0f, 1.0f, kBorderHi);
        std::vector<SDL_FPoint> sh = {
            { lx + 16.0f, ly + 6.0f },  { lx + 25.0f, ly + 9.0f },  { lx + 25.0f, ly + 16.0f },
            { lx + 16.0f, ly + 26.0f }, { lx + 7.0f, ly + 16.0f },  { lx + 7.0f, ly + 9.0f },
        };
        p.FillPolygon(sh, kAccent);
        p.Line(lx + 9.0f, ly + 17.0f, lx + 13.0f, ly + 17.0f, 2.0f, Hex(0xFFFFFF));
        p.Line(lx + 13.0f, ly + 17.0f, lx + 15.0f, ly + 12.0f, 2.0f, Hex(0xFFFFFF));
        p.Line(lx + 15.0f, ly + 12.0f, lx + 18.0f, ly + 21.0f, 2.0f, Hex(0xFFFFFF));
        p.Line(lx + 18.0f, ly + 21.0f, lx + 20.0f, ly + 17.0f, 2.0f, Hex(0xFFFFFF));
        p.Line(lx + 20.0f, ly + 17.0f, lx + 23.0f, ly + 17.0f, 2.0f, Hex(0xFFFFFF));
    }
    p.DrawText(Font::Medium, "SimpleSnitch", 60.0f, 22.0f, kText);
    p.DrawText(Font::Small, p.Fit(Font::Small, TR("流量与连接监视器"), ui::kSidebarW - 68.0f), 60.0f, 42.0f, kFaint);

    static const char* const kNav[kPageCount] = { "概览", "统计", "应用", "IP",  "端口",
                                                  "连接", "规则", "设置", "诊断", "域名",
                                                  "联网控制", "历史" };
    for (int i = 0; i < kPageCount; ++i) {
        const int pg = kNavOrder[i];
        const float y = 84.0f + i * 38.0f;
        const float x = 12.0f, ww = ui::kSidebarW - 24.0f, hh = 34.0f;
        // 先处理点击再取 active：点击当帧就切页并立即高亮，不等下一次重绘。
        if (Clickable(ui::kIdNav + i, x, y, ww, hh)) {
            SwitchPage(pg);
        }
        const bool hit = Hover(x, y, ww, hh);
        // 鼠标按下当帧即高亮目标项，松开时完成切页，避免"点了没反应"的迟滞感。
        const bool active = (page_ == pg) || (in_.mouseDown && hit && pressId_ == ui::kIdNav + i);
        if (active) {
            p.FillRoundRect(x, y, ww, hh, 9.0f, kSurface2);
            p.FillRoundRect(x, y + 10.0f, 3.0f, 18.0f, 1.5f, kAccent);
        } else if (hit) {
            p.FillRoundRect(x, y, ww, hh, 9.0f, kCard);
        }
        const Color fg = active ? kText : (hit ? kText : kDim);
        DrawIcon(p, pg, x + 24.0f, y + hh * 0.5f, active ? kAccent : fg);
        const float ty = y + (hh - p.TextHeight(Font::Medium)) * 0.5f;
        p.DrawText(Font::Medium, TR(kNav[pg]), x + 44.0f, ty, fg);
    }

    const float by = h - 84.0f;
    p.FillRoundRect(12.0f, by, ui::kSidebarW - 24.0f, 64.0f, 12.0f, kCard);
    p.StrokeRoundRect(12.0f, by, ui::kSidebarW - 24.0f, 64.0f, 12.0f, 1.0f, kBorder);
    const bool ok = (model_.backendState == 0);
    const bool noPerm = (model_.backendState == 1);
    const Color dot = ok ? kAllow : (noPerm ? kWarn : kDeny);
    p.FillCircle(28.0f, by + 22.0f, 4.0f, dot);
    p.DrawText(Font::Medium, ok ? TR("防护中") : (noPerm ? TR("仅观察（未提权）") : TR("未在拦截")), 40.0f, by + 12.0f,
               kText);
    std::string sub;
    if (demo_) sub = TR("演示数据 · 界面预览");
    else if (remote_) sub = TR("后台服务 · 已连接");
    else if (model_.elevated) sub = TR("本机运行 · 管理员");
    else sub = TR("本机运行 · 普通权限");
    p.DrawText(Font::Small, sub, 20.0f, by + 38.0f, kFaint);
}

void App::RenderHeader(Painter& p, float x, float w, float h) {
    (void)h;
    static const char* const kTitle[kPageCount] = { "概览", "统计", "应用", "IP",  "端口",
                                                    "连接", "规则", "设置", "诊断", "域名",
                                                    "联网控制", "历史" };
    static const char* const kSub[kPageCount] = {
        "实时流量、速率与连接概览",
        "协议、端口与流量构成分析",
        "按应用统计的收发流量、端口与连接",
        "按目标地址统计的流量与端口",
        "按远端端口统计的流量、应用与服务用途",
        "系统当前活动 TCP 连接",
        "放行与拦截规则",
        "后台服务、流量解析、启动项与规则导入导出",
        "运行自检、后端/采集/历史库状态与数据路径",
        "按完整域名 / 主域名 / 顶级域名聚合的流量与 IP",
        "按程序设置局域网、互联网与特定 IP 联网权限",
        "长期历史趋势、每日明细与数据库治理",
    };
    const int tipPage = (page_ >= 0 && page_ < kPageCount) ? page_ : 7;
    p.DrawText(Font::Title, TR(kTitle[tipPage]), x, 20.0f, kText);
    p.DrawText(Font::Small, TR(kSub[tipPage]), x, 50.0f, kFaint);
    // 定时/条件模式接管提示：当前模式由某条规则覆盖时在标题下明确标出。
    if (model_.schedActive) {
        const std::string t = std::string(TR("当前由「")) + model_.schedName + TR("」接管 → ") +
                              ModeName(model_.schedMode >= 0 ? model_.schedMode : model_.mode) +
                              TR(" · 网络环境：") + TR(NetEnvLabel(static_cast<int>(model_.netEnv)));
        const float avail = std::max(120.0f, w - x - 24.0f);
        const std::string shown = p.Fit(Font::Small, t, avail);
        const float tw = p.TextWidth(Font::Small, shown);
        p.FillRoundRect(x, 62.0f, tw + 26.0f, 18.0f, 9.0f, WithA(kAccent, 34));
        p.FillCircle(x + 10.0f, 71.0f, 3.0f, kAccent);
        p.DrawText(Font::Small, shown, x + 18.0f, 64.0f, kText);
    }

    const float right = w - 24.0f;
    const float bw = 52.0f, bh = 32.0f, by = 24.0f;
    if (model_.paused) {
        if (Button(p, ui::kIdPause, right - bw, by, bw, bh, TR("继续"), kWarn, kOnWarn, false)) {
            TogglePause();
        }
    } else {
        if (Button(p, ui::kIdPause, right - bw, by, bw, bh, TR("暂停"), kText, kDim, true)) {
            TogglePause();
        }
    }
    const float ex = right - bw - 8.0f - bw;
    if (model_.emergencyLeftSec > 0) {
        char lab[24];
        std::snprintf(lab, sizeof(lab), "%s %d", TR("解除").c_str(), model_.emergencyLeftSec);
        if (Button(p, ui::kIdEmergency, ex, by, bw, bh, lab, kWarn, kOnWarn, false)) Emergency();
    } else {
        if (Button(p, ui::kIdEmergency, ex, by, bw, bh, TR("应急"), kWarn, kWarn, true)) Emergency();
    }
    const std::string modeLabel = ModeName(model_.mode);
    float mw = p.TextWidth(Font::Medium, modeLabel) + 52.0f;
    if (mw < 126.0f) mw = 126.0f;
    const float mx = ex - 8.0f - mw;
    modeBtnX_ = mx;
    modeBtnY_ = by;
    modeBtnW_ = mw;
    modeBtnH_ = bh;
    const bool mhit = Hover(mx, by, mw, bh);
    if (Clickable(ui::kIdModeBtn, mx, by, mw, bh)) modeOpen_ = !modeOpen_;
    p.FillRoundRect(mx, by, mw, bh, 8.0f, modeOpen_ ? kSurface2 : (mhit ? kCardHover : kCard));
    p.StrokeRoundRect(mx, by, mw, bh, 8.0f, 1.0f, modeOpen_ ? kAccent : (mhit ? kBorderHi : kBorder));
    p.FillCircle(mx + 15.0f, by + bh * 0.5f, 3.2f,
                 model_.mode == 1 ? kAllow : (model_.mode == 2 ? kDeny : (model_.mode == 3 ? kAccent : kWarn)));
    const float mty = by + (bh - p.TextHeight(Font::Medium)) * 0.5f;
    p.DrawText(Font::Medium, modeLabel, mx + 26.0f, mty, kText);
    const float ax = mx + mw - 16.0f, ay = by + bh * 0.5f - 1.0f;
    p.Line(ax - 4.0f, ay - 1.5f, ax, ay + 2.5f, 1.5f, kDim);
    p.Line(ax, ay + 2.5f, ax + 4.0f, ay - 1.5f, 1.5f, kDim);

    const bool ok = (model_.backendState == 0);
    const bool noPerm = (model_.backendState == 1);
    const std::string stext = ok ? TR("防护中") : (noPerm ? TR("仅观察") : TR("未拦截"));
    const Color scol = ok ? kAllow : (noPerm ? kWarn : kDeny);
    const float sw = p.TextWidth(Font::Small, stext) + 34.0f;
    const float sx = mx - 10.0f - sw;
    p.FillRoundRect(sx, by + 2.0f, sw, 28.0f, 14.0f, WithA(scol, 30));
    p.FillCircle(sx + 14.0f, by + 16.0f, 3.2f, scol);
    p.DrawText(Font::Small, stext, sx + 24.0f, by + 8.0f, scol);
}

void App::RenderModePopup(Painter& p, float x, float y, float w) {
    const int n = 5;
    const float rowH = 48.0f;
    const float h = n * rowH + 12.0f;
    static const char* const kDesc[5] = {
        "未命中规则的连接弹窗询问；命中的规则按规则执行",
        "未命中规则的连接默认放行；命中的规则按规则执行（黑名单）",
        "未命中规则的连接默认拒绝；命中的规则按规则执行",
        "只统计不拦截，所有连接按放行处理",
        "不拦截任何连接，仅保留流量统计",
    };
    // 底层按钮已屏蔽输入，点击弹窗或触发按钮以外的任意位置都直接收起。
    if (in_.pressed && !Hover(x, y, w, h)) {
        modeOpen_ = false;
        return;
    }
    p.FillRoundRect(x, y + 3.0f, w, h, 12.0f, kShadow);
    p.FillRoundRect(x, y, w, h, 12.0f, kCard);
    p.StrokeRoundRect(x, y, w, h, 12.0f, 1.0f, kBorderHi);
    for (int i = 0; i < n; ++i) {
        const float ry = y + 6.0f + i * rowH;
        const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
        if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, kSurface2);
        if (Clickable(ui::kIdModeOpt + i, x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
            DoSetMode(i);
            modeOpen_ = false;
        }
        const Color dot = i == 1 ? kAllow : (i == 2 ? kDeny : (i == 3 ? kAccent : kWarn));
        p.FillCircle(x + 22.0f, ry + 16.0f, 3.2f, dot);
        p.DrawText(Font::Medium, ModeName(i), x + 34.0f, ry + 6.0f, i == model_.mode ? kText : kDim);
        // 模式语义说明：切换后会真正发生什么（默认动作 / 规则是否生效 / 是否弹窗）。
        p.DrawText(Font::Small, p.Fit(Font::Small, TR(kDesc[i]), w - 66.0f), x + 34.0f, ry + 25.0f, kFaint);
        if (i == model_.mode) {
            p.FillCircle(x + w - 18.0f, ry + 15.0f, 3.0f, kAccent);
        }
    }
}

// ---------------- 主渲染 ----------------

void App::Render(Painter* p, float w, float h) {
    p_ = p;
    w_ = w;
    h_ = h;
    colRegTable_ = nullptr;  // 本帧未渲染主表时清掉表头登记，避免其它页面误命中旧区域
    pathTip_.clear();
    PumpIcons();
    hand_ = false;
    resize_ = false;
    colHotX_ = -1.0f;
    hoverId_ = 0;
    hoverTarget_ = CtxTarget();
    // hover 过渡步长（120ms 走完）：按真实帧间隔折算，只影响本帧绘制的控件。
    {
        const std::uint64_t dt = (animFrameMs_ != 0 && now_ > animFrameMs_) ? (now_ - animFrameMs_) : 16ull;
        animFrameMs_ = now_;
        animStep_ = dt >= 120ull ? 1.0f : static_cast<float>(dt) / 120.0f;
    }

    // 引导/弹窗/下拉打开时：底层页面与导航只绘制、不接收输入（点击/滚轮），
    // 渲染最上层弹窗前再恢复真实输入，避免弹窗点击穿透到下层控件。
    const bool obActive = OnboardingActive();
    const bool modalLayer = limitOpen_ || quotaOpen_ || schedOpen_ || netModalOpen_ || ctxOpen_ ||
                            paletteOpen_ || modeOpen_ || dropOpen_ != 0 || calOpen_ || colMenuOpen_ ||
                            !model_.prompts.empty() || demoPrompt_;
    const bool shieldBase = obActive || modalLayer;
    const UiInput frameIn = in_;
    if (shieldBase) {
        in_.pressed = false;
        in_.released = false;
        in_.mouseDown = false;
        in_.wheel = 0.0f;
    }

    p->Clear(kBg);
    RenderSidebar(*p, w, h);
    const float x0 = ui::kSidebarW + 28.0f;
    const float cw = w - x0 - 24.0f;
    RenderHeader(*p, x0, w, h);

    bannerShown_ = false;
    bannerGood_ = false;
    if (serviceMismatch_) {
        bannerShown_ = true;
        bannerText_ = TR("后台服务版本与界面不一致：请在设置页重新点击「安装并启动服务」以更新服务");
    } else if (remote_ && !client_.Connected()) {
        bannerShown_ = true;
        bannerText_ = TR("后台服务未连接，正在重试…（请确认 SimpleSnitch 服务已启动）");
    } else if (model_.backendState != 0) {
        bannerShown_ = true;
        std::string t = TR("未在拦截：");
        t += BackendHint(model_.backendState);
        if (model_.backendState == 1) {
            t += model_.serviceMode ? TR("；后台服务当前没有管理员权限，请以管理员身份重启服务")
                                    : TR("；安装后台服务后界面可以普通权限运行");
        }
        if (!model_.backendError.empty() && model_.backendState != 1) t += "（" + model_.backendError + "）";
        bannerText_ = t;
    } else if (!model_.trafficError.empty()) {
        bannerShown_ = true;
        bannerText_ = TR("流量采集不可用：") + model_.trafficError +
                      (model_.serviceMode ? std::string() : TR("；安装后台服务后界面可免提权查看流量"));
    }
    if (bannerShown_) {
        const float bx = x0, by = 82.0f, bw = cw, bh = 34.0f;
        const Color bc = kDeny;
        p->FillRoundRect(bx, by, bw, bh, 10.0f, WithA(bc, 24));
        p->StrokeRoundRect(bx, by, bw, bh, 10.0f, 1.0f, WithA(bc, 80));
        p->FillCircle(bx + 16.0f, by + bh * 0.5f, 3.2f, bc);
        const std::string t = p->Fit(Font::Small, bannerText_, bw - 44.0f);
        p->DrawText(Font::Small, t, bx + 28.0f, by + (bh - p->TextHeight(Font::Small)) * 0.5f,
                    kBannerText);
        contentY_ = 128.0f;
    } else {
        contentY_ = 88.0f;
    }
    const float ch = h - contentY_ - 18.0f;

    tipKind_ = 0;  // 每帧由列表页的悬浮单元格重新设置
    switch (page_) {
    case 0: RenderOverview(*p, x0, contentY_, cw, ch); break;
    case 1: RenderStatsV2(*p, x0, contentY_, cw, ch); break;
    case 2:
        if (detailKind_ == 1) RenderAppDetail(*p, x0, contentY_, cw - 16.0f, ch);
        else RenderApps(*p, x0, contentY_, cw, ch);
        break;
    case 3:
        if (detailKind_ == 2) RenderIpDetail(*p, x0, contentY_, cw - 16.0f, ch);
        else RenderTargets(*p, x0, contentY_, cw, ch);
        break;
    case 4:
        if (detailKind_ == 3) RenderPortDetail(*p, x0, contentY_, cw - 16.0f, ch);
        else RenderPorts(*p, x0, contentY_, cw, ch);
        break;
    case 5: RenderConnections(*p, x0, contentY_, cw, ch); break;
    case 6: RenderRules(*p, x0, contentY_, cw, ch); break;
    case 7: RenderSettings(*p, x0, contentY_, cw, ch); break;
    case 8: RenderDiagnostics(*p, x0, contentY_, cw, ch); break;
    case 9: RenderDomains(*p, x0, contentY_, cw, ch); break;
    case 10: RenderNetControl(*p, x0, contentY_, cw, ch); break;
    case 11: RenderHistory(*p, x0, contentY_, cw, ch); break;
    default: RenderSettings(*p, x0, contentY_, cw, ch); break;
    }

    if (obActive) tipKind_ = 0;  // 引导打开时不显示被遮住的悬浮明细
    if (!obActive && modalLayer) {
        tipKind_ = 0;
        pathTip_.clear();
        hoverId_ = 0;
        hand_ = false;
        in_ = frameIn;  // 恢复真实输入供最上层弹窗交互
    }
    RenderHoverTip(*p);
    if (!pathTip_.empty() && tipKind_ == 0) RenderPathTip(*p);
    if (dropOpen_ != 0) RenderDropPopup(*p);
    if (calOpen_) RenderCalPopup(*p);
    if (modeOpen_) RenderModePopup(*p, modeBtnX_, modeBtnY_ + modeBtnH_ + 6.0f, modeBtnW_);
    RenderLimitModal(*p, w, h);
    RenderQuotaModal(*p, w, h);
    RenderSchedModal(*p, w, h);
    RenderNetModal(*p, w, h);
    RenderContextMenu(*p, w, h);
    if (colMenuOpen_) RenderColMenu(*p);
    RenderPromptModal(*p, w, h);
    RenderPalette(*p, w, h);
    if (obActive) {
        in_ = frameIn;  // 恢复真实输入供引导弹窗交互（pressId_ 保留，抬起帧才能判定点击）
        hoverId_ = 0;
        hand_ = false;
    }
    // 引导弹窗位于最上层；Toast 最后绘制，保证 UAC 取消/设置反馈在引导上方可见。
    if (obActive) RenderOnboarding(*p, w, h);
    RenderToast(*p, w, h);
    if (in_.released) pressId_ = 0;
    in_.pressed = false;
    in_.released = false;
    in_.wheel = 0.0f;
}

// ---------------- 弹窗 / Toast ----------------

void App::RenderContextMenu(Painter& p, float w, float h) {
    if (!ctxOpen_ || ctxTarget_.kind == 0) return;
    struct Item {
        int action;
        const char* label;
        bool danger;
    };
    std::vector<Item> items;
    if (ctxTarget_.kind == 1) items.push_back({ 0, "查看详情", false });
    else if (ctxTarget_.kind == 2) items.push_back({ 0, "查看详情", false });
    items.push_back({ 1, "限速设置…", false });
    items.push_back({ 2, "禁止联网", true });
    items.push_back({ 8, "新建允许规则", false });
    if (ctxTarget_.kind == 1) items.push_back({ 9, "查看该应用全部连接", false });
    if (ctxTarget_.kind == 1 || ctxTarget_.kind == 2) items.push_back({ 10, "设置流量配额", false });
    items.push_back({ -1, "", false });
    items.push_back({ 3, "仅显示此项", false });
    items.push_back({ 4, "排除此项", false });
    bool hasFilter = !appFilterInc_.empty() || !appFilterExc_.empty() || !ipFilterInc_.empty() ||
                     !ipFilterExc_.empty() || !portFilterInc_.empty() || !portFilterExc_.empty();
    if (hasFilter) items.push_back({ 5, "清除筛选", false });
    items.push_back({ -1, "", false });
    items.push_back({ 6, "复制", false });
    if (ctxTarget_.kind == 1 && !ctxTarget_.path.empty())
        items.push_back({ 7, "在资源管理器中显示", false });

    const float rowH = 32.0f;
    const float mw = 210.0f;
    int rows = 0, seps = 0;
    for (const Item& it : items) {
        if (it.action == -1) ++seps;
        else ++rows;
    }
    const float mh = 8.0f * static_cast<float>(seps) + 4.0f;
    const float totalH = static_cast<float>(rows) * rowH + mh;
    float mx = ctxX_;
    float my = ctxY_;
    if (mx + mw > w - 8.0f) mx = w - mw - 8.0f;
    if (my + totalH > h - 8.0f) my = h - totalH - 8.0f;
    if (mx < 8.0f) mx = 8.0f;
    if (my < 8.0f) my = 8.0f;
    if (in_.pressed && !Hover(mx, my, mw, totalH)) {
        ctxOpen_ = false;
        return;
    }
    p.FillRoundRect(mx, my + 3.0f, mw, totalH, 10.0f, kShadow);
    p.FillRoundRect(mx, my, mw, totalH, 10.0f, kCard);
    p.StrokeRoundRect(mx, my, mw, totalH, 10.0f, 1.0f, kBorderHi);
    float ry = my + 6.0f;
    int idx = 0;
    for (const Item& it : items) {
        if (it.action == -1) {
            p.FillRect(mx + 12.0f, ry + 4.0f, mw - 24.0f, 1.0f, WithA(kBorder, 170));
            ry += 8.0f;
            continue;
        }
        const bool hit = Hover(mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f);
        if (hit) p.FillRoundRect(mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f, 7.0f, kSurface2);
        if (Clickable(ui::kIdCtxMenu + idx, mx + 4.0f, ry, mw - 8.0f, rowH - 2.0f)) {
            const CtxTarget t = ctxTarget_;
            ctxOpen_ = false;
            switch (it.action) {
            case 0:
                if (t.kind == 1) OpenAppDetail(t.key);
                else if (t.kind == 2) OpenIpDetail(t.key);
                break;
            case 1: {
                std::uint32_t rx = 0, tx = 0, hits = 0;
                for (const LimitRow& lr : limitsList_) {
                    if (lr.kind == (t.kind == 1 ? 0 : (t.kind == 2 ? 1 : 2)) && lr.key == t.key) {
                        rx = lr.rx;
                        tx = lr.tx;
                        hits = lr.hits;
                        break;
                    }
                }
                OpenLimitDialog(t.kind == 1 ? 0 : (t.kind == 2 ? 1 : 2), t.key, t.label, rx, tx, hits);
                break;
            }
            case 2: DoDenyRule(t); break;
            case 8: DoAllowRule(t); break;
            case 10: {
                // 预填该对象已有的配额（应用按路径、目标按 IP），没有则新建。
                const int qk = (t.kind == 1) ? 0 : 1;
                const std::string key = (t.kind == 1) ? (t.path.empty() ? t.key : t.path) : t.key;
                auto sameKey = [&](const std::string& a, const std::string& b) {
                    if (a.size() != b.size()) return false;
                    for (std::size_t i = 0; i < a.size(); ++i) {
                        if (std::tolower(static_cast<unsigned char>(a[i])) !=
                            std::tolower(static_cast<unsigned char>(b[i])))
                            return false;
                    }
                    return true;
                };
                std::uint64_t day = 0, month = 0;
                int act = 0;
                bool en = true;
                for (const QuotaRow& q : quotasList_) {
                    if (q.kind == qk && sameKey(q.key, key)) {
                        day = q.day;
                        month = q.month;
                        act = q.action;
                        en = q.enabled;
                        break;
                    }
                }
                DoGetQuotas();  // 后台刷新一次，避免用过期列表预填
                OpenQuotaDialog(qk, key, t.label, day, month, act, en);
                break;
            }
            case 9: {
                // 跳到连接页并按该应用名筛选（连接页搜索框大小写不敏感子串匹配）。
                const std::string name = t.label.empty() ? t.key : t.label;
                SwitchPage(5);
                searchConns_ = name;
                connsScroll_ = 0.0f;
                break;
            }
            case 3:
                if (t.kind == 1) {
                    appFilterInc_ = t.label;
                    appFilterExc_.clear();
                } else if (t.kind == 2) {
                    ipFilterInc_ = t.label;
                    ipFilterExc_.clear();
                } else {
                    portFilterInc_ = t.label;
                    portFilterExc_.clear();
                }
                break;
            case 4:
                if (t.kind == 1) appFilterExc_ = t.label;
                else if (t.kind == 2) ipFilterExc_ = t.label;
                else portFilterExc_ = t.label;
                break;
            case 5:
                appFilterInc_.clear();
                appFilterExc_.clear();
                ipFilterInc_.clear();
                ipFilterExc_.clear();
                portFilterInc_.clear();
                portFilterExc_.clear();
                break;
            case 6: {
                const std::string text = t.label.empty() ? t.key : t.label;
                if (SDL_SetClipboardText(text.c_str())) Toast(TR("已复制到剪贴板"));
                else Toast(TR("复制失败：无法写入剪贴板"));
                break;
            }
            case 7: {
                // explorer /select,"<path>" 打开文件所在目录并选中该 exe。
                const std::wstring wp = ToWide(t.path);
                if (wp.empty()) break;
                const std::wstring args = L"/select,\"" + wp + L"\"";
                const HINSTANCE r = ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(),
                                                  nullptr, SW_SHOWNORMAL);
                if (reinterpret_cast<INT_PTR>(r) <= 32)
                    Toast(TR("无法打开资源管理器"));
                break;
            }
            default: break;
            }
            return;
        }
        p.DrawText(Font::Body, TR(it.label), mx + 16.0f, ry + (rowH - 2.0f - p.TextHeight(Font::Body)) * 0.5f,
                   it.danger ? kDeny : kText);
        ry += rowH;
        ++idx;
    }
}

void App::RenderLimitModal(Painter& p, float w, float h) {
    if (!limitOpen_) return;
    const float pw = 440.0f, ph = 300.0f;
    const float x = (w - pw) * 0.5f;
    const float y = std::max(40.0f, (h - ph) * 0.5f - 20.0f);
    if (in_.pressed && !Hover(x, y, pw, ph)) {
        limitOpen_ = false;
        focusId_ = 0;
        return;
    }
    p.FillRect(0, 0, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, pw, ph, 16.0f, kShadow);
    p.FillRoundRect(x, y, pw, ph, 16.0f, kCard);
    p.StrokeRoundRect(x, y, pw, ph, 16.0f, 1.0f, kBorderHi);

    const float px = x + 24.0f;
    float cy = y + 20.0f;
    p.DrawText(Font::Medium, TR("限速设置"), px, cy, kText);
    cy += 28.0f;
    p.DrawText(Font::Small, p.Fit(Font::Small, limitName_, pw - 48.0f), px, cy, kFaint);
    if (limitHits_ > 0) {
        char hb[64];
        std::snprintf(hb, sizeof(hb), "%s %u", TR("本次会话已触发限速").c_str(), limitHits_);
        p.DrawTextRight(Font::Small, hb, x + pw - 24.0f, cy, kWarn);
    }
    cy += 26.0f;

    p.DrawText(Font::Small, TR("下载限速（KB/s，留空或 0 表示不限）"), px, cy, kDim);
    cy += 20.0f;
    TextField(p, ui::kIdLimitRx, px, cy, pw - 48.0f, 34.0f, &limitRxBuf_, TR("例如 1024"));
    cy += 44.0f;
    p.DrawText(Font::Small, TR("上传限速（KB/s，留空或 0 表示不限）"), px, cy, kDim);
    cy += 20.0f;
    TextField(p, ui::kIdLimitTx, px, cy, pw - 48.0f, 34.0f, &limitTxBuf_, TR("例如 256"));
    cy += 42.0f;
    p.DrawText(Font::Small, TR("超限时临时拦截该程序连接以压低平均速率；上限 1048576 KB/s。"), px, cy, kFaint);
    cy += 26.0f;

    auto parseK = [](const std::string& s) -> std::uint32_t {
        std::uint64_t v = 0;
        for (char c : s) {
            if (c < '0' || c > '9') continue;
            v = v * 10 + static_cast<std::uint64_t>(c - '0');
            if (v > 1048576ull) {
                v = 1048576ull;
                break;
            }
        }
        return static_cast<std::uint32_t>(v);
    };

    const float bwid = (pw - 48.0f - 16.0f) / 3.0f;
    if (Button(p, ui::kIdLimitSave, px, cy, bwid, 36.0f, TR("保存限速"), kAccent, kOnAccent)) {
        const std::string key = limitKey_;
        DoSetLimit(limitKind_, key, parseK(limitRxBuf_), parseK(limitTxBuf_));
        limitOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdLimitClear, px + bwid + 8.0f, cy, bwid, 36.0f, TR("取消限速"), kDeny, kDeny, true)) {
        const std::string key = limitKey_;
        DoSetLimit(limitKind_, key, 0, 0);
        limitOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdLimitCancel, px + (bwid + 8.0f) * 2.0f, cy, bwid, 36.0f, TR("取消"), kSurface2, kText)) {
        limitOpen_ = false;
        focusId_ = 0;
        return;
    }
}

// ---------------- 流量配额弹窗 ----------------

void App::RenderQuotaModal(Painter& p, float w, float h) {
    if (!quotaOpen_) return;
    // 窄窗口 / 200% 缩放下弹窗不出界：宽度随窗口收缩。
    const float pw = std::min(460.0f, std::max(300.0f, w - 40.0f));
    const float ph = 336.0f;
    const float x = (w - pw) * 0.5f;
    const float y = std::max(8.0f, (h - ph) * 0.5f - 10.0f);
    if (in_.pressed && !Hover(x, y, pw, ph)) {
        quotaOpen_ = false;
        focusId_ = 0;
        return;
    }
    p.FillRect(0, 0, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, pw, ph, 16.0f, kShadow);
    p.FillRoundRect(x, y, pw, ph, 16.0f, kCard);
    p.StrokeRoundRect(x, y, pw, ph, 16.0f, 1.0f, kBorderHi);

    const float px = x + 24.0f;
    const float fw = pw - 48.0f;
    float cy = y + 18.0f;
    p.DrawText(Font::Medium, TR("流量配额"), px, cy, kText);
    cy += 26.0f;
    p.DrawText(Font::Small, p.Fit(Font::Small, quotaNew_ ? TR("新建配额：填写应用路径或目标 IP")
                                                         : quotaName_, fw),
               px, cy, kFaint);
    cy += 24.0f;

    auto chip = [&](int id, float bx, float by, float bw, const char* label, bool sel) {
        const bool hit = Hover(bx, by, bw, 28.0f);
        if (hit) hand_ = true;
        const bool clicked = Clickable(id, bx, by, bw, 28.0f);
        p.FillRoundRect(bx, by, bw, 28.0f, 8.0f, sel ? kAccent : (hit ? kSurface2 : kCard));
        if (!sel) p.StrokeRoundRect(bx, by, bw, 28.0f, 8.0f, 1.0f, kBorder);
        p.DrawTextCenter(Font::Small, TR(label), bx + bw * 0.5f, by + (28.0f - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? kOnAccent : kDim);
        return clicked;
    };

    p.DrawText(Font::Small, TR("类型"), px, cy + 6.0f, kDim);
    if (quotaNew_) {
        if (chip(ui::kIdQuotaKind + 0, px + 44.0f, cy, 72.0f, "应用", quotaKind_ == 0)) quotaKind_ = 0;
        if (chip(ui::kIdQuotaKind + 1, px + 124.0f, cy, 84.0f, "目标 IP", quotaKind_ == 1)) quotaKind_ = 1;
    } else {
        // 编辑态锁定类型与对象：改 key 会另存一条、旧的残留在库里。
        p.DrawText(Font::Small, TR(quotaKind_ == 0 ? "应用" : "目标 IP"), px + 44.0f, cy + 6.0f, kText);
    }
    cy += 36.0f;

    p.DrawText(Font::Small, TR("对象（应用路径 / 目标 IP）"), px, cy, kDim);
    cy += 19.0f;
    if (quotaNew_) {
        TextField(p, ui::kIdQuotaKey, px, cy, fw, 32.0f, &quotaKey_,
                  quotaKind_ == 0 ? TR("例如 C:\\Program Files\\App\\app.exe") : TR("例如 1.2.3.4"), false);
    } else {
        p.DrawText(Font::Small, p.Fit(Font::Small, quotaKey_, fw), px, cy + 8.0f, kText);
    }
    cy += 40.0f;

    p.DrawText(Font::Small, TR("每日上限（MB，0 或留空 = 不限）"), px, cy, kDim);
    cy += 19.0f;
    TextField(p, ui::kIdQuotaDay, px, cy, fw, 32.0f, &quotaDayBuf_, TR("例如 1024"), false);
    cy += 40.0f;

    p.DrawText(Font::Small, TR("每月上限（MB，0 或留空 = 不限）"), px, cy, kDim);
    cy += 19.0f;
    TextField(p, ui::kIdQuotaMonth, px, cy, fw, 32.0f, &quotaMonthBuf_, TR("例如 10240"), false);
    cy += 40.0f;

    p.DrawText(Font::Small, TR("超限动作"), px, cy + 6.0f, kDim);
    if (chip(ui::kIdQuotaAct + 0, px + 64.0f, cy, 84.0f, "静默拒绝", quotaAction_ == 0)) quotaAction_ = 0;
    if (chip(ui::kIdQuotaAct + 1, px + 156.0f, cy, 72.0f, "仅告警", quotaAction_ == 1)) quotaAction_ = 1;
    // 启用开关：停用的配额不参与判定，但必须能从界面恢复。
    if (chip(ui::kIdQuotaEnable, px + 244.0f, cy, 84.0f, "启用", quotaEnabled_)) quotaEnabled_ = !quotaEnabled_;
    cy += 38.0f;

    auto parseMb = [](const std::string& s) -> std::uint64_t {
        std::uint64_t v = 0;
        for (char c : s) {
            if (c < '0' || c > '9') continue;
            v = v * 10 + static_cast<std::uint64_t>(c - '0');
            if (v > 1048576ull) {  // 1 TiB / 1 MiB = 1048576 MB
                v = 1048576ull;
                break;
            }
        }
        return v * 1024ull * 1024ull;
    };

    const float bwid = (fw - 16.0f) / 3.0f;
    if (Button(p, ui::kIdQuotaSave, px, cy, bwid, 34.0f, TR("保存配额"), kAccent, kOnAccent)) {
        const std::string key = TrimStr(quotaKey_);
        DoSetQuota(quotaKind_, key, parseMb(quotaDayBuf_), parseMb(quotaMonthBuf_), quotaAction_, quotaEnabled_);
        quotaOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdQuotaDel, px + bwid + 8.0f, cy, bwid, 34.0f, TR("删除配额"), kDeny, kDeny, true)) {
        if (!quotaNew_) {
            // 协议：两者皆 0 且 enabled=false = 删除。新建态没有可删对象，直接关闭。
            DoSetQuota(quotaKind_, TrimStr(quotaKey_), 0, 0, quotaAction_, false);
        }
        quotaOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdQuotaCancel, px + (bwid + 8.0f) * 2.0f, cy, bwid, 34.0f, TR("取消"), kSurface2, kText)) {
        quotaOpen_ = false;
        focusId_ = 0;
        return;
    }
}

// ---------------- 定时 / 条件模式弹窗 ----------------

void App::RenderSchedModal(Painter& p, float w, float h) {
    if (!schedOpen_) return;
    const float pw = std::min(480.0f, std::max(300.0f, w - 40.0f));
    const float ph = 380.0f;
    const float x = (w - pw) * 0.5f;
    const float y = std::max(8.0f, (h - ph) * 0.5f - 10.0f);
    if (in_.pressed && !Hover(x, y, pw, ph)) {
        schedOpen_ = false;
        focusId_ = 0;
        return;
    }
    p.FillRect(0, 0, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, pw, ph, 16.0f, kShadow);
    p.FillRoundRect(x, y, pw, ph, 16.0f, kCard);
    p.StrokeRoundRect(x, y, pw, ph, 16.0f, 1.0f, kBorderHi);

    const float px = x + 24.0f;
    const float fw = pw - 48.0f;
    float cy = y + 18.0f;
    p.DrawText(Font::Medium, schedIndex_ < 0 ? TR("新建定时规则") : TR("编辑定时规则"), px, cy, kText);
    cy += 26.0f;
    p.DrawText(Font::Small, p.Fit(Font::Small, TR("命中条件时临时覆盖全局模式，条件不满足后自动恢复原模式。"), fw),
               px, cy, kFaint);
    cy += 24.0f;

    auto chip = [&](int id, float bx, float by, float bw, const char* label, bool sel) {
        const bool hit = Hover(bx, by, bw, 28.0f);
        if (hit) hand_ = true;
        const bool clicked = Clickable(id, bx, by, bw, 28.0f);
        p.FillRoundRect(bx, by, bw, 28.0f, 8.0f, sel ? kAccent : (hit ? kSurface2 : kCard));
        if (!sel) p.StrokeRoundRect(bx, by, bw, 28.0f, 8.0f, 1.0f, kBorder);
        p.DrawTextCenter(Font::Small, TR(label), bx + bw * 0.5f, by + (28.0f - p.TextHeight(Font::Small)) * 0.5f,
                         sel ? kOnAccent : kDim);
        return clicked;
    };

    p.DrawText(Font::Small, TR("规则名称"), px, cy, kDim);
    cy += 19.0f;
    TextField(p, ui::kIdSchedName, px, cy, fw, 32.0f, &schedNameBuf_, TR("例如 工作时间只观察"), false);
    cy += 40.0f;

    p.DrawText(Font::Small, TR("目标模式"), px, cy, kDim);
    cy += 19.0f;
    {
        static const char* const kMode[5] = { "弹窗询问", "静默放行", "静默拒绝", "只观察", "关闭" };
        const float bw = (fw - 4.0f * 6.0f) / 5.0f;
        for (int i = 0; i < 5; ++i) {
            if (chip(ui::kIdSchedMode + i, px + i * (bw + 6.0f), cy, bw, kMode[i], schedModeSel_ == i)) {
                schedModeSel_ = i;
            }
        }
    }
    cy += 36.0f;

    p.DrawText(Font::Small, TR("星期（可多选）"), px, cy, kDim);
    cy += 19.0f;
    {
        static const char* const kDay[7] = { "一", "二", "三", "四", "五", "六", "日" };
        const float bw = (fw - 6.0f * 6.0f) / 7.0f;
        for (int i = 0; i < 7; ++i) {
            if (chip(ui::kIdSchedDay + i, px + i * (bw + 6.0f), cy, bw, kDay[i], (schedDays_ >> i) & 1u)) {
                schedDays_ ^= (1u << i);
                if (schedDays_ == 0) schedDays_ = 0x7F;  // 全不选等价于每天
            }
        }
    }
    cy += 36.0f;

    p.DrawText(Font::Small, TR("起止时间（HH:MM，结束早于开始表示跨午夜）"), px, cy, kDim);
    cy += 19.0f;
    {
        const float hw = (fw - 10.0f) * 0.5f;
        TextField(p, ui::kIdSchedStart, px, cy, hw, 32.0f, &schedStartBuf_, TR("09:00"), false);
        TextField(p, ui::kIdSchedEnd, px + hw + 10.0f, cy, hw, 32.0f, &schedEndBuf_, TR("18:00"), false);
    }
    cy += 40.0f;

    p.DrawText(Font::Small, TR("网络环境"), px, cy, kDim);
    cy += 19.0f;
    {
        static const char* const kNet[4] = { "不限", "有线", "无线", "VPN" };
        const float bw = (fw - 3.0f * 6.0f) / 4.0f;
        for (int i = 0; i < 4; ++i) {
            if (chip(ui::kIdSchedNet + i, px + i * (bw + 6.0f), cy, bw, kNet[i], schedNet_ == i)) schedNet_ = i;
        }
    }
    cy += 38.0f;

    p.DrawText(Font::Small, TR("启用该规则"), px, cy + 6.0f, kDim);
    {
        bool on = schedEnabled_;
        bool chg = false;
        Toggle(p, ui::kIdSchedEnable, px + 100.0f, cy + 5.0f, on, &chg);
        if (chg) schedEnabled_ = !on;
    }
    cy += 40.0f;

    auto parseHm = [](const std::string& s, int def) -> int {
        const std::size_t c = s.find(':');
        if (c == std::string::npos || c == 0 || c + 1 >= s.size()) return def;
        int hh = 0, mm = 0;
        for (std::size_t i = 0; i < c; ++i) {
            if (s[i] < '0' || s[i] > '9') return def;
            hh = hh * 10 + (s[i] - '0');
        }
        for (std::size_t i = c + 1; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') return def;
            mm = mm * 10 + (s[i] - '0');
        }
        if (hh > 23 || mm > 59) return def;
        return hh * 60 + mm;
    };

    const float bwid = (fw - 16.0f) / 3.0f;
    if (Button(p, ui::kIdSchedSave, px, cy, bwid, 34.0f, TR("保存规则"), kAccent, kOnAccent)) {
        SchedRow r;
        r.name = TrimStr(schedNameBuf_);
        if (r.name.empty()) r.name = TR("未命名规则");
        r.enabled = schedEnabled_;
        r.mode = schedModeSel_;
        r.days = schedDays_ == 0 ? 0x7Fu : schedDays_;
        r.startMin = parseHm(schedStartBuf_, 0);
        r.endMin = parseHm(schedEndBuf_, 0);
        r.net = schedNet_;
        if (schedIndex_ >= 0 && schedIndex_ < static_cast<int>(schedList_.size())) {
            schedList_[static_cast<std::size_t>(schedIndex_)] = r;
        } else if (schedList_.size() < 16) {  // 与 core 侧上限一致
            schedList_.push_back(r);
        } else {
            Toast(TR("定时规则最多 16 条"));
        }
        PushSchedules();
        schedOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdSchedDel, px + bwid + 8.0f, cy, bwid, 34.0f, TR("删除规则"), kDeny, kDeny, true)) {
        if (schedIndex_ >= 0 && schedIndex_ < static_cast<int>(schedList_.size())) {
            schedList_.erase(schedList_.begin() + schedIndex_);
            PushSchedules();
        }
        schedOpen_ = false;
        focusId_ = 0;
        return;
    }
    if (Button(p, ui::kIdSchedCancel, px + (bwid + 8.0f) * 2.0f, cy, bwid, 34.0f, TR("取消"), kSurface2, kText)) {
        schedOpen_ = false;
        focusId_ = 0;
        return;
    }
}

void App::OpenPalette() {
    paletteOpen_ = true;
    paletteQuery_.clear();
    paletteSel_ = 0;
    focusId_ = ui::kIdPalette;
    modeOpen_ = false;
    ctxOpen_ = false;
    limitOpen_ = false;
}

void App::ClosePalette() {
    paletteOpen_ = false;
    if (focusId_ == ui::kIdPalette) focusId_ = 0;
}

std::vector<App::PaletteItem> App::PaletteItems() const {
    std::vector<PaletteItem> out;
    const std::string& q = paletteQuery_;
    auto cmd = [&](const std::string& title, const std::string& sub, const std::string& key) {
        if (!q.empty() && !Contains(title, q) && !Contains(sub, q) && !Contains(key, q)) return;
        out.push_back(PaletteItem{ title, sub, 0, key });
    };
    cmd(TR("暂停 / 继续防护"), model_.paused ? TR("当前：已暂停") : TR("当前：防护中"), "pause");
    cmd(TR("静默模式（不弹窗）"), silent_ ? TR("当前：已开启") : TR("当前：已关闭"), "silent");
    cmd(TR("应急放行 30 秒"), TR("临时放行全部流量"), "emergency");
    cmd(TR("切换主题"), theme_ == 0 ? TR("当前：深色") : TR("当前：浅色"), "theme");
    cmd(TR("切换语言"), lang_ == 0 ? TR("当前：简体中文") : std::string("Current: English"), "lang");
    cmd(TR("切换统计周期"), TR("今日 → 本周 → 本月 → 本年 → 全部"), "period");
    cmd(TR("开关域名解析"), model_.resolveHostnames ? TR("当前：已开启") : TR("当前：已关闭"), "resolve");
    cmd(TR("打开统计页"), "Stats", "page:1");
    cmd(TR("打开应用页"), "Apps", "page:2");
    cmd(TR("打开目标页"), "Targets", "page:3");
    cmd(TR("打开域名页"), "Domains", "page:9");
    cmd(TR("打开端口页"), "Ports", "page:4");
    cmd(TR("打开连接页"), "Connections", "page:5");
    cmd(TR("打开规则页"), "Rules", "page:6");
    cmd(TR("打开设置页"), "Settings", "page:7");
    if (q.empty()) return out;
    // 数据对象匹配（每类最多 6 条，避免面板过长）
    int n = 0;
    for (const AppRow& a : model_.apps) {
        if (n >= 6) break;
        if (!Contains(a.name, q) && !Contains(a.path, q)) continue;
        PaletteItem it;
        it.kind = 1;
        it.title = a.name.empty() ? a.path : a.name;
        it.sub = a.path;
        it.key = a.path.empty() ? a.name : a.path;
        out.push_back(std::move(it));
        ++n;
    }
    n = 0;
    for (const IpRow& r : model_.ips) {
        if (n >= 6) break;
        if (!Contains(r.host, q) && !Contains(r.ip, q)) continue;
        PaletteItem it;
        it.kind = 2;
        it.title = r.host.empty() ? r.ip : r.host;
        it.sub = r.ip;
        it.key = r.ip;
        out.push_back(std::move(it));
        ++n;
    }
    n = 0;
    for (const PortRow& r : model_.ports) {
        if (n >= 6) break;
        const char* svc = PortService(r.port);
        const std::string num = std::to_string(r.port);
        if (!Contains(num, q) && !(svc && Contains(svc, q))) continue;
        PaletteItem it;
        it.kind = 3;
        it.title = num + (svc ? std::string(" · ") + svc : std::string());
        it.sub = TR("端口");
        it.key = num;
        out.push_back(std::move(it));
        ++n;
    }
    n = 0;
    for (const Rule& r : uiRules_.Rules()) {
        if (n >= 6) break;
        if (!Contains(r.name, q) && !Contains(r.spec.procPattern, q) && !Contains(r.spec.netValue, q)) continue;
        PaletteItem it;
        it.kind = 4;
        it.title = r.name.empty() ? TR("(未命名)") : r.name;
        it.sub = TR("规则");
        it.key = std::to_string(r.id);
        out.push_back(std::move(it));
        ++n;
    }
    return out;
}

void App::RunPaletteItem(const PaletteItem& it) {
    if (it.kind == 1) {
        OpenAppDetail(it.key);
        return;
    }
    if (it.kind == 2) {
        OpenIpDetail(it.key);
        return;
    }
    if (it.kind == 3) {
        OpenPortDetail(std::atoi(it.key.c_str()));
        return;
    }
    if (it.kind == 4) {
        SwitchPage(6);
        return;
    }
    const std::string& c = it.key;
    if (c == "pause") TogglePause();
    else if (c == "silent") ToggleSilent();
    else if (c == "emergency") Emergency();
    else if (c == "theme") DoSetTheme(theme_ == 0 ? 1 : 0);
    else if (c == "lang") DoSetLang(lang_ == 0 ? 1 : 0);
    else if (c == "period") DoSetPeriod((period_ + 1) % 5);
    else if (c == "resolve") DoSetResolve(!model_.resolveHostnames);
    else if (c.rfind("page:", 0) == 0) SwitchPage(std::atoi(c.c_str() + 5));
}

void App::RenderPalette(Painter& p, float w, float h) {
    if (!paletteOpen_) return;
    p.FillRect(0, 0, w, h, kOverlay);
    const float pw = 640.0f;
    const float ph = 430.0f;
    const float px = (w - pw) * 0.5f;
    const float py = 84.0f;
    if (in_.pressed && !Hover(px, py, pw, ph)) {
        ClosePalette();
        return;
    }
    p.FillRoundRect(px, py + 6.0f, pw, ph, 16.0f, kShadow);
    p.FillRoundRect(px, py, pw, ph, 16.0f, kCard);
    p.StrokeRoundRect(px, py, pw, ph, 16.0f, 1.0f, kBorderHi);
    TextField(p, ui::kIdPalette, px + 16.0f, py + 14.0f, pw - 32.0f, 40.0f, &paletteQuery_,
              TR("搜索应用、目标、端口、规则或命令…"), true);
    const std::vector<PaletteItem> items = PaletteItems();
    const int n = static_cast<int>(items.size());
    if (paletteSel_ >= n) paletteSel_ = n > 0 ? n - 1 : 0;
    const float listY = py + 66.0f;
    const float rowH = 40.0f;
    const int maxRows = 8;
    if (n == 0) {
        p.DrawTextCenter(Font::Body, TR("没有匹配的结果"), px + pw * 0.5f, listY + 40.0f, kFaint);
    }
    p.PushClip(px + 8.0f, listY, pw - 16.0f, maxRows * rowH);
    static const char* const kTag[5] = { "命令", "应用", "IP", "端口", "规则" };
    const Color tagCol[5] = { kAccent, kText, kText, kText, kText };
    for (int i = 0; i < n && i < maxRows; ++i) {
        const PaletteItem& it = items[static_cast<std::size_t>(i)];
        const float ry = listY + static_cast<float>(i) * rowH;
        const bool sel = (i == paletteSel_);
        const bool hit = Hover(px + 12.0f, ry, pw - 24.0f, rowH - 4.0f);
        if (sel || hit) p.FillRoundRect(px + 12.0f, ry, pw - 24.0f, rowH - 4.0f, 9.0f, sel ? kSurface2 : kCardHover);
        if (Clickable(ui::kIdPalette + 1 + i, px + 12.0f, ry, pw - 24.0f, rowH - 4.0f)) {
            const PaletteItem chosen = it;
            ClosePalette();
            RunPaletteItem(chosen);
            return;
        }
        const float tagW = 44.0f;
        p.FillRoundRect(px + 20.0f, ry + 8.0f, tagW, 20.0f, 10.0f, WithA(tagCol[it.kind % 5], 34));
        p.DrawTextCenter(Font::Small, TR(kTag[it.kind % 5]), px + 20.0f + tagW * 0.5f,
                         ry + 8.0f + (20.0f - p.TextHeight(Font::Small)) * 0.5f, tagCol[it.kind % 5]);
        p.DrawText(Font::Body, p.Fit(Font::Body, it.title, pw - 300.0f), px + 74.0f,
                   ry + (rowH - 4.0f - p.TextHeight(Font::Body)) * 0.5f, kText);
        if (!it.sub.empty()) {
            p.DrawTextRight(Font::Small, p.Fit(Font::Small, it.sub, 220.0f), px + pw - 24.0f,
                            ry + (rowH - 4.0f - p.TextHeight(Font::Small)) * 0.5f - 1.0f, kFaint);
        }
    }
    p.PopClip();
    p.DrawText(Font::Small, TR("↑↓ 选择 · Enter 执行 · Esc 关闭"), px + 18.0f, py + ph - 24.0f, kFaint);
}

void App::NoteHoverBrief(int kind, int metric, const std::string& key, const std::string& title) {
    tipKind_ = kind;
    tipMetric_ = metric;
    tipKey_ = key;
    tipTitle_ = title;
    RequestBrief(kind, key);
}

void App::RequestBrief(int kind, const std::string& key) {
    if (kind == 0 || key.empty()) return;
    const std::string ck = std::to_string(kind) + "|" + key;
    BriefCache& bc = briefCache_[ck];
    if ((bc.ready && now_ - bc.tick < 4000ull) || bc.loading) return;
    if (remote_) {
        if (!client_.Connected() || briefReq_ != 0) return;  // 同时只挂一个请求，避免刷屏
        nlohmann::json j;
        j["cmd"] = "brief";
        j["kind"] = kind;
        j["key"] = key;
        j["period"] = period_;
        j["day"] = periodDay_;
        j["req"] = ++reqSeq_;
        briefReq_ = reqSeq_;
        briefPendingKey_ = ck;
        bc.loading = true;
        SendCmd(j.dump());
    } else if (runtime_) {
        bc.loading = true;
        runtime_->SetCustomDay(periodDay_);
        ApplyBriefJson(runtime_->BriefJson(kind, key, static_cast<Period>(period_)));
    }
}

void App::ApplyBriefJson(const std::string& raw) {
    try {
        const nlohmann::json j = nlohmann::json::parse(raw);
        const int kind = j.value("hoverKind", 0);
        const std::string key = j.value("hoverKey", std::string());
        if (kind == 0 || key.empty()) return;
        const std::string ck = std::to_string(kind) + "|" + key;
        BriefCache& bc = briefCache_[ck];
        auto readList = [&j](const char* name, std::vector<BriefItem>* out) {
            out->clear();
            if (!j.contains(name) || !j.at(name).is_array()) return;
            for (const auto& x : j.at(name)) {
                BriefItem it;
                if (x.is_string()) {
                    it.text = x.get<std::string>();  // 旧服务回包：只有文本，没有活跃标记
                } else if (x.is_object()) {
                    it.text = x.value("t", std::string());
                    it.active = x.value("a", false);
                } else {
                    continue;
                }
                out->push_back(it);
            }
        };
        readList("ips", &bc.ips);
        readList("ports", &bc.ports);
        readList("apps", &bc.apps);
        readList("conns", &bc.conns);
        bc.ready = true;
        bc.loading = false;
        bc.tick = now_;
        if (briefPendingKey_ == ck) {
            briefReq_ = 0;
            briefPendingKey_.clear();
        }
        if (briefCache_.size() > 96) {
            for (auto it = briefCache_.begin(); it != briefCache_.end();) {
                if (it->first != ck && (it->second.tick == 0 || now_ - it->second.tick > 60000ull))
                    it = briefCache_.erase(it);
                else
                    ++it;
            }
            if (briefCache_.size() > 96) briefCache_.clear();
        }
    } catch (...) {
    }
}

void App::RenderHoverTip(Painter& p) {
    if (tipKind_ == 0) return;
    const std::string ck = std::to_string(tipKind_) + "|" + tipKey_;
    const auto it = briefCache_.find(ck);
    std::vector<BriefItem> shown;
    if (it != briefCache_.end() && it->second.ready && now_ - it->second.tick < 4000ull) {
        const BriefCache& bc = it->second;
        const std::vector<BriefItem>* src = &bc.conns;
        if (tipMetric_ == 1) src = &bc.ips;
        else if (tipMetric_ == 2) src = &bc.ports;
        else if (tipMetric_ == 3) src = &bc.apps;
        std::vector<BriefItem> sorted = *src;
        std::stable_sort(sorted.begin(), sorted.end(),
                         [](const BriefItem& a, const BriefItem& b) { return a.active && !b.active; });
        const int n = std::min<int>(static_cast<int>(sorted.size()), 8);
        for (int i = 0; i < n; ++i) shown.push_back(sorted[static_cast<std::size_t>(i)]);
        if (sorted.empty()) shown.push_back({ TR("暂无明细"), false });
        else if (static_cast<int>(sorted.size()) > n)
            shown.push_back({ std::string("… +") + std::to_string(static_cast<int>(sorted.size()) - n), false });
    } else {
        shown.push_back({ TR("加载中…"), false });
    }
    const float maxW = 360.0f;
    const float pad = 12.0f, lineH = 20.0f, headH = 26.0f;
    const float bw = maxW;
    const float bh = pad * 2.0f + headH + static_cast<float>(shown.size()) * lineH;
    float bx = in_.mx + 18.0f;
    float by = in_.my + 16.0f;
    if (bx + bw > w_ - 8.0f) bx = w_ - bw - 8.0f;
    if (by + bh > h_ - 8.0f) by = h_ - bh - 8.0f;
    if (bx < 8.0f) bx = 8.0f;
    if (by < 8.0f) by = 8.0f;
    p.FillRoundRect(bx, by + 3.0f, bw, bh, 10.0f, kShadow);
    p.FillRoundRect(bx, by, bw, bh, 10.0f, kCard);
    p.StrokeRoundRect(bx, by, bw, bh, 10.0f, 1.0f, kBorderHi);
    p.DrawText(Font::Small, p.Fit(Font::Small, tipTitle_, bw - pad * 2.0f - 96.0f), bx + pad, by + pad, kDim);
    // 图例：绿点=当前活跃，灰点=仅历史记录（条目已按活跃优先排序）。
    const float lgY = by + pad;
    const float histW = p.TextWidth(Font::Small, TR("历史"));
    p.DrawTextRight(Font::Small, TR("历史"), bx + bw - pad, lgY, kFaint);
    p.FillCircle(bx + bw - pad - histW - 8.0f, lgY + 7.0f, 2.6f, WithA(kFaint, 130));
    const float actW = p.TextWidth(Font::Small, TR("活跃"));
    const float actX = bx + bw - pad - histW - 22.0f - actW;
    p.DrawText(Font::Small, TR("活跃"), actX, lgY, kFaint);
    p.FillCircle(actX - 8.0f, lgY + 7.0f, 3.0f, kAllow);
    for (std::size_t i = 0; i < shown.size(); ++i) {
        const float ly = by + pad + headH + static_cast<float>(i) * lineH;
        if (shown[i].active) p.FillCircle(bx + pad + 4.0f, ly + 7.0f, 3.0f, kAllow);
        else p.FillCircle(bx + pad + 4.0f, ly + 7.0f, 2.6f, WithA(kFaint, 130));
        p.DrawText(Font::Small, p.Fit(Font::Small, shown[i].text, bw - pad * 2.0f - 14.0f), bx + pad + 14.0f, ly,
                   shown[i].active ? kText : kDim);
    }
}

void App::RenderPromptModal(Painter& p, float w, float h) {
    if (model_.prompts.empty() && !demoPrompt_) return;
    PromptItem it;
    if (!model_.prompts.empty()) {
        it = model_.prompts.front();
    } else {
        it.token = 0;
        it.app = "chrome.exe";
        it.path = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
        it.host = "www.youtube.com";
        it.ip = "142.250.72.14";
        it.pid = 18324;
        it.rport = 443;
        it.proto = 6;
        it.deadline = now_ + 14000ull;
    }
    const float cw = 500.0f;
    const float chh = 372.0f;
    const float x = (w - cw) * 0.5f;
    const float y = std::max(40.0f, (h - chh) * 0.5f - 20.0f);

    p.FillRect(0, 0, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, cw, chh, 18.0f, kShadow);
    p.FillRoundRect(x, y, cw, chh, 18.0f, kCard);
    p.StrokeRoundRect(x, y, cw, chh, 18.0f, 1.0f, kBorderHi);

    const float px = x + 24.0f;
    float cy = y + 20.0f;
    p.FillCircle(px + 4.0f, cy + 8.0f, 3.2f, kWarn);
    p.DrawText(Font::Small, TR("连接请求"), px + 14.0f, cy, kWarn);

    cy += 24.0f;
    p.DrawText(Font::Title, p.Fit(Font::Title, it.app, cw - 48.0f), px, cy, kText);
    cy += 30.0f;
    if (!it.path.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, it.path, cw - 48.0f), px, cy, kFaint);
    }
    cy += 24.0f;

    p.FillRoundRect(px, cy, cw - 48.0f, 46.0f, 10.0f, kSurface2);
    std::string target = it.host.empty() ? it.ip : it.host;
    target += ":" + std::to_string(it.rport);
    p.DrawText(Font::Medium, p.Fit(Font::Medium, target, cw - 160.0f), px + 14.0f, cy + 5.0f, kText);
    const std::string sub = (it.host.empty() ? "" : it.ip + " · ") + std::string(it.proto == 6 ? "TCP" : "UDP") +
                            " · PID " + std::to_string(it.pid);
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, cw - 160.0f), px + 14.0f, cy + 25.0f, kDim);
    cy += 58.0f;

    const bool blockAsk = (model_.backendName == "wfp");
    p.DrawText(Font::Small,
               p.Fit(Font::Small,
                     blockAsk ? TR("此连接已被拦下；允许后该程序的后续连接会被放行（按程序生效）。")
                              : TR("该程序想要建立出站连接。"),
                     cw - 48.0f),
               px, cy, kDim);
    cy += 22.0f;
    if (model_.prompts.size() > 1) {
        char more[64];
        std::snprintf(more, sizeof(more), "%s %zu", TR("另有等待决定").c_str(), model_.prompts.size() - 1);
        p.DrawText(Font::Small, more, px, cy, kFaint);
    }
    cy += 20.0f;

    std::int64_t left = static_cast<std::int64_t>(it.deadline) - static_cast<std::int64_t>(now_);
    if (left < 0) left = 0;
    const float frac = static_cast<float>(left) / static_cast<float>(kPromptWindowMs);
    const float bw = cw - 48.0f;
    p.FillRoundRect(px, cy, bw, 6.0f, 3.0f, kSurface2);
    p.FillRoundRect(px, cy, bw * (frac > 1.0f ? 1.0f : frac), 6.0f, 3.0f, kWarn);
    cy += 12.0f;
    char tbuf[64];
    std::snprintf(tbuf, sizeof(tbuf), "%lld %s", static_cast<long long>(left / 1000), TR("秒后自动拒绝").c_str());
    p.DrawText(Font::Small, tbuf, px, cy, kFaint);
    cy += 24.0f;

    p.DrawText(Font::Small, TR("生效范围"), px, cy + 5.0f, kDim);
    static const char* const kRanges[3] = { "仅本次", "临时 1 小时", "永久" };
    float rx = px + 68.0f;
    for (int i = 0; i < 3; ++i) {
        const float rw = p.TextWidth(Font::Small, kRanges[i]) + 22.0f;
        const bool sel = (promptRange_ == i);
        if (Clickable(ui::kIdPromptRange + i, rx, cy, rw, 26.0f)) promptRange_ = i;
        const bool hit = Hover(rx, cy, rw, 26.0f);
        p.FillRoundRect(rx, cy, rw, 26.0f, 13.0f,
                        sel ? WithA(kAccent, 46) : (hit ? kSurface2 : WithA(kSurface2, 150)));
        if (sel) p.StrokeRoundRect(rx, cy, rw, 26.0f, 13.0f, 1.0f, kAccent);
        p.DrawText(Font::Small, TR(kRanges[i]), rx + 11.0f, cy + 5.0f, sel ? kText : kDim);
        rx += rw + 8.0f;
    }
    cy += 42.0f;

    const float gap = 10.0f;
    const float bwid = (bw - gap * 2.0f) / 3.0f;
    const int kind = promptRange_ == 0 ? static_cast<int>(DecisionKind::Once)
                    : (promptRange_ == 1 ? static_cast<int>(DecisionKind::Temp) : static_cast<int>(DecisionKind::Permanent));
    const std::uint64_t ttl = promptRange_ == 1 ? 3600ull : 0ull;
    if (Button(p, ui::kIdPromptAllow, px, cy, bwid, 40.0f, TR("允许"), kAllow, kOnAllow)) {
        DoAnswer(it.token, static_cast<int>(FilterAction::Allow), kind, ttl, false);
        return;
    }
    if (Button(p, ui::kIdPromptDeny, px + bwid + gap, cy, bwid, 40.0f, TR("拒绝"), kDeny, kOnAccent)) {
        DoAnswer(it.token, static_cast<int>(FilterAction::Deny), kind, ttl, false);
        return;
    }
    if (Button(p, ui::kIdPromptDenyAll, px + (bwid + gap) * 2.0f, cy, bwid, 40.0f, TR("全部拒绝"), kDeny, kDeny, true)) {
        while (!model_.prompts.empty()) {
            const PromptItem q = model_.prompts.front();
            DoAnswer(q.token, static_cast<int>(FilterAction::Deny), static_cast<int>(DecisionKind::Once), 0, false);
        }
        return;
    }
}

// ---------------- 首次使用引导 ----------------

void App::OpenOnboarding() {
    onboardOpen_ = true;
    onboardStep_ = 0;
    focusId_ = 0;
    pressId_ = 0;
    modeOpen_ = false;
    ctxOpen_ = false;
    limitOpen_ = false;
    if (paletteOpen_) ClosePalette();
    svcTick_ = 0;  // 打开后立即刷新后台服务状态
}

void App::FinishOnboarding(bool skipped) {
    onboarded_ = true;
    onboardOpen_ = false;
    onboardStep_ = 0;
    focusId_ = 0;
    SaveUiPrefs();
    Toast(skipped ? TR("已跳过引导，可在设置中重新打开") : TR("引导已完成，可在设置中重新打开"));
}

void App::RenderOnboarding(Painter& p, float w, float h) {
    if (!onboardOpen_) return;
    // 引导弹窗专用控件 ID（4110..4132），避开现有 3000–4099 / 4500+ 区段。
    enum : int {
        kIdObOpt = 4110,      // 4110..4112 第 1 步默认动作选项
        kIdObInstall = 4120,  // 安装 / 更新并重启服务
        kIdObLater = 4121,    // 暂不安装，继续
        kIdObResolve = 4122,  // 域名解析开关
        kIdObSkipTop = 4123,  // 右上角跳过
        kIdObBack = 4130,     // 上一步
        kIdObNext = 4131,     // 下一步 / 完成并开始使用
        kIdObSkip = 4132,     // 底部跳过引导
    };
    if (onboardStep_ < 0) onboardStep_ = 0;
    if (onboardStep_ > 2) onboardStep_ = 2;

    const float pw = std::min(580.0f, w - 24.0f);
    const float ph = std::min(440.0f, h - 20.0f);
    const float x = (w - pw) * 0.5f;
    const float y = std::max(8.0f, (h - ph) * 0.5f);
    const float pad = 28.0f;
    const float innerW = pw - pad * 2.0f;

    // 半透明遮罩 + 居中卡片（遮罩点击不关闭引导，也不穿透到下层）
    p.FillRect(0.0f, 0.0f, w, h, kOverlay);
    p.FillRoundRect(x, y + 6.0f, pw, ph, 18.0f, kShadow);
    p.FillRoundRect(x, y, pw, ph, 18.0f, kCard);
    p.StrokeRoundRect(x, y, pw, ph, 18.0f, 1.0f, kBorderHi);

    bool doFinish = false;
    bool finishSkipped = false;
    int gotoStep = -1;

    // 标题 / 副标题 / 右上角跳过
    p.DrawText(Font::Title, p.Fit(Font::Title, TR("欢迎使用 SimpleSnitch"), innerW - 76.0f), x + pad, y + 20.0f,
               kText);
    p.DrawText(Font::Small, p.Fit(Font::Small, TR("三步完成基础配置，稍后可在设置中修改"), innerW - 76.0f),
               x + pad, y + 58.0f, kDim);
    if (Button(p, kIdObSkipTop, x + pw - pad - 64.0f, y + 22.0f, 64.0f, 28.0f, TR("跳过"), kText, kDim, true)) {
        doFinish = true;
        finishSkipped = true;
    }

    // 步骤指示：① 选择默认动作 ② 后台服务 ③ 域名解析与完成
    static const char* const kSteps[3] = { "选择默认动作", "后台服务", "域名解析与完成" };
    {
        const float stepY = y + 92.0f;
        const float colW = innerW / 3.0f;
        for (int i = 0; i < 3; ++i) {
            const float cx = x + pad + colW * static_cast<float>(i) + 11.0f;
            const float ccy = stepY + 10.0f;
            const bool cur = (i == onboardStep_);
            const bool done = (i < onboardStep_);
            if (cur) {
                p.FillCircle(cx, ccy, 10.0f, kAccent);
            } else if (done) {
                p.FillCircle(cx, ccy, 10.0f, WithA(kAccent, 70));
            } else {
                p.FillCircle(cx, ccy, 10.0f, kSurface2);
                p.Ring(cx, ccy, 9.5f, 1.0f, kBorder);
            }
            const std::string num = std::to_string(i + 1);
            p.DrawTextCenter(Font::Small, num, cx, ccy - p.TextHeight(Font::Small) * 0.5f,
                             cur ? kOnAccent : (done ? kText : kFaint));
            const Color lc = cur ? kText : (done ? kDim : kFaint);
            p.DrawText(Font::Medium, p.Fit(Font::Medium, TR(kSteps[i]), colW - 30.0f), cx + 16.0f,
                       ccy - p.TextHeight(Font::Medium) * 0.5f, lc);
        }
        const float barY = y + 122.0f;
        p.FillRoundRect(x + pad, barY, innerW, 4.0f, 2.0f, kSurface2);
        p.FillRoundRect(x + pad, barY, innerW * (static_cast<float>(onboardStep_ + 1) / 3.0f), 4.0f, 2.0f,
                        kAccent);
    }

    float cy = y + 146.0f;

    if (onboardStep_ == 0) {
        // 第 1 步：未命中规则时的默认动作（单选卡片）
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, TR("已命中的规则始终按规则执行；这里只决定未命中规则时的默认行为。"), innerW),
                   x + pad, cy, kDim);
        cy += 24.0f;
        static const char* const kOptTitle[3] = { "仅观察记录（推荐首次使用）", "弹窗询问", "静默拒绝" };
        static const char* const kOptDesc[3] = {
            "不拦截、不弹窗，只统计流量与连接；适合先了解本机网络情况",
            "新连接先弹窗询问，由你决定允许或拒绝；兼顾安全与可控",
            "未命中规则的连接一律拒绝、不弹窗；规则严格，适合进阶用户",
        };
        static const int kOptMode[3] = { static_cast<int>(AppMode::Observe),
                                         static_cast<int>(AppMode::Alert),
                                         static_cast<int>(AppMode::SilentDeny) };
        const float cardH = 50.0f, cardGap = 7.0f;
        for (int i = 0; i < 3; ++i) {
            const float rx = x + pad;
            const float ry = cy + static_cast<float>(i) * (cardH + cardGap);
            const bool hit = Hover(rx, ry, innerW, cardH);
            if (Clickable(kIdObOpt + i, rx, ry, innerW, cardH)) DoSetMode(kOptMode[i]);
            const bool sel = (model_.mode == kOptMode[i]);
            p.FillRoundRect(rx, ry, innerW, cardH, 10.0f,
                            sel ? WithA(kAccent, 26) : (hit ? kCardHover : kSurface2));
            p.StrokeRoundRect(rx, ry, innerW, cardH, 10.0f, sel ? 1.5f : 1.0f,
                              sel ? kAccent : (hit ? kBorderHi : kBorder));
            const float rcx = rx + 22.0f, rcy = ry + cardH * 0.5f;
            if (sel) {
                p.FillCircle(rcx, rcy, 7.0f, kAccent);
                p.FillCircle(rcx, rcy, 3.0f, kOnAccent);
            } else {
                p.Ring(rcx, rcy, 6.5f, 1.4f, hit ? kDim : kBorderHi);
            }
            p.DrawText(Font::Medium, TR(kOptTitle[i]), rx + 42.0f, ry + 7.0f, sel || hit ? kText : kDim);
            p.DrawText(Font::Small, p.Fit(Font::Small, TR(kOptDesc[i]), innerW - 58.0f), rx + 42.0f, ry + 28.0f,
                       sel ? kDim : kFaint);
        }
        cy += 3.0f * (cardH + cardGap) - cardGap + 12.0f;
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, TR("只观察或本机模式同样可以统计流量；实际拦截需管理员权限或后台服务。"), innerW),
                   x + pad, cy, kFaint);
    } else if (onboardStep_ == 1) {
        // 第 2 步：后台服务说明、当前状态与安装入口
        p.DrawText(Font::Small,
                   p.Fit(Font::Small,
                         TR("后台服务以 SYSTEM 运行（WFP 拦截 + ETW 流量采集），界面普通权限即可，日常不再弹 UAC。"),
                         innerW),
                   x + pad, cy, kDim);
        cy += 22.0f;
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, TR("不安装则使用本机模式：仅观察 / 有限功能，拦截需要管理员权限。"), innerW),
                   x + pad, cy, kDim);
        cy += 26.0f;

        const float boxH = 76.0f;
        p.FillRoundRect(x + pad, cy, innerW, boxH, 10.0f, kSurface2);
        p.StrokeRoundRect(x + pad, cy, innerW, boxH, 10.0f, 1.0f, kBorder);
        const char* svcKey = "未知";
        Color svcCol = kWarn;
        switch (svcState_) {
        case 0: svcKey = "未安装"; svcCol = kFaint; break;
        case 1: svcKey = "已停止"; svcCol = kDeny; break;
        case 2: svcKey = "运行中"; svcCol = kAllow; break;
        case 3: svcKey = "切换中"; svcCol = kWarn; break;
        default: break;
        }
        const float lx = x + pad + 14.0f;
        p.FillCircle(lx + 4.0f, cy + 18.0f, 3.0f, svcCol);
        p.DrawText(Font::Small, std::string(TR("服务状态：")) + TR(svcKey), lx + 14.0f, cy + 10.0f, svcCol);
        p.DrawTextRight(Font::Small, TR(remote_ ? "当前模式：后台服务" : "当前模式：本机模式"), x + pw - pad - 14.0f,
                        cy + 10.0f, kDim);
        const std::string s2 = std::string(TR("拦截后端：")) +
                               (model_.backendName.empty() ? std::string("-") : model_.backendName) + " · " +
                               BackendHint(model_.backendState);
        p.DrawText(Font::Small, p.Fit(Font::Small, s2, innerW - 28.0f), lx, cy + 30.0f,
                   model_.backendState == 0 ? kDim : kWarn);
        std::string s3;
        Color c3 = kDim;
        if (remote_ && !client_.Connected()) {
            s3 = TR("后台服务未连接，正在重试…（请确认服务已启动）");
            c3 = kDeny;
        } else if (!model_.trafficError.empty()) {
            s3 = std::string(TR("流量采集不可用：")) + model_.trafficError;
            c3 = kDeny;
        } else {
            s3 = std::string(TR("流量采集：")) +
                 (model_.trafficName.empty() ? std::string("-") : model_.trafficName) + " · " + TR("运行中");
        }
        p.DrawText(Font::Small, p.Fit(Font::Small, s3, innerW - 28.0f), lx, cy + 50.0f, c3);
        cy += boxH + 12.0f;

        const bool installed = svcState_ != 0;
        const std::string sInst = installed ? TR("更新并重启服务") : TR("安装并启动服务");
        const float wInst = std::max(150.0f, p.TextWidth(Font::Medium, sInst) + 34.0f);
        if (Button(p, kIdObInstall, x + pad, cy, wInst, 36.0f, sInst, kAccent, kOnAccent)) {
            // 可能弹出 UAC：不阻塞等待，安装进度由后台状态轮询体现。
            LaunchElevated(L"--install-service");
        }
        const std::string sLater = installed ? TR("保留当前设置，继续") : TR("暂不安装，继续");
        const float wLater = std::max(110.0f, p.TextWidth(Font::Medium, sLater) + 34.0f);
        if (Button(p, kIdObLater, x + pad + wInst + 10.0f, cy, wLater, 36.0f, sLater, kSurface2, kText)) {
            gotoStep = 2;
        }
        cy += 36.0f + 12.0f;
        p.DrawText(Font::Small,
                   p.Fit(Font::Small,
                         TR("安装时会弹出 UAC 提示，请确认完成后等待状态变为「运行中」，再点击下一步。"), innerW),
                   x + pad, cy, kFaint);
    } else {
        // 第 3 步：域名解析开关 + 配置摘要
        bool ron = model_.resolveHostnames;
        bool rchg = false;
        Toggle(p, kIdObResolve, x + pw - pad - 38.0f, cy, ron, &rchg);
        if (rchg) DoSetResolve(!ron);
        p.DrawText(Font::Body,
                   p.Fit(Font::Body, TR("解析 IP 域名（仅读取本机 DNS 缓存，不联网查询）"), innerW - 48.0f), x + pad,
                   cy, kText);
        cy += 28.0f;
        p.DrawText(Font::Small,
                   p.Fit(Font::Small, TR("开启后目标与连接页显示域名，只读本机 DNS 缓存，不发起网络请求。"), innerW),
                   x + pad, cy, kDim);
        cy += 20.0f;
        p.DrawText(Font::Small, p.Fit(Font::Small, TR("关闭后只显示 IP 并停止轮询 DNS 缓存，占用更低。"), innerW),
                   x + pad, cy, kFaint);
        cy += 24.0f;

        const float boxH = 116.0f;
        p.FillRoundRect(x + pad, cy, innerW, boxH, 10.0f, kSurface2);
        p.StrokeRoundRect(x + pad, cy, innerW, boxH, 10.0f, 1.0f, kBorder);
        const float sx = x + pad + 14.0f;
        const float sx2 = x + pw - pad - 14.0f;
        p.DrawText(Font::Small, TR("配置摘要"), sx, cy + 12.0f, kDim);

        std::string modeLabel;
        if (model_.mode == static_cast<int>(AppMode::Observe)) modeLabel = TR("仅观察记录");
        else if (model_.mode == static_cast<int>(AppMode::Alert)) modeLabel = TR("弹窗询问");
        else if (model_.mode == static_cast<int>(AppMode::SilentDeny)) modeLabel = TR("静默拒绝");
        else if (model_.mode == static_cast<int>(AppMode::SilentAllow)) modeLabel = TR("静默放行");
        else modeLabel = TR("关闭");
        std::string runLabel = TR("本机模式");
        if (remote_) runLabel = client_.Connected() ? TR("后台服务 · 已连接") : TR("后台服务 · 未连接");
        const std::string dnsLabel =
            model_.resolveHostnames ? TR("已开启（显示域名）") : TR("已关闭（仅显示 IP）");

        static const char* const kSumLabel[3] = { "默认动作", "运行模式", "域名解析" };
        const std::string sumVal[3] = { modeLabel, runLabel, dnsLabel };
        for (int i = 0; i < 3; ++i) {
            const float ry = cy + 38.0f + static_cast<float>(i) * 24.0f;
            if (i > 0) p.FillRect(sx, ry - 8.0f, innerW - 28.0f, 1.0f, WithA(kBorder, 140));
            p.DrawText(Font::Small, TR(kSumLabel[i]), sx, ry, kDim);
            p.DrawTextRight(Font::Small, p.Fit(Font::Small, sumVal[i], innerW - 120.0f), sx2, ry, kText);
        }
        cy += boxH;
    }

    // 底部操作栏：左「跳过引导」，右「上一步 / 下一步（末步为完成并开始使用）」
    const float fy = y + ph - 28.0f - 36.0f;
    {
        const std::string sk = TR("跳过引导");
        const float sw = std::max(88.0f, p.TextWidth(Font::Medium, sk) + 28.0f);
        if (Button(p, kIdObSkip, x + pad, fy, sw, 36.0f, sk, kText, kDim, true)) {
            doFinish = true;
            finishSkipped = true;
        }
    }
    {
        const bool last = (onboardStep_ >= 2);
        const std::string nextLabel = last ? TR("完成并开始使用") : TR("下一步");
        const float nw = std::max(100.0f, p.TextWidth(Font::Medium, nextLabel) + 36.0f);
        const float nx = x + pw - pad - nw;
        if (onboardStep_ > 0) {
            const std::string backLabel = TR("上一步");
            const float bw = std::max(88.0f, p.TextWidth(Font::Medium, backLabel) + 28.0f);
            if (Button(p, kIdObBack, nx - 10.0f - bw, fy, bw, 36.0f, backLabel, kSurface2, kText)) {
                gotoStep = onboardStep_ - 1;
            }
        }
        if (Button(p, kIdObNext, nx, fy, nw, 36.0f, nextLabel, kAccent, kOnAccent)) {
            if (last) {
                doFinish = true;
                finishSkipped = false;
            } else {
                gotoStep = onboardStep_ + 1;
            }
        }
    }

    // 延迟到绘制完成后再生效，避免本帧内容与底部按钮状态不一致。
    if (doFinish) {
        FinishOnboarding(finishSkipped);
        return;
    }
    if (gotoStep >= 0) onboardStep_ = std::clamp(gotoStep, 0, 2);
}

void App::RenderToast(Painter& p, float w, float h) {
    if (toast_.empty() || now_ >= toastUntil_) return;
    const float tw = p.TextWidth(Font::Body, toast_) + 32.0f;
    const float x = w - tw - 22.0f;
    const float y = h - 52.0f;
    p.FillRoundRect(x, y, tw, 34.0f, 10.0f, kSurface2);
    p.StrokeRoundRect(x, y, tw, 34.0f, 10.0f, 1.0f, kBorderHi);
    p.DrawText(Font::Body, toast_, x + 16.0f, y + (34.0f - p.TextHeight(Font::Body)) * 0.5f, kText);
}

void App::RenderPathTip(Painter& p) {
    const float maxW = 420.0f;
    const float pad = 10.0f, lineH = 18.0f;
    // 完整路径按可用宽度折行：先按宽度截断，再回退到目录分隔符处断行，避免把目录名劈开。
    std::vector<std::string> lines;
    std::string rest = pathTip_;
    while (!rest.empty()) {
        if (p.TextWidth(Font::Small, rest) <= maxW) {
            lines.push_back(rest);
            break;
        }
        std::size_t cut = rest.size();
        while (cut > 1 && p.TextWidth(Font::Small, rest.substr(0, cut)) > maxW) --cut;
        for (std::size_t i = cut; i > 1; --i) {
            if (rest[i - 1] == '\\' || rest[i - 1] == '/') {
                cut = i;
                break;
            }
        }
        lines.push_back(rest.substr(0, cut));
        rest.erase(0, cut);
    }
    if (lines.empty()) return;
    float tw = 0.0f;
    for (const std::string& l : lines) tw = std::max(tw, p.TextWidth(Font::Small, l));
    const float bw = tw + pad * 2.0f;
    const float bh = pad * 2.0f + static_cast<float>(lines.size()) * lineH;
    float bx = in_.mx + 16.0f;
    float by = in_.my + 18.0f;
    if (bx + bw > w_ - 8.0f) bx = w_ - bw - 8.0f;
    if (by + bh > h_ - 8.0f) by = h_ - bh - 8.0f;
    if (bx < 8.0f) bx = 8.0f;
    if (by < 8.0f) by = 8.0f;
    p.FillRoundRect(bx, by + 3.0f, bw, bh, 8.0f, kShadow);
    p.FillRoundRect(bx, by, bw, bh, 8.0f, kCard);
    p.StrokeRoundRect(bx, by, bw, bh, 8.0f, 1.0f, kBorderHi);
    for (std::size_t i = 0; i < lines.size(); ++i) {
        p.DrawText(Font::Small, lines[i], bx + pad, by + pad + static_cast<float>(i) * lineH, kText);
    }
}

std::int64_t TodayDayKey() {
    return HistoryDb::LocalDayKey(static_cast<std::int64_t>(std::time(nullptr)));
}

std::string DayKeyText(std::int64_t dayKey) {
    const std::time_t t = static_cast<std::time_t>(HistoryDb::DayToUnix(dayKey));
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    return std::string(buf);
}

int DayKeyYm(std::int64_t dayKey) {
    const std::time_t t = static_cast<std::time_t>(HistoryDb::DayToUnix(dayKey));
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    return (tm.tm_year + 1900) * 12 + tm.tm_mon;
}

std::string SvchostTag(const std::string& name) {
    if (!IsTaggedAppName(name)) return std::string();
    const std::size_t b = name.find('(');
    if (b == std::string::npos || name.back() != ')') return std::string();
    return name.substr(b + 1, name.size() - b - 2);
}

std::string AppTitle(const std::string& name, const std::string& friendly) {
    const std::string tag = SvchostTag(name);
    if (tag.empty()) {
        if (!friendly.empty()) return friendly;
        // 无 PE 友好名时回退到 exe 名；去掉 .exe 后缀让显示统一（完整路径仍由悬浮提示呈现）。
        const std::size_t n = name.size();
        if (n > 4 && name[n - 4] == '.' && (name[n - 3] == 'e' || name[n - 3] == 'E') &&
            (name[n - 2] == 'x' || name[n - 2] == 'X') && (name[n - 1] == 'e' || name[n - 1] == 'E'))
            return name.substr(0, n - 4);
        return name;
    }
    // svchost：突出托管服务名，exe 名作次要后缀 —— "LicenseManager(svchost.exe)"
    const std::size_t b = name.find('(');
    std::string exe = (b == std::string::npos) ? std::string("svchost.exe") : name.substr(0, b);
    while (!exe.empty() && (exe.back() == ' ' || exe.back() == '\t')) exe.pop_back();
    if (exe.empty()) exe = "svchost.exe";
    return tag + "(" + exe + ")";
}

std::string FitDir(Painter& p, const std::string& dir, float maxW) {
    if (dir.empty() || p.TextWidth(Font::Small, dir) <= maxW) return dir;
    const std::size_t head = std::min<std::size_t>(3, dir.size());
    const std::string prefix = dir.substr(0, head);
    std::string best = prefix + "…";
    for (std::size_t tail = 1; head + tail <= dir.size(); ++tail) {
        std::string cand = prefix + "…" + dir.substr(dir.size() - tail);
        if (p.TextWidth(Font::Small, cand) > maxW) break;
        best = cand;
    }
    if (p.TextWidth(Font::Small, best) > maxW) return p.Fit(Font::Small, dir, maxW);
    return best;
}

std::int64_t YmdToDayKey(int year, int month, int day) {
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = 12;
    tm.tm_isdst = -1;
    const std::time_t t = std::mktime(&tm);
    return HistoryDb::LocalDayKey(static_cast<std::int64_t>(t));
}

}  // namespace ssn
