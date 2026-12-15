#include "app.h"

#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "log.h"
#include "nlohmann/json.hpp"
#include "store.h"
#include "style.h"
#include "transfer.h"
#include "win_autostart.h"

namespace ssn {
namespace {

constexpr int kPromptWindowMs = 20000;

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
    uiPaths_ = DefaultPaths(cliHome);
    std::string err;
    EnsureRootDirs(uiPaths_, &err);
    now_ = NowMs();

    if (demo_) {
        runtime_.reset(new Runtime());
        localInit_ = runtime_->Init(cliHome, true);
    } else {
        if (client_.Connect(120)) {
            remote_ = true;
            client_.Send("{\"cmd\":\"get_rules\"}");
            SSN_LOGI("connected to background service (pipe), running in client mode");
        } else {
            SSN_LOGI("background service not reachable, running local runtime");
            runtime_.reset(new Runtime());
            localInit_ = runtime_->Init(cliHome, false);
        }
    }
    if (localInit_ && runtime_) {
        uiRules_.ResetAll();
        const LoadReport rep = Store::RulesFromJson(runtime_->RulesJson(), &uiRules_);
        rulesSynced_ = rep.ok;
    }
    trayOk_ = tray_.Create(GetModuleHandleW(nullptr), "SimpleSnitch", &err);
    if (!trayOk_) SSN_LOGW("tray unavailable: %s", err.c_str());
    lastModelTick_ = 0;
    return true;
}

void App::Shutdown() {
    if (trayOk_) {
        tray_.Destroy();
        trayOk_ = false;
    }
    client_.Close();
    if (runtime_) {
        runtime_->Shutdown();
        runtime_.reset();
    }
}

void App::HandleTray() {
    if (!trayOk_) return;
    const TrayIcon::Action a = tray_.Take();
    if (a == TrayIcon::Show) restoreReq_ = true;
    else if (a == TrayIcon::Quit) quit_ = true;
    else if (a == TrayIcon::ToggleSilent) ToggleSilent();
}

void App::OnWindowClose() {
    if (trayOk_) hideReq_ = true;
    else quit_ = true;
}

void App::Tick() {
    now_ = NowMs();
    if (remote_) {
        if (!client_.Connected()) {
            if (now_ - lastConnectTry_ >= 1500ull) {
                lastConnectTry_ = now_;
                if (client_.Connect(0)) {
                    rulesSynced_ = false;
                    client_.Send("{\"cmd\":\"get_rules\"}");
                }
            }
        }
        if (client_.Connected()) {
            for (int i = 0; i < 8; ++i) {
                const int r = client_.Poll(snap_.get(), &rulesTmp_);
                if (r <= 0) break;
                if (r == static_cast<int>(kPipeSnap)) FromSnapshot(*snap_);
                else if (r == static_cast<int>(kPipeRules)) ApplyRulesText(rulesTmp_);
            }
        }
    } else if (runtime_) {
        runtime_->Tick(now_);
        if (lastModelTick_ == 0 || now_ - lastModelTick_ >= 250ull) {
            lastModelTick_ = now_;
            runtime_->FillSnapshot(snap_.get(), now_);
            FromSnapshot(*snap_);
        }
    }
    HandleTray();
    if (now_ - autoTick_ >= 2000ull) {
        autoTick_ = now_;
        autoOn_ = AutostartEnabled();
    }
    if (now_ - profilesTick_ >= 2000ull) {
        profilesTick_ = now_;
        std::string e;
        Transfer::ListProfiles(uiPaths_, &profiles_, &e);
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
    const int hn = static_cast<int>(s.histCount < SNAP_HIST ? s.histCount : SNAP_HIST);
    m.histRx.assign(s.histRx, s.histRx + hn);
    m.histTx.assign(s.histTx, s.histTx + hn);

    m.apps.reserve(s.appCount);
    for (std::uint32_t i = 0; i < s.appCount && i < SNAP_APPS; ++i) {
        const SnapApp& a = s.apps[i];
        AppRow r;
        r.name = a.name;
        r.path = a.path;
        r.pid = a.pid;
        r.live = a.live;
        r.ips = a.ips;
        r.flows = a.flows;
        r.topPort = a.topPort;
        r.topPort2 = a.topPort2;
        r.tx = a.tx;
        r.rx = a.rx;
        r.txRate = a.txRate;
        r.rxRate = a.rxRate;
        r.denied = a.denied;
        r.lastTick = a.lastTick;
        m.apps.push_back(std::move(r));
    }
    m.ips.reserve(s.ipCount);
    for (std::uint32_t i = 0; i < s.ipCount && i < SNAP_IPS; ++i) {
        const SnapIp& a = s.ips[i];
        IpRow r;
        r.ip = a.ip;
        r.host = a.host;
        r.apps = a.apps;
        r.topPort = a.topPort;
        r.topPort2 = a.topPort2;
        r.tx = a.tx;
        r.rx = a.rx;
        r.txRate = a.txRate;
        r.rxRate = a.rxRate;
        r.denied = a.denied;
        r.lastTick = a.lastTick;
        if (!r.host.empty() && !r.ip.empty()) m.ipHost.emplace(r.ip, r.host);
        m.ips.push_back(std::move(r));
    }
    m.ports.reserve(s.portCount);
    for (std::uint32_t i = 0; i < s.portCount && i < SNAP_PORTS; ++i) {
        const SnapPort& a = s.ports[i];
        PortRow r;
        r.port = a.port;
        r.apps = a.apps;
        r.tx = a.tx;
        r.rx = a.rx;
        r.tcpBytes = a.tcpBytes;
        r.udpBytes = a.udpBytes;
        r.denied = a.denied;
        r.lastTick = a.lastTick;
        m.ports.push_back(r);
    }
    m.conns.reserve(s.connCount);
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
        m.conns.push_back(std::move(r));
    }
    m.prompts.reserve(s.promptCount);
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
    model_ = std::move(m);
    SortModel();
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
        case 0: cmp = a.name.compare(b.name); break;
        case 1: cmp = CmpNum(a.live, b.live); break;
        case 2: cmp = CmpNum(a.ips, b.ips); break;
        case 3: cmp = CmpNum(a.topPort, b.topPort); break;
        case 4: cmp = CmpNum(a.rxRate, b.rxRate); break;
        case 5: cmp = CmpNum(a.txRate, b.txRate); break;
        case 7: cmp = CmpNum(a.tx, b.tx); break;
        case 8: cmp = CmpNum(a.denied, b.denied); break;
        case 9: cmp = CmpNum(a.lastTick, b.lastTick); break;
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
        case 6: cmp = CmpNum(a.state, b.state); break;
        default: cmp = a.name.compare(b.name); break;
        }
        if (cmp == 0 && cc != 0) cmp = a.name.compare(b.name);
        return cdesc ? (cmp > 0) : (cmp < 0);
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
        if (!runtime_->ReplaceRulesJson(json, &err)) Toast("规则保存失败：" + err);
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
    Toast("统计已清空");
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
    Toast(on ? "已开启域名解析" : "已关闭域名解析，仅显示 IP");
}

void App::DoAnswer(std::uint64_t token, int action, int kind, std::uint64_t ttl, bool narrow) {
    if (demo_ && token == 0) demoPrompt_ = false;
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
        tray_.SetTip(on ? "SimpleSnitch（静默）" : "SimpleSnitch");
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
        Toast("找不到程序路径");
        return;
    }
    const HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe.c_str(), args, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<std::intptr_t>(r) <= 32) {
        Toast("已取消或缺少管理员权限");
    } else {
        serviceBusy_ = true;
        Toast("已请求管理员操作，请在弹出的窗口确认");
    }
}

std::string* App::FocusedText() {
    switch (focusId_) {
    case ui::kIdSearchApps: return &searchApps_;
    case ui::kIdSearchIps: return &searchIps_;
    case ui::kIdSearchConns: return &searchConns_;
    case ui::kIdIoPath: return &ioPath_;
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

void App::OnWheel(float dy) { in_.wheel += dy; }

void App::OnText(const char* utf8) {
    if (!utf8) return;
    std::string* s = FocusedText();
    if (!s) return;
    s->append(utf8);
    if (s->size() > 240) s->resize(240);
}

void App::OnKey(int sdlKey, bool ctrl, bool shift) {
    (void)ctrl;
    (void)shift;
    if (focusId_ == 0) return;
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
    char buf[32];
    if (s < 60ull) std::snprintf(buf, sizeof(buf), "%llu 秒前", static_cast<unsigned long long>(s));
    else if (s < 3600ull) std::snprintf(buf, sizeof(buf), "%llu 分钟前", static_cast<unsigned long long>(s / 60ull));
    else if (s < 86400ull) std::snprintf(buf, sizeof(buf), "%llu 小时前", static_cast<unsigned long long>(s / 3600ull));
    else std::snprintf(buf, sizeof(buf), "%llu 天前", static_cast<unsigned long long>(s / 86400ull));
    return std::string(buf);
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

const char* App::ModeName(int m) {
    static const char* const k[5] = { "弹窗询问", "静默放行", "静默拒绝", "只观察", "关闭" };
    return (m >= 0 && m < 5) ? k[m] : "?";
}

const char* App::BackendHint(int state) {
    switch (state) {
    case 0: return "拦截工作中";
    case 1: return "需要管理员权限才能拦截";
    case 2: return "后端组件缺失";
    case 3: return "后端初始化失败";
    case 4: return "驱动未通过签名策略";
    case 5: return "已有实例占用";
    default: return "已停止";
    }
}

const char* App::PortService(std::uint16_t port) {
    switch (port) {
    case 20: case 21: return "FTP";
    case 22: return "SSH";
    case 23: return "Telnet";
    case 25: return "SMTP";
    case 53: return "DNS";
    case 67: case 68: return "DHCP";
    case 80: return "HTTP";
    case 110: return "POP3";
    case 123: return "NTP";
    case 135: return "RPC";
    case 137: case 138: case 139: return "NetBIOS";
    case 143: return "IMAP";
    case 161: return "SNMP";
    case 389: return "LDAP";
    case 443: return "HTTPS";
    case 445: return "SMB";
    case 465: return "SMTPS";
    case 587: return "SMTP";
    case 636: return "LDAPS";
    case 993: return "IMAPS";
    case 995: return "POP3S";
    case 1433: return "SQL Server";
    case 1521: return "Oracle";
    case 3306: return "MySQL";
    case 3389: return "RDP";
    case 5228: case 5229: case 5230: return "GCM";
    case 5432: return "PostgreSQL";
    case 6379: return "Redis";
    case 8080: return "HTTP-Alt";
    case 8443: return "HTTPS-Alt";
    case 8888: return "HTTP-Proxy";
    case 9000: return "QUIC/Alt";
    case 27015: return "Source";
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

bool App::Button(Painter& p, int id, float x, float y, float w, float h, const std::string& label,
                 Color bg, Color fg, bool ghost) {
    const bool hit = Hover(x, y, w, h);
    const bool down = hit && in_.mouseDown && pressId_ == id;
    const bool clicked = Clickable(id, x, y, w, h);
    if (ghost) {
        if (hit) p.FillRoundRect(x, y, w, h, 8.0f, WithA(bg, 22));
        p.StrokeRoundRect(x, y, w, h, 8.0f, 1.0f, WithA(bg, hit ? 190 : 95));
    } else {
        Color fill = bg;
        if (down) fill = Mix(bg, Rgba(0, 0, 0, 255), 0.18f);
        else if (hit) fill = Mix(bg, Rgba(255, 255, 255, 255), 0.09f);
        p.FillRoundRect(x, y, w, h, 8.0f, fill);
    }
    const float ty = y + (h - p.TextHeight(Font::Medium)) * 0.5f;
    p.DrawTextCenter(Font::Medium, label, x + w * 0.5f, ty, fg);
    return clicked;
}

void App::Card(Painter& p, float x, float y, float w, float h) {
    p.FillRoundRect(x, y, w, h, 14.0f, ui::kCard);
    p.StrokeRoundRect(x, y, w, h, 14.0f, 1.0f, ui::kBorder);
}

void App::Chip(Painter& p, float x, float y, const std::string& label, Color fg, Color bg) {
    const float w = p.TextWidth(Font::Small, label) + 16.0f;
    p.FillRoundRect(x, y, w, 20.0f, 10.0f, bg);
    p.DrawText(Font::Small, label, x + 8.0f, y + 3.0f, fg);
}

void App::Toggle(Painter& p, int id, float x, float y, bool on, bool* changed) {
    const float w = 34.0f, h = 18.0f;
    const bool clicked = Clickable(id, x - 4.0f, y - 4.0f, w + 8.0f, h + 8.0f);
    p.FillRoundRect(x, y, w, h, h * 0.5f, on ? ui::kAccent : Hex(0x2A3548));
    const float kx = on ? (x + w - h + 2.0f) : (x + 2.0f);
    p.FillCircle(kx + h * 0.5f - 2.0f, y + h * 0.5f, h * 0.5f - 2.2f, Hex(0xFFFFFF));
    if (clicked && changed) *changed = true;
}

void App::TextField(Painter& p, int id, float x, float y, float w, float h, std::string* text,
                    const std::string& hint) {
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
    p.FillRoundRect(x, y, w, h, 9.0f, ui::kSurface2);
    p.StrokeRoundRect(x, y, w, h, 9.0f, 1.0f, focused ? ui::kAccent : (hit ? ui::kBorderHi : ui::kBorder));
    const float ix = x + 14.0f, iy = y + h * 0.5f - 1.0f;
    p.Ring(ix, iy, 4.5f, 1.4f, focused ? ui::kAccent : ui::kFaint);
    p.Line(ix + 3.2f, iy + 3.2f, ix + 6.5f, iy + 6.5f, 1.6f, focused ? ui::kAccent : ui::kFaint);
    const float ty = y + (h - p.TextHeight(Font::Body)) * 0.5f;
    const float tx = x + 28.0f;
    if (text->empty()) {
        p.DrawText(Font::Body, hint, tx, ty, ui::kFaint);
    } else {
        const std::string shown = p.Fit(Font::Body, *text, w - 40.0f);
        const float tw = p.DrawText(Font::Body, shown, tx, ty, ui::kText);
        if (focused && shown == *text && (now_ % 1000ull) < 620ull) {
            p.FillRect(tx + tw + 1.5f, y + 8.0f, 1.5f, h - 16.0f, ui::kAccent);
        }
    }
}

void App::StatCard(Painter& p, float x, float y, float w, float h, const std::string& label,
                   const std::string& value, const std::string& sub, Color dot) {
    Card(p, x, y, w, h);
    p.FillCircle(x + 18.0f, y + 19.0f, 3.2f, dot);
    p.DrawText(Font::Small, label, x + 28.0f, y + 11.0f, ui::kDim);
    p.DrawText(Font::Hero, value, x + 16.0f, y + 30.0f, ui::kText);
    p.DrawText(Font::Small, sub, x + 16.0f, y + h - 24.0f, ui::kFaint);
}

void App::Scrollbar(Painter& p, float x, float y, float h, float content, float view, float scroll) {
    if (content <= view || view <= 0.0f) return;
    const float trackX = x - 8.0f;
    p.FillRoundRect(trackX, y, 4.0f, h, 2.0f, WithA(ui::kBorder, 160));
    const float th = h * (view / content);
    const float maxScroll = content - view;
    const float ty = y + (h - th) * (maxScroll > 0.0f ? (scroll / maxScroll) : 0.0f);
    p.FillRoundRect(trackX, ty, 4.0f, th < 18.0f ? 18.0f : th, 2.0f, ui::kBorderHi);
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
        p.FillCircle(cx - 5.0f, cy - 3.2f, 2.7f, c);
        p.FillCircle(cx + 5.0f, cy + 3.2f, 2.7f, c);
        p.Line(cx - 3.0f, cy - 1.8f, cx + 3.0f, cy + 1.8f, 1.4f, c);
        break;
    case 5: {
        std::vector<SDL_FPoint> pts = {
            { cx, cy - 8.0f }, { cx + 7.0f, cy - 5.0f }, { cx + 7.0f, cy + 1.0f },
            { cx, cy + 8.0f }, { cx - 7.0f, cy + 1.0f }, { cx - 7.0f, cy - 5.0f },
        };
        p.FillPolygon(pts, c);
        p.Line(cx - 3.0f, cy - 0.5f, cx - 0.8f, cy + 2.0f, 1.5f, ui::kSidebar);
        p.Line(cx - 0.8f, cy + 2.0f, cx + 3.4f, cy - 2.6f, 1.5f, ui::kSidebar);
        break;
    }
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
    p.FillRect(0, 0, ui::kSidebarW, h, ui::kSidebar);
    p.FillRect(ui::kSidebarW - 1.0f, 0, 1.0f, h, ui::kBorder);

    p.FillRoundRect(18.0f, 20.0f, 32.0f, 32.0f, 10.0f, ui::kAccent);
    p.DrawTextCenter(Font::Large, "S", 34.0f, 26.0f, Rgba(255, 255, 255));
    p.DrawText(Font::Medium, "SimpleSnitch", 60.0f, 22.0f, ui::kText);
    p.DrawText(Font::Small, "流量与连接监视器", 60.0f, 42.0f, ui::kFaint);

    static const char* const kNav[7] = { "概览", "统计", "应用", "目标", "连接", "规则", "设置" };
    for (int i = 0; i < 7; ++i) {
        const float y = 90.0f + i * 44.0f;
        const float x = 12.0f, ww = ui::kSidebarW - 24.0f, hh = 38.0f;
        const bool active = (page_ == i);
        const bool hit = Hover(x, y, ww, hh);
        if (active) {
            p.FillRoundRect(x, y, ww, hh, 9.0f, ui::kSurface2);
            p.FillRoundRect(x, y + 10.0f, 3.0f, 18.0f, 1.5f, ui::kAccent);
        } else if (hit) {
            p.FillRoundRect(x, y, ww, hh, 9.0f, ui::kCard);
        }
        if (Clickable(ui::kIdNav + i, x, y, ww, hh)) {
            if (page_ != i) {
                page_ = i;
                focusId_ = 0;
                modeOpen_ = false;
                pageEnterTick_ = now_;
            }
        }
        const Color fg = active ? ui::kText : (hit ? ui::kText : ui::kDim);
        DrawIcon(p, i, x + 24.0f, y + hh * 0.5f, active ? ui::kAccent : fg);
        const float ty = y + (hh - p.TextHeight(Font::Medium)) * 0.5f;
        p.DrawText(Font::Medium, kNav[i], x + 44.0f, ty, fg);
    }

    const float by = h - 84.0f;
    p.FillRoundRect(12.0f, by, ui::kSidebarW - 24.0f, 64.0f, 12.0f, ui::kCard);
    p.StrokeRoundRect(12.0f, by, ui::kSidebarW - 24.0f, 64.0f, 12.0f, 1.0f, ui::kBorder);
    const bool ok = (model_.backendState == 0);
    const bool noPerm = (model_.backendState == 1);
    const Color dot = ok ? ui::kAllow : (noPerm ? ui::kWarn : ui::kDeny);
    p.FillCircle(28.0f, by + 22.0f, 4.0f, dot);
    p.DrawText(Font::Medium, ok ? "防护中" : (noPerm ? "仅观察（未提权）" : "未在拦截"), 40.0f, by + 12.0f,
               ui::kText);
    std::string sub;
    if (demo_) sub = "演示数据 · 界面预览";
    else if (remote_) sub = "后台服务 · 已连接";
    else if (model_.elevated) sub = "本机运行 · 管理员";
    else sub = "本机运行 · 普通权限";
    p.DrawText(Font::Small, sub, 20.0f, by + 38.0f, ui::kFaint);
}

void App::RenderHeader(Painter& p, float x, float w, float h) {
    (void)h;
    static const char* const kTitle[7] = { "概览", "统计", "应用", "目标", "连接", "规则", "设置" };
    static const char* const kSub[7] = {
        "实时流量、速率与连接概况",
        "协议、端口与流量构成分析",
        "按程序统计的收发流量、端口与连接",
        "按远程 IP / 域名统计的流量与端口",
        "系统当前活动 TCP 连接",
        "放行与拦截规则",
        "后台服务、流量解析、启动项与规则导入导出",
    };
    p.DrawText(Font::Title, kTitle[page_], x, 20.0f, ui::kText);
    p.DrawText(Font::Small, kSub[page_], x, 50.0f, ui::kFaint);

    const float right = w - 24.0f;
    const float bw = 52.0f, bh = 32.0f, by = 24.0f;
    if (model_.paused) {
        if (Button(p, ui::kIdPause, right - bw, by, bw, bh, "继续", ui::kWarn, Hex(0x1A1406), false)) {
            TogglePause();
        }
    } else {
        if (Button(p, ui::kIdPause, right - bw, by, bw, bh, "暂停", ui::kText, ui::kDim, true)) {
            TogglePause();
        }
    }
    const float ex = right - bw - 8.0f - bw;
    if (model_.emergencyLeftSec > 0) {
        char lab[24];
        std::snprintf(lab, sizeof(lab), "解除 %d", model_.emergencyLeftSec);
        if (Button(p, ui::kIdEmergency, ex, by, bw, bh, lab, ui::kWarn, Hex(0x1A1406), false)) Emergency();
    } else {
        if (Button(p, ui::kIdEmergency, ex, by, bw, bh, "应急", ui::kWarn, ui::kWarn, true)) Emergency();
    }
    const float mw = 126.0f;
    const float mx = ex - 8.0f - mw;
    modeBtnX_ = mx;
    modeBtnY_ = by;
    modeBtnW_ = mw;
    modeBtnH_ = bh;
    const bool mhit = Hover(mx, by, mw, bh);
    if (Clickable(ui::kIdModeBtn, mx, by, mw, bh)) modeOpen_ = !modeOpen_;
    p.FillRoundRect(mx, by, mw, bh, 8.0f, modeOpen_ ? ui::kSurface2 : (mhit ? ui::kCardHover : ui::kCard));
    p.StrokeRoundRect(mx, by, mw, bh, 8.0f, 1.0f, modeOpen_ ? ui::kAccent : (mhit ? ui::kBorderHi : ui::kBorder));
    p.FillCircle(mx + 15.0f, by + bh * 0.5f, 3.2f,
                 model_.mode == 1 ? ui::kAllow : (model_.mode == 2 ? ui::kDeny : (model_.mode == 3 ? ui::kAccent : ui::kWarn)));
    const float mty = by + (bh - p.TextHeight(Font::Medium)) * 0.5f;
    p.DrawText(Font::Medium, ModeName(model_.mode), mx + 26.0f, mty, ui::kText);
    const float ax = mx + mw - 16.0f, ay = by + bh * 0.5f - 1.0f;
    p.Line(ax - 4.0f, ay - 1.5f, ax, ay + 2.5f, 1.5f, ui::kDim);
    p.Line(ax, ay + 2.5f, ax + 4.0f, ay - 1.5f, 1.5f, ui::kDim);

    const bool ok = (model_.backendState == 0);
    const bool noPerm = (model_.backendState == 1);
    const char* stext = ok ? "防护中" : (noPerm ? "仅观察" : "未拦截");
    const Color scol = ok ? ui::kAllow : (noPerm ? ui::kWarn : ui::kDeny);
    const float sw = p.TextWidth(Font::Small, stext) + 34.0f;
    const float sx = mx - 10.0f - sw;
    p.FillRoundRect(sx, by + 2.0f, sw, 28.0f, 14.0f, WithA(scol, 30));
    p.FillCircle(sx + 14.0f, by + 16.0f, 3.2f, scol);
    p.DrawText(Font::Small, stext, sx + 24.0f, by + 8.0f, scol);
}

void App::RenderModePopup(Painter& p, float x, float y, float w) {
    const int n = 5;
    const float rowH = 34.0f;
    const float h = n * rowH + 12.0f;
    const bool inside = Hover(x, y, w, h) || Hover(modeBtnX_, modeBtnY_, modeBtnW_, modeBtnH_);
    if (in_.pressed && !inside) {
        modeOpen_ = false;
        return;
    }
    p.FillRoundRect(x, y + 3.0f, w, h, 12.0f, Rgba(0, 0, 0, 90));
    p.FillRoundRect(x, y, w, h, 12.0f, ui::kCard);
    p.StrokeRoundRect(x, y, w, h, 12.0f, 1.0f, ui::kBorderHi);
    for (int i = 0; i < n; ++i) {
        const float ry = y + 6.0f + i * rowH;
        const bool hit = Hover(x + 6.0f, ry, w - 12.0f, rowH - 2.0f);
        if (hit) p.FillRoundRect(x + 6.0f, ry, w - 12.0f, rowH - 2.0f, 8.0f, ui::kSurface2);
        if (Clickable(ui::kIdModeOpt + i, x + 6.0f, ry, w - 12.0f, rowH - 2.0f)) {
            DoSetMode(i);
            modeOpen_ = false;
        }
        const Color dot = i == 1 ? ui::kAllow : (i == 2 ? ui::kDeny : (i == 3 ? ui::kAccent : ui::kWarn));
        p.FillCircle(x + 22.0f, ry + rowH * 0.5f - 1.0f, 3.2f, dot);
        p.DrawText(Font::Medium, ModeName(i), x + 34.0f, ry + (rowH - p.TextHeight(Font::Medium)) * 0.5f - 1.0f,
                   i == model_.mode ? ui::kText : ui::kDim);
        if (i == model_.mode) {
            p.FillCircle(x + w - 18.0f, ry + rowH * 0.5f - 1.0f, 3.0f, ui::kAccent);
        }
    }
}

// ---------------- 主渲染 ----------------

void App::Render(Painter* p, float w, float h) {
    p_ = p;
    w_ = w;
    h_ = h;
    hand_ = false;
    hoverId_ = 0;

    p->Clear(ui::kBg);
    RenderSidebar(*p, w, h);
    const float x0 = ui::kSidebarW + 28.0f;
    const float cw = w - x0 - 24.0f;
    RenderHeader(*p, x0, w, h);

    bannerShown_ = false;
    bannerGood_ = false;
    if (remote_ && !client_.Connected()) {
        bannerShown_ = true;
        bannerText_ = "后台服务未连接，正在重试…（请确认 SimpleSnitch 服务已启动）";
    } else if (model_.backendState != 0) {
        bannerShown_ = true;
        std::string t = "未在拦截：";
        t += BackendHint(model_.backendState);
        if (model_.backendState == 1) {
            t += model_.serviceMode ? "；后台服务当前没有管理员权限，请以管理员身份重启服务"
                                    : "；安装后台服务后界面可以普通权限运行";
        }
        if (!model_.backendError.empty() && model_.backendState != 1) t += "（" + model_.backendError + "）";
        bannerText_ = t;
    } else if (!model_.trafficError.empty()) {
        bannerShown_ = true;
        bannerText_ = "流量采集不可用：" + model_.trafficError +
                      (model_.serviceMode ? "" : "；安装后台服务后界面可免提权查看流量");
    }
    if (bannerShown_) {
        const float bx = x0, by = 82.0f, bw = cw, bh = 34.0f;
        const Color bc = ui::kDeny;
        p->FillRoundRect(bx, by, bw, bh, 10.0f, WithA(bc, 24));
        p->StrokeRoundRect(bx, by, bw, bh, 10.0f, 1.0f, WithA(bc, 80));
        p->FillCircle(bx + 16.0f, by + bh * 0.5f, 3.2f, bc);
        const std::string t = p->Fit(Font::Small, bannerText_, bw - 44.0f);
        p->DrawText(Font::Small, t, bx + 28.0f, by + (bh - p->TextHeight(Font::Small)) * 0.5f,
                    Hex(0xFFD9DC));
        contentY_ = 128.0f;
    } else {
        contentY_ = 88.0f;
    }
    const float ch = h - contentY_ - 18.0f;

    switch (page_) {
    case 0: RenderOverview(*p, x0, contentY_, cw, ch); break;
    case 1: RenderStats(*p, x0, contentY_, cw, ch); break;
    case 2: RenderApps(*p, x0, contentY_, cw, ch); break;
    case 3: RenderTargets(*p, x0, contentY_, cw, ch); break;
    case 4: RenderConnections(*p, x0, contentY_, cw, ch); break;
    case 5: RenderRules(*p, x0, contentY_, cw, ch); break;
    default: RenderSettings(*p, x0, contentY_, cw, ch); break;
    }

    if (modeOpen_) RenderModePopup(*p, modeBtnX_, modeBtnY_ + modeBtnH_ + 6.0f, modeBtnW_);
    RenderPromptModal(*p, w, h);
    RenderToast(*p, w, h);
    if (in_.released) pressId_ = 0;
    in_.pressed = false;
    in_.released = false;
    in_.wheel = 0.0f;
}

// ---------------- 弹窗 / Toast ----------------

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

    p.FillRect(0, 0, w, h, Rgba(0, 0, 0, 150));
    p.FillRoundRect(x, y + 6.0f, cw, chh, 18.0f, Rgba(0, 0, 0, 110));
    p.FillRoundRect(x, y, cw, chh, 18.0f, ui::kCard);
    p.StrokeRoundRect(x, y, cw, chh, 18.0f, 1.0f, ui::kBorderHi);

    const float px = x + 24.0f;
    float cy = y + 20.0f;
    p.FillCircle(px + 4.0f, cy + 8.0f, 3.2f, ui::kWarn);
    p.DrawText(Font::Small, "连接请求", px + 14.0f, cy, ui::kWarn);

    cy += 24.0f;
    p.DrawText(Font::Title, p.Fit(Font::Title, it.app, cw - 48.0f), px, cy, ui::kText);
    cy += 30.0f;
    if (!it.path.empty()) {
        p.DrawText(Font::Small, p.Fit(Font::Small, it.path, cw - 48.0f), px, cy, ui::kFaint);
    }
    cy += 24.0f;

    p.FillRoundRect(px, cy, cw - 48.0f, 46.0f, 10.0f, ui::kSurface2);
    std::string target = it.host.empty() ? it.ip : it.host;
    target += ":" + std::to_string(it.rport);
    p.DrawText(Font::Medium, p.Fit(Font::Medium, target, cw - 160.0f), px + 14.0f, cy + 5.0f, ui::kText);
    const std::string sub = (it.host.empty() ? "" : it.ip + " · ") + std::string(it.proto == 6 ? "TCP" : "UDP") +
                            " · PID " + std::to_string(it.pid);
    p.DrawText(Font::Small, p.Fit(Font::Small, sub, cw - 160.0f), px + 14.0f, cy + 25.0f, ui::kDim);
    cy += 58.0f;

    const bool blockAsk = (model_.backendName == "wfp");
    p.DrawText(Font::Small,
               p.Fit(Font::Small,
                     blockAsk ? "此连接已被拦下；允许后该程序的后续连接会被放行（按程序生效）。"
                              : "该程序想要建立出站连接。",
                     cw - 48.0f),
               px, cy, ui::kDim);
    cy += 22.0f;
    if (model_.prompts.size() > 1) {
        char more[64];
        std::snprintf(more, sizeof(more), "另有 %zu 条等待决定", model_.prompts.size() - 1);
        p.DrawText(Font::Small, more, px, cy, ui::kFaint);
    }
    cy += 20.0f;

    std::int64_t left = static_cast<std::int64_t>(it.deadline) - static_cast<std::int64_t>(now_);
    if (left < 0) left = 0;
    const float frac = static_cast<float>(left) / static_cast<float>(kPromptWindowMs);
    const float bw = cw - 48.0f;
    p.FillRoundRect(px, cy, bw, 6.0f, 3.0f, ui::kSurface2);
    p.FillRoundRect(px, cy, bw * (frac > 1.0f ? 1.0f : frac), 6.0f, 3.0f, ui::kWarn);
    cy += 12.0f;
    char tbuf[64];
    std::snprintf(tbuf, sizeof(tbuf), "%lld 秒后自动拒绝", static_cast<long long>(left / 1000));
    p.DrawText(Font::Small, tbuf, px, cy, ui::kFaint);
    cy += 24.0f;

    p.DrawText(Font::Small, "生效范围", px, cy + 5.0f, ui::kDim);
    static const char* const kRanges[3] = { "仅本次", "临时 1 小时", "永久" };
    float rx = px + 68.0f;
    for (int i = 0; i < 3; ++i) {
        const float rw = p.TextWidth(Font::Small, kRanges[i]) + 22.0f;
        const bool sel = (promptRange_ == i);
        if (Clickable(ui::kIdPromptRange + i, rx, cy, rw, 26.0f)) promptRange_ = i;
        const bool hit = Hover(rx, cy, rw, 26.0f);
        p.FillRoundRect(rx, cy, rw, 26.0f, 13.0f,
                        sel ? WithA(ui::kAccent, 46) : (hit ? ui::kSurface2 : WithA(ui::kSurface2, 150)));
        if (sel) p.StrokeRoundRect(rx, cy, rw, 26.0f, 13.0f, 1.0f, ui::kAccent);
        p.DrawText(Font::Small, kRanges[i], rx + 11.0f, cy + 5.0f, sel ? ui::kText : ui::kDim);
        rx += rw + 8.0f;
    }
    cy += 42.0f;

    const float gap = 10.0f;
    const float bwid = (bw - gap * 2.0f) / 3.0f;
    const int kind = promptRange_ == 0 ? static_cast<int>(DecisionKind::Once)
                    : (promptRange_ == 1 ? static_cast<int>(DecisionKind::Temp) : static_cast<int>(DecisionKind::Permanent));
    const std::uint64_t ttl = promptRange_ == 1 ? 3600ull : 0ull;
    if (Button(p, ui::kIdPromptAllow, px, cy, bwid, 40.0f, "允许", ui::kAllow, Hex(0x052016))) {
        DoAnswer(it.token, static_cast<int>(FilterAction::Allow), kind, ttl, false);
        return;
    }
    if (Button(p, ui::kIdPromptDeny, px + bwid + gap, cy, bwid, 40.0f, "拒绝", ui::kDeny, Rgba(255, 255, 255))) {
        DoAnswer(it.token, static_cast<int>(FilterAction::Deny), kind, ttl, false);
        return;
    }
    if (Button(p, ui::kIdPromptDenyAll, px + (bwid + gap) * 2.0f, cy, bwid, 40.0f, "全部拒绝", ui::kDeny, ui::kDeny, true)) {
        while (!model_.prompts.empty()) {
            const PromptItem q = model_.prompts.front();
            DoAnswer(q.token, static_cast<int>(FilterAction::Deny), static_cast<int>(DecisionKind::Once), 0, false);
        }
        return;
    }
}

void App::RenderToast(Painter& p, float w, float h) {
    if (toast_.empty() || now_ >= toastUntil_) return;
    const float tw = p.TextWidth(Font::Body, toast_) + 32.0f;
    const float x = w - tw - 22.0f;
    const float y = h - 52.0f;
    p.FillRoundRect(x, y, tw, 34.0f, 10.0f, ui::kSurface2);
    p.StrokeRoundRect(x, y, tw, 34.0f, 10.0f, 1.0f, ui::kBorderHi);
    p.DrawText(Font::Body, toast_, x + 16.0f, y + (34.0f - p.TextHeight(Font::Body)) * 0.5f, ui::kText);
}

}  // namespace ssn
