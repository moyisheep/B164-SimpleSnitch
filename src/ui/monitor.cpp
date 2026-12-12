// MonitorPanel 外壳：红条、工具条、曲线与连接/主机表。
// 规则/Profile/日志视图在 monitor_rules.cpp（单文件 ≤300 行拆分）。
#include "monitor.h"

#include <cstdio>

#include "imgui.h"
#include "dns_snoop.h"
#include "log.h"

namespace ssn {
namespace {

const char* const kTabs[5] = { "连接", "规则", "Profile", "管理", "日志" };
const char* const kModes[5] = { "弹窗询问", "静默放行", "静默拒绝", "只观察", "关闭" };

constexpr ImGuiTableFlags kTableFlags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                        ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY;

}  // namespace

std::string MonitorPanel::BaseNameOf(const std::string& path) {
    std::size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

std::string MonitorPanel::FmtAddr(Ipv4 ip) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu), static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
}

bool MonitorPanel::Hit(const char* needle, const std::string& hay) {
    if (!needle || !needle[0]) return true;
    return hay.find(needle) != std::string::npos;
}

void MonitorPanel::Attach(Engine* engine, IFirewallBackend* backend, Stats* stats, RuleSet* set,
                          RuleTable* table, DnsSnoop* dns, const Paths* paths,
                          const PerfSnap* perf) {
    engine_ = engine;
    backend_ = backend;
    stats_ = stats;
    set_ = set;
    table_ = table;
    dns_ = dns;
    paths_ = paths;
    perf_ = perf;
    quit_ = false;
    dirty_ = false;
    paused_ = false;
    tab_ = 0;
    showPerf_ = false;
    showAbout_ = false;
    replaceMode_ = false;
    selProfile_ = -1;
    filter_[0] = '\0';
    newGroup_[0] = '\0';
    profName_[0] = '\0';
    ioPath_[0] = '\0';
    msg_[0] = '\0';
    profiles_.clear();
    profilesTick_ = 0;
    allowRate_.clear();
    denyRate_.clear();
    secMark_ = 0;
    secAllow_ = 0;
    secDeny_ = 0;
}

void MonitorPanel::OnVerdict(const FlowEvent&, const FlowVerdict& v) {
    if (v.filter == FilterAction::Deny) ++secDeny_;
    else ++secAllow_;
}

void MonitorPanel::SampleTick(std::uint64_t now) {
    if (secMark_ == 0) { secMark_ = now; return; }
    if (now - secMark_ < 1000ull) return;
    allowRate_.push_back(static_cast<float>(secAllow_));
    denyRate_.push_back(static_cast<float>(secDeny_));
    while (allowRate_.size() > SSN_RATE_WINDOW) allowRate_.erase(allowRate_.begin());
    while (denyRate_.size() > SSN_RATE_WINDOW) denyRate_.erase(denyRate_.begin());
    secAllow_ = 0;
    secDeny_ = 0;
    secMark_ = now;
}

void MonitorPanel::PublishRules() {
    if (!set_ || !table_ || !engine_) return;
    table_->Publish(std::make_shared<const CompiledRules>(set_->Compile()));
    engine_->InvalidateCache();
    // 黑名单制后端（WFP）要把 Deny 规则落成 BLOCK filter，否则规则只是摆设。
    if (backend_ != nullptr) {
        std::vector<std::string> deny;
        for (const Rule& r : set_->Rules()) {
            if (!r.enabled || r.filter != FilterAction::Deny) continue;
            const std::string& pat = r.spec.procPattern;
            if (pat.find('\\') != std::string::npos || pat.find('/') != std::string::npos)
                deny.push_back(pat);
        }
        backend_->SyncDenies(deny);
    }
    dirty_ = true;
}

void MonitorPanel::Render() {
    const ImVec2 ds = ImGui::GetIO().DisplaySize;
    ImGui::SetNextWindowPos(ImVec2(0.0f, 0.0f), ImGuiCond_Always);
    ImGui::SetNextWindowSize(ds, ImGuiCond_Always);
    const ImGuiWindowFlags wf = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                                ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse;
    ImGui::Begin("##main", nullptr, wf);
    SampleTick(NowMs());
    RenderBanner();
    RenderToolbar();
    ImGui::Spacing();
    for (int i = 0; i < 5; ++i) {
        if (i) ImGui::SameLine();
        if (ImGui::RadioButton(kTabs[i], tab_ == i)) tab_ = i;
    }
    ImGui::Separator();
    if (tab_ == 0) RenderConnections();
    else if (tab_ == 1) RenderRules();
    else if (tab_ == 2) RenderProfile();
    else if (tab_ == 3) RenderManage();
    else RenderLog();
    ImGui::End();
    // 浮窗在主面板之后画，天然盖在上面。
    if (showPerf_) RenderPerfWindow();
    if (showAbout_) RenderAbout();
}

void MonitorPanel::RenderBanner() {
    // 紧急放行期间顶部黄条，避免用户忘了它还在计时。
    if (perf_ && perf_->emergency) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.85f, 0.3f, 1.0f));
        ImGui::Text("紧急放行中：全部出站连接临时放行，剩余 %d s（F10 可提前解除）",
                    perf_->emergencyLeftSec);
        ImGui::PopStyleColor();
    }
    // DNS 表非空说明域名解析嗅探在跑，弹窗/连接列表会显示域名而非裸 IP。
    if (dns_ && dns_->Count() != 0)
        ImGui::Text("DNS 解析表: %zu 条", dns_->Count());
    if (!backend_) return;
    BackendInfo info;
    backend_->Info(&info);
    if (info.state == BackendState::Ok) return;
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.35f, 0.35f, 1.0f));
    ImGui::Text("未拦截: %s%s%s", BackendStateHint(info.state),
                info.error.empty() ? "" : " | ", info.error.c_str());
    ImGui::PopStyleColor();
}

void MonitorPanel::RenderToolbar() {
    int m = engine_ ? static_cast<int>(engine_->Mode()) : 0;
    if (ImGui::Combo("模式", &m, kModes, 5) && engine_) {
        const AppMode mode = static_cast<AppMode>(m);
        engine_->SetMode(mode);
        if (backend_) backend_->SetMode(mode);
        SSN_LOGI("mode=%s", ToString(mode));
    }
    ImGui::SameLine();
    ImGui::Checkbox("暂停", &paused_);
    ImGui::SameLine();
    if (ImGui::Button("清空统计") && stats_) stats_->Reset();
    ImGui::SameLine();
    if (ImGui::Button("退出")) quit_ = true;
    ImGui::SameLine();
    if (ImGui::Button("性能")) showPerf_ = !showPerf_;
    ImGui::SameLine();
    if (ImGui::Button("关于")) showAbout_ = !showAbout_;
    ImGui::SameLine();
    BackendInfo info;
    if (backend_) backend_->Info(&info);
    const std::size_t pending = engine_ ? engine_->PendingCount() : 0;
    ImGui::Text("包 %llu  流 %llu  放行 %llu  拦截 %llu  扣包 %llu  待决 %zu  丢弃 %llu",
                static_cast<unsigned long long>(info.pkts),
                static_cast<unsigned long long>(info.flows),
                stats_ ? static_cast<unsigned long long>(stats_->AllowedFlows()) : 0ull,
                stats_ ? static_cast<unsigned long long>(stats_->DeniedFlows()) : 0ull,
                static_cast<unsigned long long>(info.held), pending,
                static_cast<unsigned long long>(info.dropped));
}

void MonitorPanel::RenderConnections() {
    ImGui::SetNextItemWidth(240.0f);
    ImGui::InputText("过滤(子串)", filter_, sizeof(filter_));
    ImGui::SameLine();
    ImGui::Text("采样 %zu s", allowRate_.size());
    if (allowRate_.size() >= 2) {
        const int n = static_cast<int>(allowRate_.size());
        ImGui::PlotLines("允许/秒", allowRate_.data(), n, 0, nullptr, 0.0f, 0.0f,
                         ImVec2(-1.0f, 60.0f));
        ImGui::PlotLines("拒绝/秒", denyRate_.data(), static_cast<int>(denyRate_.size()), 0,
                         nullptr, 0.0f, 0.0f, ImVec2(-1.0f, 60.0f));
    } else {
        ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.6f, 1.0f), "采样中…");
    }
    if (!stats_) return;

    if (ImGui::BeginTable("apps", 6, kTableFlags, ImVec2(-1.0f, 240.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("进程");
        ImGui::TableSetupColumn("PID");
        ImGui::TableSetupColumn("连接");
        ImGui::TableSetupColumn("发送KB");
        ImGui::TableSetupColumn("接收KB");
        ImGui::TableSetupColumn("被拒");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < stats_->AppCount(); ++i) {
            AppStat a;
            if (!stats_->AppAt(i, &a)) continue;
            const std::string name = a.path.empty() ? ("pid " + std::to_string(a.pid))
                                                    : BaseNameOf(a.path);
            if (!Hit(filter_, name)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::TextUnformatted(name.c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%u", a.pid);
            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%llu", static_cast<unsigned long long>(a.flows));
            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%llu", static_cast<unsigned long long>(a.txBytes / 1024ull));
            ImGui::TableSetColumnIndex(4);
            ImGui::Text("%llu", static_cast<unsigned long long>(a.rxBytes / 1024ull));
            ImGui::TableSetColumnIndex(5);
            ImGui::Text("%llu", static_cast<unsigned long long>(a.denied));
        }
        ImGui::EndTable();
    }
    if (ImGui::BeginTable("hosts", 5, kTableFlags, ImVec2(-1.0f, 240.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("目标");
        ImGui::TableSetupColumn("连接");
        ImGui::TableSetupColumn("流量KB");
        ImGui::TableSetupColumn("被拒");
        ImGui::TableSetupColumn("最近(s)");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < stats_->HostCount(); ++i) {
            HostStat h;
            if (!stats_->HostAt(i, &h)) continue;
            const std::string target = h.host.empty() ? FmtAddr(h.addr) : h.host;
            if (!Hit(filter_, target)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::TextUnformatted(target.c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%llu", static_cast<unsigned long long>(h.flows));
            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%llu", static_cast<unsigned long long>(h.txBytes / 1024ull));
            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%llu", static_cast<unsigned long long>(h.denied));
            ImGui::TableSetColumnIndex(4);
            ImGui::Text("%llu", static_cast<unsigned long long>(h.lastTick / 1000ull));
        }
        ImGui::EndTable();
    }
}

}  // namespace ssn
