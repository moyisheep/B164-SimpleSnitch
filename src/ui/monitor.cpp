// MonitorPanel å¤å£³ï¼çº¢æ¡ãå·¥å·æ¡ãæ²çº¿ä¸è¿æ¥/ä¸»æºè¡¨ã
// è§å/Profile/æ¥å¿è§å¾å¨ monitor_rules.cppï¼åæä»¶ â¤300 è¡æåï¼ã
#include "monitor.h"

#include <cstdio>

#include "imgui.h"
#include "dns_snoop.h"
#include "log.h"

namespace ssn {
namespace {

const char* const kTabs[4] = { "è¿æ¥", "è§å", "Profile", "æ¥å¿" };
const char* const kModes[5] = { "å¼¹çªè¯¢é®", "éé»æ¾è¡", "éé»æç»", "åªè§å¯", "å³é­" };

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
                          RuleTable* table, DnsSnoop* dns) {
    engine_ = engine;
    backend_ = backend;
    stats_ = stats;
    set_ = set;
    table_ = table;
    dns_ = dns;
    quit_ = false;
    dirty_ = false;
    paused_ = false;
    tab_ = 0;
    filter_[0] = '\0';
    newGroup_[0] = '\0';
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
    for (int i = 0; i < 4; ++i) {
        if (i) ImGui::SameLine();
        if (ImGui::RadioButton(kTabs[i], tab_ == i)) tab_ = i;
    }
    ImGui::Separator();
    if (tab_ == 0) RenderConnections();
    else if (tab_ == 1) RenderRules();
    else if (tab_ == 2) RenderProfile();
    else RenderLog();
    ImGui::End();
}

void MonitorPanel::RenderBanner() {
    // DNS è¡¨éç©ºè¯´æååè§£æåæ¢å¨è·ï¼å¼¹çª/è¿æ¥åè¡¨ä¼æ¾ç¤ºååèéè£¸ IPã
    if (dns_ && dns_->Count() != 0)
        ImGui::Text("DNS è§£æè¡¨: %zu æ¡", dns_->Count());
    if (!backend_) return;
    BackendInfo info;
    backend_->Info(&info);
    if (info.state == BackendState::Ok) return;
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.35f, 0.35f, 1.0f));
    ImGui::Text("æªæ¦æª: %s%s%s", BackendStateHint(info.state),
                info.error.empty() ? "" : " | ", info.error.c_str());
    ImGui::PopStyleColor();
}

void MonitorPanel::RenderToolbar() {
    int m = engine_ ? static_cast<int>(engine_->Mode()) : 0;
    if (ImGui::Combo("æ¨¡å¼", &m, kModes, 5) && engine_) {
        const AppMode mode = static_cast<AppMode>(m);
        engine_->SetMode(mode);
        if (backend_) backend_->SetMode(mode);
        SSN_LOGI("mode=%s", ToString(mode));
    }
    ImGui::SameLine();
    ImGui::Checkbox("æå", &paused_);
    ImGui::SameLine();
    if (ImGui::Button("æ¸ç©ºç»è®¡") && stats_) stats_->Reset();
    ImGui::SameLine();
    if (ImGui::Button("éåº")) quit_ = true;
    ImGui::SameLine();
    BackendInfo info;
    if (backend_) backend_->Info(&info);
    const std::size_t pending = engine_ ? engine_->PendingCount() : 0;
    ImGui::Text("å %llu  æµ %llu  æ¾è¡ %llu  æ¦æª %llu  æ£å %llu  å¾å³ %zu  ä¸¢å¼ %llu",
                static_cast<unsigned long long>(info.pkts),
                static_cast<unsigned long long>(info.flows),
                stats_ ? static_cast<unsigned long long>(stats_->AllowedFlows()) : 0ull,
                stats_ ? static_cast<unsigned long long>(stats_->DeniedFlows()) : 0ull,
                static_cast<unsigned long long>(info.held), pending,
                static_cast<unsigned long long>(info.dropped));
}

void MonitorPanel::RenderConnections() {
    ImGui::SetNextItemWidth(240.0f);
    ImGui::InputText("è¿æ»¤(å­ä¸²)", filter_, sizeof(filter_));
    ImGui::SameLine();
    ImGui::Text("éæ · %zu s", allowRate_.size());
    if (allowRate_.size() >= 2) {
        const int n = static_cast<int>(allowRate_.size());
        ImGui::PlotLines("åè®¸/ç§", allowRate_.data(), n, 0, nullptr, 0.0f, 0.0f,
                         ImVec2(-1.0f, 60.0f));
        ImGui::PlotLines("æç»/ç§", denyRate_.data(), static_cast<int>(denyRate_.size()), 0,
                         nullptr, 0.0f, 0.0f, ImVec2(-1.0f, 60.0f));
    } else {
        ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.6f, 1.0f), "éæ ·ä¸­â¦");
    }
    if (!stats_) return;

    if (ImGui::BeginTable("apps", 6, kTableFlags, ImVec2(-1.0f, 240.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("è¿ç¨");
        ImGui::TableSetupColumn("PID");
        ImGui::TableSetupColumn("è¿æ¥");
        ImGui::TableSetupColumn("åéKB");
        ImGui::TableSetupColumn("æ¥æ¶KB");
        ImGui::TableSetupColumn("è¢«æ");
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
        ImGui::TableSetupColumn("ç®æ ");
        ImGui::TableSetupColumn("è¿æ¥");
        ImGui::TableSetupColumn("æµéKB");
        ImGui::TableSetupColumn("è¢«æ");
        ImGui::TableSetupColumn("æè¿(s)");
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
