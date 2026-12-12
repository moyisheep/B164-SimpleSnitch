// MonitorPanel çè§å/Profile/æ¥å¿è§å¾ãä¸ monitor.cpp å±äº«åä¸ä¸ªç±»ï¼
// æååªä¸ºååæä»¶è¡æ°ï¼â¤300ï¼ï¼CMake éææ¬æä»¶ä¸å¹¶å å¥æºåè¡¨ã
#include "monitor.h"

#include <cstdio>

#include "imgui.h"
#include "log.h"
#include "win_autostart.h"  // è£éä¾å¤ï¼Profile é¡µè¦è¯»å HKCU Run ä¸ææç¶æ

namespace ssn {
namespace {

const char* const kActions[3] = { "è¯¢é®", "åè®¸", "æç»" };

constexpr ImGuiTableFlags kTableFlags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                        ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY;

}  // namespace

void MonitorPanel::RenderRules() {
    if (!set_) return;
    std::vector<Rule>& rules = set_->RulesMut();
    std::uint64_t delId = SSN_INVALID_ID;
    std::uint64_t upId = SSN_INVALID_ID;
    std::uint64_t dnId = SSN_INVALID_ID;
    if (ImGui::BeginTable("rules", 8, kTableFlags, ImVec2(-1.0f, 0.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("å¯ç¨");
        ImGui::TableSetupColumn("å¨ä½");
        ImGui::TableSetupColumn("åº");
        ImGui::TableSetupColumn("åç§°");
        ImGui::TableSetupColumn("ç®æ ");
        ImGui::TableSetupColumn("åè®®");
        ImGui::TableSetupColumn("å½ä¸­");
        ImGui::TableSetupColumn("æ¥æº");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            Rule& r = rules[i];
            const std::string target = !r.spec.netValue.empty()
                ? std::string(ToString(r.spec.netKind)) + ":" + r.spec.netValue
                : (r.spec.procPattern.empty() ? std::string("*") : r.spec.procPattern);
            if (!Hit(filter_, r.name) && !Hit(filter_, target)) continue;
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));  // è¡åæé®/è¾å¥æ¡åååä¼æ ID
            ImGui::TableSetColumnIndex(0);
            bool en = r.enabled;
            if (ImGui::Checkbox("##en", &en) && en != r.enabled) {
                r.enabled = en;
                PublishRules();
            }
            ImGui::TableSetColumnIndex(1);
            int act = static_cast<int>(r.filter);
            if (ImGui::Combo("##act", &act, kActions, 3) &&
                act != static_cast<int>(r.filter)) {
                r.filter = static_cast<FilterAction>(act);
                PublishRules();
            }
            ImGui::TableSetColumnIndex(2);
            if (ImGui::SmallButton("##up")) upId = r.id;
            ImGui::SameLine();
            if (ImGui::SmallButton("##dn")) dnId = r.id;
            ImGui::TableSetColumnIndex(3);
            char nb[128];
            std::snprintf(nb, sizeof(nb), "%s", r.name.c_str());
            if (ImGui::InputText("##nm", nb, sizeof(nb))) {
                r.name = nb;
                dirty_ = true;
            }
            ImGui::TableSetColumnIndex(4);
            ImGui::TextUnformatted(target.c_str());
            ImGui::TableSetColumnIndex(5);
            ImGui::TextUnformatted(ToString(r.spec.proto));
            ImGui::TableSetColumnIndex(6);
            ImGui::Text("%llu", static_cast<unsigned long long>(r.stats.hits));
            ImGui::TableSetColumnIndex(7);
            ImGui::TextUnformatted(ToString(r.source));
            ImGui::SameLine();
            if (ImGui::SmallButton("##del")) delId = r.id;
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    // å¢å ç§»åºç»ä¸å¨å¾ªç¯å¤åï¼é¿åè¿­ä»£ä¸­æ¹ vector é æå¼ç¨å¤±æã
    if (delId != SSN_INVALID_ID && set_->RemoveRule(delId)) PublishRules();
    if (upId != SSN_INVALID_ID && set_->MoveRule(upId, -1)) PublishRules();
    if (dnId != SSN_INVALID_ID && set_->MoveRule(dnId, 1)) PublishRules();
    if (ImGui::Button("æ°å¢è§å")) {
        Rule r;
        r.name = "æ°è§å";
        r.filter = set_->DefaultFilter();
        set_->AddRule(r);
        PublishRules();
    }
}

void MonitorPanel::RenderProfile() {
    if (!set_) return;
    int df = static_cast<int>(set_->DefaultFilter());
    if (ImGui::Combo("é»è®¤å¨ä½", &df, kActions, 3)) {
        set_->SetDefaultFilter(static_cast<FilterAction>(df));
        PublishRules();
    }
    bool ob = set_->ObserveOnly();
    if (ImGui::Checkbox("åªè§å¯ï¼æç»éçº§ä¸ºæ¾è¡å¹¶æ è®°ï¼", &ob)) {
        set_->SetObserveOnly(ob);
        PublishRules();
    }
    int tag = static_cast<int>(set_->Profile());
    if (ImGui::InputInt("çæ Profile", &tag)) {
        set_->SetProfile(static_cast<std::uint32_t>(tag < 0 ? 0 : tag));
        PublishRules();
    }
    ImGui::Spacing();
    ImGui::TextUnformatted("å¼æºä¸æé");
    // IsElevated æ¥ä¸æ¬¡ç¼å­å°è¿ç¨ç»æï¼ææä¸å¦è¿è¡æä¸ä¼åï¼é¿åæ¯å¸§å¼ tokenã
    static bool s_shown = false;
    static bool s_elevated = false;
    if (!s_shown) { s_shown = true; s_elevated = IsElevated(); }
    bool autoOn = AutostartEnabled();  // åªå¨è¿è§å¾æ¶è¯»æ³¨åè¡¨ï¼å¼éå¯å¿½ç¥
    if (ImGui::Checkbox("å¼æºèªå¯ï¼HKCU Runï¼æå°åè¿æçï¼", &autoOn)) {
        std::string err;
        if (!SetAutostart(autoOn, &err)) SSN_LOGW("autostart: %s", err.c_str());
    }
    ImGui::SameLine();
    ImGui::Text("| å½å: %s", s_elevated ? "ç®¡çå" : "æ®éç¨æ·");
    if (!s_elevated) {
        if (ImGui::Button("ä»¥ç®¡çåéå¯")) {
            std::string err;
            if (RelaunchElevated(&err)) {
                if (backend_) backend_->Stop();  // åéæ¾é©±å¨å¥æï¼é¿åæ°å®ä¾ AlreadyRunning
                quit_ = true;
            } else {
                std::snprintf(relaunchMsg_, sizeof(relaunchMsg_), "%s", err.c_str());
            }
        }
        if (relaunchMsg_[0]) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.45f, 1.0f), "%s", relaunchMsg_);
        }
    }
    ImGui::Spacing();
    ImGui::TextUnformatted("è§åç»");
    std::uint32_t delG = kGroupBuiltin;
    const std::vector<Group>& groups = set_->Groups();
    if (ImGui::BeginTable("groups", 4, kTableFlags, ImVec2(-1.0f, 200.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("å¯ç¨");
        ImGui::TableSetupColumn("åç§°");
        ImGui::TableSetupColumn("æ¡æ°");
        ImGui::TableSetupColumn("æä½");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < groups.size(); ++i) {
            const Group& g = groups[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(g.id));
            ImGui::TableSetColumnIndex(0);
            bool en = g.enabled;
            if (ImGui::Checkbox("##ge", &en) && en != g.enabled) {
                set_->SetGroupEnabled(g.id, en);
                PublishRules();
            }
            ImGui::TableSetColumnIndex(1);
            ImGui::TextUnformatted(g.name.c_str());
            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%u", g.itemHint);
            ImGui::TableSetColumnIndex(3);
            if (ImGui::SmallButton("##gdel")) delG = g.id;
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (delG != kGroupBuiltin && set_->RemoveGroup(delG)) PublishRules();
    ImGui::SetNextItemWidth(220.0f);
    ImGui::InputText("##gn", newGroup_, sizeof(newGroup_));
    ImGui::SameLine();
    if (ImGui::Button("æ°å¢ç»") && newGroup_[0]) {
        Group g;
        g.name = newGroup_;
        set_->AddGroup(g);
        newGroup_[0] = '\0';
        PublishRules();
    }
    ImGui::Spacing();
    if (stats_) {
        ImGui::Text("å³ç­: åè®¸ %llu  æç» %llu  éç§éè %llu  æº¢åºä¸¢å¼ %llu",
                    static_cast<unsigned long long>(stats_->AllowedFlows()),
                    static_cast<unsigned long long>(stats_->DeniedFlows()),
                    static_cast<unsigned long long>(stats_->HiddenRows()),
                    static_cast<unsigned long long>(stats_->DroppedEvents()));
    }
    if (engine_) {
        ImGui::Text("å¼æ: æµ %llu  è¯¢é® %llu  å·²ç­ %llu  è¶æ¶ %llu  ç¼å­ %llu/%llu",
                    static_cast<unsigned long long>(engine_->FlowsSeen()),
                    static_cast<unsigned long long>(engine_->Asked()),
                    static_cast<unsigned long long>(engine_->Answered()),
                    static_cast<unsigned long long>(engine_->TimedOut()),
                    static_cast<unsigned long long>(engine_->CacheHits()),
                    static_cast<unsigned long long>(engine_->CacheMisses()));
    }
}

void MonitorPanel::RenderLog() {
    Log& lg = Log::Get();
    if (ImGui::BeginTable("log", 3, kTableFlags, ImVec2(-1.0f, 0.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("æ¶é´(s)");
        ImGui::TableSetupColumn("çº§å«");
        ImGui::TableSetupColumn("æ¶æ¯");
        ImGui::TableHeadersRow();
        const std::size_t n = lg.Count();
        for (std::size_t i = 0; i < n; ++i) {  // At(0) æ¯ææ°ä¸æ¡
            LogRec rec;
            if (!lg.At(i, &rec)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::Text("%llu.%03llu", static_cast<unsigned long long>(rec.tick / 1000ull),
                        static_cast<unsigned long long>(rec.tick % 1000ull));
            ImGui::TableSetColumnIndex(1);
            const ImVec4 col = (rec.level == LogLevel::Error)  ? ImVec4(1.0f, 0.4f, 0.4f, 1.0f)
                               : (rec.level == LogLevel::Warn) ? ImVec4(1.0f, 0.8f, 0.3f, 1.0f)
                                                               : ImVec4(0.7f, 0.9f, 0.7f, 1.0f);
            ImGui::TextColored(col, "%s", LogLevelName(rec.level));
            ImGui::TableSetColumnIndex(2);
            ImGui::TextUnformatted(rec.msg);
        }
        ImGui::EndTable();
    }
    if (ImGui::Button("æ¸ç©ºæ¥å¿")) lg.Clear();
}

}  // namespace ssn
