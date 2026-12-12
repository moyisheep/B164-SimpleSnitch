// MonitorPanel 的规则/Profile/日志视图。与 monitor.cpp 共享同一个类，
// 拆分只为压单文件行数（≤300），CMake 需把本文件一并加入源列表。
#include "monitor.h"

#include <cstdio>

#include "imgui.h"
#include "log.h"

namespace ssn {
namespace {

const char* const kActions[3] = { "询问", "允许", "拒绝" };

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
        ImGui::TableSetupColumn("启用");
        ImGui::TableSetupColumn("动作");
        ImGui::TableSetupColumn("序");
        ImGui::TableSetupColumn("名称");
        ImGui::TableSetupColumn("目标");
        ImGui::TableSetupColumn("协议");
        ImGui::TableSetupColumn("命中");
        ImGui::TableSetupColumn("来源");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            Rule& r = rules[i];
            const std::string target = !r.spec.netValue.empty()
                ? std::string(ToString(r.spec.netKind)) + ":" + r.spec.netValue
                : (r.spec.procPattern.empty() ? std::string("*") : r.spec.procPattern);
            if (!Hit(filter_, r.name) && !Hit(filter_, target)) continue;
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));  // 行内按钮/输入框同名列会撞 ID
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
    // 增删移序统一在循环外做，避免迭代中改 vector 造成引用失效。
    if (delId != SSN_INVALID_ID && set_->RemoveRule(delId)) PublishRules();
    if (upId != SSN_INVALID_ID && set_->MoveRule(upId, -1)) PublishRules();
    if (dnId != SSN_INVALID_ID && set_->MoveRule(dnId, 1)) PublishRules();
    if (ImGui::Button("新增规则")) {
        Rule r;
        r.name = "新规则";
        r.filter = set_->DefaultFilter();
        set_->AddRule(r);
        PublishRules();
    }
}

void MonitorPanel::RenderProfile() {
    if (!set_) return;
    int df = static_cast<int>(set_->DefaultFilter());
    if (ImGui::Combo("默认动作", &df, kActions, 3)) {
        set_->SetDefaultFilter(static_cast<FilterAction>(df));
        PublishRules();
    }
    bool ob = set_->ObserveOnly();
    if (ImGui::Checkbox("只观察（拒绝降级为放行并标记）", &ob)) {
        set_->SetObserveOnly(ob);
        PublishRules();
    }
    int tag = static_cast<int>(set_->Profile());
    if (ImGui::InputInt("生效 Profile", &tag)) {
        set_->SetProfile(static_cast<std::uint32_t>(tag < 0 ? 0 : tag));
        PublishRules();
    }
    ImGui::Spacing();
    // 快照列表与开机项统一挪到"管理"页（monitor_perf.cpp），这里只留入口提示。
    RenderProfileList();
    ImGui::Spacing();
    ImGui::TextUnformatted("规则组");
    std::uint32_t delG = kGroupBuiltin;
    const std::vector<Group>& groups = set_->Groups();
    if (ImGui::BeginTable("groups", 4, kTableFlags, ImVec2(-1.0f, 200.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("启用");
        ImGui::TableSetupColumn("名称");
        ImGui::TableSetupColumn("条数");
        ImGui::TableSetupColumn("操作");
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
    if (ImGui::Button("新增组") && newGroup_[0]) {
        Group g;
        g.name = newGroup_;
        set_->AddGroup(g);
        newGroup_[0] = '\0';
        PublishRules();
    }
    ImGui::Spacing();
    if (stats_) {
        ImGui::Text("决策: 允许 %llu  拒绝 %llu  隐私隐藏 %llu  溢出丢弃 %llu",
                    static_cast<unsigned long long>(stats_->AllowedFlows()),
                    static_cast<unsigned long long>(stats_->DeniedFlows()),
                    static_cast<unsigned long long>(stats_->HiddenRows()),
                    static_cast<unsigned long long>(stats_->DroppedEvents()));
    }
    if (engine_) {
        ImGui::Text("引擎: 流 %llu  询问 %llu  已答 %llu  超时 %llu  缓存 %llu/%llu",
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
        ImGui::TableSetupColumn("时间(s)");
        ImGui::TableSetupColumn("级别");
        ImGui::TableSetupColumn("消息");
        ImGui::TableHeadersRow();
        const std::size_t n = lg.Count();
        for (std::size_t i = 0; i < n; ++i) {  // At(0) 是最新一条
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
    if (ImGui::Button("清空日志")) lg.Clear();
}

}  // namespace ssn
