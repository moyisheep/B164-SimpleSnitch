// MonitorPanel 的管理视图（导入导出/Profile 快照/开机与权限）、性能浮窗、关于浮窗。
// 与 monitor.cpp / monitor_rules.cpp 共享同一个类，拆分只为压单文件行数（≤300）。
// CMake 需把本文件一并加入源列表。
#include "monitor.h"

#include <cstdio>

#include "dns_snoop.h"
#include "imgui.h"
#include "log.h"
#include "ring.h"
#include "store.h"
#include "transfer.h"
#include "win_autostart.h"  // 装配例外：管理页要读写 HKCU Run 与提权状态

namespace ssn {

void MonitorPanel::RenderManage() {
    if (!set_ || !paths_) return;
    ImGui::TextUnformatted("规则导入 / 导出");
    ImGui::SetNextItemWidth(420.0f);
    ImGui::InputText("文件路径##io", ioPath_, sizeof(ioPath_));
    ImGui::SameLine();
    if (ImGui::Button("导出") && ioPath_[0]) {
        std::string err;
        if (Transfer::ExportRules(*set_, ioPath_, &err))
            std::snprintf(msg_, sizeof(msg_), "已导出到 %s", ioPath_);
        else
            std::snprintf(msg_, sizeof(msg_), "导出失败: %s", err.c_str());
    }
    ImGui::SameLine();
    if (ImGui::RadioButton("合并", !replaceMode_)) replaceMode_ = false;
    ImGui::SameLine();
    if (ImGui::RadioButton("替换", replaceMode_)) replaceMode_ = true;
    ImGui::SameLine();
    if (ImGui::Button("导入") && ioPath_[0]) {
        ImportStat st = Transfer::ImportRules(set_, ioPath_, replaceMode_);
        if (st.ok) {
            std::snprintf(msg_, sizeof(msg_), "导入 +%zu 条，跳过重复 %zu，组 %zu",
                          st.added, st.skippedDup, st.groupsAdded);
            PublishRules();
        } else {
            std::snprintf(msg_, sizeof(msg_), "导入失败: %s", st.error.c_str());
        }
    }
    if (replaceMode_)
        ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.3f, 1.0f),
                           "替换：清空现有规则与组后整体载入（弹窗里确认过一次才生效）");
    if (msg_[0]) {
        ImGui::TextUnformatted(msg_);
        if (ImGui::SmallButton("知道了")) msg_[0] = '\0';
    }

    ImGui::Separator();
    ImGui::TextUnformatted("Profile 快照（%s）", paths_->profilesDir.c_str());
    RenderProfileList();

    ImGui::Separator();
    ImGui::TextUnformatted("开机与权限");
    // IsElevated 查一次缓存到进程结束：提权与否运行期不会变，避免每帧开 token。
    static bool s_shown = false;
    static bool s_elevated = false;
    if (!s_shown) { s_shown = true; s_elevated = IsElevated(); }
    bool autoOn = AutostartEnabled();  // 只在进视图时读注册表，开销可忽略
    if (ImGui::Checkbox("开机自启（HKCU Run，最小化进托盘）", &autoOn)) {
        std::string err;
        if (!SetAutostart(autoOn, &err)) SSN_LOGW("autostart: %s", err.c_str());
    }
    ImGui::SameLine();
    ImGui::Text("| 当前: %s", s_elevated ? "管理员" : "普通用户");
    if (!s_elevated) {
        if (ImGui::Button("以管理员重启")) {
            std::string err;
            if (RelaunchElevated(&err)) {
                if (backend_) backend_->Stop();  // 先释放驱动句柄，避免新实例 AlreadyRunning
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
}

void MonitorPanel::RenderProfileList() {
    // 目录列表 2 秒节流；保存/删除后置 0 强制下一帧刷新。
    const std::uint64_t now = NowMs();
    if (profilesTick_ == 0 || now - profilesTick_ >= 2000ull) {
        profilesTick_ = now;
        std::string err;
        if (!Transfer::ListProfiles(*paths_, &profiles_, &err))
            SSN_LOGW("list profiles: %s", err.c_str());
        if (selProfile_ >= static_cast<int>(profiles_.size())) selProfile_ = -1;
    }
    int loadIdx = -1, delIdx = -1;
    if (ImGui::BeginTable("profiles", 2, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                             ImGuiTableFlags_ScrollY, ImVec2(-1.0f, 180.0f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("名称");
        ImGui::TableSetupColumn("操作");
        ImGui::TableHeadersRow();
        for (std::size_t i = 0; i < profiles_.size(); ++i) {
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableSetColumnIndex(0);
            ImGui::TextUnformatted(profiles_[i].c_str());
            ImGui::TableSetColumnIndex(1);
            if (ImGui::SmallButton("载入")) loadIdx = static_cast<int>(i);
            ImGui::SameLine();
            if (ImGui::SmallButton("删除")) delIdx = static_cast<int>(i);
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (loadIdx >= 0 && loadIdx < static_cast<int>(profiles_.size())) {
        ImportStat st = Transfer::LoadProfile(set_, *paths_, profiles_[loadIdx]);
        if (st.ok) {
            std::snprintf(msg_, sizeof(msg_), "已载入 Profile %s（%zu 条）",
                          profiles_[loadIdx].c_str(), st.added);
            PublishRules();
        } else {
            std::snprintf(msg_, sizeof(msg_), "载入失败: %s", st.error.c_str());
        }
        profilesTick_ = 0;
    }
    if (delIdx >= 0 && delIdx < static_cast<int>(profiles_.size())) {
        std::string err;
        if (!Transfer::DeleteProfile(*paths_, profiles_[delIdx], &err))
            std::snprintf(msg_, sizeof(msg_), "删除失败: %s", err.c_str());
        profilesTick_ = 0;
    }
    ImGui::SetNextItemWidth(200.0f);
    ImGui::InputText("快照名##prof", profName_, sizeof(profName_));
    ImGui::SameLine();
    if (ImGui::Button("保存当前为 Profile")) {
        std::string err;
        if (Transfer::SaveProfile(*set_, *paths_, profName_, &err)) {
            std::snprintf(msg_, sizeof(msg_), "已保存 Profile %s", profName_);
            profilesTick_ = 0;
        } else {
            std::snprintf(msg_, sizeof(msg_), "保存失败: %s", err.c_str());
        }
    }
}

void MonitorPanel::RenderPerfWindow() {
    if (!perf_) return;
    ImGui::SetNextWindowSize(ImVec2(360.0f, 320.0f), ImGuiCond_FirstUseEver);
    if (!ImGui::Begin("性能", &showPerf_)) {
        ImGui::End();
        return;
    }
    ImGui::Text("快路径耗时:  avg %.1f us   max %.1f us", perf_->pumpAvgUs, perf_->pumpMaxUs);
    ImGui::Text("缓存命中率:  %.1f%%", static_cast<double>(perf_->cacheHitPct));
    ImGui::Text("待决询问:    %zu", perf_->pending);
    ImGui::Text("已见流:      %llu", static_cast<unsigned long long>(perf_->flowsSeen));
    ImGui::Text("后端:        包 %llu  扣包 %llu",
                static_cast<unsigned long long>(perf_->pkts),
                static_cast<unsigned long long>(perf_->held));
    ImGui::Text("规则:        %zu 条   DNS 表: %zu", perf_->ruleCount, perf_->dnsCount);
    if (engine_) {
        ImGui::Separator();
        ImGui::Text("引擎: 询问 %llu  已答 %llu  超时 %llu  命中/未 %llu/%llu",
                    static_cast<unsigned long long>(engine_->Asked()),
                    static_cast<unsigned long long>(engine_->Answered()),
                    static_cast<unsigned long long>(engine_->TimedOut()),
                    static_cast<unsigned long long>(engine_->CacheHits()),
                    static_cast<unsigned long long>(engine_->CacheMisses()));
    }
    if (perf_->emergency) {
        ImGui::Separator();
        ImGui::TextColored(ImVec4(1.0f, 0.85f, 0.3f, 1.0f), "紧急放行中，剩余 %d s",
                           perf_->emergencyLeftSec);
    }
    ImGui::End();
}

void MonitorPanel::RenderAbout() {
    if (!ImGui::Begin("关于", &showAbout_)) {
        ImGui::End();
        return;
    }
    ImGui::TextUnformatted("SimpleSnitch v0.9 (b9)");
    ImGui::TextUnformatted("Windows 出站连接防火墙 — 对标 macOS Little Snitch");
    ImGui::Separator();
    if (backend_) {
        BackendInfo info;
        backend_->Info(&info);
        ImGui::Text("后端: %s  状态: %s", backend_->Name(), BackendStateHint(info.state));
        ImGui::Text("能力: 拦截%d PID%d 域名%d 扣包%d 观察%d 提权%d",
                    info.caps.canBlock ? 1 : 0, info.caps.hasPidAtDecision ? 1 : 0,
                    info.caps.hasRemoteHostname ? 1 : 0, info.caps.canPauseFlow ? 1 : 0,
                    info.caps.canObserveOnly ? 1 : 0, info.caps.needsElevation ? 1 : 0);
    }
    if (paths_) ImGui::Text("数据目录: %s", paths_->root.c_str());
    ImGui::Text("编译: %s %s", __DATE__, __TIME__);
    ImGui::Separator();
    ImGui::TextUnformatted("快捷键: F8 暂停  F9 静默  F10 紧急放行30s");
    ImGui::TextUnformatted("依赖: SDL3 + Dear ImGui(OpenGL3) + WinDivert 2.2.2 + nlohmann-json");
    ImGui::End();
}

}  // namespace ssn
