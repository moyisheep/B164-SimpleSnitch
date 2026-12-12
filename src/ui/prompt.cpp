#include "prompt.h"

#include <cstdio>
#include <cstring>

#include "imgui.h"
#include "log.h"

namespace ssn {
namespace {

std::string BaseName(const std::string& path) {
    std::size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

std::string FmtIp(Ipv4 ip) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu), static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
}

std::string FmtTarget(const PromptReq& r) {
    char buf[96];
    const std::string ip = FmtIp(r.flow.raddr);
    if (!r.host.empty()) {
        std::snprintf(buf, sizeof(buf), "%s:%u (%s)", r.host.c_str(),
                      static_cast<unsigned>(r.flow.rport), ip.c_str());
    } else {
        std::snprintf(buf, sizeof(buf), "%s:%u", ip.c_str(), static_cast<unsigned>(r.flow.rport));
    }
    return std::string(buf);
}

}  // namespace

void PromptPanel::Attach(Engine* engine, IFirewallBackend* backend, const BindFn& bind) {
    engine_ = engine;
    backend_ = backend;
    bind_ = bind;
    queue_.clear();
    allowed_ = denied_ = 0;
    toast_.clear();
    toastUntil_ = 0;
    tempSec_ = 3600ull;
    range_ = 0;
}

void PromptPanel::Drain(Ring<PromptReq>* prompts) {
    if (!prompts) return;
    PromptReq req;
    while (prompts->TryPop(&req)) {
        const std::uint64_t key = FlowKey(req.flow);
        bool dup = false;
        for (std::size_t i = 0; i < queue_.size(); ++i) {
            if (FlowKey(queue_[i].req.flow) == key) { dup = true; break; }
        }
        if (dup) continue;  // 同一五元组只留一条，重复包交给后端缓存静默处理
        if (queue_.size() >= 32) {  // 有界：超出直接按拒绝答复，绝不无界堆积
            if (engine_) engine_->Answer(req.token, Decision(), NowMs());
            SSN_LOGW("prompt queue overflow, auto-deny token=%llu",
                     static_cast<unsigned long long>(req.token));
            continue;
        }
        Item it;
        it.req = req;
        it.app = req.path.empty() ? ("pid " + std::to_string(req.flow.pid)) : BaseName(req.path);
        if (bind_) bind_(req.token, req.flow);
        queue_.push_back(it);
    }
}

void PromptPanel::Notify(const std::string& line) {
    toast_ = line;
    toastUntil_ = NowMs() + 3000ull;
}

void PromptPanel::Answer(const Item& it, FilterAction action, DecisionKind kind) {
    Decision d;
    d.kind = kind;
    d.action = action;
    d.flowHash = FlowKey(it.req.flow);
    d.ttlSeconds = (kind == DecisionKind::Temp) ? tempSec_ : 0ull;
    d.narrowToPort = (range_ == 2 && it.req.flow.proto == Protocol::Tcp);
    d.narrowToProto = false;
    const std::uint64_t now = NowMs();
    const bool hit = engine_ ? engine_->Answer(it.req.token, d, now) : false;
    if (action == FilterAction::Allow) ++allowed_;
    else ++denied_;
    char line[SSN_MAX_MSG];
    std::snprintf(line, sizeof(line), "%s %s -> %s%s", it.app.c_str(),
                  ToString(action), FmtTarget(it.req).c_str(), hit ? "" : " (已超时)");
    Notify(line);
    SSN_LOGI("prompt answer token=%llu action=%s kind=%s hit=%d",
             static_cast<unsigned long long>(it.req.token), ToString(action), ToString(kind),
             hit ? 1 : 0);
}

void PromptPanel::ClearAll(FilterAction action) {
    for (std::size_t i = 0; i < queue_.size(); ++i) Answer(queue_[i], action, DecisionKind::Once);
    queue_.clear();
}

bool PromptPanel::Render() {
    if (queue_.empty()) return false;
    const Item it = queue_.front();
    ImGuiWindowFlags wf = ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoCollapse |
                          ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus;
    ImGui::Begin("连接请求", nullptr, wf);

    const ImVec2 ds = ImGui::GetIO().DisplaySize;
    const ImVec2 pos = ImGui::GetWindowPos();
    const ImVec2 sz = ImGui::GetWindowSize();
    if (pos.x < 4.0f && pos.y < 4.0f) {
        ImGui::SetWindowPos(ImVec2((ds.x - sz.x) * 0.5f, (ds.y - sz.y) * 0.35f), ImGuiCond_Always);
    }

    ImGui::TextUnformatted(it.app.c_str());
    ImGui::Separator();
    ImGui::Text("目标: %s", FmtTarget(it.req).c_str());
    ImGui::Text("协议: %s   本地端口: %u   PID: %u", ToString(it.req.flow.proto),
                static_cast<unsigned>(it.req.flow.lport), it.req.flow.pid);
    if (!it.req.path.empty()) ImGui::Text("程序: %s", it.req.path.c_str());
    if (queue_.size() > 1) {
        // WFP 后端弹窗时连接已被兜底块拦死，不是扣在半路——文案必须说清。
        const bool blockAsk = backend_ != nullptr &&
                              backend_->Caps().promptMode == PromptMode::BlockThenAsk;
        ImGui::Text(blockAsk ? "已阻断，待决策: %zu 条" : "等待中: %zu 条", queue_.size());
    }

    const std::uint64_t now = NowMs();
    std::int64_t left = static_cast<std::int64_t>(it.req.deadlineTick) -
                        static_cast<std::int64_t>(now);
    if (left < 0) left = 0;
    const float frac = static_cast<float>(left) / static_cast<float>(SSN_PROMPT_WINDOW_MS);
    ImGui::ProgressBar(frac > 1.0f ? 1.0f : frac, ImVec2(-1.0f, 0.0f), "剩余时间");

    ImGui::Text("生效范围");
    ImGui::SameLine();
    for (int i = 0; i < 3; ++i) {
        if (i) ImGui::SameLine();
        ImGui::RadioButton(i == 0 ? "仅本次" : (i == 1 ? "临时" : "永久"), &range_, i);
    }
    if (range_ == 1) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(120.0f);
        int sec = static_cast<int>(tempSec_);
        if (ImGui::InputInt("##sec", &sec, 60, 600)) tempSec_ = (sec > 0) ? sec : 1;
    }

    ImGui::Spacing();
    const DecisionKind kind = (range_ == 0) ? DecisionKind::Once
                            : (range_ == 1) ? DecisionKind::Temp
                                            : DecisionKind::Permanent;
    const float bw = 128.0f;
    if (ImGui::Button("允许", ImVec2(bw, 0))) {
        Answer(it, FilterAction::Allow, kind);
        queue_.erase(queue_.begin());
    }
    ImGui::SameLine();
    if (ImGui::Button("拒绝", ImVec2(bw, 0))) {
        Answer(it, FilterAction::Deny, kind);
        queue_.erase(queue_.begin());
    }
    ImGui::SameLine();
    if (ImGui::Button("全部拒绝", ImVec2(bw, 0))) ClearAll(FilterAction::Deny);

    ImGui::End();
    return true;
}

void PromptPanel::RenderToast() {
    if (toast_.empty() || NowMs() >= toastUntil_) return;
    ImGuiWindowFlags wf = ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar |
                          ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
                          ImGuiWindowFlags_NoFocusOnAppearing;
    ImGui::Begin("##toast", nullptr, wf);
    const ImVec2 ds = ImGui::GetIO().DisplaySize;
    const ImVec2 sz = ImGui::GetWindowSize();
    ImGui::SetWindowPos(ImVec2(ds.x - sz.x - 16.0f, ds.y - sz.y - 16.0f), ImGuiCond_Always);
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.75f, 0.85f, 1.0f, 1.0f));
    ImGui::TextUnformatted(toast_.c_str());
    ImGui::PopStyleColor();
    ImGui::End();
}

}  // namespace ssn
