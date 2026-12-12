#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "backend.h"
#include "engine.h"
#include "ring.h"
#include "types.h"

namespace ssn {

// 进度条只按比例显示，真实超时由 Engine::SetAskTimeoutMs 决定，这里不做第二套计时。
constexpr std::uint64_t SSN_PROMPT_WINDOW_MS = 20000ull;

// 连接请求弹窗（Little Snitch 式）。UI 线程每帧 Drain 一次队列，再 Render。
//
// 关键约定：Engine 铸造 PromptReq.token，后端按归一化五元组索引扣包池。
// UI 层不 include platform 头，所以这里只把 (token, Flow) 交给装配层，
// 由 app.cpp 调 backend->BindToken(token, HeldKeyFromFlow(flow)) 完成桥接。
class PromptPanel {
public:
    using BindFn = std::function<void(std::uint64_t token, const Flow& flow)>;

    void Attach(Engine* engine, IFirewallBackend* backend, const BindFn& bind);

    // 从 prompts 环取新请求；重复五元组只保留一条，避免同一进程刷屏。
    void Drain(Ring<PromptReq>* prompts);

    // 主弹窗：仅队列非空时绘制。返回 false 表示当前没有待决请求。
    bool Render();
    // 右下角已决通知，3 秒自动消失。
    void RenderToast();

    bool HasPending() const { return !queue_.empty(); }
    std::size_t Count() const { return queue_.size(); }
    void ClearAll(FilterAction action);
    void SetDefaultSeconds(std::uint64_t s) { tempSec_ = s ? s : 3600ull; }
    std::uint64_t Allowed() const { return allowed_; }
    std::uint64_t Denied() const { return denied_; }

private:
    struct Item {
        PromptReq req;
        std::string app;  // 路径基名，取不到时退回 pid
    };

    void Answer(const Item& it, FilterAction action, DecisionKind kind);
    void Notify(const std::string& line);

    Engine* engine_ = nullptr;
    IFirewallBackend* backend_ = nullptr;
    BindFn bind_;
    std::vector<Item> queue_;
    std::uint64_t tempSec_ = 3600ull;
    int range_ = 0;   // 0=仅本次 1=临时 2=永久
    std::uint64_t allowed_ = 0;
    std::uint64_t denied_ = 0;
    std::string toast_;
    std::uint64_t toastUntil_ = 0;
};

}  // namespace ssn
