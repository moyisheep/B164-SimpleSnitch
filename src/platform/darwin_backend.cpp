// 跨平台预留桩：仅在 Apple 平台（macOS/iOS）下参与编译；Windows 下整个 TU 为空。
// CMake 侧按平台排除本文件（与源文件里的 #ifdef 双保险）。
// 真实实现路线：NetworkExtension 框架（NEFilterDataProvider），需 entitlement
// 与签名，进程内无法直接落地，预期做成系统扩展 + XPC。
#ifdef __APPLE__

#include <memory>

#include "backend.h"

namespace ssn {

class DarwinBackend : public IFirewallBackend {
public:
    const char* Name() const override { return "darwin-stub"; }

    BackendCaps Caps() const override {
        BackendCaps c;
        c.canBlock = false;
        c.hasPidAtDecision = true;   // NetworkExtension 的流上下文自带 bundle id/pid
        c.hasRemoteHostname = true;  // 扩展侧能拿到 TLS peer hostname
        c.canPauseFlow = true;       // NEFilterActionVerify* 语义
        c.canObserveOnly = true;
        c.needsElevation = true;     // 系统扩展需要用户批准
        return c;
    }

    BackendState State() const override { return state_; }

    BackendState Start(const RuleTable*, Ring<FlowEvent>*, Ring<PromptReq>*) override {
        state_ = BackendState::BackendMissing;  // 桩：不声明支持
        return state_;
    }

    void Stop() override { state_ = BackendState::Stopped; }
    void Resolve(std::uint64_t, FilterAction) override {}
    void SetMode(AppMode) override {}

    void Info(BackendInfo* out) const override {
        if (!out) return;
        out->state = state_;
        out->caps = Caps();
        out->error = "macOS 后端尚未实现（桩，需 NetworkExtension）";
    }

private:
    BackendState state_ = BackendState::Stopped;
};

std::unique_ptr<IFirewallBackend> MakeDarwinBackend() {
    return std::unique_ptr<IFirewallBackend>(new DarwinBackend());
}

}  // namespace ssn

#endif  // __APPLE__
