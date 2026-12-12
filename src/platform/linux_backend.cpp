// 跨平台预留桩：仅在 Linux 下参与编译；Windows/其他平台整个 TU 为空。
// CMake 侧还应按平台把本文件排除出源列表（双保险，防止误配 GLOB 时 Windows
// 链接器拿到空 obj 也无副作用）。
// 真实实现路线：nftables 队列（nfqueue）拿连接事件 + /proc/<pid>/net/tcp 反查 PID。
#ifdef __linux__

#include <memory>

#include "backend.h"

namespace ssn {

class LinuxBackend : public IFirewallBackend {
public:
    const char* Name() const override { return "linux-stub"; }

    BackendCaps Caps() const override {
        BackendCaps c;
        c.canBlock = false;
        c.hasPidAtDecision = false;
        c.hasRemoteHostname = false;
        c.canPauseFlow = false;
        c.canObserveOnly = true;
        c.needsElevation = true;  // nfqueue 需要 CAP_NET_ADMIN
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
        out->error = "Linux 后端尚未实现（桩）";
    }

private:
    BackendState state_ = BackendState::Stopped;
};

std::unique_ptr<IFirewallBackend> MakeLinuxBackend() {
    return std::unique_ptr<IFirewallBackend>(new LinuxBackend());
}

}  // namespace ssn

#endif  // __linux__
