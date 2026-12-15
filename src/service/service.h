#pragma once

// 方案 A：后台服务（SYSTEM）+ 命名管道 IPC，界面以普通权限运行。
// 服务端：Runtime + 管道状态机（非阻塞重叠 I/O），每 500ms 推送 UiSnapshot，接收 JSON 命令。
// 客户端：界面进程使用，非阻塞轮询。
#include <cstdint>
#include <string>
#include <vector>

#include "snapshot.h"

namespace ssn {

class Runtime;

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\SimpleSnitch.v3";

// 服务宿主：consoleMode=false 走 SCM 服务入口；true 直接在当前控制台跑（调试用）。
// homeOverride 非空时覆盖数据目录（调试/测试用；正式服务用 C:\ProgramData\SimpleSnitch）。
int RunServiceHost(bool consoleMode, const std::string& homeOverride = std::string());

bool InstallService(std::string* err);
bool UninstallService(std::string* err);
// 后台服务运行状态：0=未安装 1=已停止 2=运行中 3=启动/停止中 4=无法查询
int QueryServiceState();

class ServiceClient {
public:
    ServiceClient();
    ~ServiceClient();

    ServiceClient(const ServiceClient&) = delete;
    ServiceClient& operator=(const ServiceClient&) = delete;

    // 最多等待 waitMs 毫秒尝试连上服务管道。
    bool Connect(int waitMs);
    void Close();
    bool Connected() const;

    // 非阻塞读：0=无消息，1=快照，3=规则，4=应答，-1=连接断开。
    int Poll(UiSnapshot* snap, std::string* rules, std::string* reply = nullptr);
    bool Send(const std::string& json);

private:
    void* pipe_ = nullptr;
    std::vector<unsigned char> buf_;
};

}  // namespace ssn
