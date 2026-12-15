# 方案 A 实现说明（v0.2.0）

> 纯 SDL3 界面 + 后台服务（WFP 拦截 + ETW 流量统计）+ 每平台原生能力抽象。

## 1. 架构

```
┌───────────────────────────────┐  命名管道 \\.\pipe\SimpleSnitch.v3   ┌────────────────────────────────────┐
│ SimpleSnitch.exe（普通权限）   │ ◀──────────────────────────────────▶ │ SimpleSnitch 服务（SYSTEM，开机自启）│
│ 纯 SDL3 自绘界面 / 托盘 / 弹窗  │   0.5s 推送 UiSnapshot（固定 POD）     │ Runtime：WFP 后端 + 规则引擎        │
│ 无服务时回退为本机 Runtime      │   JSON 命令：answer/mode/pause/...    │ ETW Kernel-Network → TrafficStore    │
└───────────────────────────────┘                                      │ DNS 缓存索引 / 连接表 / 统计          │
                                                                       └────────────────────────────────────┘
```

- `src/core/runtime.*`：把「配置 + 规则 + 引擎 + 统计 + 流量 + 连接表 + 演示数据」封装成 `Runtime`，界面进程和服务进程共用同一份实现。
- `src/service/service.*`：Windows 服务宿主（`--svc`）、控制台调试（`--service`）、安装/卸载（`--install-service` / `--uninstall-service`）以及命名管道服务端/客户端。
  - 管道显式设置安全描述符 `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)`，服务以 SYSTEM 运行时普通权限界面也能连接。
  - 服务数据目录 `%ProgramData%\SimpleSnitch`，日志 `service.log`。
- 界面启动时先尝试连接管道：成功则进入「客户端模式」，所有状态来自服务快照、所有操作转发为命令；失败（未安装服务）则回退到进程内 `Runtime`（普通权限下为仅观察）。

## 2. 流量统计链路

| 层 | 文件 | 说明 |
|----|------|------|
| 采集源接口 | `src/core/traffic.h/.cpp` | `ITrafficSource` → `Ring<TrafficDelta>`；非 Windows 使用 `NullTrafficSource` |
| Windows 采集 | `src/net/etw_net.cpp` | ETW `Microsoft-Windows-Kernel-Network`（事件 10–13，TCP/UDP v4 收发字节） |
| 域名解析 | `src/net/dns_index.cpp` | 动态加载 `dnsapi.dll` 的 `DnsGetCacheDataTable`，构建 IP→域名映射，3 秒轮询 |
| 聚合存储 | `src/core/traffic.cpp` | `TrafficStore`：AppAgg（按 exe 路径）/ IpAgg / PairAgg，500ms 速率结算，120×1s 历史环，满时淘汰最旧项 |
| 连接表 | `src/platform/win_conntab.cpp` | 系统 TCP 表（`GetExtendedTcpTable`），无需管理员即可查看活动连接 |

界面快照 `UiSnapshot`（`src/core/snapshot.h`，magic `SSNP`、version 3）包含：应用表（256）、目标表（256）、连接表（512）、待处理弹窗（8）、120 秒收发历史、速率与累计流量、后端/流量源状态与错误文本。

## 3. 纯 SDL3 界面

- 移除 ImGui，仅依赖 `SDL3` + `SDL3_ttf` + `nlohmann_json`；`vcpkg.json` 已同步。
- `src/ui/gfx.*`：`Painter` 基于 `SDL_RenderGeometry` 自绘圆角矩形、圆、圆环、折线、多边形、带渐变面积图；`SDL3_ttf` 文字带纹理缓存（LRU 上限 3000），按系统 DPI 缩放加载字体（`msyh.ttc` 等）。
- `src/ui/style.h`：配色与控件 ID；`src/ui/app.*`：数据模型、输入分发、通用控件（按钮/开关/输入框/卡片/滚动条/下拉/模态框/提示条）。
- `src/ui/pages.cpp`：概览、应用、目标、连接、规则、设置六个页面。
- `src/main.cpp`：30ms 心跳、脏标记按需渲染、`SDL_WaitEventTimeout` 自适应等待（隐藏窗口 120ms 不渲染），隐藏时仍持续 `Tick` 以接收弹窗。
- Windows 细节：DWM 深色标题栏/边框，窗口逻辑尺寸按 `SDL_GetDisplayContentScale` 计算并限制在可用桌面内。

## 4. 使用

```
SimpleSnitch.exe                         启动界面（有服务则自动连接）
SimpleSnitch.exe --install-service       安装并启动后台服务（需管理员，仅一次）
SimpleSnitch.exe --uninstall-service     停止并卸载后台服务（需管理员）
SimpleSnitch.exe --service [--home DIR]  控制台调试后台服务（需管理员才能拦截/采集）
SimpleSnitch.exe --svc                   服务控制管理器入口
SimpleSnitch.exe --demo [--demo-prompt]  演示数据 / 演示弹窗（界面预览）
SimpleSnitch.exe --page N --home DIR --log FILE   调试参数
```

界面「设置 → 后台服务」也提供安装/卸载/以管理员重启按钮（通过 `ShellExecuteW("runas")` 重新拉起自身）。

## 5. 验证结果（本机，非管理员沙箱）

- Release 构建通过（MSVC，`/W4`，仅剩既有告警）。
- 演示模式：六个页面、弹窗、提示、面积图与排行均正常渲染（DPI 1.25）。
- 服务联调：`--service --home .build/svchome` + 界面 `--home .build/uihome`：
  - 界面日志输出 `connected to background service (pipe), running in client mode`，侧栏显示「后台服务 · 已连接」；
  - 服务日志完整记录初始化过程（`service host starting` → `runtime init ok` → `service host running`）；
  - 在界面点击「暂停」后按钮变为「继续」（黄色），再点恢复「暂停」，证明命令经管道到服务、状态经快照回传的闭环可用；
  - 非管理员服务下 WFP/ETW 返回 `rc=5（需要管理员权限）`，界面横幅提示「后台服务当前没有管理员权限，请以管理员身份重启服务」，符合预期。
- 尚需在管理员权限下验证：WFP 实际拦截、ETW 字节采集与规则下发后的拦截计数。

## 6. 已知限制与后续

- ETW 流量源目前只处理 IPv4（事件 14–17 的 IPv6 已忽略）；IPv6 地址维度尚未纳入 `TrafficStore`。
- 规则表目前整表 JSON 下发（`set_rules`），规则很多时可改为增量同步。
- 历史数据仅内存 120 秒，尚未落盘（SQLite 长期历史为后续项）。
- Linux/macOS 仍为桩实现，后续按方案 A 接入 eBPF/nfqueue 与 NetworkStatistics/Network Extension。
