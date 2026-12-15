# 跨平台拦截与流量统计：第三方库 / 系统机制 / 权限对比

> 问题：除了 WFP，有没有跨平台的第三方库能做拦截或按应用/按 IP 的流量统计？最好不用管理员权限。

## 0. 结论

1. **不存在"跨平台 + 免管理员 + 能拦截 + 能按应用统计字节"的现成第三方库。** 这是三个系统的权限边界决定的，不是库选得不对。
2. 行业里的同类产品（Little Snitch、Portmaster、LuLu、OpenSnitch、simplewall）无一例外是：**每平台用原生机制 + 共享核心/UI**，再用"**一次授权的服务/守护进程 + 普通权限 UI**"消除日常 UAC。
3. 推荐正式路线（方案 A）：Windows 保持 WFP 拦截 + ETW 统计；Linux 用 eBPF（或 nfqueue）；macOS 用 NetworkStatistics 做免管理员统计、拦截等 Network Extension（需 Apple 签名）。统计统一走 `ITrafficSource` 接口。
4. 想最快跨三平台"看流量"：libpcap + Npcap 一套 API 打通（方案 B），代价是权限/驱动/包级开销和 Npcap 商业授权；**Windows 主统计源仍建议 ETW**。
5. 完全免管理员只能做到"连接级观察"（方案 C），三平台里只有 macOS 能免权限看到每进程字节。

## 1. 为什么没有"免管理员"的万能库

| 平台 | 免管理员能做什么 | 拿不到什么 | 拦截需要 |
| --- | --- | --- | --- |
| Windows | 连接表（TCP/UDP，v4/v6）、DNS 缓存、进程名 | **字节**（启用 `SetPerTcpConnectionEStats` 必须是 Administrators 成员，微软文档明确；ETW 实时会话需管理员或 Performance Log Users 组） | 管理员 + WFP / WinDivert |
| Linux | 自己 uid 的进程 socket（`/proc/<pid>/fd` + inode 对 `/proc/net/tcp`） | 其他用户进程、全局字节 | root / CAP_NET_ADMIN（nfqueue、eBPF） |
| macOS | **每进程字节**（NetworkStatistics，活动监视器 / nettop 同源） | 系统级抓包细节 | Apple 开发者签名 + Network Extension entitlement + 用户批准 |

要点：

- Windows 非管理员连 TCP 字节都拿不到：EStats 读取虽不限制，但启用计数必须管理员；ETW 实时会话同样要管理员。所以"不提权 + 有字节"在 Windows 上无解。
- macOS 是三平台里唯一普通用户能拿每进程字节的（系统自带统计服务），但拦截必须 Network Extension + 签名，开源项目 LuLu 也必须签名分发。
- Linux 非 root 只能看到自己 uid 的进程，别人的 `/proc/<pid>/fd` 读不了。

## 2. 候选方案对比

| 方案 | 类型 | 平台 | 字节统计 | 拦截 | 权限 | 许可 / 成本 | 评价 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **WFP**（现状） | 系统 API | Win | 否（只报 drop） | 是 | 管理员 | 系统自带 | 拦截保留；统计必须另配数据源 |
| **WinDivert** | 第三方库 | Win | 是（逐包，需自己聚合） | 是 | 管理员 + 驱动 | LGPLv3 | 火绒拦驱动；已有，仅作可选 |
| **ETW `Microsoft-Windows-Kernel-Network`** | 系统 API | Win | 是（TCP/UDP、v4/v6、带 PID/五元组） | 否 | 管理员（或 Performance Log Users） | 系统自带 | **Windows 统计首选**：免驱动、开销低 |
| **libpcap + Npcap** | 第三方库 | Win/Linux/macOS/BSD | 是（全协议、需自己解析+归属） | 否 | Win 装 Npcap 驱动；Linux root/CAP_NET_RAW；macOS BPF 权限或 PKTAP(sudo) | libpcap BSD；Npcap 个人/教育免费，商业分发需授权 | 唯一真正"一套 API 跨三平台"的抓包库；包级开销大，UDP/短连接 PID 归属有竞态 |
| **eBPF（libbpf / cilium-ebpf / aya）** | 内核机制 | Linux | 是（按进程/连接精确） | 是（cgroup/skb、sock_addr、LSM） | root / CAP_BPF | libbpf BSD/LGPL | Linux 最优解；Windows 版 eBPF 仍偏实验性，不算跨平台 |
| **nfqueue（libnetfilter_queue）** | 第三方库 | Linux | 需自己按包计数 | 是 | root / CAP_NET_ADMIN | LGPL | OpenSnitch 路线，成熟但逐包 |
| **macOS Network Extension（NEFilterDataProvider）** | 系统框架 | macOS | 是（`NEFilterFlow.bytesIn/bytesOut`） | 是 | Apple 签名 + entitlement + 用户批准 | 需开发者账号 | macOS 拦截唯一正规路线，门槛在签名 |
| **macOS NetworkStatistics** | 系统框架（非公开） | macOS | 是（每进程累计字节） | 否 | 普通用户 | 系统自带 | macOS 免权限统计源；短期可用 `nettop -P -L 1` 解析兜底 |
| **Portmaster** | 开源成品 | Win/Linux | 是 | 是 | 服务/驱动 | GPLv3 | 参考架构：Windows WFP 内核驱动 + Linux nfqueue；不是可嵌入库 |
| **OpenSnitch** | 开源成品 | Linux | 部分 | 是 | root | GPLv3 | nfqueue + procfs 参考 |
| **LuLu** | 开源成品 | macOS | 否 | 是 | 签名 + 扩展 | GPLv3 | Network Extension 参考 |
| **simplewall / TinyWall / Fort Firewall** | 开源成品 | Win | 部分 | 是 | 管理员 | GPLv3 | WFP 用法参考 |
| **RustNet / bandwhich / nethogs** | 开源工具 | 跨平台 / Linux | 是 | 否 | 抓包权限 | Apache-2.0 / MIT / GPL | libpcap + 连接表归属的参考实现 |

## 3. 推荐方案

### 方案 A（推荐，正式路线）：接口抽象 + 每平台原生 + 服务化去 UAC

```
UI（普通权限）
   │ 命名管道 / unix socket / 共享内存快照
   ▼
后台服务（一次授权，开机自启，日常无 UAC）
   ├─ 拦截：Win WFP │ Linux nfqueue/eBPF │ macOS Network Extension（需签名）
   ├─ 统计：Win ETW  │ Linux eBPF/procfs  │ macOS NetworkStatistics
   └─ 归因：进程信息 + DNS 缓存 / ETW DNS
共享核心（跨平台）：TrafficStore 聚合、时间桶、SQLite、规则引擎
```

- **Windows**：WFP 拦截（已有）+ ETW `Microsoft-Windows-Kernel-Network` 统计 + `DnsGetCacheDataTable` 主机名。服务以 SYSTEM 运行，UI 普通权限。落地见 `docs/no-uac.md` 方案 4（短期可用方案 3 计划任务过渡）。
- **Linux**：eBPF 同时做统计与拦截（`cgroup_skb` / `sock_addr` / LSM），或 nfqueue 拦截 + eBPF/procfs 统计；root systemd 服务 + 普通 UI。
- **macOS**：统计用 NetworkStatistics（普通权限即可，活动监视器同源）；拦截必须 `NEFilterDataProvider` + Apple 开发者签名 + entitlement，**这是硬门槛，需要提前决定是否投入**。未签名版本只做统计、不做拦截，并在 UI 标注。
- 这条路没有单个第三方库能替代，但每个平台的采集源约 200~400 行，聚合/存储/UI 完全共用。

### 方案 B（快速跨平台看流量）：libpcap + Npcap 做观察层

- 一套 `pcap_next_ex` 代码跑 Win/Linux/macOS，TCP/UDP/QUIC/IPv6 全都能按字节统计；自建 flow 聚合后喂给 `TrafficStore`。
- 代价：
  - Windows 需安装 Npcap（驱动，管理员一次），抓包进程需管理员；商业分发需 Npcap OEM 授权；
  - Linux 需 root 或 `CAP_NET_RAW`；macOS 需 BPF 权限或 PKTAP（sudo）；
  - 逐包复制到用户态，高带宽下开销明显大于 ETW/eBPF；
  - 进程归属靠五元组反查连接表，UDP 和短连接可能归属失败（RustNet/bandwhich 同款问题）；
  - 不能拦截。
- 适合：先快速把跨平台"流量观察"做出来；**Windows 正式构建仍建议 ETW 为主、pcap 为可选**。

### 方案 C（完全免管理员）：只做连接观察

- Windows：连接表（TCP/UDP，v4/v6）+ DNS 缓存 + 进程名 → "谁连了哪、连了几次、域名是什么"，**没有字节**。
- macOS：NetworkStatistics 可直接看每进程字节。
- Linux：仅当前用户自己的进程。
- 定位为"连接观察器"，不要宣传成流量统计；UI 上对无字节的平台明确显示 "-" 与原因。

## 4. 一句话选型

- **不要找跨平台第三方库替代 WFP**——没有；WFP 在 Windows 上的替代品（WinDivert/nfqueue/eBPF/Network Extension）全是平台专属。
- 正式路线选 **方案 A**：统计源独立于拦截后端，服务化后 UI 普通权限即可看全量统计。
- 想先验证跨平台体验选 **方案 B** 做观察层；**方案 C** 只作为无权限时的降级形态。

## 5. 参考

- Microsoft Learn：`SetPerTcpConnectionEStats`（明确要求 Administrators 成员）、`GetPerTcpConnectionEStats`
- Portmaster：<https://github.com/safing/portmaster>（Windows WFP 内核驱动 + Linux nfqueue，GPLv3）
- OpenSnitch：Linux nfqueue 应用防火墙（GPLv3）
- LuLu：macOS Network Extension 防火墙（GPLv3）
- RustNet：<https://github.com/domcyrus/rustnet>（libpcap/Npcap 跨平台进程级监控，Apache-2.0）
- Wireshark 5.0：三平台原生进程级抓包归属（参考实现思路，GPLv2）
