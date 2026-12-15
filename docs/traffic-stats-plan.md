# 流量统计方案分析（对标 Little Snitch Network Monitor）

> 面向需求：像 Little Snitch 一样看"哪个应用 / 哪个 IP / 哪个域名用了多少流量"，以及按时间统计。
> 结论先行：**当前方案在默认路径上没有任何真实字节数据，统计功能是"结构性缺失"而非"没做完"。**
> 建议把"流量观测"从"拦截后端"里拆出来，用独立采集源（Windows 首选 ETW）+ 独立统计模型（app × IP × 时间桶）+ 持久化（SQLite）。

## 0. 结论速览

1. 三条现有数据链路都拿不到真实流量：
   - **WFP（默认后端）**：只订阅 `CLASSIFY_DROP` 事件，只有"被拒绝的连接尝试"，没有字节（`win_wfp_event.cpp:96` 注释"WFP 事件不带字节数，tx/rx 保持 0"）。
   - **WinDivert**：只对每个流的**首包**推一条 `FlowEvent`（`win_backend_recv.cpp:96` 已知流直接 `Inject` 返回），所以 `txBytes` = SYN 包长度（约 60B/连接），不是流量。
   - **连接表轮询**：`GetExtendedTcpTable` 不提供字节数，且只有 TCP、只有 IPv4。
   - 全项目没有任何一处测量真实流量；UI 对 WFP 显示 "-"（`monitor.cpp:478`），对 WinDivert 显示的也是首包长度，会误导。
2. 统计模型缺三个关键维度：**app × host 交叉维度**、**时间维度**、**IPv6**。
3. 规则引擎与 WFP 后端能力不匹配：默认黑名单模式下只有"路径含分隔符的 Deny 规则"会落成 BLOCK filter，域名/IP/端口规则和 Ask 规则静默无效。
4. 跨平台目前只是桩：`linux_backend.cpp` / `darwin_backend.cpp` 各 43 行，CMake 写死 MSVC 选项和 `/FI win_prelude.h`，`app.cpp` 直接 `static_cast<WfpBackend*>`。

## 1. 现状盘点

### 1.1 数据链路

```
FlowEvent → Engine::Pump → hooks.onVerdict → Stats::Record → AppStat / HostStat / LogRow(2048 环形)
```

| 环节 | 位置 | 现状 |
| --- | --- | --- |
| 事件源 | `win_wfp_event.cpp` | 只处理 `FWPM_NET_EVENT_TYPE_CLASSIFY_DROP`，跳过 IPv6、跳过非 TCP/UDP |
| 字节 | `win_wfp_event.cpp:96` | WFP 恒 0；WinDivert 只填首包长度 |
| 进程 | `win_procinfo.cpp` | pid → 路径/签名/SID，已有且可用 |
| 主机名 | `dns_snoop.cpp` | 依赖 WinDivert SNIFF 句柄；默认 WFP 构建下 DNS 表为空 → 目标表几乎全是裸 IP |
| 聚合 | `stats.cpp:31` | 分别更新 AppStat(pid+path) 与 HostStat(host 优先，否则 addr) |
| 展示 | `monitor.cpp:469-531` | 应用表 8 列（发送/接收 WFP 下为 "-"）；目标表只有 目标/尝试/拒绝/最近，**没有字节列** |

### 1.2 统计模型的 6 个缺口

1. **没有 app × host 交叉维度**：`Stats::Record` 分别累加 app 和 host，丢掉二者关系。回答不了"Chrome 访问了哪些 IP、各多少流量""这个 IP 被哪些程序访问过"——而这正是 Little Snitch 的核心视图。
2. **HostStat 字段语义有 bug**：`h->txBytes += ev.flow.txBytes + ev.flow.rxBytes`，`rxBytes` 从未写入；`HostRow.bytes` 算了但表格没渲染（`monitor.cpp:508` 只有 4 列）。
3. **没有时间维度**：只有会话累计值；"清空统计"全部归零；重启即丢；曲线是"连接次数/秒"（`monitor.cpp:435`），不是字节/秒；没有今日/7 日/历史。
4. **聚合键不合理**：
   - app 用 `pid + path`：浏览器多进程（每个标签页/渲染进程）会拆成多行，应改为按可执行文件路径聚合，pid 只作实例信息。
   - host 有域名时按域名合并（同域多 IP 合并成一个），无域名时按 IP；两种语义混在一张表。
5. **容量与复杂度**：固定上限 256 应用 / 512 目标，`FindApp`/`FindHost` 线性扫描 + 字符串比较，每事件 O(n)；UI 每 250ms 全量拷贝带 string 的行并排序。
6. **排序口径**：`ByTraffic` 实际按 `flows` 排（名不副实）；UI 默认按"尝试次数"排；没有任何按字节排序。

### 1.3 其它影响统计的结构问题

- **IPv6 全链路缺失**：`Flow` 只有 `Ipv4`；WFP 跳过非 V4；连接表只有 `AF_INET`；DNS 表 key 是 `Ipv4`。QUIC(UDP 443)、CDN IPv6 流量完全不可见——现代网络里这是大头。
- **UDP 几乎不可见**：WFP 只在被拒时有事件；连接表只有 TCP。
- **DNS 归因绑死 WinDivert**：默认 WFP 构建里 DNS 嗅探默认关（`config.h:37`），开了也要 WinDivert 驱动，还会被火绒拦 → 域名规则退化、目标表全是 IP。
- **规则与后端能力不匹配**：`SyncDenies`（`win_wfp_event.cpp:280`）与 `PublishRules`（`monitor.cpp:200`）都只把 `procPattern` 含 `\` 或 `/` 的 Deny 规则下发；纯域名 / 纯 IP / 纯端口规则、以及 Ask 规则在默认后端下**静默无效**，用户看不出来。
- **抽象泄漏**：`app.cpp` 用 `strcmp(backend_->Name(), "wfp")` + `static_cast<WfpBackend*>` 调 `OnVerdict`/`BindToken`/`SetDns`；`monitor.cpp:479` 按后端名字判断是否显示 "-"。接 Linux/macOS 后端前必须收口。

## 2. 目标形态

### 2.1 分层

```
拦截决策（基本不变）   IFirewallBackend   WFP / WinDivert / nfqueue / NEFilter
流量观测（新增）       ITrafficSource ──▶ Ring<TrafficDelta> ──▶ TrafficStore（UI 线程 1Hz 消费）
主机名归因（新增）     IDnsIndex         系统 DNS 缓存轮询 / ETW DNS-Client / 可选 SNI
进程归因（已有）       ProcInfoCache     pid → path / 签名 / SID
```

要点：**拦截与观测彻底解耦**。防火墙后端只管"拦不拦、记不记拒绝"，流量采集是独立数据源，不随后端切换而消失；非管理员/未提权时也可降级运行（EStats 或连接表）。

### 2.2 三层数据模型

**① LiveFlow（内存，有界 4k~16k，LRU/TTL 淘汰）**

```
(proto, laddr:lport, raddr:rport, pid) → { appId, hostId, state, startWallMs,
                                            txBytes, rxBytes, rateTx, rateRx, lastSeenMs }
```

支撑：实时连接表（带每条连接的累计字节与速率）、每 app 当前速率。

**② 会话聚合（内存）**

```
AppAgg[appId]   : path(小写归一化), name, tx, rx, flows, denied, firstSeen, lastSeen, pid 实例集合
IpAgg[ipId]     : ip(含 v6), hostname(可空), tx, rx, flows, denied, lastSeen, 端口集合
PairAgg[appId, ipId] : tx, rx, flows, denied, lastSeen        ← 关键新增
```

- 应用视图 = `AppAgg`；IP 视图 = `IpAgg`；域名视图 = `IpAgg` 按 `ip → hostname` 投影（IP 本体不丢，同域多 IP 可展开）。
- "某应用访问了哪些 IP" = `PairAgg` 按 app 过滤；"某 IP 被谁访问" = `PairAgg` 按 ip 过滤。

**③ 时间序列**

- 内存：全局 `60 × 1s` 环（实时上下行 bytes/s 曲线）+ `1440 × 1min`（当日柱状图）；每 app `60 × 1s` 环（sparkline、当前速率）。256 app × 60 × 2 × 8B ≈ 240KB，可忽略。
- 磁盘：SQLite `stats.db`（WAL）：
  - `minute_bucket(ts, app_id, ip_id, tx, rx, flows, denied)` 保留 48h；
  - `hour_bucket` 保留 90 天；
  - `day_bucket` 保留 1 年（或按配置）。
  - 5 分钟批量写一次 + 退出时 flush；查询直接 `GROUP BY`，历史页 + CSV 导出都基于它。
- 语义：**"清空统计"只清会话计数**（AppAgg/IpAgg/PairAgg/LiveFlow），另设"清除历史"删 SQLite 数据。

### 2.3 Windows 采集源选型

| 方案 | 覆盖 | 权限 | 字节 | 评价 |
| --- | --- | --- | --- | --- |
| **ETW `Microsoft-Windows-Kernel-Network`**（推荐主源） | TCP/UDP，IPv4/IPv6 的 send/recv 事件，带 PID、五元组、size | 管理员（与 WFP 相同） | 是 | `StartTraceW` + `EVENT_TRACE_REAL_TIME_MODE` + `ProcessTrace` 独立线程；线程内只聚合、入环，不做决策 |
| `GetPerTcpConnectionEStats` | 每条 TCP 连接的 DataBytesIn/Out | 普通用户可查（启用需实测） | 是（仅 TCP） | 免驱动兜底：未提权时 + 实时连接表补字节；不覆盖 UDP |
| 连接表 `GetExtendedTcpTable/UdpTable` | 连接状态、pid | 普通用户 | 否 | 已有 TCP 版；补 UDP 与 `AF_INET6` |
| WFP drop 事件 | 仅被拒连接 | 管理员 | 否 | 保留用于拦截记账，不要指望它给字节 |

### 2.4 主机名归因（摆脱 WinDivert 依赖）

- **`DnsGetCacheDataTable`**（dnsapi，非公开但长期稳定）：2~5s 轮询系统解析缓存，拿 `域名 ↔ IP[]`，普通权限可用，覆盖绝大多数非 DoH 场景。
- **ETW `Microsoft-Windows-DNS-Client`**：管理员下实时事件，更及时，可与上面二选一或叠加。
- **SNI** 仍只能靠包级捕获（WinDivert/npcap），降级为可选增强。这样默认 WFP 构建可完全去掉 `WinDivert.dll/.sys` 的运行时依赖（`dns_snoop` 变成可选插件），彻底绕开火绒。

### 2.5 统计口径（提前定清楚，避免"数字对不上"）

- ETW 的 size 是**传输层 payload 长度**（不含 IP/TCP 头），与资源监视器/任务管理器的口径可能略有差异，文档里写明。
- 回环流量、VPN/代理（按进程看到的可能是代理进程而非真实发起者）、重传是否计入，需要本机实测后在 UI 上注明。
- 被拒连接没有数据，只计入 `denied` 计数，与字节不重叠。

## 3. UI / 功能（对标 Little Snitch）

建议把"连接"页拆成"流量"域（避免 Tab 膨胀）：

- **概览**：总上行/下行 bytes/s 双色曲线（替换或并列现有连接速率曲线）；今日 / 7 日累计；Top 5 应用条形。
- **应用**：程序 | 当前↑/↓速率 | 今日↑↓ | 会话↑↓ | 连接 | 拒绝 | 最近 | sparkline；默认按总字节降序；行可展开为该 app 的 host/IP 子行（PairAgg）。
- **目标**：主机名（副行/IP 悬浮）| 端口/协议 | ↑/↓ | 连接 | 拒绝 | 最近 | 访问过它的应用；支持按"域名"或"IP"聚合切换。
- **实时连接**：五元组 + app + host + 状态 + 该连接累计/速率（LiveFlow/EStats）。
- **历史**：范围选择（今日/昨日/7 天/30 天）+ 小时柱状图 + 区间内 app/IP 排行 + 导出 CSV。
- **后续**：每 app 每日流量配额 / 速率阈值提醒（有 time-series 后很便宜）。
- **顺手修**：目标表补字节列；所有表支持按字节排序；"清空统计"与"清除历史"分开。

## 4. 其它优化项

### P0（统计上线前必做）

1. **地址类型升级**：`struct IpAddr { uint8_t family; uint8_t b[16]; }`（v4-mapped），替换 `Ipv4`，覆盖 Flow / 规则 `NetMatch` / 统计 key / 后端事件 / 连接表 / UI 格式化。现在不做，SQLite schema、聚合表、UI 之后全部返工。
2. **`ITrafficSource` 接口 + `Ring<TrafficDelta>`**（沿用现有 `Ring<T>` 模式，生产者不阻塞、不分配）+ 独立 `TrafficStore`，与 `Stats` 并存（`Stats` 保留做会话计数与日志）。
3. **ETW 采集器**（Windows）+ **DNS 缓存索引**。

### P1（统计产品化）

4. 聚合模型 `AppAgg / IpAgg / PairAgg` + 内存时间环 + bytes/s 曲线 + 应用/目标表改造。
5. 修 `HostStat` bug；默认按字节排序；app 聚合改为按路径（pid 仅实例）。

### P2（持久化）

6. SQLite 落盘 + 保留策略 + 历史页 + CSV 导出。vcpkg 加 `sqlite3` 即可（当前依赖 SDL3/imgui/nlohmann_json）。

### P3（一致性与跨平台）

7. **规则能力对齐**：
   - WFP 可按 `FWPM_CONDITION_IP_REMOTE_ADDRESS` / `IP_REMOTE_PORT` 直接挂 IP/CIDR/端口 BLOCK filter，成本低；
   - 域名规则可用当前 DNS 解析结果展开成 IP filter，或在 UI 明确标注"仅 WinDivert 生效"；
   - Ask 规则在 WFP 黑名单模式下明确置灰并说明原因，不要静默失效；
   - 规则列表增加"当前后端实际生效"状态列。
8. **抽象收口**：`OnVerdict` / `BindToken` / `SetDns` 改为 `IFirewallBackend` 虚函数；去掉 `app.cpp`、`monitor.cpp` 里的 `strcmp` + `static_cast`。
9. **跨平台路线**：
   - 先抽 `ITrafficSource` / `IDnsIndex` / `IProcInfo` 三接口，CMake 按平台条件编译（MSVC 选项、`/FI win_prelude.h` 移入 `if(WIN32)`）；
   - Linux：拦截 nfqueue（OpenSnitch 同路线）或 eBPF；流量统计 eBPF（`cgroup_skb` / `tcp_sendmsg`）或 `/proc/<pid>/fd` + socket inode 对 `/proc/net/tcp`；
   - macOS：流量用 NetworkStatistics（`nettop` 同源）或 `NEFilterFlow.bytesIn/Out`（需 entitlement + 签名）；拦截用 `NEFilterDataProvider`（同样需签名，未签名只能观察）；
   - 统一"无权限/未签名 → 只观察"，与 Windows 非管理员体验一致。

## 5. 建议排期

| 阶段 | 内容 | 预估 |
| --- | --- | --- |
| 1 能看流量 | IpAddr v6 + ITrafficSource + ETW + DNS 缓存 + LiveFlow + 应用/目标表字节列与字节排序 | 2~3 天 |
| 2 速率与钻取 | PairAgg + 1s/1min 环 + bytes/s 曲线 + sparkline + 行展开 | 2~3 天 |
| 3 历史 | SQLite + 历史页 + CSV 导出 | 2 天 |
| 4 收口 | 规则对齐 + 抽象收口 + 跨平台（Linux 优先） | 视范围 |

## 6. 需要本地验证的点

- 管理员下 ETW 实时会话能否正常 `StartTraceW` / `ProcessTrace`（火绒一般不管 ETW，但需实测）。
- ETW 口径：是否含回环、重传、UDP 按包还是按调用；与资源监视器对比。
- `GetPerTcpConnectionEStats` 的启用权限与性能。
- `DnsGetCacheDataTable` 在本机 Win10/11 的可用性与缓存刷新延迟。
- SQLite 经 vcpkg 加入后的编译体积与静态链接方式。
