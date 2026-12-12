# b10：WFP 默认后端的 CMake 差异

对标 macOS Little Snitch 的 Windows 出站防火墙。b10 起默认后端为 **WFP
（Windows Filtering Platform）**，不再依赖 WinDivert 内核驱动——火绒等安全软件
会拦第三方驱动加载，WFP 是系统自带组件，用户态 API 即可拦截。

## 1. 后端开关（二选一，互斥）

```cmake
set(SS_BACKEND "wfp" CACHE STRING "拦截后端: wfp | windivert")
set_property(CACHE SS_BACKEND PROPERTY STRINGS wfp windivert)
```

源列表按开关切换（`wfp` 与 `windivert` 两组 .cpp **不要同时编入**，
`CreateBackend()` 只认 `SSN_BACKEND_WINDIVERT` 宏，但同名符号会重复定义）：

```cmake
if(SS_BACKEND STREQUAL "windivert")
    target_sources(app PRIVATE
        src/platform/win_backend.cpp
        src/platform/win_backend_recv.cpp
        src/platform/win_procinfo.cpp)
    target_compile_definitions(app PRIVATE SSN_BACKEND_WINDIVERT)
    # WinDivert 仅此时需要（库与头都来自 third_party/windivert）
    target_link_libraries(app PRIVATE "${WIN_DIVERT_LIB}")
else()
    target_sources(app PRIVATE
        src/platform/win_wfp.cpp
        src/platform/win_wfp_filter.cpp
        src/platform/win_wfp_event.cpp
        src/platform/win_procinfo.cpp)
    # 默认不定义宏 → CreateBackend() 返回 WfpBackend
endif()
```

## 2. 链接库：WFP 构建无新增

win_wfp 用 `LoadLibraryW("fwpuclnt.dll") + GetProcAddress` 动态取全部 11 个
入口（见 win_wfp.cpp `kFnNames`），**不链接 fwpuclnt.lib**——规避不同 SDK
版本的声明差异，也让缺入口时能干净降级为 BackendMissing。
kernel32/advapi32 本来就在默认链接集里，无需改动。

## 3. 头文件与预包含

- 三个新 TU（win_wfp / win_wfp_filter / win_wfp_event）都 include `<fwpmu.h>`
  （会带入 fwpmtypes.h）。既有
  `/FI win_prelude.h` 强制预包含顺序（winsock2 → ws2tcpip → windows →
  windivert）不用改：win_prelude.h 里的 `#include "windivert.h"` 在纯 WFP
  构建下若不想保留 WinDivert 头，可把它挪进 `#ifdef SSN_BACKEND_WINDIVERT`
  ——**但 dns_snoop.cpp 仍需要 windivert.h**，见下。
- 层/条件 GUID 是源码内手抄的 MS 官方值（win_wfp.cpp 顶部注释带完整 GUID
  字符串），请本地对照你的 SDK `fwpmu.h`/`fwpmtypes.h` 复核一遍再发布。

## 4. dns_snoop 在纯 WFP 构建下的处置

`src/net/dns_snoop.cpp` 的 DNS/SNI 嗅探用第二个 WinDivert **SNIFF** 句柄，
与主后端选择无关。两种做法：

- **保留编入（推荐）**：链接 WinDivert 库但运行期 `WinDivertOpen` 被火绒拦住
  时 `Start()` 返回 false，app.cpp 只打日志 `dns snoop off`，弹窗显示裸 IP、
  域名后缀规则退化——不会崩也不会误拦。代价是仍需 WinDivert.dll 在场
  （不加载 .sys 就不触发驱动拦截，仅 DLL 存在一般无害，本地验证一下）。
- **排除**：从源列表删掉 dns_snoop.cpp，并把 app.cpp 里 `dns_.Start(...)`
  分支用 `#ifdef SSN_BACKEND_WINDIVERT` 包住。弹窗永远显示裸 IP。

## 5. 行为差异速查（写规则/看 UI 前必读）

| 项 | WinDivert | WFP |
| --- | --- | --- |
| 弹窗时连接状态 | SYN 扣在半路 | **已被拒绝**（应用收到 WSAEACCES），弹窗文案"已阻断，待决策" |
| 决策粒度 | 五元组 | 按程序（ALE_APP_ID filter） |
| 观察模式 | SNIFF 降级可用 | 无事件源，`canObserveOnly=false`，启动失败不重试 observe |
| 非管理员 | Unapproved/LoadFailed | `FwpmEngineOpen0` 返回 ERROR_ACCESS_DENIED → NoPermission，顶部红条提示 |
| 崩溃残留 | 扣包池随进程消失 | `FWPM_SESSION_FLAG_DYNAMIC` 自动清 filter，Stop() 再显式逐个删（双保险） |

## 6. 遗留风险（本地编译/运行请重点验证）

1. `FWPM_NET_EVENT_HEADER1` **没有 pid 字段**（已对照 fwpmtypes.h）——事件
   路径靠 `QueryOwnerPid` 五元组反查，连接被拒后表项可能已消失，此时
   弹窗显示 PID 0 + NT 设备路径（`\device\harddiskvolume3\...`），规则通配
   可能匹配不上，属已知退化。
2. 事件里的 appId blob 是 NT 路径；`FwpmGetAppIdFromFileName0` 吃 DOS 路径。
   两者生成的 blob 若不一致，会出现"弹窗显示路径 A、filter 匹配路径 B"——
   首次允许后若同程序仍反复被拦，即此问题，优先查这里。
3. 未经编译验证（沙箱无 MSVC/SDK），v142 `/std:c++20` 下如有报错整文件回贴。
