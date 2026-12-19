# RemoteTool 开发状态

- 最近更新：Lite 0.3.0 现场逐项审批的 SSH 访问（独立于三角色产品路线）
- 当前分支：`codex/remotetool-lite`
- 事实来源：本文件是项目进度、已知限制和发布状态的唯一真实来源

## 结论

[Lite 内测](docs/LITE_LOCAL.md) 产物为 Windows x64 的 RemoteM.exe 和 RemoteE.exe。
默认模式将控制、入口和目标限定在同机 127.0.0.1。「跨机在线核验」只提供名称与心跳。
新增独立的「SSH 申请」模式，E 先在本机登记允许访问的 SSH 服务，再通过域名或 IPv4
连接到 M 指定的 TCP 端口。每次连接须核对六位数字。M 可批量申请，E 按完整 IPv4
和端口匹配并手工逐项批准。批准后 M 使用普通 SSH、SCP 或 SFTP 客户端访问本机回环入口。
授权最长 30 分钟，撤销、断开或超时即回收。未接入跨机自动审批、Relay、长期绑定、
Windows 服务或公网发布。

当前仓库可用于显式 Legacy `insecure-dev` 隧道回归和 FRP Runtime 基础开发，**不能安全
发布或部署到公网**。默认与 Release 构建不再生成 Legacy GUI，正式发布入口也会在任何
输出变更前拒绝；阶段 D 已把阶段 C SecureChannel 接入 M/E 等价安全网关。阶段 E 的长期
身份、配对、RMC1 控制和 Relay grant 核心代码、自动化及 30 分钟组件稳定性门禁已完成；但
还没有三角色应用接线，也没有真实 FRP STCP 运行。当前机器缺少 `frps`/Go 和测试证书，真实
Relay E2E 仍为 `NOT RUN`；RemoteE 白名单/YOLO、服务模式和三角色产品尚未完成。

RemoteM / RemoteS / RemoteE + FRP 的产品边界已经重新确认并形成 V2 架构基线，但新的
真实 Relay、身份控制协议、服务模式和三角色正式产品尚未完成。等价网关自动化通过不替代
真实 STCP、抓包、目标 Windows 实机或正式发布门禁。

## 分工作线状态

| 工作线 | 状态 | 已有事实 | 尚缺 |
|---|---|---|---|
| Lite 0.3.0 内测 | 已实现独立 SSH 访问模式 | 现场登记与审批、独立 TLS 数据连接、回环入口、系统 OpenSSH 文件传输验证 | 公司公网域名映射、独立现场设备和两台实机仍未验证，不替代阶段 F～H |
| Legacy 两端原型 | 仅显式 Debug `insecure-dev` 可用，安全发布不合格 | 带警告文件名/UI/启动确认的两个 Win32 GUI、RMT/1、TCP Session、Loopback 转发 | 不进入正式版本；只作迁移和等价回归参考 |
| FRP Runtime 基础 Tasks 1～6 | 已实现 | 固定 FRP、类型边界、清单校验、私有目录、秘密存储、并发安全释放 | 真实产品链路尚未消费这些能力 |
| 产品 V2 架构与路线 | 已确认 | 三端职责、信任边界、配对、授权、服务、发布范围和实施顺序已固化；阶段 A 文档已更新 | 按阶段 F～H 继续实现 |
| 阶段 B：发布护栏/构建隔离 | 代码与自动化门禁已通过；Windows UI 人工检查未完成 | 默认/Release 无 Legacy 目标；Debug 显式开关、名称/UI/启动确认；发布拒绝保留旧 dist；独立构建树和工具链契约 | 完成 Windows 10/11/Server 2016 窗口警告人工检查；正式发布仍由后续安全门禁阻断 |
| 阶段 C：SecureChannel | 本机代码与自动化完成；实机和独立密码学复核未完成 | 唯一栈为 Schannel/SSPI + CNG；TLS 1.2 ECDHE-ECDSA AES-GCM、双向证书/SPKI pin、RFC 5705 数字比较、有界异步生命周期和拒绝路径已形成窄样机 | Windows 10 ESU/LTSC、Windows 11、Server 2016 实机矩阵；独立密码学复核；Release 体积测量；接入阶段 D/E 产品链路 |
| 阶段 D：Relay 纵向样机 | 本机代码与等价自动化完成；真实 FRP/抓包 NOT RUN | 严格 TOML/Store/Admin、受控 FRP 进程、M/E SPKI 固定网关、mapping/generation/连接上限、100 MiB/慢读/半关闭/拒绝路径；环境驱动真实 E2E | 在具备可执行 frpc/frps、测试 CA/证书和抓包条件的机器运行真实 STCP、监听面、重启与元数据门禁 |
| 阶段 E：身份/控制/Relay 授权 | 核心代码、自动化与组件稳定性门禁完成；产品入口/角色工作流尚未接线 | 长期 CNG 身份、M/E 与 M/S 配对状态机、RMC1、Pending/Active binding、M 签 Relay grant、RemoteS 默认拒绝插件；FRP hooks 重新校验 binding/generation 与 grant 撤销；并发 challenge 单次消费、异常 worker 重启、配对请求幂等/冲突和会话绑定已覆盖 | 三角色产品入口/控制编排、真实 FRPS 端到端认证、运行时重启协调；真实 FRP 与产品接线的门禁见下方 `NOT RUN`；visitor/活动流吊销语义由阶段 F 定义 |
| 阶段 F：目标白名单与 YOLO | 未开始 | RemoteE 最终授权语义已定义 | 多申请、审批、白名单、YOLO、吊销、过期与重放测试 |
| 阶段 G：服务、本机边界与手动路由 | 未开始 | 便携/服务目录、SID 权限和手动路由已定义 | Windows Service、ACL IPC、SID、Direct/Relay、生命周期与故障测试 |
| 阶段 H：三角色产品与发布工程 | 未开始 | 旧 Runtime Tasks 7～12 历史保留、门禁已定义 | 三角色单 EXE、真实内嵌 Runtime、30 分钟稳定性与正式外部门禁 |
| Auto | 延后 | 只允许网络错误回退的语义已确认 | 不属于首个正式版本 |

不使用总完成百分比。设计完成、代码实现、自动化测试、Windows 实机验证和正式发布资格按
上表及验证记录分别判断。

## 当前架构事实

- 产品角色：RemoteM（运维 GUI）、RemoteS（不可信密文中继）、RemoteE（现场最终授权）。
- 首版路由：用户手动选择 Direct 或 Relay；Auto 延后。
- RemoteE 不开放公网或局域网入站端口；Relay 时 M/E 均主动连接 RemoteS。
- RemoteS 对公网只允许一个可配置 TCP 端口，不能获得业务明文或目标地址/端口等授权详情。
- `device_id` 只作为显示名；密码学身份来自首次配对后双方固定的公钥。
- RemoteE 对目标访问拥有最终决定权：默认白名单审批，可按已配对 M 身份在 E 本机开启
  YOLO。
- Direct 与 Relay 都必须经过同一个 M/E 端到端安全网关；FRP TLS/token 不替代产品身份或
  业务加密。
- RemoteE、RemoteS 最终支持便携和 Windows Service；服务使用 ProgramData、低权限服务
  身份与按 Windows SID 授权的 ACL IPC。
- 首版只支持 TCP 和 IPv4/DNS→IPv4；每个 E 默认最多 128 条活动业务连接。
- 开发和内部测试不要求正式签名；正式对外发布要求三个角色单 EXE、Authenticode 和完整
  发布门禁。

详细规范见
[FRP 三端产品架构 V2](docs/superpowers/specs/2026-08-09-frp-three-tier-architecture-v2.md)，
实施顺序见
[安全 FRP 产品路线图](docs/superpowers/plans/2026-08-09-secure-frp-product-roadmap.md)。

## 固定依赖与当前基础

- C++：C++17；核心库 `rmt_core` 不依赖应用 GUI。
- FRP：tag `v0.69.1`，commit
  `8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb`；未经显式评审不升级。
- Legacy TLS 客户端依赖：mbedTLS 2.28.7；不扩展为新产品安全层。
- 目标平台：Windows 10 x64、Windows 11 x64、Windows Server 2016 x64 及后续版本。
- 新产品安全通道：Windows Schannel/SSPI + CNG/CryptoAPI，固定 TLS 1.2、ECDSA P-256
  双向证书、SPKI SHA-256 固定和 ECDHE-ECDSA AES-GCM；不扩展 Legacy mbedTLS PSK。
- MSVC Debug、MinGW Debug、Release 与 FRP 分别使用 `build/msvc`、`build/mingw`、
  `build/release` 与 `build/frp`；预设检查预期编译器并拒绝缓存错配。

## 最新验证证据

### Lite 0.3.0 现场登记与逐项 SSH 授权

- 显式开启 `RMT_LITE_LOCAL`，执行 `cmake --build --preset <预设>` 和
  `ctest --preset <预设> --output-on-failure --timeout 75 -j 2`。MSVC
  `windows-x64-debug` 与 MinGW `dev-mingw` 均退出 0。各 58 项中 56 通过、0 失败。
  真实 FRP STCP 缺少运行时、证书等环境配置跳过，`multi_session_test` 仍按原计划禁用。
- 静态 CRT 的 MSVC Release 构建后，`ctest --preset windows-x64-release -R '^lite_' -V -j 2`
  五项全部通过。覆盖三种模式互斥、消息方向、同端口不同 IP、未登记直接拒绝、人工审批、
  入口占用、错误协议标识、活动撤销和重连授权清空。另补双入口并发、反序审批、按行撤销
  和断开现场测试，专项重跑通过。同机演练的双向 131085 字节校验及在线核验回归通过。
- 独立执行 `python -I -B tests/integration/lite_ssh_smoke.py`，指定两个 Release 程序
  和隔离测试依赖目录。使用 localhost 与本机非回环内网 IPv4 两次运行均退出 0。Windows
  OpenSSH 使用一次性公钥、已固定的测试主机密钥，完成登录和固定响应，SCP 上传、SFTP
  下载各 1048613 字节，与原始文件逐字节一致。拒绝项未被访问，撤销后入口拒绝新连接。
  SSH 测试服务仅绑定 127.0.0.1，AsyncSSH 2.25.0 仅作测试依赖，产品未打包测试服务。
- 仅在同一台 Windows 电脑上运行双进程。未验证真实现场设备、两台实机、公网域名与路由器
  端口映射、跨网断线恢复、完整 30 分钟到期时长、Windows 多版本矩阵和正式签名。
  旧 `tools/smoke_e2e.py` 只启动 Legacy，本轮由 Lite 专项 GUI、SSH 和回环测试代替。

### Lite 0.2.1 跨机在线核验

- 显式开启 `RMT_LITE_LOCAL`，执行 `cmake --build --preset <预设>` 和
  `ctest --preset <预设> --output-on-failure --timeout 75 -j 2`。MSVC
  `windows-x64-debug` 和 MinGW `dev-mingw` 均退出 0。各 57 项中 55 通过、0 失败，
  真实 FRP STCP 环境变量与证书配置缺失跳过 1 项，`multi_session_test` 按原计划禁用。
- MSVC `windows-x64-release` 静态 CRT 构建后，`ctest --preset windows-x64-release
  -R '^lite_' -V -j 2` 退出 0，4 项全部通过。覆盖地址格式和端口、取消与重启、
  多个现场、模式混连拒绝、核对前断开、名称隐私、超限断开和非法操作拒绝。
  同机回归双向各校验 131085 字节及活动连接撤销。
- 另用 `tests/integration/lite_presence_gui.py` 启动 Release 双窗口，在同一台电脑上
  绑定非回环内网 IPv4，分别使用本机主机名与该 IPv4 连接，均完成双向确认、显示地址、
  现场改名、独立备注、核验模式禁用映射和双方退出。localhost 空闲 23 秒后双方仍在线，
  可更名和断开。未配置外部网络或更改防火墙。
- `lite_bundle` 生成内测 ZIP。校验版本 0.2.1.0、x64 GUI、压缩完整性、清单、两端程序
  与说明文件逐字节一致。未改 dist。Legacy 专用 `tools/smoke_e2e.py` 未运行，
  由两个 Lite 双进程测试覆盖新窗口。两台实机、公司域名、动态公网 IP 切换与端口映射
  未实测。Windows 多版本人工兼容性与签名验证未完成。

### Lite 0.2 本机双进程

- 以 `-DRMT_LITE_LOCAL=ON` 显式配置，MSVC `windows-x64-debug` 和
  MinGW `dev-mingw` 完整构建及 `ctest --preset <预设> -j 2 --output-on-failure`
  均退出 0。每套 56 个注册项，54 通过、0 失败，真实 FRP STCP 测试缺运行时和证书环境
  跳过，`multi_session_test` 仍禁用，两项均未计入通过。
- MSVC `windows-x64-release` 采用静态 CRT。一次增量构建中 Ninja 未识别本机中文
  /showIncludes 输出，模型测试对象沿用旧头文件布局，退出 0xc0000409。为 Lite 添加
  明确头文件依赖，执行 `--clean-first` 后 `ctest --preset windows-x64-release -R '^lite_' -V`
  3 项全部通过，退出 0。正式发布入口及 dist 未改变。
- 双窗口测试通过原生控件核对两端、验证主机名与备注、默认授权与拒绝、记住与撤销。
  双向各校验 131085 字节，撤销后已建立流终止，新连接被拒绝。另测同名现场隔离、
  超时、无效前导、独占绑定、裁剪历史和交叉撤销。测试未使用真实 SSH 凭据。
- 单独的同机互通检查使用 Release 双窗口、Windows OpenSSH 9.5p2 和一次性
  AsyncSSH 2.25.0 测试服务，仅接受临时测试公钥和固定测试响应。SSH 认证与响应、
  SCP 上传和 SFTP 下载通过，上传和下载分别与 1,048,613 字节随机原件逐字节一致。
  测试工具不进入产品依赖，不使用日常 SSH 配置。此项未计入 CTest。
- 此轮用 `tests/integration/lite_gui_smoke.py` 直接覆盖新程序。旧版
  `tools/smoke_e2e.py` 只启动 Legacy 程序，本次未运行。Windows 10/11/Server 2016
  实机界面矩阵、跨机 SSH/SCP/SFTP、跨机公网链路和正式签名均未验证。

### 2026-09-27：阶段 E 身份、配对、控制与 Relay 授权核心

- 修复独立代码审查发现的四类问题：给一次性 possession challenge ledger 加锁并以并发测试证明
  同一有效 proof 只能消费成功一次；FRP 插件 worker 异常退出后可直接安全重启；非法 `PairingKind`
  在修改配对状态或生成长期密钥前被拒绝；配对 dispatcher 绑定 workflow session、缓存相同
  request ID/请求内容的结果，并拒绝同 ID 不同内容。第二次只读独立审查未发现这些修复中的可确认
  安全或正确性缺陷；同时记录未来 UI/其他线程必须把 workflow 操作序列化到同一执行上下文。
- VS2022 x64 Developer 环境中，`cmake --build --preset windows-x64-debug --target
  relay_grant_test pairing_workflow_test stage_e_pairing_loopback_test
  frp_auth_plugin_loopback_test` 退出码 0；MSVC 定向 CTest 使用下面的 14 项正则，14 Passed、
  0 Failed，退出码 0。
- MinGW `cmake --build --preset dev-mingw --target control_frame_test
  control_request_ledger_test relay_grant_test frp_auth_plugin_test
  frp_auth_plugin_loopback_test windows_relay_crypto_test identity_binding_test
  pairing_workflow_test stage_e_pairing_loopback_test identity_repository_test
  windows_long_term_identity_provider_test pairing_transcript_test windows_tls_identity_test
  secure_channel_loopback_test` 退出码 0；MinGW 定向 CTest 使用相同 14 项正则，14 Passed、
  0 Failed，退出码 0。两套实际测试命令：

  ```powershell
  $pattern = '^(control_frame_test|control_request_ledger_test|relay_grant_test|frp_auth_plugin_test|frp_auth_plugin_loopback_test|windows_relay_crypto_test|identity_binding_test|pairing_workflow_test|stage_e_pairing_loopback_test|identity_repository_test|windows_long_term_identity_provider_test|pairing_transcript_test|windows_tls_identity_test|secure_channel_loopback_test)$'
  ctest --preset windows-x64-debug -R $pattern --output-on-failure
  ctest --preset dev-mingw -R $pattern --output-on-failure
  ```

  MinGW 测试前将 `D:\tools\mingw64\bin` 加入 `PATH` 以提供运行时 DLL。
- `cmake --build --preset windows-x64-debug` 和 `cmake --build --preset dev-mingw` 完整构建均退出码
  0。对应完整 CTest 各注册 53 项，均为 52 Passed、0 Failed、退出码 0；真实
  `frp_stcp_relay_real_e2e_test` 1 项 Skipped，`multi_session_test` 1 项 Disabled / Not Run，均未计入
  通过。总耗时分别为 40.35 秒、48.16 秒。
- `tools\stage_e_stability.ps1 -DurationMinutes 30 -BuildTree .\build\msvc\x64-debug
  -CTestPath 'D:\tools\mingw64\bin\ctest.exe'` 退出码 0：连续运行 1804 秒、268 轮、
  3484 次测试通过、0 失败；8289 次进程工作集采样，观测峰值 13,242,368 字节。完整日志：
  `build/msvc/x64-debug/stage_e_stability_4a57adf5625b4de28687ac56cea5ad7f.log`。此前为吸收审查
  修复而中断的一轮在 191 个通过轮次后停止，不计入此次门禁结果。
- `git diff --check` 退出码 0。此 soak 是核心组件循环，不代表三角色产品、真实 FRP 混合负载或
  发布资格；这些仍需阶段 H 接线后的独立门禁。
- 真实 FRP E2E 本次仍为 `NOT RUN`：当前机器没有可运行的 `frps`/Go 与测试 PKI，现有 FRP
  可执行文件还受 Windows 应用控制阻止；Loopback 插件测试不能替代实际 FRPS。

### 2026-08-10：阶段 D 安全 FRP STCP Relay 纵向基础

- 新增严格 FRP 配置、Store 和 Admin 边界：只允许 TCP wire v2、双向 FRP TLS、显式 CA/证书/
  私钥/server name/token file、回环 Admin/visitor/proxy bind，以及精确 STCP proxy/visitor 字段；未知
  JSON、深层/超宽 JSON、未知响应字段、非回环地址、非法端口、禁用 mutation 和宽松 HTTP framing
  默认拒绝。Store mutation 一旦发出，无论成功、冲突、服务错误、超时或响应解析失败，都会读取
  权威状态对账。
- FRP 进程边界在 verifier 前锁定并验证 executable、config 和恰好四个 credential input；拒绝
  reparse、文件替换、hardlink alias 和身份变化，严格 verify 后才以受控 Job 启动。M/E 走有界
  Admin stop，S 先等待活动连接归零；stop/cancel、输出读取和清理共享总 deadline，日志输出先脱敏。
- M/E SecureChannel 网关要求 Paired 状态和双方 SPKI pin，严格校验 `mapping_id + generation`，E 只在
  认证通过后连接预置 numeric IPv4 目标；业务字节必须等 E ACK，连接上限在 M 发送 open 前预留，
  拒绝不会触达目标。透明字节流支持背压和 TLS 半关闭，没有明文、弱协议或 FRP 直连目标 fallback。
- 网关限制为最多 128 个业务连接，并以 128 MiB managed-buffer 公式覆盖 SecureChannel 缓冲、写队列、
  relay buffer 和待认证连接；缓存只在授权后分配，分配失败默认拒绝。监听审计枚举指定 PID 的 TCP/
  UDP IPv4/IPv6 端点并按精确 allow-list 拒绝额外监听，但这是时点快照，不替代持续监控。
- MSVC 与 MinGW 受影响的 11 项 targeted CTest 均退出 0：10 Passed、0 Failed、真实 FRP E2E 1
  Skipped。对应核心直接测试在两工具链分别为：`strict_json_test` 181/0、
  `frp_config_generator_test` 221/0、`frp_store_models_test` 356/0、
  `frp_admin_client_test` 285/0、`windows_executable_version_probe_test` 43/0、
  `secure_channel_loopback_test` 229/0、`relay_secure_gateway_test` 331/0、
  `frp_process_supervisor_test` 170/0、`frp_admin_loopback_test` 161/0、
  `windows_listener_audit_test` 57/0；均 0 failed、退出码 0。
- 两套独立 Debug 构建树完整构建均退出 0。MSVC 与 MinGW 完整 CTest 各注册 42 项、启用 41 项：
  40 Passed、0 Failed、真实 FRP E2E 1 Skipped，退出码 0；`multi_session_test` 1 项 Disabled，未运行
  且未计入通过。最终顺序全量耗时分别为 33.36 秒和 37.47 秒。
- `python tools\\smoke_e2e.py` 退出 0，256 KiB 随机流和 20 KiB 文本流双向 SHA-256 一致；这只
  是 Legacy 等价回归。新的等价数据面自动化另外覆盖 1 B、16 KiB、64 KiB、2 MiB、100 MiB、
  慢读、半关闭、断连、取消、并发关闭、M/E 网关重建、generation 和拒绝路径。
- 本机等价数据面 30 分钟混合稳定性门禁运行 1803 秒、130 轮、676 次进程调用，其中 Legacy smoke
  26 次；全部退出 0且轮间残留进程为 0。五项循环测试各运行 130 次，首轮/末轮/全程峰值分别为：
  SecureChannel 工作集 27,557,888/27,545,600/28,229,632 字节、句柄 210/210/216、线程
  6/6/6；Relay gateway 21,671,936/20,303,872/22,913,024、219/219/226、6/6/6；进程
  supervisor 7,360,512/7,102,464/7,778,304、151/146/152、7/7/8；Admin loopback
  5,984,256/6,021,120/12,541,952、93/93/99、6/6/6；listener audit
  2,662,400/2,662,400/2,666,496、53/53/53、1/1/1。未观察到跨新进程轮次的持续线性增长。
- 首次把两套完整 CTest 并行运行时，MSVC `frp_process_supervisor_test` 被原 30 秒外层 CTest
  timeout 终止；隔离 `--repeat until-fail:3` 每轮 2.31～2.32 秒均通过，顺序完整 CTest 也为
  2.31 秒通过。外层 TIMEOUT 调整为 60 秒以容纳宿主竞争；没有用重试掩盖确定性产品失败。
- 环境驱动真实 FRP harness 已实现，包含生产 verifier/version probe、严格三进程配置、Store 对账、
  STCP 串联 M/E 网关、1 MiB 双 SHA/半关闭、S 重启与 Store 恢复、三 PID 精确监听审计和 S 输出
  元数据扫描；当前机器缺少 `frps`、Go、测试 CA/证书，且现有 `frpc.exe` 被应用控制以 Access
  denied 阻止，因此 MSVC/MinGW 均以明确 CTest Skip/退出码 77 记录为 `NOT RUN`。

### 2026-08-09：阶段 C SecureChannel 窄样机

- 新增单一 Windows 安全栈：Schannel/SSPI + CNG/CryptoAPI。固定 TLS 1.2，只接受
  `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` 或
  `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`；同时校验 TLS wire version、角色化协议和
  套件，不存在 Noise、PSK、Legacy 或明文 fallback。
- ECDSA P-256 临时身份使用当前用户 Microsoft Software KSP，私钥 sign-only、不可导出并
  由 RAII 删除；证书的 provider-info 使用 CNG `KeySpec=0`，并由 Schannel 入站/出站凭据
  契约证明可消费。SPKI SHA-256 pin 采用固定 32 字节常量时间比较。
- 配对比较使用 RFC 5705 exporter 和固定 158 字节、按 M/E 角色规范化的 transcript；未
  成功导出或 transcript 中身份 pin 与实际 TLS 身份不一致时不得确认进入 Open。
- SecureChannel 将所有 SSPI 操作串行在 Asio strand，限制握手密文、待解密密文、明文和
  写队列；超时、取消、活动写关闭和 `close_notify` 都有有界终止路径，终态立即释放 SSPI
  context/credential。
- MSVC 和 MinGW 的 `windows_tls_identity_test` 均 1/1 通过、退出码 0，单体计数均为
  102/0；MSVC 身份 RAII 重复 10 轮无失败。
- MSVC 和 MinGW 的 `secure_channel_loopback_test` 均 1/1 通过、退出码 0，单体计数均为
  144/0。自动化覆盖双向 220000/170000 字节流、7 字节网络分片、密文中无已知明文、正确和
  错误 pin、配对门禁、transcript 身份错配、密文篡改、缓存/队列上限、活动写关闭总期限、
  对端 `close_notify`、超时、取消以及事件继续排空后的回调至多一次。
- 阶段 C 完成后，MSVC `build/msvc/x64-debug` 与 MinGW `build/mingw/x64-debug` 均完整构建
  成功、退出码 0；两套完整 CTest 均为 32/32 个已启用测试通过、0 失败、退出码 0。每套另有
  `multi_session_test` 1 项 Disabled，未运行且未计入通过。
- 独立源码安全审查发现并修复握手 `SECBUFFER_EXTRA` 绕过待解密缓存上限、活动写关闭超时
  启动过晚、未导出配对码即可确认、终态延迟释放 SSPI 密钥资源四项问题。
- 本机系统提供目标 ECDHE-ECDSA AES-GCM 套件；未修改 `third_party/mbedtls` 或引入新
  vendored 密码依赖。

### 2026-08-09：阶段 B 发布护栏和构建隔离

- 六个预设均使用独立构建树重新配置并完整构建，配置与构建退出码均为 0：
  `windows-x64-debug`、`windows-x64-debug-insecure-dev`、`windows-x64-release`、
  `dev-mingw`、`dev-mingw-insecure-dev`、`dev-mingw-release`。
- MSVC CTest：默认 Debug 29/29、显式 insecure-dev Debug 30/30、Release 29/29 个已启用
  测试通过；三个命令退出码均为 0。
- MinGW CTest：默认 Debug 29/29、显式 insecure-dev Debug 30/30、Release 29/29 个已启用
  测试通过；三个命令退出码均为 0。
- 每个 CTest 树另有 `multi_session_test` 1 项 Disabled，均未运行且未计入通过。
- `python tools\\smoke_e2e.py` 使用 MinGW insecure-dev 产物完成 256 KiB 随机流和 20 KiB
  文本流回环转发，双向 SHA-256 一致，退出码 0。该结果只覆盖 Legacy 明文等价数据面。
- MSVC 与 MinGW 的 `Release + RMT_INSECURE_DEV=ON` 负向配置均按预期退出 1；默认和
  Release 构建树的 `build_mode_guard_test` 证明没有未标记或 insecure-dev Legacy 程序。
- `release_gate_preserves_dist_test` 验证未满足门禁返回 78、伪造全绿但无阶段 H packager
  返回 79，已有嵌套 `dist` 内容逐字节不变；PowerShell 正式入口复验返回 78 且哨兵哈希不变。
- MSVC 首轮完整 CTest 曾在 `agent_connection_test` watchdog 销毁路径超时。根因是
  `TunnelConnection` 异步完成回调捕获裸对象且缓冲区先于完成回调释放；改为 completion
  持有共享实现并在析构时取消、清回调后，两工具链相关 5/5 测试和各 3 次重复测试均通过。
- 构建仍显示固定 mbedTLS 2.28.7 的既有 CMake/MSVC 警告；未修改第三方代码。
- `git diff --check` 退出码 0。

### 历史 Legacy 互通证据

- 2026-07-26 曾在 Legacy 明文链路验证 Web、SSH、16 MiB SCP 上传下载，双向 SHA-256
  一致。
- 该证据只说明旧 TCP 转发功能，不证明安全通道、FRP Relay、配对、目标授权或正式发布。

### 尚未执行

- 真实 FRP Relay 纵向样机：harness 已实现，但本机实际运行 `NOT RUN`；缺少 `frps`、Go、测试
  CA/证书，且现有 `frpc.exe` 被应用控制以 Access denied 阻止。等价网关自动化不能替代真实 STCP。
- FRP v0.69.1 本机重建与当前二进制启动：`NOT RUN`；本机找不到 Go，现有 `frpc.exe`
  被系统以 Access denied 阻止，`frps.exe` 已被 Windows 防护隔离或阻止。源码契约仍由
  `frp_dependency_contract_test` 验证，不能据此声称真实 FRP 进程已运行。
- Legacy `insecure-dev` 警告窗口人工视觉检查：`NOT RUN`；自动化只验证名称、精确启动参数
  与回环进程行为。
- Windows 10/11/Server 2016 三平台实机矩阵：`NOT RUN`。
- 阶段 C 的 Windows 10 ESU/LTSC、Windows 11、Windows Server 2016 TLS/组策略/半关闭
  互操作矩阵：`NOT RUN`；当前只在本机 Windows 构建上执行自动化。
- 阶段 C 独立密码学审查：`NOT RUN`；源码安全审查不能替代对 Schannel exporter + 显式
  pairing transcript 方案的密码学复核。Schannel 不暴露原始握手 transcript，若复核要求
  直接散列原始握手字节，则该方案仍是发布阻断。
- MSVC/MinGW Release 的 SecureChannel 产物增量体积：`NOT RUN`，将在阶段 H 发布工程中
  测量；Schannel/CNG 本身是 Windows 系统组件而非 bundled 静态库。
- 阶段 D 本机等价数据面 30 分钟混合稳定性测试已执行并通过；完整三角色产品 + 真实 FRP 的正式
  30 分钟发布门禁仍为 `NOT RUN`，必须在阶段 H 和具备外部前提的机器重新执行。
- 8 小时 soak：`NOT RUN`，属于扩大部署前可选项，不是当前强制门禁。

## 当前发布阻断项

1. Legacy server-side TLS 缺失，当前公网链路为明文。
2. 阶段 E 的蓝牙式临时会话、双端数字确认与长期公钥绑定已有核心组件和 Loopback 自动化，
   但尚未接入 RemoteM/RemoteE/RemoteS 产品入口，也没有真实 FRPS 端到端验证。
3. `target_policy` 未接入 Legacy Agent 运行路径，不能提供 RemoteE 最终目标授权。
4. SecureChannel 已接入 M/E 等价业务网关，但尚未进入三角色产品或在真实 Direct/FRP STCP
   链路运行；目标 Windows 实机与独立密码学复核也未完成。
5. 当前机器无法执行完整 FRP STCP；M/S 绑定和 M 签发的 E 中继授权核心已实现，但未接入产品
   控制编排或真实 FRPS，不能视为已完成生产认证链路。
6. RemoteE/RemoteS Windows Service、ACL IPC、服务身份状态目录和权限矩阵尚未实现。
7. 三角色单 EXE、正式签名、Windows 实机矩阵、真实 FRP 128 并发和完整产品 30 分钟稳定性门禁未完成；正式
   发布入口因此稳定拒绝且不修改既有 `dist`。

只要以上任一安全或发布阻断项存在，就不得宣称产品可安全发布。

## 下一步

按新版路线图进入阶段 F：实现由 RemoteE 最终执行的目标放行申请、持久白名单、仅限本机开启的
YOLO、DNS→IPv4 每连接重检和普通/强制吊销；保持每个目标连接默认拒绝，并为策略、重放、过期、
拒绝及活动连接生命周期增加自动化。真实 FRP STCP harness 在外部前提具备后补跑，不阻断可完成
的阶段 F～H。
