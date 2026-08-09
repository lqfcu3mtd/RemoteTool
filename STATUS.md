# RemoteTool 开发状态

- 更新日期：2026-08-09
- 当前分支：`codex/frp-runtime-foundation`
- 事实来源：本文件是项目进度、已知限制和发布状态的唯一真实来源

## 结论

当前仓库可用于显式 Legacy `insecure-dev` 隧道回归和 FRP Runtime 基础开发，**不能安全
发布或部署到公网**。默认与 Release 构建不再生成 Legacy GUI，正式发布入口也会在任何
输出变更前拒绝；但 SecureChannel、真实 Relay、真实密钥配对和 RemoteE 目标策略仍未完成。

RemoteM / RemoteS / RemoteE + FRP 的产品边界已经重新确认并形成 V2 架构基线，但新的
SecureChannel、Relay 纵向链路、身份控制协议、服务模式和三角色正式产品尚未实现。

## 分工作线状态

| 工作线 | 状态 | 已有事实 | 尚缺 |
|---|---|---|---|
| Legacy 两端原型 | 仅显式 Debug `insecure-dev` 可用，安全发布不合格 | 带警告文件名/UI/启动确认的两个 Win32 GUI、RMT/1、TCP Session、Loopback 转发 | 不进入正式版本；只作迁移和等价回归参考 |
| FRP Runtime 基础 Tasks 1～6 | 已实现 | 固定 FRP、类型边界、清单校验、私有目录、秘密存储、并发安全释放 | 真实产品链路尚未消费这些能力 |
| 产品 V2 架构与路线 | 已确认 | 三端职责、信任边界、配对、授权、服务、发布范围和实施顺序已固化；阶段 A 文档已更新 | 按阶段 C～H 继续实现 |
| 阶段 B：发布护栏/构建隔离 | 代码与自动化门禁已通过；Windows UI 人工检查未完成 | 默认/Release 无 Legacy 目标；Debug 显式开关、名称/UI/启动确认；发布拒绝保留旧 dist；独立构建树和工具链契约 | 完成 Windows 10/11/Server 2016 窗口警告人工检查；正式发布仍由后续安全门禁阻断 |
| 阶段 C：SecureChannel | 未开始 | 选型边界已定义 | 成熟 TLS 优先的小型验证、固定依赖和安全拒绝测试 |
| 阶段 D：Relay 纵向样机 | 未开始 | FRP v0.69.1 已固定 | 真实 STCP、单端口 S、M/E 端到端网关和抓包验证 |
| 阶段 E：身份/控制/Relay 授权 | 未开始 | 协议职责和身份边界已定义 | M/E 与 M/S 配对、Relay grant、新控制协议、默认拒绝 |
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
- MSVC Debug、MinGW Debug、Release 与 FRP 分别使用 `build/msvc`、`build/mingw`、
  `build/release` 与 `build/frp`；预设检查预期编译器并拒绝缓存错配。

## 最新验证证据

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

- 真实 FRP Relay 纵向样机：`NOT RUN`，尚未实现。
- FRP v0.69.1 本机重建与当前二进制启动：`NOT RUN`；本机找不到 Go，现有 `frpc.exe`
  被系统以 Access denied 阻止，`frps.exe` 已被 Windows 防护隔离或阻止。源码契约仍由
  `frp_dependency_contract_test` 验证，不能据此声称真实 FRP 进程已运行。
- Legacy `insecure-dev` 警告窗口人工视觉检查：`NOT RUN`；自动化只验证名称、精确启动参数
  与回环进程行为。
- Windows 10/11/Server 2016 三平台实机矩阵：`NOT RUN`。
- 30 分钟混合稳定性测试：`NOT RUN`，应在首个正式版本门禁执行。
- 8 小时 soak：`NOT RUN`，属于扩大部署前可选项，不是当前强制门禁。

## 当前发布阻断项

1. Legacy server-side TLS 缺失，当前公网链路为明文。
2. 配对码仍是 UI/标识层行为，没有蓝牙式临时会话、双端数字确认和长期公钥绑定。
3. `target_policy` 未接入 Legacy Agent 运行路径，不能提供 RemoteE 最终目标授权。
4. SecureChannel 和 M/E 端到端业务网关尚未选型、实现或验证。
5. 真实 FRP STCP Relay、M/S 绑定和 M 签发的 E 中继授权尚未实现。
6. RemoteE/RemoteS Windows Service、ACL IPC、服务身份状态目录和权限矩阵尚未实现。
7. 三角色单 EXE、正式签名、Windows 实机矩阵、128 并发和 30 分钟稳定性门禁未完成；正式
   发布入口因此稳定拒绝且不修改既有 `dist`。

只要以上任一安全或发布阻断项存在，就不得宣称产品可安全发布。

## 下一步

按新版路线图执行阶段 C：

1. 定义窄 `SecureChannel` 接口与显式异步生命周期；
2. 优先验证成熟 TLS 对公钥固定、数字比较、前向保密和密钥域分离的支持；
3. 覆盖错误身份、数字不一致、超时、取消、重放、篡改和降级拒绝；
4. 记录 MSVC、MinGW、目标 Windows 版本、依赖许可证、体积与安全更新策略；
5. 只保留一个通过门禁的成熟安全栈，再进入真实 FRP Relay 纵向样机。
