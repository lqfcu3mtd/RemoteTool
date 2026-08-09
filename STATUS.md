# RemoteTool 开发状态

- 更新日期：2026-08-09
- 当前分支：`codex/frp-runtime-foundation`
- 事实来源：本文件是项目进度、已知限制和发布状态的唯一真实来源

## 结论

当前仓库可用于 Legacy 隧道功能开发和 FRP Runtime 基础开发，**不能安全发布或部署到
公网**。现有 `remote_tool` / `agent_windows` 控制与业务链路仍为明文 TCP：server-side
TLS、真实密钥配对和 RemoteE 目标策略执行均未完成。

RemoteM / RemoteS / RemoteE + FRP 的产品边界已经重新确认并形成 V2 架构基线，但新的
SecureChannel、Relay 纵向链路、身份控制协议、服务模式和三角色正式产品尚未实现。

## 分工作线状态

| 工作线 | 状态 | 已有事实 | 尚缺 |
|---|---|---|---|
| Legacy 两端原型 | 功能原型可用，安全发布不合格 | 两个 Win32 GUI、RMT/1、TCP Session、配置、Loopback 转发 | server-side TLS、真实配对、目标授权；正式版本将移除该数据面入口 |
| FRP Runtime 基础 Tasks 1～6 | 已实现 | 固定 FRP、类型边界、清单校验、私有目录、秘密存储、并发安全释放 | 真实产品链路尚未消费这些能力 |
| 产品 V2 架构与路线 | 已确认 | 三端职责、信任边界、配对、授权、服务、发布范围和实施顺序已固化；阶段 A 文档已更新 | 下一步进入代码阶段 B |
| 阶段 B：发布护栏/构建隔离 | 未开始 | 风险和验收已定义 | 阻断 Legacy 正式打包；拆分 MSVC/MinGW/FRP/Release 构建树 |
| 阶段 C：SecureChannel | 未开始 | 选型边界已定义 | 成熟 TLS 优先的小型验证、固定依赖和安全拒绝测试 |
| 阶段 D：Relay 纵向样机 | 未开始 | FRP v0.69.1 已固定 | 真实 STCP、单端口 S、M/E 端到端网关和抓包验证 |
| 阶段 E：身份/控制/授权 | 未开始 | 协议职责和策略已定义 | M/E 与 M/S 配对、Relay 凭证、新控制协议、白名单、YOLO、吊销 |
| 阶段 F：服务与本机边界 | 未开始 | 便携/服务目录和 SID 权限规则已定义 | E/S Windows Service、ACL IPC、低权限身份、备份恢复 |
| 阶段 G：手动 Direct/Relay | 未开始 | 首版范围已冻结 | 三端 GUI、真实状态、两种路由和资源上限 |
| Runtime Tasks 7～12 / 发布工程 | 已暂停、待重排 | 旧计划和 Tasks 1～6 历史保留 | 前置安全纵向链路完成后适配服务、审计、单 EXE 与发布门禁 |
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
- 当前 MSVC 与 MinGW 预设仍共用 `build/`，不能在同一缓存中切换；阶段 B 将正式隔离。

## 最新验证证据

### 2026-08-09：现有 MinGW Debug 构建树

```powershell
ctest --test-dir build -j 4 --output-on-failure --timeout 20
```

- 退出码：0。
- 27/27 个已启用测试通过。
- `multi_session_test` 仍为 Disabled，不计入通过数量。
- 本轮随后只修改 Markdown 文档，因此没有把该结果表述为文档修改后的重新构建。

### 历史 Legacy 互通证据

- 2026-07-26 曾在 Legacy 明文链路验证 Web、SSH、16 MiB SCP 上传下载，双向 SHA-256
  一致。
- 该证据只说明旧 TCP 转发功能，不证明安全通道、FRP Relay、配对、目标授权或正式发布。

### 尚未执行

- 文档变更后的编译和网络 E2E：`NOT RUN`，本轮无代码、构建或协议实现变更。
- 完整 VS2022 x64 CMake/CTest：`NOT RUN`。
- 真实 FRP Relay 纵向样机：`NOT RUN`，尚未实现。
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
7. `tools/build-release.sh` 仍能产出 Legacy 明文文件，尚未增加正式发布硬阻断。
8. 三角色单 EXE、正式签名、Windows 实机矩阵、128 并发和 30 分钟稳定性门禁未完成。

只要以上任一安全或发布阻断项存在，就不得宣称产品可安全发布。

## 下一步

按新版路线图执行阶段 B：

1. 为 Legacy 数据面增加显式的仅开发开关和 `insecure-dev` 标识；
2. 让正式发布流程拒绝 Legacy、明文或未满足门禁的输入；
3. 隔离 MSVC、MinGW、FRP 和 Release 构建树，并使用临时发布目录；
4. 增加对应负向发布测试；
5. 阶段 B 通过后再开始 SecureChannel 选型样机，不直接继续旧 Runtime Task 7。
