# RemoteTool

RemoteTool 是面向 Windows x64 的远程维护隧道项目。目标产品由 RemoteM、RemoteS、
RemoteE 三个角色组成，在 Direct 或经 FRP Relay 的网络路径上，为已经配对且由 RemoteE
授权的 TCP 目标提供端到端保护。

> **当前仓库还不是安全发布版本。** 阶段 D 已增加严格 FRP 配置/Store/Admin/进程边界和
> RemoteM/RemoteE SecureChannel 网关等价数据面；阶段 E 已形成可独立测试的长期身份、配对、
> 独立控制协议与 Relay grant 核心组件，定向/全量自动化和 30 分钟组件稳定性测试已通过；但
> 尚未接入三角色产品入口和真实 FRPS 运行链路。本机
> 缺少完整 FRP/证书前提，真实 STCP 纵向运行仍是
> `NOT RUN`；目标白名单/YOLO、服务模式和三角色产品尚未完成。
> 现有 `remote_tool` / `agent_windows` 仍是 Legacy 明文 TCP，只能在受信任网络用于迁移对照，
> 不得部署到公网或描述为生产可用。当前事实以
> [STATUS.md](STATUS.md) 为准。

## Lite 0.3.0 双窗口内测

`RemoteM.exe`、`RemoteE.exe` 是可选的 Windows x64 测试程序。默认模式仅演练同机映射。
M 监听指定网卡 IPv4，E 可使用公司域名和 TCP 端口连接。「跨机在线核验」只显示名称、
对端地址和在线状态。另选「SSH 申请」时，E 必须事先登记明确的 SSH 服务，双方核对
六位数字，M 按 IP 和端口提交申请，E 逐项审批。获批后可用系统 SSH 客户端、
SCP 和 SFTP 访问对应的 M 本机入口。没有无人登录服务或长期配对。构建方法和操作步骤见
[Lite 使用说明](docs/LITE_LOCAL.md)。此目标不改变正式发布门禁。

## 当前工作线

| 工作线 | 当前状态 |
|---|---|
| Lite 0.3.0 内测 | 显式启用 RMT_LITE_LOCAL，同机映射、跨机在线核验、现场批准 SSH 分开运行 |
| Legacy 两端原型 | TCP 转发、GUI 和 Loopback 测试可用；安全发布不合格 |
| FRP Runtime 基础 | 原计划 Tasks 1～6 已实现；Tasks 7～12 已暂停并等待重排 |
| FRP 三端产品 V2 | 阶段 B/C 已提交；阶段 D 本机纵向代码与等价自动化完成；阶段 E 核心身份/配对/授权、自动化与 30 分钟组件稳定性门禁已完成，产品接线与真实 FRP STCP E2E 尚未完成 |

Legacy 误发布已经被阻断，构建树也已隔离；新安全通道只保留 Schannel/SSPI + CNG 的
TLS 1.2 实现。阶段 D 的网关不会让 FRP 直接连接目标，也没有明文或弱协议 fallback；
阶段 E 核心组件采用长期 CNG 公钥身份、M/E 与 M/S 双端数字配对、独立 RMC1 控制协议和 M 签名
Relay grant；当前还没有三角色入口/控制编排或真实 FRPS 认证链路。下一阶段实现目标白名单、
YOLO 与完整吊销策略。不会实施 Auto，也不会先为单
EXE 或正式签名采购增加依赖。

## 必读文档

1. [STATUS.md](STATUS.md)：唯一进度事实来源、最新验证和发布阻断项。
2. [FRP 三端产品架构 V2](docs/superpowers/specs/2026-08-09-frp-three-tier-architecture-v2.md)：
   已确认的产品、安全和运行边界。
3. [安全 FRP 产品路线图](docs/superpowers/plans/2026-08-09-secure-frp-product-roadmap.md)：
   后续阶段顺序、失败行为和验收门禁。
4. [docs/README.md](docs/README.md)：当前规范与 Legacy 参考文档索引。
5. [SecureChannel 规格](docs/SECURE_CHANNEL_SPEC.md)：阶段 C 的 TLS、固定公钥、数字比较和
   异步生命周期基线。
6. [FRP Relay 规格](docs/FRP_RELAY_SPEC.md)：阶段 D 的 STCP、配置、管理面、网关和进程边界。
7. [RMC1 产品控制协议](docs/CONTROL_PROTOCOL_SPEC.md)：阶段 E 的配对、控制帧、grant 和 FRP
   授权边界。
8. [产品身份与状态规格](docs/PRODUCT_IDENTITY_SPEC.md)：长期 CNG 身份、binding 与可恢复提交。
9. [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md)：代码、分层和提交约定。

## 仓库结构

```text
apps/               Win32 GUI 应用层
include/rmt/         rmt_core 公开 C++17 接口
src/                 rmt_core 实现
tests/unit/          确定性组件与状态机测试
tests/integration/   Loopback、进程和 Win32 资源测试
cmake/               依赖与构建逻辑
tools/               构建、发布和端到端验证工具
third_party/         固定版本第三方代码
docs/                当前规范、历史规范和实施记录
```

默认构建只生成共享静态库 `rmt_core` 和测试，不生成 Legacy GUI。只有显式的 Debug
`insecure-dev` 预设才生成旧 Win32 GUI。RemoteM、RemoteS、RemoteE 是目标产品角色，
不代表三个产品程序已经完成。

## 开发构建与验证

Windows 产品验证优先使用 VS2022 x64 开发者环境：

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure
```

MinGW 只作为补充开发检查：

```powershell
cmake --preset dev-mingw
cmake --build --preset dev-mingw
ctest --preset dev-mingw --output-on-failure
```

预设使用独立缓存：MSVC Debug 为 `build/msvc/x64-debug`，MinGW Debug 为
`build/mingw/x64-debug`，Release 为 `build/release/<toolchain>`；FRP 仍固定输出到
`build/frp/windows-amd64`。预设同时校验编译器类型，检测到工具链错配时配置失败。

Legacy 仅允许在隔离开发网络显式构建：

```powershell
cmake --preset dev-mingw-insecure-dev
cmake --build --preset dev-mingw-insecure-dev
```

只会生成 `remote_tool-insecure-dev.exe` 和 `agent_windows-insecure-dev.exe`。两者启动时还必须
传入精确参数 `--i-understand-this-is-insecure-dev`；文件名、窗口标题和 About 均持续显示
`INSECURE-DEV` / `PLAINTEXT` 警告。`RMT_INSECURE_DEV=ON` 与非 Debug 配置组合会在 CMake
配置阶段失败。

Legacy 回归需要时再运行：

```powershell
python tools\smoke_e2e.py
```

该脚本只验证 Legacy Loopback。新的 `secure_channel_loopback_test`、
`relay_secure_gateway_test` 与环境驱动的真实 FRP E2E 分别验证安全字节流、等价网关数据面和
真实 STCP；缺少 FRP/证书时真实 E2E 必须 Skip/`NOT RUN`，不能由等价测试替代。
阶段 D 已对本地等价数据面执行 30 分钟混合稳定性循环；完整三角色产品加真实 FRP 的发布级
30 分钟门禁仍须在阶段 H 和具备外部前提的机器重新执行。
`multi_session_test` 当前在 CTest 中禁用，不计入通过数量。

## Legacy 开发使用范围

Legacy `remote_tool-insecure-dev.exe` 和 `agent_windows-insecure-dev.exe` 只保留用于：

- 受信任回环或隔离局域网中的功能回归；
- 与新 FRP 数据面比较 SSH、HTTP、SCP、半关闭和并发行为；
- 迁移旧设备显示名和映射意图。

不得依赖当前配对码、`device_id`、Legacy PSK 客户端路径或 FRP 字符串作为产品身份。旧映射
迁移到新产品时必须重新由 RemoteE 审批，所有 RemoteE 必须重新安全配对。

## 发布状态

`tools/build-release.sh`、`tools/build-release.ps1` 和底层 `tools/build_release.py` 是当前正式
发布入口，但在安全三角色、兼容矩阵、30 分钟稳定性与 Authenticode 等门禁完成前必定返回
非零。拒绝发生在读取或修改 `dist` 之前；阶段 B 负向测试会保留并逐字节核对已有目录。
当前没有正式发布包。

开发、调试和内部测试可以不签名或使用测试证书。首个正式对外版本必须同时满足三角色单
EXE、Legacy 入口移除、端到端安全与授权、Windows 实机矩阵、30 分钟混合稳定性测试、
第三方复核及 Authenticode 签名；完整门禁见新版路线图。

## 支持平台

- Windows 10 x64
- Windows 11 x64
- Windows Server 2016 x64 及后续版本

首个正式版本只支持 TCP 与 IPv4（DNS 每次连接解析后按 IPv4 重新校验）。IPv6、UDP、
Auto 路由、RemoteS 高可用、自动更新和 Linux/OpenWrt RemoteE 均不在首版范围内。
