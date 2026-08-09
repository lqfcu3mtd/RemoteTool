# RemoteTool

RemoteTool 是面向 Windows x64 的远程维护隧道项目。目标产品由 RemoteM、RemoteS、
RemoteE 三个角色组成，在 Direct 或经 FRP Relay 的网络路径上，为已经配对且由 RemoteE
授权的 TCP 目标提供端到端保护。

> **当前仓库还不是安全发布版本。** 现有 `remote_tool` / `agent_windows` 数据链路仍是
> Legacy 明文 TCP：server-side TLS、真实密钥配对和目标策略执行尚未完成。它只能在受信任
> 网络中用于开发和迁移对照，不得部署到公网或描述为生产可用。当前事实以
> [STATUS.md](STATUS.md) 为准。

## 当前工作线

| 工作线 | 当前状态 |
|---|---|
| Legacy 两端原型 | TCP 转发、GUI 和 Loopback 测试可用；安全发布不合格 |
| FRP Runtime 基础 | 原计划 Tasks 1～6 已实现；Tasks 7～12 已暂停并等待重排 |
| FRP 三端产品 V2 | 架构与路线已确认；SecureChannel 和真实 Relay 纵向样机尚未实现 |

后续先阻断 Legacy 误发布并隔离构建树，再做安全通道选型和真实 FRP Relay 纵向样机。
不会先为单 EXE、Auto 路由或正式签名采购增加依赖。

## 必读文档

1. [STATUS.md](STATUS.md)：唯一进度事实来源、最新验证和发布阻断项。
2. [FRP 三端产品架构 V2](docs/superpowers/specs/2026-08-09-frp-three-tier-architecture-v2.md)：
   已确认的产品、安全和运行边界。
3. [安全 FRP 产品路线图](docs/superpowers/plans/2026-08-09-secure-frp-product-roadmap.md)：
   后续阶段顺序、失败行为和验收门禁。
4. [docs/README.md](docs/README.md)：当前规范与 Legacy 参考文档索引。
5. [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md)：代码、分层和提交约定。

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

当前代码仍生成两个 Legacy Win32 GUI 程序 `remote_tool`、`agent_windows` 和共享静态库
`rmt_core`。RemoteM、RemoteS、RemoteE 是目标产品角色，不代表三个产品程序已经完成。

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

当前两个预设仍共用 `build/`。在阶段 B 完成构建树隔离前，不要在另一编译器的现有 CMake
缓存上直接切换工具链；需要验证两种工具链时使用彼此独立的干净构建树或工作区。

影响控制连接、Session、映射或转发时，再运行：

```powershell
python tools\smoke_e2e.py
```

该脚本验证的是当前 Legacy Loopback 数据路径，不能证明 FRP 三端产品、安全配对或正式发布
已经完成。`multi_session_test` 当前在 CTest 中禁用，不计入通过数量。

## Legacy 开发使用范围

当前 `remote_tool.exe` 和 `agent_windows.exe` 只保留用于：

- 受信任回环或隔离局域网中的功能回归；
- 与新 FRP 数据面比较 SSH、HTTP、SCP、半关闭和并发行为；
- 迁移旧设备显示名和映射意图。

不得依赖当前配对码、`device_id`、Legacy PSK 客户端路径或 FRP 字符串作为产品身份。旧映射
迁移到新产品时必须重新由 RemoteE 审批，所有 RemoteE 必须重新安全配对。

## 发布状态

`tools/build-release.sh` 当前仍会生成 Legacy 明文产物。它是需要在路线图阶段 B 修正的历史
脚本，**现在不得作为正式发布流程使用**，其输出也不代表安全发行包。

开发、调试和内部测试可以不签名或使用测试证书。首个正式对外版本必须同时满足三角色单
EXE、Legacy 入口移除、端到端安全与授权、Windows 实机矩阵、30 分钟混合稳定性测试、
第三方复核及 Authenticode 签名；完整门禁见新版路线图。

## 支持平台

- Windows 10 x64
- Windows 11 x64
- Windows Server 2016 x64 及后续版本

首个正式版本只支持 TCP 与 IPv4（DNS 每次连接解析后按 IPv4 重新校验）。IPv6、UDP、
Auto 路由、RemoteS 高可用、自动更新和 Linux/OpenWrt RemoteE 均不在首版范围内。
