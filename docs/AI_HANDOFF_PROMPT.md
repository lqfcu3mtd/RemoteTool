# RemoteTool AI 接手提示

本文件只提供接手入口，不复制完整设计。任何进度、测试或发布结论必须回到仓库事实来源
核对，不能依赖历史聊天或旧 Phase 百分比。

## 当前一句话状态

Legacy `remote_tool` / `agent_windows` 可以做 TCP 转发，但链路仍为明文，配对和目标授权未
接通，不能安全发布；FRP Runtime Tasks 1～6 已实现，Tasks 7～12 暂停；三端产品 V2 已完成
架构确认，下一代码阶段是阻断 Legacy 误发布和隔离构建树。

## 接手前按顺序读取

1. `AGENTS.md`：仓库工作、安全、构建和交付规则。
2. `STATUS.md`：唯一进度事实来源、最新验证和发布阻断项。
3. `docs/superpowers/specs/2026-08-09-frp-three-tier-architecture-v2.md`：当前产品与安全基线。
4. `docs/superpowers/plans/2026-08-09-secure-frp-product-roadmap.md`：当前实施顺序和阶段门禁。
5. 按变更范围读取 `PROTOCOL_SPEC.md`、`CONFIG_SPEC.md`、`TEST_PLAN.md`、
   `CODING_STANDARDS.md` 与 `THIRD_PARTY.md`。

`DEVELOPMENT_SPEC.md`、`PROTOCOL_SPEC.md`、`CONFIG_SPEC.md` 和 `IMPLEMENTATION_PLAN.md`
包含 Legacy 细节；必须遵守各自顶部的适用范围说明。2026-07-26 三端设计和旧 Runtime 计划
只用于历史背景，冲突处由 V2 规范与新版路线取代。

## 不得误判的事实

- 当前没有安全可发布的三端产品，`tools/build-release.sh` 也不是正式发布流程。
- `device_id` 只是显示名，不能用于认证、授权、proxy 命名或路径。
- RemoteE 对目标访问拥有最终决定权；RemoteM 只能申请，RemoteS 不能替代 E 授权。
- RemoteS 与公网不可信，Relay 业务必须保持 M/E 端到端加密。
- 新安全层不能继续扩展 Legacy mbedTLS 2.28 PSK，也不能自创密码学。
- 首版是手动 Direct / Relay；Auto、IPv6、UDP、HA 和自动更新均延后。
- 开发与内部测试不要求正式代码签名；只有正式对外发布才要求 Authenticode。
- 强制稳定性门禁是 30 分钟混合测试；8 小时 soak 为可选。
- `multi_session_test` 当前 Disabled，不计入通过。

## 当前下一代码任务

执行新版路线图阶段 B，而不是旧 Runtime Task 7：

1. 默认阻止 Legacy 明文数据面进入正式配置与打包；
2. 为受信任网络开发保留显式 `insecure-dev` 开关和产物标识；
3. 拆分 MSVC、MinGW、FRP 和 Release 构建树；
4. Release 在临时目录生成并验证，失败不覆盖已有产物；
5. 增加负向自动化，证明明文/Legacy 不能被误发。

此阶段会改变发布和构建行为，编码前先检查当前脚本、CMake 预设、用户工作区改动和已有测试，
再给出范围、失败行为、兼容性与验证策略。

## 构建与验证

VS2022 x64 开发者环境优先：

```powershell
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure
```

MinGW 作为补充：

```powershell
cmake --preset dev-mingw
cmake --build --preset dev-mingw
ctest --preset dev-mingw --output-on-failure
```

当前两个预设共用 `build/`，不能在另一编译器缓存上直接切换。影响控制连接、Session、映射
或转发时再运行 `python tools\smoke_e2e.py`；它只验证 Legacy Loopback，不证明新 FRP 产品
通过。

## 交付报告

每次交付列出实际行为、关键选择、修改文件、完整验证命令与退出结果、Disabled/NOT RUN、
Windows 人工验证和剩余安全事项。只有真实执行的检查才能写为通过；未经用户要求不提交、
推送或创建 PR。
