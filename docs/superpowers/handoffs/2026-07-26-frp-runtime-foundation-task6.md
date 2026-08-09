# FRP Runtime Foundation Task 6 交接

> **后续入口已更新（2026-08-09）：** 本文对 Tasks 1～6 的完成记录继续有效，但原先“从
> Task 7 继续”的交接已被
> [安全 FRP 产品路线图](../plans/2026-08-09-secure-frp-product-roadmap.md) 重排。先完成发布护栏、
> `SecureChannel` 选型和真实 Relay 纵向样机；不要直接执行旧 Task 7。

## 继续入口

- 仓库：`D:\coding\RemoteTool`
- 分支：`codex/frp-runtime-foundation`
- 规划基线：`9e7f6ea`
- Task 6 实现提交：`117b8ed`（`core: 实现 FRP 内嵌运行时安全释放`）
- 执行计划：`docs/superpowers/plans/2026-07-26-frp-runtime-foundation.md`
- 当前停点：Tasks 1–6 已实施并提交；按用户要求尚未开始 Task 7。

原交接曾要求从 Task 7“生成受控 FRP TOML 和类型化 TCP/STCP Store 载荷”继续；该入口现已
撤销。Tasks 7～12 的历史验收内容继续保留，只有新版路线图的前置阶段通过并完成逐项适配后
才能恢复。

## 已完成提交

按历史顺序：

```text
35aa866 chore: 忽略 Claude agent 数据
048730d docs: 调整 FRP Runtime 实施验证节奏
884c80f cmake: 固定 FRP v0.69.1 构建基线
517ac8f core: 增加 FRP Runtime 类型边界
fdc7848 core: 增加 FRP 二进制信任校验
a625ba9 core: 建立三端产品私有运行目录
dd13369 core: 增加产品私有状态与 DPAPI 存储
b24e281 refactor: 下沉 FRP Runtime Win32 实现
af43a7a build: 调整 Windows 最低支持版本
117b8ed core: 实现 FRP 内嵌运行时安全释放
```

`9e7f6ea` 未重写。`dist/` 未修改；其中仍是旧 RemoteTool/Agent 产品，不能视为 RemoteM/RemoteS/RemoteE 已完成。

## Task 6 落地内容

- 固定 RCDATA ID：manifest `50100`、defaults `50101`、third-party notices `50102`、frpc `50110`、frps `50111`。
- `Win32ResourceSource` 只读取当前 EXE 资源，无磁盘或网络回退。
- 产品级全局 named mutex 使用当前用户 SID 派生名称和受限 ACL；10 秒超时；RAII lease 会标记 abandoned 状态。
- `EmbeddedRuntimeManager` 按 mutex、严格清单、内嵌 payload 的 size/SHA/PE、产品私有目录、磁盘校验或原子修复、完整 binary verifier 的顺序执行。
- 磁盘文件被篡改时先用已验证资源修复，再运行版本探针；不会先执行坏二进制。
- Win32 文件操作通过句柄最终路径、reparse-point 检查、随机临时文件、flush、校验、原子替换实现；旧版本清理只接受运行时根目录的直接子目录。
- `rmt_embed_frp_runtime()` 严格验证输入并生成只引用绝对构建输入的 RC；默认 C++ 构建不触发 Go、网络、复制到 `dist/` 或 FRP 构建。
- Task 6 不裁剪角色 manifest，也不重算裁剪后的 bundle hash。Task 1 完整 bundle 只可直接用于 RemoteM；将其用于 RemoteS/RemoteE 必须配置失败。自动裁剪与重算仍属于 Task 11。

## 最新验证证据

Task 6 提交前完成了 MinGW 全量构建、针对性测试、MSVC x64 针对性编译/链接、CMake 资源函数正反例验证和 diff 检查。提交后又复跑：

```powershell
& 'D:\tools\mingw64\bin\ctest.exe' --test-dir build --output-on-failure
# 27/27 已启用测试通过；multi_session_test 为既有 Disabled 项

& 'D:\tools\mingw64\bin\ctest.exe' --test-dir build/msvc-os-boundary `
  -R '^(embedded_runtime_manager|win32_resource_source)_test$' --output-on-failure
# 2/2 通过
```

Task 6 单测直接结果：`embedded_runtime_manager_test` 206/0，`win32_resource_source_test` 24/0。CMake 资源函数的最终验证包括 5/5 正向配置、3/3 windres/链接和 8/8 反向拒绝。`git diff --check` 通过，无 BOM，无 `dist/` diff。

## 必须保持的产品边界

- 仅 TCP；FRP 固定 v0.69.1 和既定 commit；三端最终各自单 EXE；运行时释放到产品私有目录。
- 最低支持 Windows 10 x64、Windows Server 2016 x64；Windows 11 x64 在支持范围。完整 GUI 在 Server 2016 需要 Desktop Experience。不承诺 Windows 7/8/8.1。
- 不提前实现 Direct、Relay、Auto、完整三端 GUI、后续安全子项目或计划明确延后的能力。
- FRP Runtime foundation 完成不等于 RemoteM/RemoteS/RemoteE 产品完成，也不构成可发布的新数据面。

## 后续验收仍未完成

- Tasks 7–12。
- 真实 FRP 单 EXE smoke。
- Release 单文件及依赖检查。
- 完整 MSVC x64 CTest 回归。
- Windows 10、Windows 11、Windows Server 2016 的真实系统验收。

真实 FRP bundle 若需复用，当前候选位置为 `build/frp/windows-amd64`；所有生成物继续留在 `build/`，不得写入 `dist/`。

## 审查备注

- 当前 abandoned mutex 会继续执行完整校验，并在 lease 中保留标志；尚无统一结构化日志注入点，因此没有产品级告警输出。接入后续日志设施时应补上告警，不应把 abandoned 当作失败。
- Task 5 审查留下一个后续安全加固点：产品私有状态路径从校验到打开之间仍可进一步用全句柄链路缩小 path-swap/TOCTOU 窗口。不要在 Task 7 顺手扩展；应在相应安全任务中测试先行处理。
- RC 生成已验证当前 ASCII checkout 路径和带空格路径；若未来要求支持非 ASCII checkout，应单独验证 MSVC `rc.exe` 的源文件编码。

## 给接手智能体的首个动作

先确认分支和 clean worktree，阅读上述计划的 Task 7，然后只创建 Task 7 规划列出的 config/store 文件及测试。不要修改 `dist/`，不要跨到 Task 8，也不要把类型模型误接成 Direct/Relay/Auto 产品流程。
