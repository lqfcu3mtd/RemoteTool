# 开发状态报告

版本：2.0
日期：2026-07-27
维护者：RemoteTool 团队

> 本文件是项目进度的唯一真实来源。

## 当前 Phase

**Phase 6：发布与验证** — 现有 v0.1.2 数据通路验证继续有效。2026-07-26 已批准下一代 **RemoteM / RemoteS / RemoteE + FRP 统一数据面**架构，正式设计和“FRP Runtime 基础”详细实施计划已完成，但新架构尚未开始编码；当前 dist 仍是旧的 RemoteTool/Agent 两端架构。

## 整体进度

| Phase | 状态 |
|---|---|
| 0 — 工程初始化 + 核心工具 | ✅ |
| 1 — 基础 TCP + HELLO/HEARTBEAT | ✅ |
| 2 — 单 Session 端口转发 | ✅ |
| 3 — 多 Session + 控制帧优先 + 背压 | ✅ |
| 4 — GUI + 配置持久化 + DPAPI | ✅ |
| 5 — TLS-PSK (mbedTLS) | ✅ client path（server-side TLS 未做，当前链路为明文 TCP） |
| 6 — 发布与验证 | 🟡 端到端冒烟通过；MSVC 构建与长时间稳定性未验证 |
| **总计** | **~93%** |

## 构建与测试（最近验证：2026-07-27）

- 开发构建（MinGW GCC 16.1 + Ninja）：
  `cmake --preset dev-mingw && cmake --build --preset dev-mingw && ctest --preset dev-mingw`
  → 编译器警告/错误 **0**（含两个 GUI 应用；已定义 `_WIN32_WINNT=0x0A00`、`WINVER=0x0A00`），**25/25 个已执行 CTest 通过**（multi_session_test 维持 Disabled）
- 端到端并发验证（2026-07-21，`.workbuddy/repro/` 的 PowerShell/C# 等价环境，本机无 python）：3 映射顺序 64KB/256KB/1MB + 9 连接并发（128~384KB），经隧道回显 **sha256 全部一致，12/12 通过**；dist release 二进制复测同样 12/12
- 公开目标端到端验证（2026-07-26）：dist 隧道连续 `Connection: close` Web 请求 **100/100**，UBUS 登录/设备信息、SSH 密码登录、16 MiB SCP 上传下载均通过，双向文件 SHA-256 一致；RemoteTool 日志无 session-limit 拒绝
- 绿色发布：`bash tools/build-release.sh` → `dist/remote_tool.exe`（1.55 MB）+ `dist/agent.exe`（1.51 MB），仅依赖系统 DLL（KERNEL32/USER32/GDI32/WS2_32/UCRT），无 MinGW 运行时依赖
- 端到端冒烟：`python tools/smoke_e2e.py` → PASS（256 KiB 随机 + 20 KiB 文本，双连接回显 sha256 一致；脚本自行清理进程与临时目录；2026-07-19 验证，本机 python 已不可用）
- MSVC x64 Debug（2026-07-27）：`rmt_core`、mbedTLS 与两个 GUI 应用已完成 CMake 编译和链接；完整 MSVC CTest 尚未复验。历史 `/O2` 验证中 frame_test(49) + messages_test(135) + config_loader_test(24) 通过

## 架构要点（交接用）

- 当前最低运行平台为 Windows 10 x64 / Windows Server 2016 x64（完整 GUI 需桌面体验）；Windows 11 x64 在支持范围内，不承诺 Windows 7/8/8.1
- 核心库 `rmt_core`（`include/rmt/` + `src/`）与 GUI（`apps/`）分层；GUI 线程不触碰 socket，io_context 跑在工作线程
- RemoteTool 侧帧分发：`DeviceManager::set_on_unhandled_frame → SessionManager::on_session_frame`；本地端口接入：`MappingListener`（Start/Stop 真实启停，`start()` 返回 `ErrorCode`）
- Agent 侧帧分发：新增 `AgentSessionManager`，接管 `AgentConnection::set_on_frame`，OPEN_SESSION 创建 `AgentSession`（目标连接在其中完成），SESSION_DATA/HALF_CLOSE/CLOSE_SESSION 按 session_id 路由；`AgentConnection::tunnel()` 以 shared_ptr 共享隧道
- `target_policy` 字段为旧配置兼容项，当前 Agent 运行路径不再执行目标白名单
- GUI 线程同步：RemoteTool 用 `EventQueue`（500ms 定时器排空）+ per-mapping 会话计数经 io 线程查询回投；Agent 用 `PostMessage(WM_USER)` + 互斥队列 + 定时器排空
- 半关闭状态机：SESSION_DATA 在 `Connected|HalfClosedLocal` 接收；本地读/转发在 `HalfClosedRemote` 保持开放；远端先 HALF_CLOSE、随后本地 EOF 时排空本地写队列并删除 Session（2026-07-26 回归覆盖）
- 会话限制：不限制单映射；RemoteTool 按 `device_id` 强制单 Agent 上限，默认128、Settings可配置1～4096，OPEN_PENDING/转发中/半关闭均占用额度

## 已完成（本轮要点，更早历史见 git log）

### 2026-07-26 FRP 三端架构与 Runtime 实施计划（仅设计，尚未实施）
- 产品命名确定为 RemoteM（管理端）、RemoteS（中继服务端）、RemoteE（现场边缘端）
- FRP 作为 Direct/Relay 统一数据面，以 Git 子模块引入并由 C++ 程序作为受控子进程运行
- Direct：RemoteM 运行 frps、RemoteE 运行 frpc，完全不依赖 RemoteS
- Relay：RemoteS 单个可配置公网 TCP 端口；RemoteE 使用 STCP proxy，RemoteM 使用 visitor
- Auto：Direct 优先，仅网络可达性错误回退；安全/身份/协议错误禁止静默回退，已有连接不迁移
- 确定永久控制通道、FRP Store API、端到端安全网关、目标策略、日志审计和五阶段实施边界
- 第一版明确为 TCP-only；UDP/SUDP、HTTP/HTTPS vhost、SSH Gateway 延后为独立扩展项目。内部仅预留类型化能力边界，配置和 GUI 不暴露未实现开关
- RemoteM、RemoteS、RemoteE 首版统一为 Windows Win32 GUI，三端均可最小化且不影响子进程或活动连接；RemoteS 复用现有 RemoteTool 风格提供简易配置界面
- 三端分别以单个 EXE 交付，内嵌受控 FRP 二进制和默认配置；运行时释放到 `%LOCALAPPDATA%/<Product>` 并执行版本/架构/SHA-256 校验，产品设置和派生状态不出现在发布目录
- 三端界面提供详细日志落盘开关；RemoteM/RemoteE 默认仅界面日志，RemoteS 始终保留最小安全审计
- 正式设计：`docs/superpowers/specs/2026-07-26-frp-three-tier-architecture-design.md`
- 首个实施计划：`docs/superpowers/plans/2026-07-26-frp-runtime-foundation.md`；拆为 12 个测试先行任务，覆盖 FRP v0.69.1 子模块/构建、单 EXE 资源、私有目录与状态、二进制信任校验、Store API、日志审计、Job Object 子进程和真实 smoke 验收
- 计划明确不提前实现或误报 Direct/Relay/Auto、配对和端到端安全；子项目 2 安全验收完成前不得发布 FRP 新数据面

### 2026-07-26 Web短连接释放与单Agent上限
- 修复 `SessionManager` 在 `HalfClosedRemote` 收到本地 EOF 后不进入关闭流程，导致 HTTP `Connection: close` 会话持续泄漏的问题
- 本地 EOF 时等待远端到本地写队列排空，再关闭 socket 并删除 Session；`HalfClosedRemote` 状态继续接受本地尾部数据
- 删除运行时单映射连接数限制；改为按 `device_id` 强制单 Agent 上限，默认128，服务器Settings可配置1～4096
- HELLO_ACK 的 `max_sessions` 改为服务器配置值，不再硬编码128；保留 `max_sessions_per_mapping` JSON字段仅兼容旧配置
- 自动化回归：半关闭释放、OPEN_PENDING计入额度、不同Agent额度独立、配置边界与HELLO_ACK下发；完整 MinGW 构建及16/16 ctest通过
- 现场等价复测：公开 Web短连接100/100、Web登录、SSH登录、16 MiB SCP双向及SHA-256均通过

### 2026-07-21 隧道数据通路修复（大数据量/并发丢数据）
现场反馈"映射建好但连不上/传不完整"，经本机 3 映射 + 9 连接并发复现，修复 4 个 bug：
- `AgentSession::handle_half_close` 收到 HALF_CLOSE 时清空写队列并立即 FIN → 改为排空后（`maybe_shutdown_target_write`）再向目标发 FIN
- `SessionManager::do_local_write` 对同一 socket 并发发起多个 `async_write`（asio 未定义行为，数据可交错）→ 改为写队列串行化
- `SessionManager` 收到对端 HALF_CLOSE 立即 shutdown/close → 改为 `maybe_finish_local_close` 延迟到本地写队列排空，避免截断在途回声数据
- `TunnelConnection::send_frame` 控制帧优先级使 HALF_CLOSE 越过同会话的 SESSION_DATA（接收方提前拆会话，日志出现 `frame for unknown session`）→ 仅连接级帧（HELLO/HEARTBEAT/配对/PROTOCOL_ERROR）保留优先级，会话级帧一律 FIFO；并修复 `do_write` lambda 按引用捕获栈变量 `[&q]` 的悬垂 bug
- 验证：16/16 ctest 全绿；顺序 + 并发端到端 sha256 12/12；dist release 重新构建并复测通过

### 2026-07-19 GUI 审查与加固
- remote_tool：Mappings Start/Stop 真实启停 `MappingListener`；接通 Session 帧分发；设备离线清理会话；加载 `remote_tool.json` + 新增 Settings 对话框
- 修复：配对码字体 GDI 泄漏、`enabled` 误写成在线状态、剪贴板泄漏、Agent Reconnect 按钮永久断连（改为重建连接实例）
- UI：统一 Segoe UI 字体（DPI 感知）、窗口可调整大小 + 自适应布局 + 最小尺寸、状态栏 4 分区、Agent 大号彩色状态 + 事件日志；消除全部编译警告

### 2026-07-19 Agent 侧 Session 通路接通（端到端可用）
- 新增 `AgentSessionManager`；`AgentConnection::connection_` 改 shared_ptr + `tunnel()`/`io()` 访问器
- 修复 SessionManager 半关闭状态机数据丢弃/会话悬挂 bug
- `MappingListener::start` 返回 `ErrorCode`；`SessionManager::active_sessions_for_mapping()` per-mapping 统计，GUI Conn 列显示真实数字
- 新增 `tools/smoke_e2e.py` 端到端冒烟；`TargetWhitelist` 保留为未接线兼容组件

### Phase 0–5 已有成果（摘要）
- 帧编解码、HELLO/HEARTBEAT、Session 全套消息（严格 JSON 校验）
- TunnelConnection（写串行化 + 连接级控制帧优先、会话级帧 FIFO）、AgentConnection（状态机/看门狗/指数退避重连）
- Acceptor、DeviceManager（HELLO/心跳/超时清理）、MappingListener、SessionManager（单Agent并发上限/背压高低水位 256/128 KiB/掉线清理）
- AgentSession（目标连接→双向转发→半关闭）
- 配置体系：strict_json + config_schema + atomic_write + config_loader（4 种配置文件，24 项往返测试）
- DPAPI SecretStore、TargetWhitelist（手写 IP/CIDR 解析，无平台 API 依赖）
- mbedTLS 2.28.7 vendored（瘦配置，PSK + AES-128-GCM），client path 完成
- 两个 Win32 GUI 应用（remote_tool / agent_windows）

## 已知限制与遗留风险

1. **配对码仍是 UI 层 stub**：8 位随机码只在 GUI 生成/展示，未与协议侧校验挂钩；设备认证目前仅有 HELLO 中的 device_id（PSK 配对协议未接通）
2. `AgentConnection` 心跳的 `active_sessions` 字段仍硬编码 0
3. 2 个集成测试维持 Disabled：`multi_session_test`（async chain hang）、`agent_session_test::test_bidirectional`（保留为参考，标 `[[maybe_unused]]`）
4. MSVC 完整构建（mbedTLS + GUI 链接）未复验；30 分钟/8 小时稳定性测试未做
5. `atomic_write` 无 fsync
6. server-side TLS 未实现（需 HELLO 后按设备 PSK 升级），当前链路为明文 TCP —— **不要在生产环境使用当前构建**
7. 每设备 session 数统计未做（Devices 列表无 Sess 列；per-mapping 已有）
8. `MappingListener` 的 `reuse_address(true)` 在 Windows 上允许两个实例绑定同一映射端口（连接会被随机分发到不同实例）；如需快速重绑定可考虑改用 `SO_EXCLUSIVEADDRUSE` 并加单实例锁
9. FRP 三端架构目前只有设计文档和 Runtime 详细实施计划；子模块、Runtime 代码、RemoteM/RemoteS/RemoteE 程序、控制通道和新数据面均未实现，不得把计划状态误报为可用功能

## 下一步（按优先级）

1. 按 `docs/superpowers/plans/2026-07-26-frp-runtime-foundation.md` 实施“FRP Runtime 基础”，从固定 FRP v0.69.1 子模块和可复现构建开始
2. 控制与安全平面：永久控制通道、配对、长期身份、端到端安全、策略和审计
3. Direct 数据面：RemoteM frps、RemoteE TCP proxy、安全网关和内网验收
4. RemoteS 与 Relay 数据面：单公网端口、server plugin、STCP proxy/visitor
5. Auto 路由、MSVC/Release、大文件、128 并发、断网恢复和 soak 回归

## 需要用户决定

- 无当前阻塞项
