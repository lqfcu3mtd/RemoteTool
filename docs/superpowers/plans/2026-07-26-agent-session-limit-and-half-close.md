# Agent Session Limit and Half-Close Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复 HTTP 短连接在双方半关闭后不释放的问题，并把连接上限改为服务器端可配置的“单 Agent 默认 128”，不限制单个映射。

**Architecture:** `SessionManager` 按 `device_id` 统计所有尚未释放的会话并执行上限；映射 ID 只用于界面统计，不参与拒绝逻辑。半关闭状态机在“远端先关闭写方向、随后本地 EOF”时等待本地写队列排空，再关闭并删除会话。`RemoteToolConfig` 的 `max_sessions_per_agent` 同时驱动服务器强制上限和 HELLO_ACK 下发值。

**Tech Stack:** C++17、standalone Asio、Win32 GUI、CMake/CTest、MinGW-w64。

## Global Constraints

- 单映射不设置会话数量上限。
- 单 Agent 默认最多 128 个尚未释放的会话，服务器设置允许 1～4096。
- 旧配置字段 `max_sessions_per_mapping` 暂时保留用于兼容已有 JSON，但不再参与运行时限制。
- 双向半关闭完成前必须排空远端到本地的写队列，避免截断 HTTP/SCP 数据。
- 所有生产代码修改必须先有可复现失败的自动化测试。

---

### Task 1: 会话关闭与单 Agent 限制回归测试

**Files:**
- Modify: `tests/unit/session_manager_test.cpp`

**Interfaces:**
- Consumes: `SessionManager::create_session(device_id, tunnel, mapping_id)`、`on_session_frame()`、真实 loopback TCP socket。
- Produces: 覆盖远端 HALF_CLOSE 后本地 EOF 释放会话，以及不同 Agent 独立计数的失败测试。

- [x] **Step 1: 添加远端先半关闭、本地随后 EOF 的测试**

  创建 loopback socket pair，先发送 `SESSION_OPENED` 和 `SESSION_HALF_CLOSE`，再由客户端执行 `shutdown_send`；运行 `io_context` 后断言关闭回调触发且 `active_session_count()==0`。

- [x] **Step 2: 运行 `session_manager_test` 并确认因会话仍停在 `HalfClosedRemote` 而失败**

  Run: `cmake --build --preset dev-mingw --target session_manager_test && build/dev-mingw/session_manager_test.exe`

- [x] **Step 3: 添加单 Agent 上限测试**

  将上限设为 2，断言同一 Agent 的第三个会话被拒绝、另一 Agent 仍可创建、释放一个后原 Agent 可再次创建；映射 ID 不影响结果。

- [x] **Step 4: 运行测试并确认当前全局/单映射实现无法满足新接口和行为**

  Run: `cmake --build --preset dev-mingw --target session_manager_test && build/dev-mingw/session_manager_test.exe`

### Task 2: 修复状态机并按 Agent 强制上限

**Files:**
- Modify: `include/rmt/tunnel/session_manager.h`
- Modify: `src/tunnel/session_manager.cpp`

**Interfaces:**
- Produces: `set_max_sessions_per_agent(int)`、`max_sessions_per_agent()`、`tracked_sessions_for_device(device_id)`。

- [x] **Step 1: 把上限字段和 API 改为 per-agent 语义**

  `create_session()` 在分配 ID 前按 `device_id` 统计所有 map 内尚未释放的会话；达到上限时返回 0。不得使用 `mapping_id` 拒绝连接。

- [x] **Step 2: 补齐 HalfClosedRemote + local EOF 转移**

  本地 EOF 时，`Connected -> HalfClosedLocal`；`HalfClosedRemote` 则设置 `local_write_shutdown_pending=true`、`local_close_after_drain=true` 并调用 `maybe_finish_local_close()`。

- [x] **Step 3: 允许 HalfClosedRemote 状态继续转发本地已读数据并继续读取**

  读取完成后的数据发送和下一次读取条件均接受 `Connected|HalfClosedRemote`，避免远端先半关闭时丢弃本地尾部数据。

- [x] **Step 4: 运行 `session_manager_test`，确认新测试及原测试全部通过**

  Run: `cmake --build --preset dev-mingw --target session_manager_test && build/dev-mingw/session_manager_test.exe`

### Task 2b: Agent 对称半关闭审查修复

**Files:**
- Modify: `include/rmt/tunnel/agent_session.h`
- Modify: `src/tunnel/agent_session.cpp`
- Modify: `tests/unit/agent_session_test.cpp`

- [x] **Step 1: 复现目标先 EOF、客户端尾部 DATA + HALF_CLOSE 的截断和关闭回调缺失**

- [x] **Step 2: 延迟 Agent cleanup 到目标写队列排空并发送 FIN 后**

- [x] **Step 3: 验证 2 MiB 尾部数据完整、目标收到 EOF、关闭回调恰好一次**

### Task 3: 服务器配置和 GUI 接线

**Files:**
- Modify: `include/rmt/tunnel/device_manager.h`
- Modify: `src/tunnel/device_manager.cpp`
- Modify: `apps/remote_tool/gui/main_window.cpp`
- Modify: `apps/remote_tool/gui/dialogs.cpp`
- Modify: `apps/remote_tool/resources/remote_tool.rc`
- Modify: `src/config/config_schema.cpp`
- Modify: `tests/unit/config_schema_test.cpp`
- Modify: `tests/unit/config_loader_test.cpp`

**Interfaces:**
- Produces: `DeviceManager::set_max_sessions_per_agent(int)`，HELLO_ACK 使用该值；设置窗口编辑 `RemoteToolConfig::max_sessions_per_agent`。

- [x] **Step 1: 修改配置测试，使 per-agent 值独立于兼容字段并验证 1～4096 边界**

- [x] **Step 2: 运行配置测试并确认旧的“必须大于 per-mapping”规则导致失败**

  Run: `cmake --build --preset dev-mingw --target config_schema_test config_loader_test && ctest --test-dir build/dev-mingw -R "config_(schema|loader)_test" --output-on-failure`

- [x] **Step 3: 修改 schema、GUI 文案与运行时接线**

  Settings 显示“Max sessions / Agent”，保存到 `max_sessions_per_agent`；启动和修改设置时同步设置 `SessionManager` 与 `DeviceManager`。

- [x] **Step 4: HELLO_ACK 使用服务器配置的上限**

  删除硬编码 128，保留默认成员值 128。

- [x] **Step 5: 运行配置与 DeviceManager 测试**

  Run: `cmake --build --preset dev-mingw --target config_schema_test config_loader_test device_manager_test && ctest --test-dir build/dev-mingw -R "(config_schema|config_loader|device_manager)_test" --output-on-failure`

### Task 4: 文档、完整验证与发布目录

**Files:**
- Modify: `docs/CONFIG_SPEC.md`
- Modify: `docs/PROTOCOL_SPEC.md`
- Modify: `docs/DEVELOPMENT_SPEC.md`
- Modify: `STATUS.md`
- Modify: `dist/remote_tool.exe`
- Modify: `dist/agent.exe`

**Interfaces:**
- Consumes: 前三项完成的行为。
- Produces: 与实现一致的规范、状态记录和可现场运行的 dist。

- [x] **Step 1: 更新文档，明确不限制单映射、单 Agent 默认 128 且服务器可配置**

- [x] **Step 2: 运行完整 MinGW 构建和 CTest**

  Run: `cmake --build --preset dev-mingw`

  Run: `ctest --test-dir build/dev-mingw --output-on-failure`

- [x] **Step 3: 用本地连续 100 次 Connection: close HTTP 请求验证无会话累计**

- [x] **Step 4: 对现场目标复测 Web 登录、SSH 登录以及 16 MiB SCP 上传/下载和 SHA-256**

- [x] **Step 5: 重新构建 dist 并检查二进制时间戳和最终 Git diff**
