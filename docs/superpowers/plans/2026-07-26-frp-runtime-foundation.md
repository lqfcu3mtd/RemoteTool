# FRP Runtime Foundation Implementation Plan

> **执行状态（2026-08-09）：部分完成并已重排。** Tasks 1～6 已按
> [Task 6 交接](../handoffs/2026-07-26-frp-runtime-foundation-task6.md) 完成并保留；Tasks 7～12
> 暂停，不得从下方 Task 7 直接继续。先执行
> [安全 FRP 产品路线图](2026-08-09-secure-frp-product-roadmap.md) 的发布护栏、
> `SecureChannel` 选型和真实 Relay 纵向样机。前置阶段通过后，再按新版服务、审计、安全网关
> 和构建树约束重新评审 Tasks 7～12。下方详细步骤是历史规划，不是当前执行授权。

> 原计划中的逐 Task 执行与代理编排提示也已失效；任何后续执行以当前运行环境、用户授权和
> 新版路线图为准。下方 checkbox 只保留历史追踪价值。

**Goal:** 建立 RemoteM、RemoteS、RemoteE 共用的 FRP Runtime 基础：固定并构建 FRP v0.69.1、把受信二进制嵌入单 EXE、在产品私有目录安全释放和校验、受控管理子进程、生成严格配置、访问本机 Store API，并把产品/FRP 日志路由到有界 GUI 缓冲和可选文件。

**Architecture:** 新增独立的 `rmt::frp` 基础层，产品 GUI 只能通过结构化接口使用它，不能直接拼接 TOML、发 HTTP 或调用 Win32 进程 API。构建阶段固定上游 tag/commit/Go 工具链并生成带 SHA-256 的资源清单；运行阶段先解析清单，再在 `%LOCALAPPDATA%/<Product>/runtime/<version>_<bundle-hash>/` 原子释放并逐次校验，随后由 Job Object 约束的子进程管理器启动绝对路径。产品配置、FRP 派生状态、日志和内嵌资源互相分层；Store API 只允许访问 `127.0.0.1`，所有能力通过 TCP-only 类型边界暴露。

**Tech Stack:** C++17、standalone Asio、Win32 API（BCrypt、Known Folder、Resources、CreateProcess、Job Object）、CMake/CTest/Ninja、PowerShell 5.1+、Go 1.25.x、FRP v0.69.1。

## Global Constraints

- 本计划只实现“子项目 1：FRP Runtime 基础”。不实现 RemoteM/RemoteS/RemoteE 完整 GUI、Direct/Relay/Auto 路由、配对、长期身份、端到端业务加密、目标策略或正式数据映射。
- FRP 固定为 tag `v0.69.1`、commit `8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb`、Windows x64、Go `1.25.x`；不得跟随浮动分支或自动下载最新版本。
- 产品最低运行平台为 Windows 10 x64 和 Windows Server 2016 x64（完整 GUI 需要桌面体验），Windows 11 x64 在支持范围内；不承诺 Windows 7/8/8.1。构建统一定义 `_WIN32_WINNT=0x0A00`、`WINVER=0x0A00`。
- 默认 C++ 配置/构建不得访问网络。只有显式执行 `tools/build-frp-runtime.ps1 -BootstrapDependencies` 才允许下载 Go 模块。
- 首版能力表只有 `tcp=true`；UDP/SUDP、HTTP/HTTPS vhost、KCP、QUIC、VirtualNet 和 SSH Gateway 必须返回 `UNSUPPORTED_CAPABILITY`，不得生成隐藏监听或静默降级。
- 产品发布目录不得出现 FRP、TOML、JSON、证书或日志边车文件。此阶段只提供可复用的资源嵌入函数和单 EXE 集成测试，不生成可交付的三端产品。
- FRP 只能释放到 `%LOCALAPPDATA%/<Product>/runtime/`；不得释放到当前目录、EXE 目录或 `%TEMP%`。所有运行时路径必须是绝对路径。
- 只有资源清单、资源字节、SHA-256、PE x64 机器类型和 `--version` 全部匹配后，二进制才能被启动。发现已释放文件被篡改时必须先替换为已验证的内嵌字节，篡改文件绝不能执行。
- Admin/Store HTTP 只连接字面量 `127.0.0.1`，启用 Basic Auth、请求超时、响应体上限和严格 JSON；不跟随重定向，不接受代理环境变量。
- FRP 日志固定输出到 stdout/stderr，由父进程捕获。不得记录认证 token、Admin 密码、STCP secret、配对码、私钥或业务字节流。
- RemoteM/RemoteE 详细文件日志默认关闭；RemoteS 最小审计的“不可用即禁止公网监听”由本层以明确的 `audit_ready()`/错误结果提供，真正的公网监听联动在子项目 4 完成。
- 每个任务的实现和测试必须在同一任务内闭环；每个任务结束都运行该任务测试，最终运行完整 MinGW CTest。MSVC x64 构建至少执行一次。具体节奏以“开发与验证策略（2026-07-26 调整）”为准。
- 新代码不改动 legacy `TunnelConnection`/`SessionManager` 数据面，也不改 `dist/`；现有两端版本继续作为对照基线。

---

## 开发与验证策略（2026-07-26 调整）

本节覆盖下方各 Task 中与开发先后顺序冲突的旧措辞，但不降低任何测试内容、验收条件、架构边界或逐 Task 提交要求。

- 主智能体和并行子智能体统一使用 GPT-5.6 Sol、`reasoning_effort=xhigh`，并在执行环境支持时使用 1.5 倍速度模式。积极并行互不冲突的实现、测试和只读审查；同一批并行任务不得修改相同文件，由主智能体统一审查、集成和验证。
- 采用“实现优先、测试紧跟”：Task 1、2、4、5、7、9、12 可先完成该 Task 的最小实现，随后立即补齐本 Task 规定的测试并运行针对性验证。不得跨 Task 欠测试，也不得先实现全部 12 个 Task 再统一补测试。
- Task 3、6、8、10、11 涉及清单与二进制信任链、并发资源释放、HTTP framing、Win32 进程以及真实 FRP smoke，继续保留关键测试先行和可观察的红—绿验证。
- 下方非关键 Task 中“先加入失败测试”“确认接口缺失”等步骤改为该 Task 内必须完成的测试与验证清单，不再强制其发生在实现之前；关键 Task 的原有步骤顺序仍然有效。
- 每完成 2～3 个 Task 运行一次阶段回归；任何 Task 只有在本 Task 的实现、规划测试、针对性构建与 `git diff --check` 均有新鲜通过证据后，才能提交并进入下一 Task。
- 最终验收仍必须包含完整 MinGW CTest、真实 FRP 单 EXE smoke、Release 单文件/无边车检查和 MSVC x64 回归。Disabled 测试必须如实列出，不能计入“已执行通过”。
- 保持逐 Task 独立提交。`.gitignore` 的 `.claude/` 规则和本策略调整各自使用独立提交，不重写规划基线 `9e7f6ea`。
- 范围边界不变：不修改 `dist/`，不提前实现 Direct、Relay、Auto、后续安全子项目、完整三端 GUI 或其他明确延后能力；不得把 FRP Runtime 基础误报为 RemoteM/RemoteS/RemoteE 产品已经完成。

---

### Task 1: 固定 FRP 子模块、Go 工具链和可复现构建契约

**Files:**
- Create: `.gitmodules`
- Add submodule: `third_party/frp`
- Create: `tools/build-frp-runtime.ps1`
- Create: `tests/cmake/frp_dependency_contract_test.cmake`
- Create: `docs/THIRD_PARTY.md`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: `tools/build-frp-runtime.ps1 [-BootstrapDependencies] [-ValidateOnly] [-OutputDir <path>]`。
- Produces: `build/frp/windows-amd64/frpc.exe`、`frps.exe`、`frp-manifest.json`。
- Produces CMake cache constants: `RMT_FRP_VERSION`、`RMT_FRP_COMMIT`、`RMT_FRP_TARGET`。
- Consumes: Git submodule commit、`third_party/frp/go.mod`、Go 1.25.x。

- [ ] **Step 1: 先加入会失败的依赖契约 CTest**

  `tests/cmake/frp_dependency_contract_test.cmake` 必须执行以下检查：

  ```cmake
  set(expected_version "0.69.1")
  set(expected_commit "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb")
  execute_process(
      COMMAND "${GIT_EXECUTABLE}" -C "${FRP_SOURCE_DIR}" rev-parse HEAD
      OUTPUT_VARIABLE actual_commit OUTPUT_STRIP_TRAILING_WHITESPACE
      RESULT_VARIABLE git_rc)
  if(NOT git_rc EQUAL 0 OR NOT actual_commit STREQUAL expected_commit)
      message(FATAL_ERROR "FRP commit mismatch: ${actual_commit}")
  endif()
  file(READ "${FRP_SOURCE_DIR}/go.mod" go_mod)
  if(NOT go_mod MATCHES "(^|\n)go 1\\.25\\.0(\n|$)")
      message(FATAL_ERROR "FRP go.mod no longer requires Go 1.25.0")
  endif()
  ```

  在 `CMakeLists.txt` 注册 `frp_dependency_contract_test`，并向脚本传入源码根、Git 路径和子模块路径。

- [ ] **Step 2: 运行测试并确认当前因没有 `.gitmodules`/FRP 子模块而失败**

  Run: `cmake --preset dev-mingw`

  Run: `ctest --test-dir build -R "^frp_dependency_contract_test$" --output-on-failure`

  Expected: `FRP commit mismatch` 或 `third_party/frp is not a git worktree`，不能因跳过检查而通过。

- [ ] **Step 3: 添加并固定子模块，不保留浮动分支**

  执行：

  ```powershell
  git submodule add https://github.com/fatedier/frp.git third_party/frp
  git -C third_party/frp checkout --detach 8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb
  ```

  `.gitmodules` 只记录 URL 和 path，不记录 `branch = dev/main`。确认 `git -C third_party/frp describe --tags --exact-match` 输出 `v0.69.1`。

- [ ] **Step 4: 实现显式、可重复的 Windows x64 构建脚本**

  `tools/build-frp-runtime.ps1` 必须：

  1. 解析绝对源码/输出路径，拒绝输出到仓库 `dist/`；
  2. 校验子模块完整 commit；
  3. 校验 `go version` 匹配 `go1.25.* windows/amd64`；
  4. 只有带 `-BootstrapDependencies` 时执行 `go mod download`；否则设置 `GOPROXY=off`，模块缓存不全时给出可读错误；
  5. 设置 `GOOS=windows`、`GOARCH=amd64`、`CGO_ENABLED=0`，执行：

     ```text
     go build -mod=readonly -trimpath -ldflags "-s -w" -tags "frpc,noweb" -o <out>/frpc.exe ./cmd/frpc
     go build -mod=readonly -trimpath -ldflags "-s -w" -tags "frps,noweb" -o <out>/frps.exe ./cmd/frps
     ```

  6. 执行两个 EXE 的 `--version`，都必须精确输出 `0.69.1`；
  7. 用 `Get-FileHash -Algorithm SHA256` 和文件长度生成 UTF-8（无 BOM）严格 JSON 清单：

     ```json
     {
       "schema_version": 1,
       "frp_version": "0.69.1",
       "upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb",
       "target": "windows-amd64",
       "bundle_sha256": "<sha256-of-sorted-kind:size:sha256-lines>",
       "files": [
         {"kind":"frpc","resource_id":50110,"file_name":"frpc.exe","size":123,"sha256":"..."},
         {"kind":"frps","resource_id":50111,"file_name":"frps.exe","size":123,"sha256":"..."}
       ]
     }
     ```

  `bundle_sha256` 的输入固定按 `kind` 排序，每行 UTF-8 为 `<kind>:<size>:<lowercase-sha256>\n`，避免依赖 JSON 排版。
  PowerShell 5.1 必须用 `[System.IO.File]::WriteAllText(path, text, [System.Text.UTF8Encoding]::new($false))` 写清单，禁止使用会产生 UTF-16 或 BOM 的默认重定向/`Out-File`。

- [ ] **Step 5: 记录第三方许可证和源码获取方式**

  `docs/THIRD_PARTY.md` 写明 FRP 名称、Apache-2.0、版本、完整 commit、上游 URL、Go 版本、构建命令、是否有本地补丁（初始为“无”），并链接子模块中的 `LICENSE`。

- [ ] **Step 6: 验证契约和构建脚本**

  Run: `ctest --test-dir build -R "^frp_dependency_contract_test$" --output-on-failure`

  Run: `powershell -NoProfile -File tools/build-frp-runtime.ps1 -ValidateOnly`

  在 Go 模块缓存已准备的环境再运行：

  Run: `powershell -NoProfile -File tools/build-frp-runtime.ps1 -OutputDir build/frp/windows-amd64`

  Expected: 两个版本输出均为 `0.69.1`，清单 hash 与 `Get-FileHash` 一致。

- [ ] **Step 7: 提交依赖基线**

  ```text
  git add .gitmodules third_party/frp tools/build-frp-runtime.ps1 tests/cmake/frp_dependency_contract_test.cmake docs/THIRD_PARTY.md CMakeLists.txt
  git commit -m "cmake: 固定 FRP v0.69.1 构建基线"
  ```

### Task 2: 建立 Runtime 结果类型、TCP-only 能力表和确定性 JSON 输出

**Files:**
- Create: `include/rmt/frp/frp_result.h`
- Create: `include/rmt/frp/frp_types.h`
- Create: `src/frp/frp_types.cpp`
- Create: `include/rmt/config/json_writer.h`
- Create: `src/config/json_writer.cpp`
- Create: `tests/unit/frp_types_test.cpp`
- Create: `tests/unit/json_writer_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: `FrpResult<T> = std::variant<T, FrpRuntimeError>`、`FrpSuccess`、`frp_value()`、`frp_error()`。
- Produces: `ProductKind`、`FrpBinaryKind`、`MappingTransport`、`FrpCapabilities`、`parse_mapping_transport()`。
- Produces: `config::write_json(const JsonValue&) -> std::string`。

- [ ] **Step 1: 添加结果类型和能力边界的失败测试**

  `tests/unit/frp_types_test.cpp` 至少包含：

  ```cpp
  RMT_CHECK(rmt::frp::product_name(ProductKind::RemoteM) == "RemoteM");
  RMT_CHECK(rmt::frp::binary_file_name(FrpBinaryKind::Frpc) == "frpc.exe");

  auto implicit_tcp = parse_mapping_transport(std::nullopt);
  RMT_CHECK(frp_value(implicit_tcp) &&
            *frp_value(implicit_tcp) == MappingTransport::Tcp);

  auto udp = parse_mapping_transport(std::string_view("udp"));
  RMT_CHECK(frp_error(udp) != nullptr);
  RMT_CHECK(frp_error(udp)->code == FrpRuntimeErrorCode::UnsupportedCapability);

  const auto caps = current_frp_capabilities();
  RMT_CHECK(caps.tcp);
  RMT_CHECK(!caps.udp && !caps.http_vhost && !caps.https_vhost &&
            !caps.ssh_gateway);
  ```

  `FrpRuntimeErrorCode` 使用稳定枚举，至少包含：

  ```cpp
  InvalidArgument, UnsupportedCapability, IoError, ManifestInvalid,
  ResourceMissing, HashMismatch, ArchitectureMismatch, VersionMismatch,
  ProcessStartFailed, ProcessExited, ProcessStopTimeout, ProcessCircuitOpen,
  HttpTimeout, HttpProtocolError, HttpUnauthorized, HttpNotFound,
  HttpConflict, FrpRejected, JsonInvalid, StoreDisabled, AuditUnavailable,
  InternalError
  ```

- [ ] **Step 2: 添加 JSON writer 往返和转义失败测试**

  `tests/unit/json_writer_test.cpp` 构造嵌套对象，断言键顺序保持输入顺序，`\\u0000`～`\\u001f`、引号和反斜线正确转义；再将输出交给 `parse_json()`，断言解析成功。禁止输出 NaN/Infinity。

- [ ] **Step 3: 运行测试并确认因接口不存在而编译失败**

  Run: `cmake --build --preset dev-mingw --target frp_types_test json_writer_test`

  Expected: 找不到 `rmt/frp/frp_result.h` 或未定义 `write_json`。

- [ ] **Step 4: 实现最小结果/能力 API**

  `frp_result.h` 采用和现有严格 JSON 一致的 variant 风格，不抛异常：

  ```cpp
  struct FrpRuntimeError {
      FrpRuntimeErrorCode code = FrpRuntimeErrorCode::InternalError;
      std::string message;
      int native_code = 0;
      int http_status = 0;
  };
  struct FrpSuccess {};

  template <typename T>
  using FrpResult = std::variant<T, FrpRuntimeError>;

  template <typename T>
  const T* frp_value(const FrpResult<T>& result) noexcept;
  template <typename T>
  const FrpRuntimeError* frp_error(const FrpResult<T>& result) noexcept;
  ```

  `parse_mapping_transport(nullopt)` 和显式 `"tcp"` 返回 TCP；任何其他值都返回 `UnsupportedCapability`，错误消息包含能力名但不执行降级。

- [ ] **Step 5: 实现确定性 JSON writer**

  writer 必须覆盖 `JsonValue` 全部类型，保持 `JsonObject` 插入顺序，字符串按 JSON 标准转义，double 使用 `max_digits10` 且拒绝非有限值。不得加入宽松模式或第三方 JSON 库。

- [ ] **Step 6: 运行新增测试和原严格 JSON 测试**

  Run: `ctest --test-dir build -R "^(frp_types|json_writer|strict_json)_test$" --output-on-failure`

- [ ] **Step 7: 提交公共类型**

  ```text
  git add include/rmt/frp include/rmt/config/json_writer.h src/frp src/config/json_writer.cpp tests/unit/frp_types_test.cpp tests/unit/json_writer_test.cpp CMakeLists.txt
  git commit -m "core: 增加 FRP Runtime 类型边界"
  ```

### Task 3: 严格解析资源清单并校验 SHA-256、PE x64 和版本

**Files:**
- Create: `include/rmt/platform/sha256.h`
- Create: `src/platform/windows_sha256.cpp`
- Create: `include/rmt/platform/pe_image_inspector.h`
- Create: `src/platform/pe_image_inspector.cpp`
- Create: `include/rmt/frp/frp_manifest.h`
- Create: `src/frp/frp_manifest.cpp`
- Create: `include/rmt/frp/frp_binary_verifier.h`
- Create: `src/frp/frp_binary_verifier.cpp`
- Create: `tests/unit/frp_manifest_test.cpp`
- Create: `tests/unit/frp_binary_verifier_test.cpp`
- Create: `tests/data/frp_manifest_valid.json`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: `Sha256Digest`、`sha256_bytes()`、`sha256_file()`、`sha256_hex()`。
- Produces: `PeImageInspector::inspect(path) -> FrpResult<PeImageInfo>`，首版只接受 `machine == 0x8664`。
- Produces: `parse_frp_manifest(json, required_binary_set)`、`FrpManifest::runtime_directory_name()`。
- Produces: `IExecutableVersionProbe::probe(path, timeout)`、`FrpBinaryVerifier::verify(path, entry, expected_version)`。

- [ ] **Step 1: 添加严格清单解析测试数据**

  `tests/data/frp_manifest_valid.json` 使用固定 64 位小写十六进制 hash 和两个文件条目。测试必须覆盖：正确清单、重复 kind、未知字段、错误 schema、错误 commit 长度、非小写 hash、size 为 0、resource ID 重复、文件名包含路径、RemoteE 清单缺 frpc、RemoteS 清单混入 frpc、bundle hash 重算不匹配。

  角色要求固定为：RemoteM=`{frpc,frps}`、RemoteS=`{frps}`、RemoteE=`{frpc}`。测试清单按角色裁剪后各自拥有独立 `bundle_sha256`。

- [ ] **Step 2: 添加 SHA/PE/版本校验失败测试**

  在临时目录写入字节 `abc`，断言 SHA-256 为：

  ```text
  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  ```

  用测试 helper 生成最小 DOS header + `PE\0\0` + COFF header，分别设置 machine `0x8664` 和 `0x014c`，断言只接受 x64。用 fake `IExecutableVersionProbe` 返回 `0.69.0`，断言 `VersionMismatch`；返回 `0.69.1\r\n` 时 trim 后通过。

- [ ] **Step 3: 运行测试并确认接口缺失**

  Run: `cmake --build --preset dev-mingw --target frp_manifest_test frp_binary_verifier_test`

- [ ] **Step 4: 用 Windows BCrypt 实现流式 SHA-256**

  `sha256_file()` 每次最多读取 1 MiB，不把 FRP EXE 整体读入内存；所有 BCrypt/File IO 错误返回 `IoError` 和 native code。`CMakeLists.txt` 给 `rmt_core` 增加 `bcrypt`，不得引入 OpenSSL 或 shell `certutil`。

- [ ] **Step 5: 实现有边界检查的 PE 解析**

  在读取 `e_lfanew`、PE signature 和 COFF machine 前检查文件长度、偏移溢出和最大允许偏移（1 MiB）。拒绝 DOS/PE magic 错误、截断文件和非 `IMAGE_FILE_MACHINE_AMD64`。

- [ ] **Step 6: 实现清单 parser 和二进制 verifier**

  parser 复用 `parse_json()`，逐字段拒绝未知/重复/缺失值；重算 bundle hash。verifier 顺序固定为：文件存在和大小 → SHA-256 → PE x64 → `--version`。版本探针是注入接口，本任务用 fake；真实 Win32 探针在 Task 10 接入。hash/PE 未通过时绝不能调用版本探针。

- [ ] **Step 7: 运行测试**

  Run: `ctest --test-dir build -R "^(frp_manifest|frp_binary_verifier)_test$" --output-on-failure`

- [ ] **Step 8: 提交校验链**

  ```text
  git add include/rmt/platform include/rmt/frp src/platform src/frp tests/unit/frp_manifest_test.cpp tests/unit/frp_binary_verifier_test.cpp tests/data/frp_manifest_valid.json CMakeLists.txt
  git commit -m "core: 增加 FRP 二进制信任校验"
  ```

### Task 4: 建立产品私有目录和安全路径边界

**Files:**
- Create: `include/rmt/frp/runtime_layout.h`
- Create: `src/frp/runtime_layout.cpp`
- Create: `include/rmt/platform/local_app_data.h`
- Create: `src/platform/windows_local_app_data.cpp`
- Create: `tests/unit/runtime_layout_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: `RuntimeLayoutProvider::create(ProductKind, optional<path> root_override)`。
- Produces: `RuntimePaths { product_root, runtime_root, state_root, runtime_state_root, logs_root }`。
- Produces: `runtime_version_dir(manifest)`、`instance_state_dir(instance_id)`、`ensure_directories()`。

- [ ] **Step 1: 添加目录布局和路径逃逸失败测试**

  使用测试根 `<temp>/localappdata`，逐一断言：

  ```text
  <root>/RemoteM/runtime
  <root>/RemoteM/state
  <root>/RemoteM/runtime-state
  <root>/RemoteM/logs
  <root>/RemoteM/runtime/0.69.1_<64-char-bundle-hash>
  <root>/RemoteM/runtime-state/direct-frps
  ```

  `instance_id` 只允许 `[A-Za-z0-9._-]{1,128}`；`..`、斜杠、反斜杠、冒号、空值和 129 字符必须返回 `InvalidArgument`。测试 override 下只断言绝对路径和 containment；另调用生产 Known Folder provider，断言其根目录不是 `current_path()`、EXE 目录或 `temp_directory_path()`。

  在 Windows 读取 `state/`、`runtime-state/` 的 security descriptor，断言 DACL 不向 `Everyone`/`Users` 授予读权限，当前用户和 SYSTEM 可读写。

- [ ] **Step 2: 运行测试并确认因布局接口不存在而失败**

  Run: `cmake --build --preset dev-mingw --target runtime_layout_test`

- [ ] **Step 3: 实现 Known Folder 获取和测试覆盖入口**

  生产路径必须通过 `SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, ...)` 获取，不直接信任 `%LOCALAPPDATA%` 环境变量。`root_override` 只在显式构造 provider 时使用，产品默认构造不接受 GUI/配置输入。

- [ ] **Step 4: 实现目录创建和 canonical containment 检查**

  创建目录后取得规范绝对路径，检查每个子路径仍在 `product_root` 下；遇到 reparse point/symlink 时返回 `IoError`。`state/` 和 `runtime-state/` 显式设置为当前用户与 SYSTEM 可访问的保护 DACL，避免继承宽泛读取权限；`logs/` 按用户选择策略创建。本阶段不提升权限、不写 Program Files。

- [ ] **Step 5: 运行测试**

  Run: `ctest --test-dir build -R "^runtime_layout_test$" --output-on-failure`

- [ ] **Step 6: 提交目录布局**

  ```text
  git add include/rmt/frp/runtime_layout.h include/rmt/platform/local_app_data.h src/frp/runtime_layout.cpp src/platform/windows_local_app_data.cpp tests/unit/runtime_layout_test.cpp CMakeLists.txt
  git commit -m "core: 建立三端产品私有运行目录"
  ```

### Task 5: 实现内嵌默认值、私有状态、DPAPI secret 和旧配置迁移

**Files:**
- Create: `include/rmt/common/base64.h`
- Create: `src/common/base64.cpp`
- Create: `include/rmt/platform/secure_random.h`
- Create: `src/platform/windows_secure_random.cpp`
- Create: `include/rmt/platform/atomic_file_writer.h`
- Create: `src/platform/windows_atomic_file_writer.cpp`
- Create: `include/rmt/frp/runtime_secret_material.h`
- Create: `src/frp/runtime_secret_material.cpp`
- Create: `include/rmt/frp/product_state_store.h`
- Create: `src/frp/product_state_store.cpp`
- Create: `tests/unit/base64_test.cpp`
- Create: `tests/unit/runtime_secret_material_test.cpp`
- Create: `tests/unit/product_state_store_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: strict RFC 4648 Base64 encode/decode（有 padding，不接受空白/宽松字符）。
- Produces: `SecureRandom::fill()`、每次启动随机 `FrpLocalAdminCredentials`、进程生命周期持有的 `PrivateRuntimeSecretFile`。
- Produces: `IAtomicFileWriter::write(path, bytes)` 和 Windows `FlushFileBuffers + MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)` 实现。
- Produces: `ProductStateStore::load()`、`save(json)`、`StateSecretCodec::protect_to_json()`、`unprotect_from_json()`。

  本地临时凭证接口固定为：

  ```cpp
  struct FrpLocalAdminCredentials { std::string user, password; };
  FrpResult<FrpLocalAdminCredentials> generate_local_admin_credentials(
      platform::SecureRandom& random);

  class PrivateRuntimeSecretFile {
  public:
      static FrpResult<PrivateRuntimeSecretFile> create(
          const RuntimePaths&, std::string_view instance_id,
          std::string_view file_name, const std::uint8_t* data, std::size_t len);
      const std::filesystem::path& path() const noexcept;
      ~PrivateRuntimeSecretFile();
  };
  ```

  精确类型：

  ```cpp
  enum class StateOrigin { EmbeddedDefaults, PrivateState, MigratedLegacy };

  using ProductStateValidator =
      std::function<FrpResult<FrpSuccess>(const config::JsonValue&)>;

  struct ProductStateDescriptor {
      std::string file_name;
      int schema_version = 1;
      std::string embedded_default_json;
      std::vector<std::filesystem::path> legacy_candidates;
      ProductStateValidator validate;
  };

  struct LoadedProductState {
      config::JsonValue value;
      std::string canonical_json;
      StateOrigin origin;
  };
  ```

- [ ] **Step 1: 添加 Base64 和 DPAPI secret 失败测试**

  Base64 覆盖 RFC 4648 标准向量、坏 padding、非法字符和截断。Windows 测试用 `DpapiSecretStore` 保护 `runtime-admin-password-123`，断言返回 JSON 只含 `kind="dpapi"` 与 Base64 blob，文件/JSON 中不出现明文，随后可无损解密。错误 store kind 不得回退到 `DevFileSecretStore`。

- [ ] **Step 2: 添加状态来源、保存和迁移测试**

  覆盖：

  1. 私有 state 不存在时加载内嵌默认值，但不在 EXE 目录生成文件；
  2. `save()` 严格解析并调用 validator，非法 JSON/未知 schema 不覆盖旧文件；
  3. 私有 state 存在但损坏时返回 `JsonInvalid`，不得静默回退默认值；
  4. 首次迁移只读取允许的 legacy 候选，验证后写入 `state/`，原文件不修改，并在 `state/migration-backups/<name>.<sha256>.bak` 留恢复副本；
  5. 私有 state 已存在时绝不再次导入 legacy；
  6. 临时写入、flush 或 replace 任一步失败时保留原状态。

  `runtime_secret_material_test` 另断言连续生成的 Admin 用户名/密码不同，分别至少含 128/256 bit 随机量；字符集可安全放入 FRP 环境变量。`PrivateRuntimeSecretFile` 只在绝对 `runtime-state/` 子路径创建 token 文件，DACL 只允许当前用户和 SYSTEM 读取，RAII 对象销毁后删除文件；错误和日志不含 secret。

- [ ] **Step 3: 运行测试并确认失败**

  Run: `cmake --build --preset dev-mingw --target base64_test runtime_secret_material_test product_state_store_test`

- [ ] **Step 4: 实现严格 Base64、Windows 原子写和状态仓储**

  `SecureRandom` 使用 `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)`，失败时硬错误，绝不退回 `rand()`。`ProductStateStore` 不懂 RemoteM/S/E 的业务字段，只通过 descriptor validator 执行 schema。它用 `write_json()` 产生 canonical JSON，不接受调用方绕过 parser 写原始文件。迁移 backup 名使用源字节 SHA-256，确保重复运行幂等。

  `StateSecretCodec` 的 JSON 结构固定为：

  ```json
  {"kind":"dpapi","blob":"<base64>"}
  ```

  生产构造必须注入 `DpapiSecretStore`；`DevFileSecretStore` 只允许单元测试显式传入，不能自动降级。

- [ ] **Step 5: 运行测试**

  Run: `ctest --test-dir build -R "^(base64|runtime_secret_material|product_state_store|secret_store)_test$" --output-on-failure`

- [ ] **Step 6: 提交私有状态层**

  ```text
  git add include/rmt/common/base64.h src/common/base64.cpp include/rmt/platform/secure_random.h src/platform/windows_secure_random.cpp include/rmt/platform/atomic_file_writer.h src/platform/windows_atomic_file_writer.cpp include/rmt/frp/runtime_secret_material.h src/frp/runtime_secret_material.cpp include/rmt/frp/product_state_store.h src/frp/product_state_store.cpp tests/unit/base64_test.cpp tests/unit/runtime_secret_material_test.cpp tests/unit/product_state_store_test.cpp CMakeLists.txt
  git commit -m "core: 增加产品私有状态与 DPAPI 存储"
  ```

### Task 6: 内嵌资源、并发安全释放、篡改修复和旧版本清理

**Files:**
- Create: `include/rmt/frp/frp_resource_ids.h`
- Create: `include/rmt/frp/embedded_resource_source.h`
- Create: `include/rmt/platform/win32_resource_source.h`
- Create: `src/platform/win32_resource_source.cpp`
- Create: `include/rmt/platform/named_mutex.h`
- Create: `src/platform/windows_named_mutex.cpp`
- Create: `include/rmt/frp/runtime_file_ops.h`
- Create: `src/platform/windows_runtime_file_ops.cpp`
- Create: `include/rmt/frp/embedded_runtime_manager.h`
- Create: `src/frp/embedded_runtime_manager.cpp`
- Create: `cmake/EmbedFrpRuntime.cmake`
- Create: `tests/unit/embedded_runtime_manager_test.cpp`
- Create: `tests/helpers/fake_runtime_file_ops.h`
- Create: `tests/integration/win32_resource_source_test.cpp`
- Create: `tests/data/embedded_resource_fixture.txt`
- Create: `tests/data/embedded_resource_fixture.rc.in`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces resource IDs: manifest `50100`、defaults `50101`、third-party notices `50102`、frpc `50110`、frps `50111`。
- Produces: `IEmbeddedResourceSource::load(resource_id) -> FrpResult<EmbeddedResourceView>`。
- Produces: `EmbeddedRuntimeManager::prepare(ProductKind) -> FrpResult<PreparedRuntime>`。
- Produces: `cleanup_inactive_versions(active_runtime_dirs, retain_count=2)`。
- Produces CMake function: `rmt_embed_frp_runtime(TARGET <t> ROLE RemoteM|RemoteS|RemoteE BUNDLE_DIR <dir> DEFAULTS <json>)`。

  `PreparedRuntime` 精确字段：

  ```cpp
  struct PreparedRuntimeFile {
      FrpBinaryKind kind;
      std::filesystem::path absolute_path;
      bool extracted;
      bool repaired;
  };
  struct PreparedRuntime {
      FrpManifest manifest;
      std::filesystem::path runtime_directory;
      std::vector<PreparedRuntimeFile> files;
  };
  ```

- [ ] **Step 1: 添加 fake resource 的释放/篡改/并发测试**

  fake source 持有稳定字节缓冲，fake verifier 记录调用，fake runtime file ops 可精确模拟 reparse point、占用和删除错误。测试覆盖：

  - 首次 prepare 先写同目录随机临时名，flush、校验后原子 rename；最终目录只含清单声明文件；
  - 第二次 prepare 不重写，仍逐次执行 hash/PE/version 校验；
  - 资源字节自身不匹配清单时返回 `HashMismatch`；
  - 已释放文件被改写时，不调用版本探针执行坏文件，先从已验证资源原子修复，再验证新文件，`repaired=true`；
  - 两线程同时 prepare 同一 bundle 都成功，最终只有一份完整文件，无 `.tmp.*`；
  - RemoteE 不释放 frps，RemoteS 不释放 frpc，RemoteM 两者都释放；
  - 旧目录清理保留当前目录、传入 active 集合和最近两个 inactive 版本；
  - 含 reparse point、路径越界、正在使用的目录不删除。

- [ ] **Step 2: 添加真实 Win32 RCDATA 读取测试**

  `win32_resource_source_test.exe` 通过 `.rc.in` 内嵌 `embedded_resource_fixture.txt`，断言资源长度和 SHA-256 与源文件相同。该测试不依赖真实 FRP 二进制，默认构建即可运行。

- [ ] **Step 3: 运行测试并确认接口不存在**

  Run: `cmake --build --preset dev-mingw --target embedded_runtime_manager_test win32_resource_source_test`

- [ ] **Step 4: 实现 Win32 resource source 和产品级 named mutex**

  resource source 使用 `FindResourceW/LoadResource/SizeofResource/LockResource`，只返回只读 view；错误不回退外部文件。mutex 固定为跨版本、跨 Windows session 的 `Global\\RemoteM.FRP.Runtime.<current-user-sid-hash>`（S/E 同理），安全描述符只允许当前用户和 SYSTEM；不得把 bundle hash 放进 mutex 名，否则升级时两个版本会绕过互斥。等待上限 10 秒，abandoned mutex 作为警告后继续校验，超时返回 `IoError`。

- [ ] **Step 5: 实现安全释放与清理**

  `prepare()` 顺序：获取 mutex → 解析/验证内嵌清单 → 验证内嵌 payload hash/size/PE → 创建版本目录 → 验证或原子释放每个文件 → 调用完整 binary verifier → 返回绝对路径。文件/目录检查通过 `IRuntimeFileOps` 注入；生产实现使用 Win32 handle 查询最终路径和 `FILE_ATTRIBUTE_REPARSE_POINT`。清理前 canonicalize，每个候选必须是 `runtime_root` 的直接子目录且不是 reparse point；删除操作不得接收调用方任意路径。

- [ ] **Step 6: 实现 CMake 资源生成函数**

  函数必须校验 bundle 清单存在、角色所需文件齐全，并生成只引用绝对构建输入路径的 `.rc`。每个角色同时内嵌由 `docs/THIRD_PARTY.md` 和上游 LICENSE/NOTICE 状态生成的 third-party notices 资源，供未来 About 界面展示；上游没有 NOTICE 文件时明确写“upstream has no NOTICE file”，不得伪造。默认 C++ build 只定义函数，不触发 Go 构建；只有调用者显式设置 `RMT_FRP_BUNDLE_DIR` 并调用函数时才嵌入真实 FRP。

  Task 6 不提前生成角色裁剪清单或重算裁剪后的 bundle hash：传入的 manifest 必须已经与 `ROLE` 的精确二进制集合一致。Task 1 生成的完整 bundle 可直接用于 RemoteM；将该完整清单用于 RemoteS/RemoteE 必须配置失败。真实 bundle 的自动角色裁剪与 hash 重算仍由 Task 11 实现。

- [ ] **Step 7: 运行测试**

  Run: `ctest --test-dir build -R "^(embedded_runtime_manager|win32_resource_source)_test$" --output-on-failure`

- [ ] **Step 8: 提交资源运行时**

  ```text
  git add include/rmt/frp include/rmt/platform src/frp src/platform cmake/EmbedFrpRuntime.cmake tests/helpers/fake_runtime_file_ops.h tests/unit/embedded_runtime_manager_test.cpp tests/integration/win32_resource_source_test.cpp tests/data/embedded_resource_fixture.txt tests/data/embedded_resource_fixture.rc.in CMakeLists.txt
  git commit -m "core: 实现 FRP 内嵌运行时安全释放"
  ```

### Task 7: 生成受控 FRP TOML 和类型化 TCP/STCP Store 载荷

**Files:**
- Create: `include/rmt/frp/frp_config_generator.h`
- Create: `src/frp/frp_config_generator.cpp`
- Create: `include/rmt/frp/frp_store_models.h`
- Create: `src/frp/frp_store_models.cpp`
- Create: `tests/unit/frp_config_generator_test.cpp`
- Create: `tests/unit/frp_store_models_test.cpp`
- Create: `tests/data/frpc_base_golden.toml`
- Create: `tests/data/frps_base_golden.toml`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Produces: `FrpConfigGenerator::generate_frpc(const FrpcBaseConfig&)`、`generate_frps(const FrpsBaseConfig&)`。
- Produces: `make_tcp_proxy_definition()`、`make_stcp_proxy_definition()`、`make_stcp_visitor_definition()`。
- Consumes only typed structs; no API accepts raw TOML、raw JSON fragment 或任意命令行参数。

  配置类型固定为：

  ```cpp
  struct ClientTlsFiles {
      std::filesystem::path trusted_ca_file;
      std::filesystem::path cert_file;
      std::filesystem::path key_file;
      std::string server_name;
  };
  struct ServerTlsFiles {
      std::filesystem::path trusted_ca_file;
      std::filesystem::path cert_file;
      std::filesystem::path key_file;
  };

  struct FrpcBaseConfig {
      std::string server_addr;
      std::uint16_t server_port;
      std::string user;
      std::filesystem::path auth_token_file;
      std::uint16_t admin_port;
      std::filesystem::path store_file;
      ClientTlsFiles tls_files;
  };

  struct FrpsBaseConfig {
      std::string bind_addr;
      std::uint16_t bind_port;
      std::string proxy_bind_addr;
      std::filesystem::path auth_token_file;
      std::optional<std::uint16_t> local_admin_port;
      ServerTlsFiles tls_files;
  };
  ```

  Admin 用户名/密码不作为 struct 明文传入；TOML 固定引用环境变量 `RMT_FRP_ADMIN_USER`、`RMT_FRP_ADMIN_PASSWORD`。认证 token 只通过绝对 `auth.tokenSource.file.path` 引用。

  Store 载荷类型固定为：

  ```cpp
  struct TcpProxyStoreSpec {
      std::string name, mapping_id, local_ip = "127.0.0.1";
      std::uint16_t local_port;
      std::uint16_t remote_port;  // 0 只允许 Direct 内部分配场景
      bool enabled = true;
  };
  struct StcpProxyStoreSpec {
      std::string name, mapping_id, local_ip = "127.0.0.1";
      std::uint16_t local_port;
      std::string secret_key;
      std::vector<std::string> allow_users;
      bool enabled = true;
  };
  struct StcpVisitorStoreSpec {
      std::string name, server_name, secret_key;
      std::string bind_addr = "127.0.0.1";
      std::uint16_t bind_port;
      bool enabled = true;
  };
  using FrpProxyDefinition =
      std::variant<TcpProxyStoreSpec, StcpProxyStoreSpec>;
  using FrpVisitorDefinition = StcpVisitorStoreSpec;
  ```

- [ ] **Step 1: 添加 frpc/frps golden 测试**

  `frpc_base_golden.toml` 至少精确包含：

  ```toml
  serverAddr = "relay.example.test"
  serverPort = 7000
  user = "tenant.device"
  loginFailExit = false
  log.to = "console"
  log.level = "info"
  log.disablePrintColor = true
  transport.protocol = "tcp"
  transport.wireProtocol = "v2"
  transport.tls.enable = true
  webServer.addr = "127.0.0.1"
  webServer.port = 17400
  webServer.user = "{{ .Envs.RMT_FRP_ADMIN_USER }}"
  webServer.password = "{{ .Envs.RMT_FRP_ADMIN_PASSWORD }}"
  auth.method = "token"
  auth.tokenSource.type = "file"
  auth.tokenSource.file.path = "C:\\runtime-state\\auth.token"
  store.path = "C:\\runtime-state\\store.json"
  ```

  所有配置都必须输出 CA/cert/key 绝对路径；缺任意文件时返回 `InvalidArgument`，不提供“关闭校验”或“允许自签名但无 CA”的公共开关。集成测试使用只嵌入测试 EXE 的固定测试 CA/证书，产品构建不得引用这些测试资源。

  `frps_base_golden.toml` 必须包含 `bindAddr`、可配置 `bindPort`、`proxyBindAddr="127.0.0.1"`、`transport.tls.force=true`、console log、token source；本机管理端存在时只能是 `webServer.addr="127.0.0.1"`。

- [ ] **Step 2: 添加禁止能力和注入测试**

  断言 RemoteS 配置完全不含以下键：

  ```text
  kcpBindPort, quicBindPort, vhostHTTPPort, vhostHTTPSPort,
  tcpmuxHTTPConnectPort, sshTunnelGateway, virtualNet, dashboard
  ```

  host/user/path 中的换行、NUL、TOML 控制字符、相对 token/store 路径、非 1～65535 端口必须失败。显式 transport 为 `udp` 等值必须返回 `UnsupportedCapability`。

- [ ] **Step 3: 添加 Store payload 精确结构测试**

  断言 deterministic JSON 分别为：

  ```json
  {"name":"rme.dev01.map01","type":"tcp","tcp":{"localIP":"127.0.0.1","localPort":31001,"remotePort":0,"enabled":true,"annotations":{"rmt.mapping_id":"map01"}}}
  ```

  ```json
  {"name":"rme.dev01.map01","type":"stcp","stcp":{"localIP":"127.0.0.1","localPort":31001,"secretKey":"test-secret","allowUsers":["tenant.manager01"],"enabled":true,"annotations":{"rmt.mapping_id":"map01"}}}
  ```

  ```json
  {"name":"rmm.manager01.map01","type":"stcp","stcp":{"serverName":"rme.dev01.map01","secretKey":"test-secret","bindAddr":"127.0.0.1","bindPort":32001,"enabled":true}}
  ```

  这些值只用于单元测试。生产 secret 由子项目 2 派生；builder 不记录、缓存或返回包含 secret 的错误消息。

- [ ] **Step 4: 运行测试并确认当前失败**

  Run: `cmake --build --preset dev-mingw --target frp_config_generator_test frp_store_models_test`

- [ ] **Step 5: 实现严格 TOML quoting 和类型化模型**

  TOML writer 只实现当前允许的 key/value 类型，不实现通用 raw table 注入。所有路径要求绝对，Windows `\`、引号和控制字符按 TOML basic string 规则转义。proxy/visitor name 限制为 `[A-Za-z0-9._-]{1,128}`；top-level `type` 必须与唯一的 `tcp`/`stcp` block 一致。

- [ ] **Step 6: 使用真实 FRP verify 校验 golden（有 bundle 时）**

  Run: `build/frp/windows-amd64/frpc.exe verify -c build/test-output/frpc-base.toml`

  Run: `build/frp/windows-amd64/frps.exe verify -c build/test-output/frps-base.toml`

  生成测试文件只能放 `build/test-output/`，不得写源码树或 `dist/`。没有真实 bundle 时该集成测试显示 `SKIP`，单元测试仍必须通过。

- [ ] **Step 7: 运行测试**

  Run: `ctest --test-dir build -R "^(frp_config_generator|frp_store_models|frp_config_verify)_test$" --output-on-failure`

- [ ] **Step 8: 提交配置生成器**

  ```text
  git add include/rmt/frp/frp_config_generator.h include/rmt/frp/frp_store_models.h src/frp/frp_config_generator.cpp src/frp/frp_store_models.cpp tests/unit/frp_config_generator_test.cpp tests/unit/frp_store_models_test.cpp tests/data/frpc_base_golden.toml tests/data/frps_base_golden.toml CMakeLists.txt
  git commit -m "core: 增加受控 FRP 配置与 Store 模型"
  ```

### Task 8: 实现仅回环的 HTTP transport 和 FrpAdminClient

**Files:**
- Create: `include/rmt/frp/http_transport.h`
- Create: `include/rmt/frp/asio_loopback_http_transport.h`
- Create: `src/frp/asio_loopback_http_transport.cpp`
- Create: `include/rmt/frp/frp_admin_client.h`
- Create: `src/frp/frp_admin_client.cpp`
- Create: `tests/helpers/fake_http_transport.h`
- Create: `tests/helpers/loopback_http_fixture.h`
- Create: `tests/unit/frp_admin_client_test.cpp`
- Create: `tests/integration/asio_loopback_http_transport_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**

  ```cpp
  struct HttpRequest {
      std::string method;
      std::string target;
      std::vector<std::pair<std::string, std::string>> headers;
      std::string body;
      std::chrono::milliseconds timeout{3000};
  };
  struct HttpResponse { int status; std::string body; };

  class IHttpTransport {
  public:
      virtual ~IHttpTransport() = default;
      virtual FrpResult<HttpResponse> request(const HttpRequest&) = 0;
  };

  struct FrpAdminEndpoint {
      std::string host = "127.0.0.1";
      std::uint16_t port;
      std::string user;
      std::string password;
      std::chrono::milliseconds timeout{3000};
  };
  ```

  `FrpAdminClient` 公开接口固定为：

  ```cpp
  FrpResult<FrpSuccess> health();
  FrpResult<config::JsonValue> status();
  FrpResult<FrpSuccess> stop();
  FrpResult<config::JsonValue> list_proxies();
  FrpResult<config::JsonValue> get_proxy(std::string_view name);
  FrpResult<config::JsonValue> create_proxy(const FrpProxyDefinition& value);
  FrpResult<config::JsonValue> update_proxy(
      std::string_view name, const FrpProxyDefinition& value);
  FrpResult<FrpSuccess> delete_proxy(std::string_view name);
  FrpResult<config::JsonValue> list_visitors();
  FrpResult<config::JsonValue> get_visitor(std::string_view name);
  FrpResult<config::JsonValue> create_visitor(const FrpVisitorDefinition& value);
  FrpResult<config::JsonValue> update_visitor(
      std::string_view name, const FrpVisitorDefinition& value);
  FrpResult<FrpSuccess> delete_visitor(std::string_view name);
  ```

- [ ] **Step 1: 用 fake transport 添加请求契约测试**

  精确断言方法/路径：

  ```text
  GET    /healthz
  GET    /api/status
  POST   /api/stop
  GET    /api/store/proxies
  POST   /api/store/proxies
  GET    /api/store/proxies/{name}
  PUT    /api/store/proxies/{name}
  DELETE /api/store/proxies/{name}
  GET/POST/GET/PUT/DELETE 对 visitors 使用同构路径
  ```

  `/healthz` 不带 Authorization；所有 `/api/*` 带 `Authorization: Basic <base64(user:password)>`、`Content-Type: application/json`（有 body 时）和 `Accept: application/json`。name 先通过严格命名校验，不接受 `/`、`%2f`、`..` 或控制字符。

- [ ] **Step 2: 添加状态码、JSON shape 和 secret-safe 错误测试**

  映射固定为：400→`InvalidArgument`、401→`HttpUnauthorized`、404→`HttpNotFound`（body 明示 store disabled 时为 `StoreDisabled`）、409→`HttpConflict`、其他 4xx/5xx→`FrpRejected`。错误保存 status 和最多 512 字节的净化摘要，不得回显请求 body、Authorization 或 password。

  list 只接受 `{"proxies":[...]}` / `{"visitors":[...]}`；status 只接受“type → status array”的对象，单项字段为 `name,type,status,err,local_addr,plugin,remote_addr,source`。重复 key、尾随字符、错误类型必须返回 `JsonInvalid`。

- [ ] **Step 3: 添加真实 loopback HTTP framing 测试**

  fixture 在 `127.0.0.1:0` 启动一次性 server，覆盖 `Content-Length`、chunked body、连接关闭、header 超过 64 KiB、body 超过 1 MiB、慢响应超时、截断 body、非 HTTP 状态行。另断言 endpoint host 为 `localhost`、`0.0.0.0`、`::1` 或域名时构造失败；首版只允许字面量 `127.0.0.1`。

- [ ] **Step 4: 运行测试并确认缺失接口**

  Run: `cmake --build --preset dev-mingw --target frp_admin_client_test asio_loopback_http_transport_test`

- [ ] **Step 5: 实现 Asio transport**

  每次请求新建 TCP socket，显式连接 `127.0.0.1`，发送 HTTP/1.1 `Host: 127.0.0.1:<port>` 和 `Connection: close`。读/写/连接共享一个总 deadline；支持 `Content-Length` 和标准 chunked 编码，拒绝重定向、gzip、无限 header/body。同步接口只能从 Runtime worker 线程调用，头文件注释明确禁止 GUI 线程直接调用。

- [ ] **Step 6: 实现 Admin/Store client**

  body 由 Task 7 model builder 和 `write_json()` 产生。update 要求 URL name 与 payload name 一致；delete 只把 2xx 视为成功。`stop()` 调用 `POST /api/stop`，供 Task 10 的 frpc graceful stop hook 使用。

- [ ] **Step 7: 运行测试**

  Run: `ctest --test-dir build -R "^(frp_admin_client|asio_loopback_http_transport)_test$" --output-on-failure`

- [ ] **Step 8: 提交 Store API 客户端**

  ```text
  git add include/rmt/frp src/frp tests/helpers/fake_http_transport.h tests/helpers/loopback_http_fixture.h tests/unit/frp_admin_client_test.cpp tests/integration/asio_loopback_http_transport_test.cpp CMakeLists.txt
  git commit -m "core: 实现本机 FRP Store API 客户端"
  ```

### Task 9: 实现有界 GUI 日志路由、脱敏、轮转和强制审计状态

**Files:**
- Create: `include/rmt/frp/ui_log_router.h`
- Create: `src/frp/ui_log_router.cpp`
- Create: `include/rmt/platform/rotating_file_sink.h`
- Create: `src/platform/windows_rotating_file_sink.cpp`
- Create: `include/rmt/frp/security_audit_sink.h`
- Create: `src/frp/security_audit_sink.cpp`
- Create: `tests/helpers/fake_log_file_sink.h`
- Create: `tests/unit/ui_log_router_test.cpp`
- Create: `tests/unit/security_audit_sink_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**

  ```cpp
  enum class LogComponent { Product, Frpc, Frps, Audit };
  struct LogContext {
      std::string device_id, mapping_id, request_id, route, error_code;
  };
  struct RuntimeLogEntry {
      std::uint64_t sequence = 0;
      std::chrono::system_clock::time_point timestamp;
      common::LogLevel level;
      LogComponent component;
      LogContext context;
      std::string message;
  };

  class UiLogRouter {
  public:
      void set_ui_sink(std::function<void(const RuntimeLogEntry&)>);
      FrpResult<FrpSuccess> configure_detailed_files(FileLogOptions);
      void register_sensitive_value(std::string secret);
      void route(RuntimeLogEntry entry) noexcept;
      std::vector<RuntimeLogEntry> snapshot() const;
  };
  ```

  默认 GUI ring 限制为 1000 条且总 UTF-8 message 不超过 1 MiB，先到任一上限就丢最旧项。详细文件默认 5 MiB、保留 3 份；产品和 FRP 分别写 `product.log`、`frp.log`。审计写 `audit.log`。

- [ ] **Step 1: 添加 ring、线程安全和 GUI callback 测试**

  写入 1200 条后只保留最新 1000；单条超大消息截断到 64 KiB并加 `[truncated]`；四线程并发 route 不崩溃、顺序以最终 timestamp/sequence 稳定。GUI sink 在锁外调用，sink 抛异常不能传出。

- [ ] **Step 2: 添加脱敏和文件策略测试**

  注册 `admin-password-xyz`、`token-abc`、`stcp-secret`，向产品日志和模拟 FRP stdout/stderr 写入包含这些值的 TOML/JSON/普通文本，断言 GUI snapshot、`product.log`、`frp.log` 都只出现 `[REDACTED]`。额外识别 `password=...`、`token=...`、`secretKey=...` 的键值格式。禁止把整个 Store request body写入日志。

  fake file sink 覆盖：M/E 文件输出关闭仍保留 GUI；可选文件打开失败返回错误并向 GUI 告警但继续工作；轮转严格保留 `.1`～`.3`；关闭文件输出后不再写磁盘。

- [ ] **Step 3: 添加 RemoteS 最小审计测试**

  `SecurityAuditSink::initialize(required=true)` 写目录失败时返回 `AuditUnavailable` 且 `audit_ready()==false`；成功后为 true。详细日志失败不改变 audit readiness。审计项只允许登录主体、操作、结果、时间、设备/映射/request ID，不接受任意业务 payload 字段。

- [ ] **Step 4: 运行测试并确认缺失接口**

  Run: `cmake --build --preset dev-mingw --target ui_log_router_test security_audit_sink_test`

- [ ] **Step 5: 实现有界路由、脱敏和 Win32 文件轮转**

  先在内存副本上脱敏，再同时送 GUI/文件；敏感值注册表不得被 snapshot 或错误消息暴露。文件 sink 使用 UTF-8、逐条完整写入、flush error 上报，rotation 只操作配置目录内固定文件名，不接受 caller 任意删除路径。

- [ ] **Step 6: 连接现有 `common::Logger` sink adapter**

  提供 `make_common_logger_sink(LogComponent)`，让现有 Logger 可路由到新层；本任务不修改两个 legacy GUI 的默认行为，也不把新日志功能误报为旧产品已支持。

- [ ] **Step 7: 运行测试**

  Run: `ctest --test-dir build -R "^(ui_log_router|security_audit_sink|log)_test$" --output-on-failure`

- [ ] **Step 8: 提交日志基础**

  ```text
  git add include/rmt/frp include/rmt/platform src/frp src/platform tests/helpers/fake_log_file_sink.h tests/unit/ui_log_router_test.cpp tests/unit/security_audit_sink_test.cpp CMakeLists.txt
  git commit -m "core: 增加 FRP 日志路由与审计基础"
  ```

### Task 10: 实现 Win32 子进程、Job Object、输出捕获、退避与熔断

**Files:**
- Create: `include/rmt/frp/frp_restart_policy.h`
- Create: `src/frp/frp_restart_policy.cpp`
- Create: `include/rmt/frp/process_backend.h`
- Create: `include/rmt/platform/win32_process_backend.h`
- Create: `src/platform/win32_process_backend.cpp`
- Create: `include/rmt/frp/frp_process_supervisor.h`
- Create: `src/frp/frp_process_supervisor.cpp`
- Create: `include/rmt/platform/win32_executable_version_probe.h`
- Create: `src/platform/win32_executable_version_probe.cpp`
- Create: `tests/helpers/fake_process_backend.h`
- Create: `tests/helpers/fake_runtime_scheduler.h`
- Create: `tests/helpers/child_process_fixture.cpp`
- Create: `tests/unit/frp_restart_policy_test.cpp`
- Create: `tests/unit/frp_process_supervisor_test.cpp`
- Create: `tests/integration/win32_process_backend_test.cpp`
- Modify: `CMakeLists.txt`

**Interfaces:**

  ```cpp
  enum class FrpProcessState {
      Stopped, Starting, Running, Backoff, CircuitOpen, Stopping, Faulted
  };
  struct ProcessLaunchSpec {
      std::filesystem::path executable;
      std::vector<std::wstring> arguments;
      std::filesystem::path working_directory;
      std::map<std::wstring, std::wstring> environment;
  };
  using ProcessHandle = std::uint64_t;

  class IProcessBackend {
  public:
      virtual FrpResult<ProcessHandle> start(
          const ProcessLaunchSpec&, OutputCallback, ExitCallback) = 0;
      virtual FrpResult<FrpSuccess> terminate(ProcessHandle, std::uint32_t code) = 0;
      virtual bool is_running(ProcessHandle) const = 0;
  };
  ```

  `FrpProcessSupervisor::start()` 接收已解析 manifest entry、绝对 EXE/config、环境和可选 `graceful_stop` callback；`stop()`、`restart()`、`state()`、`last_error()`、`set_event_sink()` 为公开 API。scheduler/clock/backend/verifier 全部构造注入。

- [ ] **Step 1: 添加纯 restart policy 测试**

  不用 sleep，fake clock 精确断言非预期退出后的 delay 为 `1s,2s,4s,8s`；60 秒窗口内第 5 次崩溃进入 `CircuitOpen`，不再调度。连续运行 120 秒后下一次崩溃从 1 秒重新开始；用户显式 `restart()` 清除熔断。预期 stop 的 exit 不计崩溃。

- [ ] **Step 2: 添加 supervisor 状态机测试**

  fake backend/scheduler 覆盖：

  - hash/version verifier 失败时 backend `start()` 从未调用；
  - 相对 EXE/config/cwd 和不合法 instance ID 被拒绝；
  - `Starting→Running→Backoff→Starting` 正确；
  - 一个实例同一时刻只允许一个 child；
  - stdout/stderr 逐行转成 `Frpc`/`Frps` log entry，64 KiB 行被截断；
  - `stop()` 先调用 graceful hook，2 秒后仍运行才 terminate；
  - stop 与 exit callback 竞态只完成一次；
  - destructor/host shutdown 终止所有受控 handle。

- [ ] **Step 3: 添加真实 Win32 backend 集成 fixture**

  `child_process_fixture.exe` 支持：输出 stdout/stderr、回显参数、等待、指定退出码、产生孙进程。测试断言：

  - 参数中空格/引号/尾部反斜线通过 Windows quoting 原样到达；
  - 子进程无可见窗口；
  - stdout/stderr 都被捕获；
  - 只继承显式 pipe handles，其他测试 handle 不继承；
  - 关闭 Job Object 后子进程和孙进程均在 3 秒内退出；
  - 父测试进程不会遗留 fixture 进程。

- [ ] **Step 4: 运行测试并确认当前失败**

  Run: `cmake --build --preset dev-mingw --target frp_restart_policy_test frp_process_supervisor_test win32_process_backend_test`

- [ ] **Step 5: 实现 Windows backend**

  使用 `CreateProcessW`、`STARTUPINFOEXW` 和 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 限制继承；flags 至少含 `CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED`。每个 supervisor host 创建产品级 Job Object并设置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`；所有 child 必须在恢复主线程前加入 Job。pipe reader 使用后台线程，退出时 join，不在 GUI 线程阻塞。

- [ ] **Step 6: 实现 supervisor、退避和停止语义**

  事件 callback 始终在注入 scheduler 上串行化。frpc 的 graceful hook 由 `FrpAdminClient::stop()` 提供；frps 或 Admin 不可达时等待 2 秒后只对该 handle 调用 `TerminateProcess`，不能误杀同一 RemoteM 中的另一个 FRP child，并记录“强制停止”元数据。只有父进程整体退出时才关闭产品级 Job Object，一次清理全部 child。崩溃退避上限 30 秒，熔断原因固定且 GUI 可稳定展示。

- [ ] **Step 7: 实现真实版本探针并接入 verifier**

  `Win32ExecutableVersionProbe` 复用受限进程启动/pipe 读取，执行受信 EXE `--version`，总超时 2 秒、输出上限 4 KiB，只接受 trim 后精确 `0.69.1`。版本探针仍在 SHA/PE 成功之后调用。

- [ ] **Step 8: 运行测试并检查无进程遗留**

  Run: `ctest --test-dir build -R "^(frp_restart_policy|frp_process_supervisor|win32_process_backend)_test$" --output-on-failure`

  Run: `Get-Process child_process_fixture -ErrorAction SilentlyContinue`

  Expected: 第二条无输出。

- [ ] **Step 9: 提交进程管理**

  ```text
  git add include/rmt/frp include/rmt/platform src/frp src/platform tests/helpers/fake_process_backend.h tests/helpers/fake_runtime_scheduler.h tests/helpers/child_process_fixture.cpp tests/unit/frp_restart_policy_test.cpp tests/unit/frp_process_supervisor_test.cpp tests/integration/win32_process_backend_test.cpp CMakeLists.txt
  git commit -m "core: 实现 FRP 受控子进程生命周期"
  ```

### Task 11: 用真实内嵌 FRP 完成单 EXE Runtime 集成验收

**Files:**
- Create: `tests/integration/frp_runtime_smoke_test.cpp`
- Create: `tests/helpers/runtime_test_ports.h`
- Create: `tests/data/runtime_defaults.json`
- Create: `tests/data/runtime_test_ca.pem`
- Create: `tests/data/runtime_test_server.crt`
- Create: `tests/data/runtime_test_server.key`
- Create: `tests/data/runtime_test_client.crt`
- Create: `tests/data/runtime_test_client.key`
- Modify: `cmake/EmbedFrpRuntime.cmake`
- Modify: `CMakeLists.txt`
- Modify: `CMakePresets.json`

**Interfaces:**
- Produces optional target `frp_runtime_smoke_test` when `RMT_FRP_BUNDLE_DIR` points to a verified bundle。
- Consumes all foundation modules together but不引入业务 proxy、Direct/Relay 路由或产品 GUI。

- [ ] **Step 1: 先写完整单 EXE smoke test**

  测试必须只依赖自身资源和仓库 `build/test-localapp/<guid>` 下的测试 root override，流程固定为：

  1. 从自身 RCDATA 读取 RemoteM 角色清单、frpc、frps 和 defaults；
  2. prepare 到 `<temp-localapp>/RemoteM/runtime/0.69.1_<bundle-hash>`；
  3. 创建 `<root>/runtime-state/smoke/`，写 ACL 限制为当前用户的随机 token 文件；每次启动生成新的 Admin 用户名/密码，并在任何 FRP/HTTP 操作之前把三项值注册到 `UiLogRouter` 脱敏表；
  4. 分配两个 loopback 端口：frps bind 和 frpc Admin；
  5. 从测试专用 RCDATA 释放固定测试 CA/服务端证书/客户端证书到测试 root，用它们生成只含 TCP、wire v2、证书校验 TLS、console log、Store 的 frps/frpc TOML；
  6. 先启动 frps，再启动 frpc；等待 `/healthz` 成功且 `/api/status` 为合法空对象/空数组集合；
  7. 断言 child 路径来自 runtime version dir，Admin 只在 `127.0.0.1`；
  8. 通过 Admin stop 停 frpc，再停止 frps；3 秒内确认两者都退出；
  9. 篡改已释放 `frpc.exe` 的一个字节，再次 prepare，断言坏文件未执行、被资源修复且 hash 恢复；
  10. 删除测试根，确认当前目录、EXE 目录和系统 `%TEMP%` 下没有生成 `frpc.exe`/`frps.exe` 边车。

  失败路径必须 dump 最近 100 条已脱敏 Runtime log，便于 CI 排障。

- [ ] **Step 2: 运行配置，确认没有 bundle 时明确跳过而非误通过**

  Run: `cmake --preset dev-mingw -DRMT_FRP_BUNDLE_DIR=`

  Run: `ctest --test-dir build -R "^frp_runtime_smoke_test$" --output-on-failure`

  Expected: CMake 不注册该测试，配置日志显示 `FRP runtime smoke disabled: RMT_FRP_BUNDLE_DIR is empty`。

- [ ] **Step 3: 让 CMake 嵌入真实角色裁剪后的资源**

  `rmt_embed_frp_runtime()` 根据 ROLE 生成角色清单：RemoteM 两个 binary、RemoteS 仅 frps、RemoteE 仅 frpc，并为裁剪结果重算 bundle hash。smoke target 使用 RemoteM。资源清单和 defaults 都嵌入，源码/构建目录不复制到 target 输出目录。

- [ ] **Step 4: 构建真实 FRP bundle 并运行 smoke**

  Run: `powershell -NoProfile -File tools/build-frp-runtime.ps1 -OutputDir build/frp/windows-amd64`

  Run: `cmake --preset dev-mingw -DRMT_FRP_BUNDLE_DIR=D:/coding/RemoteTool/build/frp/windows-amd64`

  Run: `cmake --build --preset dev-mingw --target frp_runtime_smoke_test`

  Run: `ctest --test-dir build -R "^frp_runtime_smoke_test$" --output-on-failure`

- [ ] **Step 5: 增加 Release 单文件检查 preset**

  同时把现有 MinGW/MSVC binaryDir 分离为 `build/mingw-x64-debug` 和 `build/msvc-x64-debug`，再新增 `frp-runtime-release-mingw` preset（独立 `build/frp-runtime-release`、Release、静态 MinGW runtime、bundle dir 固定为 `${sourceDir}/build/frp/windows-amd64`）。构建后检查 smoke 交付目录只有 `frp_runtime_smoke_test.exe`；运行时生成文件只存在测试 override 的产品私有目录。该检查证明嵌入机制满足单文件，不代表 RemoteM/S/E 已可交付。

- [ ] **Step 6: 提交集成验收**

  ```text
  git add tests/integration/frp_runtime_smoke_test.cpp tests/helpers/runtime_test_ports.h tests/data/runtime_defaults.json tests/data/runtime_test_ca.pem tests/data/runtime_test_server.crt tests/data/runtime_test_server.key tests/data/runtime_test_client.crt tests/data/runtime_test_client.key cmake/EmbedFrpRuntime.cmake CMakeLists.txt CMakePresets.json
  git commit -m "test: 增加 FRP Runtime 单文件集成验收"
  ```

### Task 12: 文档、完整回归、MSVC 复验和阶段状态

**Files:**
- Create: `docs/FRP_RUNTIME.md`
- Modify: `docs/ENVIRONMENT.md`
- Modify: `docs/INSTALL.md`
- Modify: `STATUS.md`
- Review only: `docs/superpowers/specs/2026-07-26-frp-three-tier-architecture-design.md`

**Interfaces:**
- Produces: 从干净 clone 初始化子模块、准备 Go 依赖、离线重建、生成 bundle、运行单 EXE smoke、排查 runtime/log 的完整开发手册。
- Produces: STATUS 明确“Runtime 基础完成”和“产品/安全/Direct/Relay/Auto 尚未实现”。

- [ ] **Step 1: 编写 Runtime 运维与开发文档**

  `docs/FRP_RUNTIME.md` 必须写明：固定版本/commit、子模块初始化、Go 1.25 安装检查、bootstrap 与 offline build 区别、manifest schema、三角色资源集合、私有目录布局、清理规则、Admin/Store endpoint、进程状态机、退避/熔断、日志文件、常见错误和安全边界。

  明确以下内容：

  - Runtime smoke 使用隔离测试 profile，不是生产安全声明；
  - 子项目 2 完成前不得发布 FRP 数据面；
  - Store 是派生状态，不是产品配置真相；
  - 手动删除 `runtime-state/` 可重建，但删除 `state/` 会丢用户设置/身份；
  - 不要从 `runtime/` 直接运行 frpc/frps 或编辑 TOML。

- [ ] **Step 2: 更新环境、安装和状态文档**

  `docs/ENVIRONMENT.md` 增加 Go 1.25.x、Git submodule、Windows SDK/BCrypt/Job Object 要求；`docs/INSTALL.md` 明确未来正式包仍是单 EXE，本阶段没有新的可交付 RemoteM/S/E。`STATUS.md` 将子项目 1 标为已实现和已测试，把子项目 2～5保持未实现；不得修改当前 legacy dist 的版本说明。

- [ ] **Step 3: 运行全量 MinGW 构建和测试**

  Run: `cmake --preset dev-mingw -DRMT_FRP_BUNDLE_DIR=D:/coding/RemoteTool/build/frp/windows-amd64`

  Run: `cmake --build --preset dev-mingw`

  Run: `ctest --test-dir build/mingw-x64-debug --output-on-failure`

  Expected: 所有启用测试通过；已知 `multi_session_test` 若仍 Disabled，必须在总结中明确，不可写成“全部测试均执行”。

- [ ] **Step 4: 运行 Release 单 EXE验收**

  Run: `cmake --preset frp-runtime-release-mingw`

  Run: `cmake --build --preset frp-runtime-release-mingw --target frp_runtime_smoke_test`

  Run: `ctest --test-dir build/frp-runtime-release -R "^frp_runtime_smoke_test$" --output-on-failure`

  检查输出目录不存在 `frpc.exe`、`frps.exe`、`.toml`、`.json`、证书或日志边车。

- [ ] **Step 5: 运行 MSVC x64 构建回归**

  在 VS 2022 x64 Developer Command Prompt：

  Run: `cmake --preset windows-x64-debug -DRMT_FRP_BUNDLE_DIR=D:/coding/RemoteTool/build/frp/windows-amd64`

  Run: `cmake --build --preset windows-x64-debug`

  Run: `ctest --test-dir build/msvc-x64-debug --output-on-failure`

- [ ] **Step 6: 执行静态检查和仓库卫生检查**

  Run: `git diff --check`

  Run: `git status --short`

  断言未跟踪的 `.claude/` 未被 stage；`build/`、FRP EXE、运行状态和日志未进入 Git；子模块只记录 gitlink。

- [ ] **Step 7: 提交文档和阶段状态**

  ```text
  git add docs/FRP_RUNTIME.md docs/ENVIRONMENT.md docs/INSTALL.md STATUS.md
  git commit -m "docs: 记录 FRP Runtime 基础交付"
  ```

## Final Acceptance Checklist

- [ ] `third_party/frp` 精确固定在 `8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb`，构建脚本拒绝其他 commit/Go 版本。
- [ ] 默认 C++ build 不访问网络，显式 bootstrap 和离线构建行为都有测试/文档。
- [ ] 三个角色的资源集合正确，真实 FRP 可从单 EXE 内嵌资源释放，发布输出无边车。
- [ ] 每次启动校验 manifest、payload hash、released hash、PE x64 和 `0.69.1` 版本；坏文件从不执行。
- [ ] 运行目录只在产品私有 `%LOCALAPPDATA%` 层级，状态/派生状态/log 分离，迁移幂等。
- [ ] frpc/frps 由绝对路径启动、隐藏窗口、受 Job Object 约束；退出、重启、退避、熔断和父进程退出清理都有自动化测试。
- [ ] FRP stdout/stderr 进入有界 GUI log，文件日志可选并轮转，敏感值在 GUI/文件中都已脱敏。
- [ ] Store/Admin 只访问 `127.0.0.1`，Basic Auth、超时、大小限制、严格 JSON 和错误映射均有测试。
- [ ] 生成器只输出 TCP/wire v2/回环 Admin 和明确 TLS 配置，不出现 UDP/vhost/KCP/QUIC/VirtualNet/SSH Gateway。
- [ ] 真实 `frpc`/`frps` 单 EXE smoke、全量 MinGW CTest 和 MSVC x64 构建均通过；Disabled 测试如实列出。
- [ ] STATUS 不把 Runtime 基础误报为 RemoteM/S/E 产品、Direct/Relay/Auto 或生产安全已经完成。

## Fixed Upstream Contract

- FRP release: <https://github.com/fatedier/frp/releases/tag/v0.69.1>
- Client config reference: <https://gofrp.org/en/docs/reference/client-configures/>
- Server config reference: <https://gofrp.org/en/docs/reference/server-configures/>
- Client Admin/Store: <https://gofrp.org/en/docs/features/common/ui/>
- Pinned API router: <https://github.com/fatedier/frp/blob/8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb/client/api_router.go>
- Pinned proxy models: <https://github.com/fatedier/frp/blob/8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb/pkg/config/v1/proxy.go>
- Pinned visitor models: <https://github.com/fatedier/frp/blob/8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb/pkg/config/v1/visitor.go>

## Explicitly Deferred to Later Subprojects

- 子项目 2：永久控制通道、配对、设备身份、证书签发/吊销、端到端业务加密、目标策略、正式 secret 派生和 RemoteS 审计授权。
- 子项目 3：RemoteM frps + RemoteE frpc 的 Direct 编排、SecureMappingGateway、用户本地端口和 SSH/Web/SCP 验收。
- 子项目 4：RemoteS Win32 GUI、server plugin、Relay STCP proxy/visitor、单公网端口和不可读业务明文验收。
- 子项目 5：Auto 状态机、错误分类、切路、完整容量/断网/soak 回归。
- TCP-only 完成后的独立扩展：UDP/SUDP、HTTP/HTTPS vhost、SSH Gateway。
