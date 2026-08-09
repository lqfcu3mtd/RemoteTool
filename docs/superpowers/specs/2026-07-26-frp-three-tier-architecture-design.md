# RemoteM / RemoteS / RemoteE：FRP 三端架构设计

> **历史架构提案。** 2026-08-09 起由
> [FRP 三端产品架构 V2](2026-08-09-frp-three-tier-architecture-v2.md) 取代冲突内容。
> 本文仍可用于理解 FRP Direct/STCP Runtime 背景，但“首版 Auto”“三端仅 GUI/绿色运行”以及
> 先完成 Runtime 再验证安全纵向链路等结论不再有效。当前实施顺序见
> [安全 FRP 产品路线图](../plans/2026-08-09-secure-frp-product-roadmap.md)。

- 日期：2026-07-26
- 状态：历史提案；已被 V2 取代
- 适用版本：现有 RemoteTool v0.1.2 之后的架构演进

## 1. 决策摘要

产品统一命名为：

- **RemoteM（Manager）**：管理端，运行在运维人员电脑上；
- **RemoteS（Server）**：中继服务端，运行在固定域名的服务器上；
- **RemoteE（Edge）**：现场边缘端，运行在可访问现场设备的电脑上。

FRP 作为 Direct 和 Relay 的统一数据面：

- **Direct**：RemoteM 运行 `frps`，RemoteE 运行 `frpc`，RemoteS 完全不参与；
- **Relay**：RemoteS 运行 `frps`，RemoteE 创建 `frpc` proxy，RemoteM 创建 `frpc` visitor；
- **Auto**：Direct 优先，只对网络可达性错误回退 Relay。

RemoteM/RemoteE 不再自行实现业务数据的多路复用和转发协议。它们保留并增强：配对、身份、端到端加密、映射控制、目标策略、状态、审计和路由选择。FRP 以 Git 子模块引入，构建为受控子进程；不采用 Go/C++ 动态库桥接。

RemoteS 对公网只开放 **一个可配置 TCP 端口**。端口没有固定值，也不假定为 443。

第一版数据面严格限定为 **TCP-only**。SSH、SCP、普通 HTTP/HTTPS 和其他基于 TCP 的服务都按不透明 TCP 字节流映射；UDP、FRP HTTP/HTTPS vhost 和 SSH Gateway 不进入本轮五个子项目。架构保留类型化扩展边界，但不提前暴露未实现的配置项、GUI 开关或运行时监听。

RemoteM、RemoteS、RemoteE 首版均为 Windows 原生 Win32 GUI 程序，并分别以单个 EXE 交付。FRP 二进制和只读默认配置内嵌在产品资源中，运行时释放到产品私有的 `%LOCALAPPDATA%` 目录。三个窗口都可最小化，最小化不停止网络进程或现有连接。

## 2. 目标

1. 内网场景只部署 RemoteM 和 RemoteE，即可完成连接和通信；
2. 双方都处于 NAT、移动网络或防火墙后时，通过 RemoteS 中继；
3. Direct 和 Relay 使用同一套 FRP 数据面，避免维护两套转发实现；
4. SSH、SCP、HTTP 和任意 TCP 服务均作为不透明字节流转发；
5. RemoteS 不公开现场设备端口，也不能读取业务明文；
6. RemoteM 和 RemoteE 网络变化后能够自动重连，新连接恢复使用；
7. 动态映射、进程状态、错误原因和当前实际通路在 GUI 中可见；
8. 单 RemoteE 默认最多 128 个活动连接，上限由 RemoteM 配置；不限制单个映射；
9. 三端分别以单个 EXE 绿色交付，不要求管理员权限或安装驱动；
10. RemoteS 提供与现有 RemoteTool 风格一致的简易配置 GUI；
11. 三端最小化后继续运行，配置、运行状态和近期事件都能从界面查看。

## 3. 非目标

- 第一版不支持 UDP 映射；UDP/SUDP 作为后续独立扩展项目评审；
- 不承诺 Wi-Fi/4G 切换时保留已有 TCP、SSH、SCP 或 Web 连接；
- 第一版不使用 XTCP、KCP、QUIC、VirtualNet、HTTP/HTTPS vhost 或 SSH Gateway；vhost 与 SSH Gateway 必须在后续独立设计中重新评估公网端口、认证和明文可见性；
- 不把 FRP Admin UI、Dashboard 或控制插件接口暴露到公网；
- 不把 `frpc`/`frps` 直接链接为 C++ 动态库；
- 第一版不做系统托盘、关闭到托盘或 Windows Service；关闭主窗口即确认退出；
- 不在同一活动 TCP 连接上执行 Direct/Relay 无损迁移；
- 不继续扩展现有 `SESSION_DATA` 为新的业务数据面。

## 4. 总体拓扑

### 4.1 Direct

适用于可信内网，或 RemoteM 具有 RemoteE 可访问的地址。

```mermaid
flowchart LR
    TOOL["SSH / SCP / Chrome / 自动部署"]
    M["RemoteM\n管理端 + frps\n本地映射入口"]
    E["RemoteE\n现场边缘端 + frpc\n目标策略与安全网关"]
    DEV["现场设备\nSSH 22 / Web 80 / 其他 TCP"]

    TOOL -->|"127.0.0.1:10022 / 10080"| M
    E -->|"主动连接 RemoteM\n可配置 FRP 端口"| M
    M <-->|"FRP 数据代理"| E
    E -->|"现场局域网"| DEV
```

约束：

- RemoteS 不安装、不启动、不参与发现、认证或通信；
- RemoteM 的 `frps.bindPort` 可配置；
- `frps.proxyBindAddr` 固定为 `127.0.0.1`；
- RemoteM 对用户提供的 `10022`、`10080` 等端口只绑定回环地址；
- RemoteE 主动连接 RemoteM，不要求 RemoteE 开放入站端口。

### 4.2 Relay

适用于 RemoteM/RemoteE 都无法被对方直接访问的场景。

```mermaid
flowchart LR
    TOOL["SSH / SCP / Chrome / 自动部署"]
    M["RemoteM\n管理端 + frpc visitor"]
    S["RemoteS\n固定域名 + frps\n认证与密文中继"]
    E["RemoteE\n现场边缘端 + frpc proxy"]
    DEV["现场设备\nSSH 22 / Web 80 / 其他 TCP"]

    TOOL -->|"127.0.0.1:10022 / 10080"| M
    M -->|"主动连接\n单一公网 TCP 端口"| S
    E -->|"主动连接\n同一公网 TCP 端口"| S
    M <-->|"STCP visitor / proxy"| S
    S <-->|"只中继端到端密文"| E
    E -->|"现场局域网"| DEV
```

约束：

- RemoteS 只开放 `bindPort`；
- 不启用公网 Dashboard、Admin UI、vhost、KCP、QUIC 或 SSH Gateway 端口；
- RemoteM visitor 的 `bindAddr` 固定为 `127.0.0.1`；
- RemoteE proxy 不申请 RemoteS 公网业务端口；
- 每个映射使用 STCP proxy/visitor 和独立映射密钥。

### 4.3 Auto

Auto 的配置模式与实际通路是两个独立状态：

```text
configured_mode = Auto
actual_route    = Direct | Relay | Disconnected | Error
```

启动行为：

1. 启动 Direct 所需组件；
2. RemoteE 尝试连接 RemoteM；
3. 默认等待 3000 ms，可配置为 1000～10000 ms；
4. 只有超时、拒绝连接、DNS/路由失败、网络不可达允许回退；
5. 证书错误、身份不匹配、认证失败、配置签名错误和协议版本错误进入 Error，不回退；
6. Direct 失败后停止 Direct `frpc`，再启动 Relay 配置；
7. Relay 在线后不周期性抢占切回 Direct；
8. 只有活动连接数为 0，或用户点击“重新选路”时，才允许再次尝试 Direct；
9. 已建立连接不迁移，路由变化只影响新连接。

Auto 下 RemoteM 可以保持一个不承载业务数据的 RemoteS 待机控制连接，以便在 RemoteE 的 Direct 尝试失败后及时建立 Relay 控制通道。Direct 数据通路成功时不得创建 Relay visitor 或传输业务数据。纯 Direct 模式仍完全不连接 RemoteS。

## 5. 组件边界

### 5.1 RemoteM

RemoteM 负责：

- 设备和映射的唯一管理入口；
- Direct 模式下托管 `frps`；
- Relay 模式下托管 `frpc` visitor；
- 生成并下发映射意图；
- 通过本机 FRP Store API 管理 Relay visitor；
- 本地映射入口和每连接端到端安全适配；
- 连接模式、实际通路、RemoteE 在线状态和连接数展示；
- 配对、禁用、吊销和审计；
- 单 RemoteE 连接上限的配置与强制执行。

### 5.2 RemoteS

RemoteS 是带简易 Win32 配置 GUI 的中继端，负责：

- 运行固定版本 `frps`；
- 监听一个可配置公网 TCP 端口；
- 通过本机回环上的 server plugin 校验 `Login`、`NewProxy`、`NewUserConn`；
- 执行租户、RemoteM、RemoteE、代理名称和映射权限约束；
- 记录不含业务数据和密钥的审计元数据；
- 传递密文，不保存现场 SSH/Web 账号密码；
- 在 GUI 中提供监听地址/端口、启动/停止、证书状态、FRP 版本、连接数量和近期事件；
- 最小化后继续中继，不改变监听和连接状态。

RemoteS 不负责：

- 创建 RemoteM 映射；
- 连接现场设备；
- 解密 RemoteM 与 RemoteE 之间的业务数据；
- 向公网开放 `10022`、`10080` 等现场业务端口。

### 5.3 RemoteE

RemoteE 负责：

- 托管 `frpc`；
- 提供仅监听 `127.0.0.1` 的控制服务和安全数据网关；
- 接收 RemoteM 的映射意图；
- 校验目标 IP、端口、设备状态和连接上限；
- 通过本机 FRP Store API 创建、更新、删除 proxy；
- 等待 FRP 报告 Running/Error 后返回结构化结果；
- 将通过安全网关的数据连接到现场目标；
- 上报状态、错误原因、活动连接数和版本。

### 5.4 共用基础组件

新增下列独立模块：

- `FrpProcessSupervisor`：子进程生命周期、隐藏窗口、崩溃拉起、退出码和 Job Object；
- `FrpBinaryVerifier`：版本、文件哈希、架构和最低版本校验；
- `EmbeddedRuntimeManager`：读取内嵌清单、原子释放 FRP 二进制、校验哈希、处理并发启动和旧版本清理；
- `FrpConfigGenerator`：生成严格 TOML，禁止 GUI 拼接任意 FRP 配置；
- `FrpAdminClient`：访问回环 Admin/Store API，设置超时和 Basic Auth；
- `ProductStateStore`：管理内嵌默认值、产品私有设置目录、旧配置迁移和 DPAPI 密钥；
- `UiLogRouter`：把产品事件和 FRP stdout/stderr 路由到界面环形缓冲及可选文件输出；
- `ControlChannel`：配对、映射命令、状态和审计事件；
- `RouteController`：Direct/Relay/Auto 状态机和错误分类；
- `SecureMappingGateway`：每个业务连接的端到端认证加密、连接计数和半关闭；
- `TargetPolicy`：RemoteE 侧最终目标校验。

模块之间只通过结构化接口通信。GUI 不直接调用进程 API、HTTP API 或 socket。

### 5.5 TCP-only 边界与扩展预留

第一版采用类型化能力边界，不采用任意字符串、原始 TOML 或空实现占位：

- 产品域模型定义 `MappingTransport`，当前唯一有效值为 `tcp`；
- 配置未写 `transport` 时按旧配置迁移为 `tcp`，显式写入其他值时返回 `UNSUPPORTED_CAPABILITY`，不得静默降级为 TCP；
- `FrpConfigGenerator` 当前只接受结构化 `TcpMappingSpec` 和角色化基础配置；Direct 可由它生成 FRP `tcp` proxy，Relay 可生成承载 TCP 字节流的 FRP `stcp` proxy/visitor，生成器内部不得接收 GUI 提供的 TOML 片段；
- `FrpAdminClient` 负责 HTTP、认证、超时和 FRP 错误映射；proxy/visitor 的业务载荷由独立的类型化构建器产生，避免未来 UDP、vhost 或 SSH Gateway 改动传输层；
- `FrpProcessSupervisor`、`FrpBinaryVerifier` 和运行目录布局不依赖具体映射类型，未来能力复用同一运行时基础；
- 运行时公开 `FrpCapabilities`，首版 `tcp=true`，`udp=false`、`http_vhost=false`、`https_vhost=false`、`ssh_gateway=false`；GUI 只显示已实现能力，不显示禁用的占位控件；
- RemoteS 第一版生成配置时必须明确不设置 UDP、vhost、KCP、QUIC、VirtualNet 或 SSH Gateway 监听项。

后续扩展必须新增独立的结构化配置类型、校验器、生成器和测试，不能扩大 `TcpMappingSpec` 的语义。每项扩展都需要单独规格和实施计划。

## 6. 永久控制通道

动态映射不能承担自身的控制职责。每个 RemoteE 必须先建立一个保留控制代理：

```text
proxy_name = rme.<device_id>.control
```

RemoteE 本地控制服务只监听回环地址。控制代理在用户映射之前创建，并且不能由普通映射命令删除。

### 6.1 Direct 控制通道

1. RemoteE 启动本地控制服务；
2. RemoteE `frpc` 创建保留 TCP proxy，`remotePort = 0`；
3. RemoteM 本机 `frps` 随机分配回环代理端口；
4. RemoteM 通过本机 frps 状态接口和 proxy metadata 找到实际端口；
5. RemoteM 连接该回环端口并执行应用层配对/认证；
6. 认证完成后才允许普通映射。

FRP `remotePort = 0` 只用于控制代理的本机动态端口分配，不形成公网暴露。

### 6.2 Relay 控制通道

1. RemoteE 创建保留 STCP control proxy；
2. RemoteM 创建对应 visitor，绑定本机动态回环端口；
3. RemoteM 连接 visitor 并执行相同的应用层配对/认证；
4. RemoteS plugin 只允许符合命名、用户和设备元数据规则的控制代理；
5. RemoteS 不解析应用层控制消息。

### 6.3 控制消息语义

控制协议保留 RMT 的“严格帧 + 严格 JSON”思想，但业务数据不再使用 `SESSION_DATA`。最低消息集合：

- `CONTROL_HELLO` / `CONTROL_HELLO_ACK`；
- `PAIR_PROVISION` / `PAIR_PROVISION_ACK`；
- `MAP_APPLY` / `MAP_APPLY_RESULT`；
- `MAP_REMOVE` / `MAP_REMOVE_RESULT`；
- `MAP_STATUS`；
- `ROUTE_STATUS`；
- `HEARTBEAT` / `HEARTBEAT_ACK`；
- `CONTROL_ERROR`。

每个修改请求包含 `request_id`、`mapping_id` 和单调递增 `generation`。RemoteE 对重复请求返回上次结果；旧 generation 被明确拒绝，避免网络重试回滚新配置。

## 7. 动态映射事务

### 7.1 端口角色

每个映射区分两个端口，禁止混用：

- `user_local_port`：例如 10022、10080，由 RemoteM `SecureMappingGateway` 监听，仅供本机 SSH/浏览器访问；
- `frp_internal_port`：FRP proxy/visitor 的回环内部端口，由运行时动态分配，不展示为用户映射端口。

Direct 下 RemoteE 的 TCP proxy 使用 `remotePort = 0`，RemoteM 从本机 frps 状态中取得实际 `frp_internal_port`。Relay 下 RemoteM 为 STCP visitor 分配 `frp_internal_port`。两种模式中 `user_local_port` 始终由同一个安全网关持有，因此切路不会改变用户连接地址，也不会让 FRP 直接接收业务明文。

### 7.2 配置所有权

- RemoteM 是映射意图的唯一所有者；
- RemoteE 是现场目标策略和 FRP proxy 运行状态的最终执行者；
- RemoteS 只执行中继层授权，不保存业务映射为权威配置；
- FRP Store 是 RemoteE/RemoteM 子进程的运行时派生状态，不是产品配置的唯一真相。

### 7.3 创建或更新

```text
RemoteM MAP_APPLY
  -> RemoteE 校验 generation、目标和上限
  -> RemoteE 生成 proxy 参数并调用本机 Store API
  -> RemoteE 等待 proxy 为 Running/Error/Timeout
  -> RemoteE 返回 proxy 结果和受控连接参数
  -> Relay 时 RemoteM 再创建对应 visitor 并等待 Running
  -> RemoteM 启动/更新 SecureMappingGateway
  -> 双端均成功后显示 Running 并持久化运行状态
```

失败时 RemoteE 返回稳定错误码和可读原因；RemoteM 不显示 Running，也不静默删除用户配置。

Direct 模式不创建 visitor；RemoteM 从本机 frps 状态确认随机分配的内部端口。Relay 模式不创建 RemoteS 业务端口；RemoteM visitor 绑定本机内部端口。

### 7.4 删除

1. RemoteM 将映射标记为 Stopping；
2. 拒绝该映射的新连接；
3. 默认等待已有连接自然结束，用户可选择强制关闭；
4. 删除对应 proxy/visitor 和派生密钥；
5. RemoteE 返回确认；
6. RemoteM 持久化删除结果。

### 7.5 FRP Admin/Store 安全

- 仅绑定 `127.0.0.1`；
- 运行时随机选择端口；
- 使用每次启动生成的随机用户名和密码；
- 配置和日志不得输出完整凭证；
- 外部进程不得通过公网或局域网访问；
- 映射 CRUD 优先使用 Store API；
- 基础连接参数变化时，先执行 `frpc verify`/`frps verify`，再原子替换配置并重启；
- `frpc reload` 仅作为兼容回退，不作为逐条映射的主路径。

## 8. 数据面与端到端安全

### 8.1 数据路径

RemoteM 和 RemoteE 各运行一个轻量 `SecureMappingGateway`：

```text
应用明文
  -> RemoteM 本地映射入口
  -> M/E 端到端加密流
  -> FRP proxy/visitor
  -> RemoteE 安全网关
  -> 现场目标
```

FRP 负责传输和连接转发；安全网关不进行跨 Session 多路复用，只包装单个 TCP 字节流。这使 RemoteS 即使拥有 frps 主机权限，也不能读取 HTTP 80 的账号、Cookie 或业务内容。

### 8.2 身份与密钥原则

- 每个 RemoteM、RemoteE 使用独立长期身份；
- 长期密钥至少 256 bit，Windows 端使用当前用户 DPAPI 保存；
- 配对凭证一次性、限时、限失败次数，不能写日志；
- Direct 的 RemoteM frps 同样强制 TLS，并由 RemoteE 校验 RemoteM CA/证书；
- Relay 的 FRP mTLS 身份与 M/E 端到端身份相互独立；
- 每个映射密钥由长期关系密钥、`mapping_id` 和 `generation` 派生；
- 每个 TCP 连接使用独立 nonce/会话密钥；
- 删除映射、禁用设备或吊销身份后，不再允许新连接；
- 现有连接是否立即关闭由显式“强制吊销”选项决定；
- FRP 默认 TLS 不作为 RemoteM/RemoteE 端到端保密性的唯一依据。

配对握手与密码学细节单独形成安全设计子项目；在其安全评审通过前，Relay 不得标记为生产可用。现有 8 位 UI 配对码不能单独承担公网高熵密钥职责。

### 8.3 RemoteS 单端口安全配置

RemoteS 只启用 TCP transport：

- `bindAddr` 可配置，生产通常为 `0.0.0.0` 或指定公网网卡；
- `bindPort` 为 1～65535 的用户配置值；
- `transport.tls.force = true`；
- RemoteM/RemoteE 显式配置 `trustedCaFile`；
- frps 显式配置服务端证书，生产启用双向证书校验；
- Dashboard、vhost、KCP、QUIC、SSH Gateway 均关闭；
- server plugin 只监听 RemoteS 回环地址；
- 防火墙只放行配置的 TCP `bindPort`。

## 9. FRP 依赖与子进程模型

### 9.1 依赖固定

- 仓库通过 Git submodule 引入 `fatedier/frp`；
- 初始基线使用 `v0.69.1` tag，并在提交中记录解析后的 commit；
- 禁止跟随 `dev`、`main` 或浮动 tag；
- 记录 Apache-2.0 许可证、NOTICE、源码获取方式和本地修改；
- FRP 升级必须经过配置兼容、Direct/Relay、性能和安全回归；
- M/S/E 首版最低支持 Windows 10 x64；Windows 11 x64 在支持范围内；RemoteS 的服务器部署最低为带桌面体验的 Windows Server 2016 x64；Windows 7/8/8.1 不在支持范围；
- FRP v0.69.1 使用 Go 1.25 工具链，构建环境必须锁定该版本。

### 9.2 进程隔离

- RemoteM 在 Direct/Auto 需要时启动 `frps`；
- RemoteM 在 Relay/Auto 需要时启动 `frpc` visitor；
- RemoteE 启动一个与当前实际通路匹配的 `frpc`；
- RemoteS 启动 `frps`；本机 server plugin HTTP 端点由 RemoteS 父进程提供；
- Windows 子进程使用隐藏窗口和 Job Object，父进程退出时一并终止；
- 每个运行实例使用 `%LOCALAPPDATA%` 下独立的工作目录、配置、Store、日志和 Admin 端口；
- 启动前校验文件哈希和版本，拒绝未知二进制；
- 连续崩溃采用退避和熔断，GUI 显示稳定错误原因；
- 不允许用户通过 GUI 注入任意命令行参数或 TOML 片段。

### 9.3 单文件发布与运行目录

三端分别交付一个文件：

```text
RemoteM.exe    # 内嵌 frpc.exe + frps.exe
RemoteS.exe    # 内嵌 frps.exe
RemoteE.exe    # 内嵌 frpc.exe
```

每个 EXE 内嵌 FRP 版本、上游 commit、目标架构和 SHA-256 清单，以及不含设备身份和密钥的只读默认配置。不得使用 UPX、内存执行或 Go/C++ 动态库桥接。

运行时目录固定为：

```text
%LOCALAPPDATA%/RemoteM/
%LOCALAPPDATA%/RemoteS/
%LOCALAPPDATA%/RemoteE/
  runtime/<frp-version>_<sha256>/
  state/
  runtime-state/
  logs/
```

规则：

- FRP 二进制只释放到对应产品的 `runtime/<version>_<hash>/`，不释放到当前目录或 `%TEMP%`；
- 使用临时文件写入、关闭后校验 SHA-256，再原子改名到最终文件；
- 启动前每次校验版本、架构和哈希，使用绝对路径创建子进程；
- 并发启动由产品级互斥锁串行化，禁止两个进程同时覆盖运行时文件；
- 新版本使用新目录；确认旧目录没有活动子进程后再清理，不得删除正在运行的版本；
- `runtime-state/` 全部可再生，不作为用户配置备份源；
- `state/` 保存用户设置和产品身份，移动 EXE 不携带原机器身份，这是预期安全行为。

## 10. 配置模型

产品配置不直接暴露 FRP 全量配置。最低模型如下：

```json
{
  "connection": {
    "mode": "auto",
    "direct": {
      "host": "192.168.1.20",
      "port": 4433,
      "timeout_ms": 3000
    },
    "relay": {
      "host": "remote.example.com",
      "port": 7000
    }
  }
}
```

规则：

- 发布目录不附带 JSON、TOML、证书或日志文件；只读默认值编译进产品资源；
- 用户修改后的产品设置保存在 `%LOCALAPPDATA%/<Product>/state/`，继续使用严格 JSON、schema version 和原子写入；
- 配对身份、认证 token、Admin 密码和私钥由 DPAPI 保护，不以明文写入设置文件；
- FRP TOML、Store 和 Admin 凭证是 `runtime-state/` 中的派生状态，不允许用户直接编辑；
- `mode` 只允许 `direct`、`relay`、`auto`；
- 所有端口范围为 1～65535；
- RemoteS 端口不固定为 443；
- Auto 必须同时具备 Direct 和 Relay 配置；
- GUI 同时显示“配置模式”和“当前实际通路”；
- FRP TOML 由生成器根据受控模型产生，不接受用户粘贴任意配置；
- 旧版同目录 JSON 只在首次迁移时读取，验证成功后写入新的 `state/`，并保留可恢复备份；
- RemoteS GUI 只编辑受控字段，不提供原始 TOML 编辑器。

## 11. 错误处理与可观测性

### 11.1 错误分类

稳定错误类别：

- `NETWORK_TIMEOUT`；
- `CONNECTION_REFUSED`；
- `NETWORK_UNREACHABLE`；
- `DNS_FAILED`；
- `TLS_CERTIFICATE_ERROR`；
- `IDENTITY_MISMATCH`；
- `AUTHENTICATION_FAILED`；
- `PROTOCOL_VERSION_ERROR`；
- `FRP_CONFIG_INVALID`；
- `FRP_PROXY_START_FAILED`；
- `UNSUPPORTED_CAPABILITY`；
- `TARGET_NOT_ALLOWED`；
- `TARGET_CONNECT_FAILED`；
- `SESSION_LIMIT_REACHED`；
- `CONTROL_TIMEOUT`；
- `INTERNAL_ERROR`。

只有前四种网络类错误允许 Auto 回退。

### 11.2 日志

RemoteM、RemoteE、RemoteS 的近期事件始终进入 GUI 中的有界内存环形缓冲。FRP 配置为输出到 stdout/stderr，由父程序捕获，不让 FRP 自行决定日志路径。

- RemoteM/RemoteE 的“保存详细日志到文件”默认关闭；RemoteS 的最小安全审计始终开启；
- 三端 GUI 都提供“保存详细日志到文件”开关、输出目录选择和“打开日志目录”；
- 开启详细日志后，产品日志和 FRP 原始日志分文件并轮转；
- 每条记录带组件、设备 ID、映射 ID、request ID、通路和错误码；
- 不记录配对码、长期密钥、Admin 密码、完整认证 token 或 Session 数据；
- 子进程 stdout/stderr 由父进程捕获并标注来源；
- RemoteM/RemoteE 日志目录不可写时继续保留界面日志并明确告警；
- RemoteS 最小审计目录不可写时拒绝启动公网监听，避免无审计运行；详细日志目录失败只降级到最小审计。

## 12. 并发与生命周期

- RemoteM 按 RemoteE 身份强制活动连接上限，默认 128，可配置 1～4096；
- RemoteE 同时执行同一上限，形成双重保护；
- 单映射不设独立连接上限；
- `SecureMappingGateway` 负责计数、半关闭、超时和关闭原因；
- Auto 切路要求活动连接为 0，除非用户选择强制关闭；
- FRP proxy 状态不是唯一连接计数来源；产品网关维护权威活动连接计数；
- RemoteE 离线时保留 RemoteM 映射配置，但运行状态为 Offline/Error；
- 子进程重启后由权威配置重新对账 Store，删除孤儿代理并补齐缺失代理；
- 三端最小化到任务栏时保持所有子进程、监听、控制通道和活动连接不变；
- 用户关闭窗口且组件仍在运行时必须确认；确认退出后停止受控子进程并关闭连接，取消则保持运行；
- 第一版不做关闭到托盘或父进程退出后继续后台运行。

## 13. 迁移策略

现有代码按以下边界迁移：

保留并演进：

- RemoteM 映射和设备 GUI；
- 严格 JSON、原子保存、DPAPI、日志接口；
- 配对/心跳/错误码的协议思想；
- 目标策略组件；
- 半关闭和连接生命周期测试经验。

逐步退出业务数据路径：

- `MappingListener`；
- `SessionManager` 的 `OPEN_SESSION/SESSION_DATA` 转发职责；
- `AgentSession` 的目标数据转发职责；
- `TunnelConnection` 的业务数据多路复用职责。

迁移期间使用开发配置 `data_plane = legacy | frp` 做对照测试；正式发布只允许 `frp`。FRP 数据面通过全部验收后删除 legacy 发布入口，避免长期维护两套路径。

## 14. 测试与验收

### 14.1 单元测试

- FRP TOML 生成 golden test；
- 内嵌清单、原子释放、哈希篡改拒绝、并发释放、版本升级和旧目录安全清理；
- 产品设置从内嵌默认值启动、写入私有 `state/`、DPAPI 密钥不明文和旧配置迁移；
- 日志开关、输出目录失败降级、RemoteS 最小审计失败时拒绝监听；
- 三端最小化不停止进程或连接，活动状态关闭窗口必须确认；
- TCP-only 能力表、旧配置默认迁移和非 TCP 显式拒绝；
- RemoteS 生成配置不包含 UDP、vhost、KCP、QUIC、VirtualNet 或 SSH Gateway 监听项；
- 非法配置和命令注入拒绝；
- Store API 请求、认证、超时和错误映射；
- 子进程崩溃、退避、熔断和父进程退出清理；
- 控制请求幂等、generation 顺序和重复响应；
- Auto 错误分类和状态转换；
- 目标策略、连接上限和密钥派生；
- 日志脱敏。

### 14.2 集成矩阵

Direct：

- RemoteS 不存在时 RemoteM/RemoteE 正常配对和通信；
- 10022/10080 只在 RemoteM 回环可访问；
- SSH、Web 登录、SCP 双向传输；
- 多 RemoteE、多映射和动态增删；
- RemoteM/RemoteE/frpc/frps 分别崩溃并恢复。

Relay：

- RemoteS 防火墙只开放一个配置 TCP 端口；
- RemoteM/RemoteE 均从内网主动连接；
- RemoteS 没有业务映射端口；
- 抓包和中继进程检查不能获得 HTTP 测试凭证明文；
- RemoteS、RemoteM、RemoteE 网络分别中断并恢复。

Auto：

- Direct 成功时不启动 Relay 数据通路；
- 四类网络错误按超时回退；
- 证书、身份、认证和协议错误不回退；
- Relay 在线时不抢占切回；
- 活动 SCP 期间不切路；
- 空闲或手动触发时重新尝试 Direct。

容量与稳定性：

- 单 RemoteE 128 并发；
- 100 MiB 随机数据双向 SHA-256；
- SSH/SCP/Web 混合并发；
- 慢消费者和半关闭；
- 断网恢复 100 次；
- 30 分钟压力和 8 小时 soak；
- Windows 10/11 x64 实机；
- 带桌面体验的 Windows Server 2016 x64 实机。

### 14.3 发布阻断条件

以下任一项失败不得发布：

- Direct 依赖 RemoteS；
- 任一出厂发布包包含对应产品 EXE 之外的 FRP、配置、证书或日志边车文件；运行后在 `%LOCALAPPDATA%` 生成的内部状态以及用户主动选择的日志输出不属于发布包；
- FRP 被释放到当前目录或 `%TEMP%`，或哈希/架构不匹配仍被执行；
- RemoteS 需要第二个公网端口；
- 第一版配置或 GUI 接受非 TCP 映射，或运行时生成额外监听；
- RemoteS 能读取 HTTP 测试凭证明文；
- 安全错误触发 Auto 静默回退；
- Admin/Store/Dashboard 对非回环地址监听；
- 映射失败却显示 Running；
- 最小化导致子进程重启、监听停止或活动连接中断；
- RemoteS 在最小审计不可用时仍启动公网监听；
- 日志泄漏密钥或业务数据；
- 128 并发、100 MiB 或 SSH/SCP/Web 回归失败。

## 15. 实施分解

本架构拆分为五个独立子项目，按顺序设计、计划和实现：

1. **FRP Runtime 基础**：子模块、构建、内嵌资源与单文件发布、二进制释放/校验、进程管理、产品私有状态、配置生成、日志路由和 Store API；
2. **控制与安全平面**：永久控制通道、配对、长期身份、端到端安全、策略和审计；
3. **Direct 数据面**：RemoteM frps、RemoteE TCP proxy、安全网关和内网验收；
4. **RemoteS 与 Relay 数据面**：RemoteS Win32 GUI、单端口 frps、server plugin、STCP proxy/visitor；
5. **Auto 路由与完整回归**：错误分类、路由状态机、故障恢复、性能和 soak。

第一份详细实施计划从子项目 1 开始；每个后续子项目在前一项目验收后单独制定计划。Direct/Relay 的临时联调可以使用隔离测试凭证，但任何可交付构建都必须先完成子项目 2，不得发布明文或共享固定密钥模式。

UDP/SUDP、HTTP/HTTPS vhost 和 SSH Gateway 不包含在上述五个子项目中。完成 TCP-only 架构并通过完整回归后，三项能力分别建立独立规格、威胁模型和实施计划；其中 vhost 与 SSH Gateway 不得默认改变 RemoteS“单个公网 TCP 端口、业务数据不可读”的产品承诺。

## 16. 外部依据

- FRP Server `bindPort` / `proxyBindAddr`：<https://gofrp.org/en/docs/reference/server-configures/>
- FRP STCP：<https://gofrp.org/en/docs/features/stcp-sudp/>
- FRP visitor：<https://gofrp.org/en/docs/reference/visitor/>
- FRP Store 与本地管理接口：<https://gofrp.org/en/docs/features/common/ui/>
- FRP reload/status：<https://gofrp.org/en/docs/features/common/client/>
- FRP server plugin：<https://gofrp.org/en/docs/features/common/server-plugin/>
- FRP TLS：<https://gofrp.org/en/docs/features/common/network/network-tls/>
- FRP 源码与许可证：<https://github.com/fatedier/frp>
