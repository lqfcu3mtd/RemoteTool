# RemoteM / RemoteS / RemoteE：FRP 三端产品架构 V2

- 日期：2026-08-09
- 状态：用户逐项确认后的架构基线
- 适用范围：FRP 三端产品及其正式发布路径
- 取代：`2026-07-26-frp-three-tier-architecture-design.md` 中与本文冲突的产品、
  安全、运行形态、实施顺序和验收决策

## 1. 文档地位与当前事实

本文是 RemoteM、RemoteS、RemoteE 三端产品的当前架构事实来源。旧的
`RemoteTool` / `agent_windows` 两端实现继续称为 **Legacy**，只允许在受信任网络中
作为不安全功能原型和 FRP 迁移对照使用。

三个状态必须分开描述：

- **Legacy 功能原型**：TCP 转发可用，但无 server-side TLS、无真实配对认证，目标策略
  未接入运行路径，不满足安全发布条件；
- **FRP Runtime 基础**：原计划 Tasks 1～6 已实现，提供固定依赖、类型边界、清单、
  私有目录、状态与安全释放能力，但不构成可用三端产品；
- **FRP 三端产品**：安全通道、配对、控制通道、Relay/Direct、服务模式和正式发布尚需
  按新版路线实施。

不得用单一完成百分比混合以上三种状态。设计完成、代码完成、自动化测试通过、实机验证和
正式发布必须分别记录。

## 2. 第一性目标

RemoteTool 的正式目标是：运维人员通过 RemoteM，在 RemoteE 位于 NAT、移动网络或防火墙
之后时，仍能安全访问 RemoteE 可达且已获授权的 TCP 目标；网络允许时可不经过 RemoteS
直接连接，网络不允许时由 RemoteS 中继。

不可让渡的产品不变量为：

1. 连接方身份必须由密钥持有证明确定，名称不能作为身份；
2. RemoteE 对最终目标拥有独立授权权，RemoteM 只能提出请求；
3. 公网与 RemoteS 均不可信，RemoteS 不能获得业务明文或冒充 M/E；
4. 认证、授权、密钥或协议失败必须默认拒绝，不能降级为明文；
5. RemoteE 与 RemoteS 的生产形态必须支持无人登录运行；
6. 运行状态必须反映真实端到端链路，不能把配置成功误报为 `Running`。

## 3. 首个正式版本范围

### 3.1 必须包含

- RemoteM、RemoteS、RemoteE 三端；
- 用户显式选择的 Direct 与 Relay；
- 蓝牙式首次配对、长期公钥身份、解绑、吊销和重新配对；
- RemoteM/RemoteE 端到端安全网关；
- RemoteE 白名单申请审批和本机 YOLO 授权；
- RemoteE/RemoteS 便携模式与 Windows Service 模式；
- RemoteS 单个可配置公网 TCP 端口和最小安全审计；
- 三端各自单 EXE 的正式交付形态；
- 正式对外发布前的 Authenticode 代码签名；
- SSH、普通 HTTP、SCP、100 MiB、128 并发和 30 分钟稳定性验收。

### 3.2 明确不包含

- Auto 路由；
- IPv6；
- UDP/SUDP、HTTP/HTTPS vhost、SSH Gateway、KCP、QUIC、VirtualNet；
- RemoteS 高可用集群；
- 自动更新；
- 云端自动备份；
- Legacy 数据面正式发布入口；
- Linux/OpenWrt RemoteE。

Auto 在 Direct 与 Relay 分别稳定后作为后续版本实现。届时只允许网络超时、拒绝连接、
DNS 失败和网络不可达触发回退；身份、证书、认证和协议错误必须进入 Error。已有连接不做
无损迁移，有活动连接时不自动抢占切路。

## 4. 角色与拓扑

### 4.1 RemoteM

RemoteM 是运维人员使用的普通用户 GUI，负责：

- 管理已绑定 RemoteE、映射意图和本地备注；
- 发起 RemoteE 目标放行申请；
- 监听仅限 `127.0.0.1` 的用户本地端口；
- 托管端到端安全网关；
- Direct 时托管 `frps`；
- Relay 时托管 `frpc` visitor；
- 显示配对、授权、真实通路、组件状态和稳定错误码；
- 为已绑定 RemoteE 签发受限中继授权凭证。

RemoteM 不要求管理员权限长期运行。Direct 入口涉及防火墙或服务安装时可以单独触发一次性
提权，但 GUI 本身不得长期以管理员身份运行。

### 4.2 RemoteS

RemoteS 是不可信网络中的密文中继和授权执行点，负责：

- 对公网只监听一个可配置 TCP 端口；
- 托管 `frps`；
- 校验已绑定 RemoteM 和其签发的 RemoteE 中继授权；
- 强制身份命名空间、代理数量、连接速率和资源配额；
- 为未配对设备提供限时、限频、权限受限的配对通道；
- 记录不含业务明文和秘密的最小安全审计；
- 以 Windows Service 形态无人值守运行，GUI 只负责本机管理。

RemoteS 不保存业务映射为权威配置，不获得目标 IP、目标端口、映射显示名称、申请原因、
白名单内容、SSH 凭据或 HTTP 业务明文。

### 4.3 RemoteE

RemoteE 是现场授权与目标连接的最终执行点，负责：

- 主动连接 RemoteM 或 RemoteS，不开放局域网/公网入站端口；
- 托管 `frpc` 和端到端安全网关；
- 展示并审批 RemoteM 的目标放行申请；
- 持久化白名单及按 RemoteM 身份划分的 YOLO 权限；
- 在每次目标连接时重新执行地址、端口和连接上限校验；
- 仅在身份、映射和目标全部通过后连接现场目标；
- 以 Windows Service 形态无人值守运行，GUI 只负责本机审批和管理。

## 5. 信任模型

### 5.1 不可信部分

- 公网、局域网中的非端点主机和 RemoteS 均视为不可信；
- RemoteS 可以观察连接关系、时间、流量大小和必要的匿名化标识；
- RemoteS 可以拒绝服务，但不能读取或篡改业务明文而不被发现；
- RemoteS 不能仅凭可编辑的 `device_id`、FRP `user` 或 metadata 授权设备。

### 5.2 信任边界

- RemoteM 与 RemoteE 的长期公钥绑定是端到端身份根；
- RemoteE 对目标访问拥有最终决定权；
- RemoteS 只信任本机已绑定的 RemoteM 公钥及其签发的受限中继授权；
- RemoteM 或 RemoteE 所在 Windows 主机被完全控制属于端点失陷，首版不承诺在该条件下
  保持密钥或业务数据安全；
- 安全错误不允许触发 Auto 或任何明文 fallback。

## 6. 名称、内部身份与配对

### 6.1 名称不是身份

旧 `device_id` 在新产品中仅表示 RemoteE 自报的可读名称：

- 不要求全局唯一；
- 允许重名和修改；
- 不参与认证、授权、路径、命令行或 FRP proxy 命名；
- RemoteM 可另外保存不影响密码学身份的本地备注名。

协议、审计关联和 FRP proxy 使用随机内部设备 ID、公钥指纹和随机代理 ID。UI 在需要区分
重名设备时同时展示名称与短指纹。

### 6.2 RemoteM 与 RemoteE 首次配对

配对采用蓝牙式“临时会话 + 双端数字确认”：

1. RemoteE 首次发起连接，创建短期配对会话和高熵临时密钥；
2. Direct 场景由 RemoteM 展示待配对设备；Relay 场景由用户在 RemoteM 输入 RemoteE
   显示的限时连接码以定位会话；
3. 双方通过标准安全握手产生相同的短数字指纹；
4. 用户在两端确认数字一致；
5. RemoteE 在本机生成长期密钥对，私钥永不发送给 RemoteM；
6. 双方交换并固定公钥，生成仅属于该配对关系的长期凭证；
7. 后续连接必须证明持有对应私钥。

连接码只负责定位配对会话，不直接作为 PSK、加密密钥或长期身份。配对前禁止创建业务
映射；配对会话必须限时、限次数、可取消，并防止重复使用和会话抢占。

相同显示名称携带不同公钥时必须作为新设备重新审批，不能静默覆盖旧绑定。

### 6.3 RemoteM 与 RemoteS 首次绑定

RemoteS 首次运行生成自己的长期身份并显示连接码与指纹。RemoteM 添加 RemoteS 地址和
连接码后，双方建立临时安全会话并展示相同数字指纹；RemoteS 本机管理员确认后双方固定
公钥。

一台 RemoteS 可以绑定多个 RemoteM，但每个 RemoteM 使用独立命名空间、授权和审计，
默认不能访问其他 RemoteM 的 RemoteE 或 proxy。

### 6.4 RemoteE 中继授权

RemoteM 与 RemoteE 配对后，RemoteM 为 RemoteE 生成签名的中继授权凭证。凭证至少绑定：

- RemoteM 公钥身份；
- RemoteE 公钥身份；
- RemoteS/租户命名空间；
- 允许的代理类别；
- 有效期和唯一凭证 ID。

RemoteE 登录 FRP 时提交凭证并证明持有对应私钥。RemoteS plugin 验证 RemoteM 签名后才
允许登录或创建规定命名空间的代理。FRP TLS 和基础 token 只提供传输保护与基础接入，不能
替代产品身份授权。

## 7. 安全通道原则

### 7.1 不复用 Legacy PSK 实现

现有 mbedTLS 2.28.7 客户端 TLS-PSK 代码属于 Legacy，不继续扩展为新产品安全层。新产品
建立窄接口 `SecureChannel`，在纵向样机前对成熟 TLS 实现进行小型验证；只有 TLS 无法简洁
满足公钥固定和数字比对时才评估成熟 Noise 实现。最终只保留一种安全通道。

选型验证必须覆盖：

- 双端握手和临时密钥；
- 数字指纹与握手 transcript 绑定；
- 长期公钥固定与私钥持有证明；
- 前向保密；
- 异步收发、超时、取消和半关闭；
- Windows 10/11、Server 2016；
- MSVC、MinGW 和静态链接体积；
- 依赖许可证和支持周期。

### 7.2 密钥隔离

控制通道、业务连接、FRP 登录和单映射凭证必须使用不同的上下文或标准 KDF 标签。每条
控制连接和业务 TCP 连接使用新的临时会话密钥。不得自创加密算法、随机 nonce 规则或
fallback 协议。

### 7.3 端到端安全网关

Direct 与 Relay 都必须经过相同的 `SecureMappingGateway`：

```text
本机 SSH / 浏览器
  -> RemoteM 127.0.0.1 用户端口
  -> RemoteM SecureMappingGateway
  -> FRP Direct 或 Relay 字节流
  -> RemoteE SecureMappingGateway
  -> 已授权现场目标
```

每个新连接先校验双方身份、映射 ID、授权 generation 和连接上限，随后 RemoteE 才连接
现场目标。FRP TLS、STCP secret 或 RemoteS mTLS 不能替代此端到端通道。

网关不重新实现跨连接多路复用，只处理单条 TCP 字节流的认证加密、有界缓冲、连接计数、
超时、双向半关闭和稳定关闭原因。

## 8. 新控制协议边界

FRP 产品建立独立于 RMT/1 的新控制协议。它可以复用旧实现中“定长帧头、严格 JSON、稳定
错误码”的经验，但不能复用 `SESSION_DATA` 业务数据面。

控制协议只承载：

- 配对与身份证明；
- 映射申请、审批结果、创建、修改和删除；
- 白名单和 YOLO 状态摘要；
- 组件、路由和映射状态；
- 心跳、吊销和错误。

每个修改请求包含唯一 `request_id`、稳定 `mapping_id` 和单调递增 `generation`。RemoteE
对重复请求返回上次结果；旧 generation 明确拒绝。协议必须定义最大帧、最大字段、超时、
版本协商、未知消息处理和拒绝路径。

FRP Store 是可重建的运行状态，不是配置真相。RemoteM 保存映射期望配置，RemoteE 保存
目标授权并执行。双方或子进程重启后按权威配置重新对账，删除孤儿运行项并补齐缺失项。

## 9. 目标审批、白名单与 YOLO

### 9.1 默认白名单模式

RemoteM 可以一次提交多条目标放行申请。申请包含目标、TCP 端口、映射名称和用户填写的
申请原因。RemoteE 展示有界待审批队列，支持逐条或批量同意；重复申请合并，提交频率和
待审批数量受限。

RemoteE 同意后创建独立的持久白名单规则。映射与白名单分开管理：删除映射不自动删除
规则；RemoteM 可以建议删除规则，但最终删除权在 RemoteE。RemoteE 删除仍被使用的规则
时必须提示，并按普通或强制吊销语义处理已有连接。

### 9.2 YOLO

RemoteE 可以针对某个已配对 RemoteM 公钥身份开启 YOLO，表示跳过该 RemoteM 的目标
白名单。YOLO：

- 默认关闭；
- 只能由 RemoteE 本机有权限的管理用户开启；
- RemoteM 不能远程开启；
- 开启时二次确认、持续醒目展示并写安全审计；
- 关闭后立即恢复白名单校验；
- 只跳过目标白名单，不跳过身份、输入、协议、连接上限和审计。

### 9.3 首版地址规则

首版只支持 TCP 和 IPv4。目标可以是 IPv4 字面量或 DNS 主机名。DNS 主机名在每次连接时
解析，最终 IPv4 地址仍须通过 RemoteE 白名单；审批界面显示当前解析结果。

空地址、通配地址、广播和组播目标始终拒绝。IPv6 和其他传输显式返回
`UNSUPPORTED_CAPABILITY`，不得静默降级。

## 10. 路由与监听面

### 10.1 Direct

- RemoteE 主动连接 RemoteM；
- RemoteS 不参与；
- RemoteM 的 FRP 入站地址必须由用户明确选择，默认不监听 `0.0.0.0`；
- RemoteM 用户映射和 `frps.proxyBindAddr` 只绑定回环；
- Direct 仍使用端到端安全网关。

### 10.2 Relay

- RemoteM 与 RemoteE 都主动连接 RemoteS 的同一个公网 TCP 端口；
- RemoteE 使用 STCP proxy，RemoteM 使用 visitor；
- RemoteS 不开放业务端口；
- proxy 名称使用不可读内部 ID，不包含设备名、目标或客户信息；
- RemoteS 只得到密文和最小元数据。

### 10.3 管理接口

三端的 Admin、Store、plugin 和 GUI IPC 永远不得监听非回环地址。启动时应枚举并检查实际
监听面，出现意外监听时进入 Error。

## 11. 运行形态、本机权限与状态目录

### 11.1 双模式

- RemoteM：普通用户 GUI；
- RemoteE、RemoteS：同一个 EXE 支持便携手动模式、Windows Service 模式和 GUI 管理模式；
- 服务安装、卸载和必要防火墙配置允许一次性提权；
- 日常网络、审批、状态和日志操作不要求管理员权限；
- 服务默认使用专用低权限服务身份，不使用 LocalSystem。

服务模式关闭 GUI 不影响服务、FRP 或已有连接。便携模式关闭主窗口时提示确认，确认后有序
停止子进程和连接。

### 11.2 本机管理权限

GUI 通过带 ACL 的命名管道与服务通信。服务根据调用者 Windows token/SID 执行权限检查，
不能信任 GUI 自报身份。默认只有本机 Administrators 和安装时指定的管理用户可修改配置、
审批目标、开启 YOLO、配对或吊销设备。权限检查必须位于服务端。

### 11.3 状态目录

- RemoteM：当前用户 `%LOCALAPPDATA%/RemoteM`，用户级 DPAPI；
- RemoteE/RemoteS 便携模式：当前用户 `%LOCALAPPDATA%/<Product>`；
- RemoteE/RemoteS 服务模式：`%PROGRAMDATA%/<Product>`，仅服务身份和管理员可访问；
- 服务密钥由服务身份保护，不能依赖任意桌面用户的 DPAPI；
- 便携与服务状态根不得自动合并或共享同一身份。

## 12. 配置、秘密和派生状态

产品配置只保存用户意图：RemoteS 地址、映射、白名单、YOLO、显示名称和非敏感设置。

长期私钥、关系密钥、FRP 凭证和 Admin 密码单独加密保存，不写普通 JSON。FRP TOML、Store、
动态端口和进程状态位于 `runtime-state/`，全部可重建。

配置保持严格 schema、UTF-8、未知字段拒绝和原子写入。损坏配置明确报错并保留原文件，
不得自动覆盖。升级只执行明确支持的 schema 迁移，成功后保留可恢复备份。

## 13. 身份备份与恢复

- RemoteE 私钥默认不可导出；状态丢失后重新配对；
- RemoteM 提供用户密码再次加密的备份，包含配对关系、映射和申请记录；
- RemoteS 提供加密备份，包含服务身份、已绑定 RemoteM、吊销记录和审计配置；
- 恢复时校验格式版本、完整性和目标产品；
- 不导出明文私钥，不做云端自动备份；
- 程序或 FRP Runtime 可回退，身份、吊销记录和安全协议版本不能自动回退。

## 14. FRP 依赖、子进程与单 EXE

### 14.1 依赖

当前样机继续固定 FRP `v0.69.1` 和 commit
`8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb`。验证期间不追随新版本。配置字段、Store API、
动态端口和状态响应必须有固定契约测试。

依赖升级是显式任务，必须复核 commit、许可证、安全公告、配置兼容、Direct/Relay、性能和
构建输入。

### 14.2 子进程

FRP 只能由产品以绝对路径、受限环境、隐藏窗口和 Job Object 启动。配置、证书和凭证只放
产品私有目录。父服务退出时清理子进程；崩溃使用有界退避和熔断；连续失败后停止拉起并显示
稳定原因。GUI 不得拼接命令行或 TOML。

运行时二进制在执行前继续校验 manifest、大小、SHA-256、PE x64、版本和架构。旧版本目录
只在确认没有活动进程后清理。

### 14.3 交付时机

正式目标仍是：

```text
RemoteM.exe
RemoteS.exe
RemoteE.exe
```

开发、纵向样机和内部测试允许独立 `frpc/frps`。只有安全纵向链路通过后，才恢复 Runtime
Tasks 7～12 的 TOML、Store、日志、进程、真实内嵌和单 EXE 工作。

代码签名是正式对外发布要求，不是当前开发阶段强制项。开发和内部测试可不签名或使用测试
证书；正式发布前必须完成 Authenticode 签名和发布流水线校验，最终同时验证发布者签名、
固定哈希、版本和架构。

首版不实现自动更新，只支持受控停止、人工替换和启动。状态与身份在升级中保留。

## 15. 日志、审计和元数据

- RemoteM/RemoteE 始终保留有界 GUI 事件，详细文件默认关闭；
- RemoteS 始终记录有界、轮转的最小安全审计；
- 配对、审批、白名单、YOLO、吊销、映射和拒绝进入审计；
- 密钥、连接码、完整凭证、业务载荷和敏感配置不得写日志；
- RemoteS 审计文件失败时尝试 Windows Event Log；两者都不可用时拒绝新公网登录，但不
  粗暴中断已有业务连接；
- 记录稳定错误码、request ID、mapping ID、内部身份和实际 Windows SID；
- RemoteS 明确披露仍可见的连接关系、时间和流量大小。

## 16. 并发与资源边界

- 单 RemoteE 默认最多 128 条活动业务连接；
- RemoteM 可配置上限，RemoteE 可设置更低的本地上限；
- M/E 双端计数，单映射不另设连接数上限；
- RemoteS 按身份限制控制连接、代理、待配对会话、连接速率和资源；
- 发送、日志、审批和 HTTP 队列全部有上限；
- 达到限制返回稳定错误，不以重试掩盖；
- 带宽上限可配置，默认不主动限速。

## 17. UI 与真实状态

映射状态至少包括：

```text
Draft | PendingApproval | Starting | Running | Stopping | Offline | Error
```

只有控制认证、RemoteE 授权、FRP proxy/visitor 和安全网关全部就绪后才显示 `Running`。

RemoteM 同时显示配置模式和实际通路。RemoteE 显示待审批、白名单和醒目 YOLO 状态。
RemoteE/RemoteS 分别显示后台服务、FRP 子进程和监听状态，不能用 GUI 是否存在代替运行状态。

## 18. 吊销与连接关闭

- RemoteM 可禁用/解绑 RemoteE；RemoteE 可本机移除 RemoteM；
- 普通吊销立即禁止新控制和业务连接，已有连接默认自然结束；
- 强制吊销立即关闭相关控制、映射和活动连接；
- Relay 吊销同步到 RemoteS，旧中继凭证不能继续登录；
- 修改显示名称不改变身份；
- 已认证双方可执行密钥轮换；私钥丢失必须重新配对。

## 19. Legacy 迁移

- Legacy 只保留迁移对照，不再新增功能；
- 只修复误发布、安全隔离或阻断迁移的严重问题；
- 开发可临时使用 `data_plane=legacy|frp`，正式构建只允许 FRP；
- 旧设备名称和映射意图可迁移；所有 RemoteE 必须重新安全配对；
- 旧映射迁移为待审批，不自动继承目标授权；
- Direct/Relay 验收后移除 Legacy 正式入口，代码删除另设稳定过渡任务。

## 20. 测试与发布门禁

### 20.1 纵向样机

纵向样机先使用独立固定版本 FRP 和预置高熵测试身份，不做 GUI、Auto 或单 EXE，必须证明：

- RemoteS 只有一个公网 TCP 端口；
- 一个真实 STCP 映射贯通 M/E 端到端安全网关；
- RemoteE 执行静态目标授权；
- SSH、Web、SCP 和 100 MiB 双向 SHA-256 通过；
- RemoteS 抓包、日志和状态文件不存在业务明文；
- M/E/S 或 FRP 子进程重启后能够对账恢复。

### 20.2 正式发布

- 128 并发、慢消费者、半关闭和有界断网/重启循环；
- 30 分钟混合压力测试，记录内存、句柄、线程、重连和错误趋势；
- Windows 10、Windows 11、Windows Server 2016 实机；
- RemoteE/RemoteS 注销、重启后服务恢复；
- Release 无 Legacy/明文入口；
- 单 EXE、代码签名、许可证和第三方清单检查；
- Disabled 测试不计入通过数；Legacy Disabled 测试无需为 FRP 发布强行修复，但新数据面
  必须具有等价覆盖。

8 小时 soak 是扩大部署前的可选验证，不是当前强制发布门禁。

### 20.3 安全拒绝路径

自动化必须覆盖：

- 配对码过期、重复、错误次数、抢占和数字不一致；
- 旧握手、旧授权、旧 generation 和吊销密钥重放；
- 重名不同公钥；
- 未授权登录、跨租户 proxy 和凭证篡改；
- 密文、控制消息、映射 ID 和目标申请篡改；
- RemoteM 远程开启 YOLO 或绕过白名单的尝试；
- 日志、错误、崩溃输出和状态中的秘密泄漏。

## 21. RemoteS 可用性范围

首版只支持单台 RemoteS，不实现高可用集群。FRP 代理状态可重建；RemoteS 身份、已绑定
RemoteM、吊销记录和审计配置必须可加密备份与恢复。RemoteS 故障只影响 Relay，Direct
不得依赖 RemoteS。

## 22. 实施顺序

1. 修正文档、状态、明文发布门禁和构建树隔离；
2. 完成 `SecureChannel` 选型小验证；
3. 使用独立 FRP 和预置身份完成 Relay 纵向样机；
4. 实现蓝牙式配对、长期身份、新控制协议和目标审批；
5. 实现 RemoteE/RemoteS 服务模式、本机 IPC 和服务状态存储；
6. 产品化手动 Direct 与手动 Relay；
7. 恢复 Runtime Tasks 7～12，完成内嵌、单 EXE 和正式发布验收；
8. 后续独立实现 Auto。

现有 Runtime Tasks 1～6 保留，不回滚、不重写历史。不得在纵向样机通过前机械继续 Task 7。

## 23. 已确认决策账本

下表用于核对 2026-08-09 逐项确认结果；正文是规范性描述，账本不替代正文。

| 编号 | 决策 |
|---:|---|
| 1 | 正式目标包含公网/NAT Relay，保留 M/S/E + FRP。 |
| 2 | M 为 GUI；E/S 支持便携与服务双模式。 |
| 3 | Legacy 明文产物禁止进入正式发布。 |
| 4 | 暂停 Runtime 7～12，先做独立 FRP Relay 纵向样机。 |
| 5 | 公网与 RemoteS 不可信，RemoteE 最终授权。 |
| 6 | `device_id` 只是名字；本机生成密钥并绑定公钥。 |
| 7 | 首次配对使用临时会话和双端数字确认。 |
| 8 | 使用成熟安全通道、前向保密和密钥隔离，不自创密码学。 |
| 9 | M 可申请目标；E 审批入白名单并可按 M 开启 YOLO。 |
| 10 | 代码签名是正式发布要求，不阻塞开发。 |
| 11 | 服务状态使用 ProgramData/服务身份；GUI 经 ACL IPC。 |
| 12 | 单 EXE 是最终目标，不阻塞早期样机。 |
| 13 | Auto 延后，首版手动 Direct/Relay。 |
| 14 | 永久控制通道、幂等 generation、Store 为派生状态。 |
| 15 | RemoteS 只做单端口授权密文中继和最小审计。 |
| 16 | M/E 有界 GUI 日志；S 强制最小审计与 Event Log fallback。 |
| 17 | 单 E 默认 128 连接；各类队列与中继资源有界。 |
| 18 | 固定 FRP 版本，升级必须显式回归。 |
| 19 | 纵向与发布门禁分层；强制稳定性测试为 30 分钟。 |
| 20 | STATUS 分开记录 Legacy、Runtime 和产品状态，不用总百分比。 |
| 21 | Legacy 只作对照；旧身份不继承，旧映射重新审批。 |
| 22 | MSVC、MinGW、FRP、Release 使用独立构建树。 |
| 23 | UI 状态必须反映完整真实链路。 |
| 24 | 首版 RemoteS 不做 HA，权威状态可备份。 |
| 25 | 首版不做自动更新。 |
| 26 | 用户映射与管理接口回环；公网监听最小化。 |
| 27 | 普通/强制吊销语义分离，显示名不影响身份。 |
| 28 | 本机高风险操作由服务按 Windows SID 授权。 |
| 29 | 首版 TCP + IPv4/DNS，IPv6 显式不支持。 |
| 30 | M 为 E 签发受限中继授权，FRP 字符串不作为身份。 |
| 31 | M/S 也通过双端确认绑定，RemoteS 隔离多个 M。 |
| 32 | 新安全层不扩建 Legacy mbedTLS 2.28 PSK。 |
| 33 | 新控制协议与旧 RMT/1 数据面分离。 |
| 34 | 产品配置、秘密和 FRP 派生状态分离。 |
| 35 | FRP 受 Job Object、ACL、退避与熔断约束。 |
| 36 | Direct/Relay 都经过同一 M/E 端到端安全网关。 |
| 37 | 管理员权限只用于安装/防火墙，日常服务最小权限。 |
| 38 | 白名单规则独立于映射生命周期。 |
| 39 | 显示名称与内部身份彻底分离。 |
| 40 | RemoteS 不获得目标、映射名称和审批内容。 |
| 41 | 配对、重放、跨租户、YOLO 和泄密拒绝路径自动化。 |
| 42 | E 私钥不导出；M/S 提供密码加密备份。 |
| 43 | 首个正式版本范围按本文第 3 节冻结。 |
| 44 | 先更新事实来源与路线，再继续编码；保留 Tasks 1～6。 |
