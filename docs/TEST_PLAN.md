# 远程维护隧道工具测试计划

版本：2.0

适用范围：FRP 三端产品 V2 门禁 + Legacy RMT/1 回归参考

> 2026-08-09 起，首个正式版本的强制稳定性验证为 **30 分钟混合压力测试**；8 小时 soak
> 是扩大部署前的可选验证，不是强制发布门禁。下方 RMT/1 帧和 Session 清单仍用于 Legacy
> 回归，但不能替代新产品的配对、授权、FRP Relay、服务和端到端安全测试。

## 1. 测试原则

- 单元测试验证纯逻辑；
- 集成测试使用真实loopback Socket；
- 端到端测试启动真实RemoteTool Core、Agent Core和目标服务；
- GUI只做必要的界面行为测试，网络正确性不得依赖人工点击验证；
- 所有超时测试使用可注入时钟或较短测试配置，避免依赖长时间sleep；
- 所有随机测试记录随机种子；
- 测试失败必须返回非0退出码；
- 不允许通过重试隐藏确定性失败。

## 2. 测试层级

启用 `RMT_LITE_LOCAL` 时额外运行 [Lite 专项验证](LITE_LOCAL.md)。
同机演练须核对双向回环数据和撤销。跨机核验须覆盖域名解析和取消、IPv4 绑定、
模式混连拒绝、未确认退出、名称隐私、禁用映射、并发现场和断开重启。
另以 SSH 申请模式测试精确的 IP 与端口组合、未登记拒绝、逐项人工授权、控制消息方向、
入口冲突、非 SSH 标识、活动连接撤销和重连清空授权。运行 `tests/integration/lite_ssh_smoke.py`
以临时密钥和测试服务验证系统 SSH 认证、SCP 上传、SFTP 下载及文件逐字节校验。
同一电脑的两个进程即使走本机网卡，也不能替代两台实机跨网验收或下文的发布门禁。

| 层级 | 内容 | 每次提交 | Phase完成 | 发布前 |
|---|---|---:|---:|---:|
| Unit | 编解码、状态机、配置、策略 | 是 | 是 | 是 |
| Integration | TCP、Tunnel、Session | 是 | 是 | 是 |
| E2E | RemoteTool-Agent-目标服务 | 核心改动 | 是 | 是 |
| Fault | 断网、半包、超时、拥塞 | 否 | 是 | 是 |
| Stability | 30分钟混合负载和资源趋势 | 否 | 是 | 是 |
| Extended Soak | 8小时扩大部署观察 | 否 | 可选 | 可选 |
| Windows Manual | GUI、绿色运行、工具互通 | 否 | Phase 4起 | 是 |

### 2.1 FRP V2 纵向样机门禁

在产品 GUI、服务和单 EXE 之前，使用固定 FRP v0.69.1、独立 `frpc` / `frps`、预置高熵
测试身份和静态目标授权验证：

- RemoteS 对公网只监听一个配置的 TCP 端口，Admin、Store、plugin 和 GUI IPC 只在回环；
- RemoteE 不开放入站端口，M/E 均主动连接 RemoteS；
- 真实 STCP/visitor 字节流经过 M/E `SecureMappingGateway`，RemoteS 抓包、日志和状态文件
  不包含业务明文、目标地址/端口、映射显示名、申请原因或白名单内容；
- SSH 交互、普通 HTTP、SCP 和 100 MiB 双向 SHA-256 一致；
- 每条业务连接重新验证身份、映射 ID、授权 generation 和 RemoteE 目标规则；
- 半关闭、慢消费者、断网、取消、M/E/S/FRP 崩溃和重启结果稳定，队列与超时有界；
- 固定 TOML 字段、Store 请求/响应、动态端口、状态和错误映射有契约测试。

纵向样机未通过时，不进入真实配对、服务化或单 EXE 工作。

### 2.2 FRP V2 安全拒绝矩阵

自动化至少覆盖：

- 过期、重复、猜测、抢占的配对码及双端数字比较不一致；
- 配对中间人、握手重放、篡改、旧 generation、旧授权和已吊销密钥；
- 同名不同公钥、未授权登录、跨 RemoteM 命名空间和代理冒用；
- 密文、控制消息、映射 ID、Relay 凭证和目标请求篡改；
- RemoteM 远程开启 YOLO、绕过白名单或访问通配、广播、组播、IPv6 目标；
- 普通与强制吊销的不同连接语义；
- 密钥、连接码、业务负载或完整凭证写入日志、错误、崩溃输出和状态文件；
- RemoteS 审计文件与 Windows Event Log 均不可用时拒绝新公网登录，并保持已有连接；
- 未授权 Windows SID 经 GUI/命名管道执行配对、审批、YOLO、吊销或敏感配置修改。

### 2.3 FRP V2 正式发布门禁

- RemoteM、RemoteS、RemoteE 三角色各自单 EXE；Release 不含 Legacy/明文入口；
- 运行时清单、大小、SHA-256、PE x64、版本、架构与第三方许可证检查通过；
- 正式对外产物 Authenticode 签名和发布者链校验通过；开发、调试和内部测试不受正式证书
  阻塞；
- Windows 10 x64、Windows 11 x64、Windows Server 2016 x64 实机验证便携与服务模式；
- 服务注销、GUI 退出、系统重启、ACL IPC、调用者 SID、低权限服务身份和备份恢复通过；
- 手动 Direct 与 Relay 均通过相同的端到端安全、目标授权、吊销、日志和资源测试；
- 128 并发连接、慢消费者、断连、重启、半关闭和 30 分钟混合压力测试通过；
- 30 分钟测试记录内存、句柄、线程、重连和错误趋势，无持续线性增长或失控重启；
- Disabled 测试不计入通过；Legacy Disabled 测试可不修，但新数据面必须有等价覆盖。

### 2.4 阶段 B 构建与发布负向门禁

- 默认 MSVC、默认 MinGW 和所有 Release 构建树不得出现 Legacy GUI 可执行文件；
- 只有 Debug + `RMT_INSECURE_DEV=ON` 生成两个名称含 `insecure-dev` 的 Legacy 程序；
- `RMT_INSECURE_DEV=ON` 与非 Debug 配置组合必须在配置阶段返回非零；
- Legacy 启动只接受精确确认参数，大小写变化、前后缀或 `=value` 均不接受；
- 正式发布入口在三角色安全门禁未完成时返回非零，且在拒绝前不创建、删除、重命名或覆盖
  `dist` 的任何内容；测试使用二进制哨兵和嵌套文件逐字节比较；
- CMake 预设记录并检查预期编译器，MSVC、MinGW、FRP 和 Release 缓存不得复用。

### 2.5 阶段 C SecureChannel 门禁

- Windows Schannel/CNG 是新产品唯一安全栈；构建和依赖检查不得把 Legacy mbedTLS PSK
  接到新 SecureChannel；
- MSVC 与 MinGW 均编译 ECDSA P-256 身份、TLS 1.2 mTLS、SPKI pin 和 RFC 5705 exporter
  路径；双方固定 pin 成功，错误 pin 默认拒绝；
- 握手后只接受 ECDHE-ECDSA + AES-128/256-GCM；TLS 1.0/1.1、TLS 1.3 统一基线、RSA
  key exchange、CBC、重协商、无客户端证书和明文 fallback 均拒绝；
- 首次配对握手后保持 `PairingPending`，业务读写在本地确认前拒绝；相同规范化 transcript
  导出相同六位数字，session、角色 pin 或 nonce 任一变化都会改变比较结果；
- Loopback 覆盖双向加密流、分片、超过单条 TLS record 的数据、错误 pin、超时、取消、
  concurrent shutdown、close_notify、队列/输入上限与回调至多一次；
- Windows 10（受支持 LTSC/ESU）、Windows 11、Windows Server 2016 的实机互操作、禁用
  套件组策略和独立密码学审查分别记录；没有执行时必须写 `NOT RUN`。

### 2.6 阶段 D FRP Relay 纵向门禁

- 配置 golden 必须证明 frps 只有一个非回环 TCP `bindPort`，Admin/Store/proxy bind 只在
  回环；frpc 只使用 TCP wire v2，双方 FRP TLS 的证书、私钥、CA、server name 和 token file
  均必填；KCP、QUIC、vhost、TCP mux、SSH gateway、plugin 和 literal/exec token 不可表达；
- STCP proxy/visitor Store 请求与固定 v0.69.1 响应使用 typed 严格模型；未知字段、名称不匹配、
  非回环地址、端口越界、空 allowUsers、disabled mutation、错 user/secret、非 STCP、JSON
  深度/节点超限和失败后状态不一致均拒绝；
- Admin 只连接字面 `127.0.0.1`，固定 endpoint allowlist、Basic Auth、header/body 上限和总超时；
  覆盖 401/404/409/500、半包、截断、重复/冲突长度、重定向和 mutation 后 GET/list 对账；
- 进程先执行 manifest/哈希/PE/版本验证和 FRP `verify --strict_config=true`，随后才启动；覆盖
  verify 失败、异常退出、输出上限/秘密扫描、取消、有序 frpc stop、frps 连接未归零拒绝停止、
  Job 兜底终止和重启；config 以及每角色 CA/cert/key/token 四个 immutable input 必须在 verifier
  前锁定，拒 reparse、hardlink alias 和 verify→runtime 替换；
- M/E 网关逐连接执行阶段 C SecureChannel、双方 SPKI pin、mapping ID、generation、连接上限和
  E 侧静态 numeric 目标；成功 ACK 前不转发用户数据，任何拒绝都不得连接目标或泄露目标；
  最大连接数 128，managed-buffer 预算必须包含 SecureChannel 队列、relay/in-flight record 和
  预认证 allowance，不能只按 relay chunk 估算；
- 网关等价数据面覆盖 1 B、16 KiB、64 KiB、100 MiB、双向 SHA-256、慢消费者、半关闭、断连、
  超时、取消、并发关闭和 M/E 重启。真实 FRP harness 必须把同一 visitor 字节流替换进网关；
  缺少可执行 FRP/测试证书/抓包权限时只能标为 CTest Skip 和 `NOT RUN`，不能计入通过；
- 真实 STCP 成功后扫描 RemoteS stdout、状态、Store 和抓包；不得出现业务 sentinel、目标地址/
  端口、映射显示名、申请理由或白名单。固定上游必然暴露 hostname、OS、arch、FRP version、
  STCP secret 和流量时序，该已知元数据不得被误报为隐藏。

### 2.7 阶段 E 身份、控制与 Relay 授权门禁

- 长期 CNG 身份覆盖 create/open/delete、重启后 SPKI 稳定、ECDSA 签验、wrong key/篡改、
  角色化 locator、RemoteE 不可导出及未绑定失败密钥清理；不得使用开发文件密钥 fallback。
- M/E 与 M/S 均以真实 Pairing SecureChannel 执行 exporter 六位数字比较；E/S 只有本机确认后
  才生成长期密钥。覆盖错误数字、拒绝、超时、取消、claim race、同名异 key 和 transcript/
  proof 篡改。
- binding repository 严格拒绝未知/重复/错误 schema、DER/pin 或 locator/key 不匹配、损坏状态
  与原子写失败；Pending 不得进入认证查询。双端 durable-ready 前失败必须保持双方不可用，
  Active 后重启应能重开同一身份。
- RMC1 覆盖逐字节分片、多帧合并、最大帧/队列、非法 UTF-8/JSON、未知 version/type/flags、
  控制连接出现 mapping/business 数据、读写/取消/关闭竞态和回调至多一次。配对消息必须使用
  产品 codec/dispatcher，不得由测试直接调用状态机来替代线协议。
- Relay grant 覆盖确定性 wire roundtrip、每字段篡改、wrong M/E/S/namespace/scope/generation、
  nbf/expiry、签名错误、subject DER/pin 不一致、吊销状态不可用与 possession proof 重放。
- FRP 授权插件真实回环 HTTP 覆盖 M/E Login、E STCP NewProxy、NewWorkConn、授权 run 生命周期、
  401/畸形 framing/未知字段/跨 namespace/非 STCP/过期/重放/default-deny；监听只允许回环，
  请求、响应、错误和日志不得包含 grant、challenge、proof 或完整公钥材料。E 登录后切换吊销
  状态或 M/S binding generation 必须使后续 NewProxy/NewWorkConn fail-closed；有效新挑战可以
  恢复过期/未知 run，但必须由服务端分配新 run ID。
- challenge ledger 并发消费同一 proof 必须恰有一次成功，其余请求为未知/已消费拒绝；插件依赖
  抛异常导致 worker 退出后可直接重启，不要求调用方先显式 stop；非法 pairing kind 不改变 workflow
  状态且不生成密钥；dispatcher 错误 session 不污染当前配对、相同 request ID/内容返回缓存结果、
  同 ID 不同内容返回冲突。
- MSVC 与 MinGW 使用独立构建树运行定向测试、完整构建与完整 CTest。真实 FRP 因应用控制、
  缺失 `frps`/Go 或测试 PKI 无法运行时必须记录 Skip 77/`NOT RUN`，不得由 loopback 替代。
- 阶段结束执行 `tools/stage_e_stability.ps1`：连续 30 分钟重复运行身份/控制/plugin/网关
  的 13 项定向单元与 loopback 套件，记录轮数、测试数量、退出码、失败数和测试进程工作集
  采样；这是自动化组件 soak，不等价于尚未接入产品的三角色混合会话负载。阶段 H 产品接线后，
  另需执行真实三角色/FRP 混合运行门禁；8 小时测试仍为可选。

> 下方第 3～15 节是 Legacy RMT/1 的详细回归清单。行为仍存在时继续测试；被新数据面取代
> 后不得用这些测试推导 FRP V2 已通过。

## 3. 单元测试清单

### 3.1 帧编解码

- 官方测试向量编码一致；
- 一次输入完整帧；
- 每次输入1字节；
- 随机分片边界；
- 一次输入多个帧；
- 头部结束处截断；
- Payload中途截断；
- 错误Magic；
- 错误Version；
- 非零Flags；
- PayloadLength刚好上限；
- PayloadLength超过上限；
- SESSION_DATA为0；
- SESSION_DATA为16KiB；
- SESSION_DATA超过16KiB；
- 未知Type；
- Session消息的SessionId为0；
- 控制消息的SessionId非0。

### 3.2 JSON Payload

- 每种消息合法最小对象；
- 缺少每个必填字段；
- 字段类型错误；
- 未知字段；
- device_id为空、过长、非法字符；
- target_port为0、65535、65536；
- target_host为IPv4、IPv6、域名和非法文本；
- connect_timeout边界；
- 非UTF-8；
- 尾随逗号和注释。

### 3.3 状态机

- 每个合法转换；
- 每个非法转换；
- ONLINE前收到OPEN_SESSION；
- 已关闭Session收到迟到CLOSE；
- 未知Session收到DATA；
- OPEN_PENDING超时；
- 半关闭后仍收到允许方向数据；
- 半关闭后发送方再次发送DATA应失败；
- stop操作幂等。

### 3.4 Session ID

- 从1开始；
- 不返回0；
- 并发申请不重复；
- 最近关闭ID不复用；
- 接近uint32上限时要求重建Tunnel。

### 3.5 目标策略兼容配置

- 旧 `target_policy` 配置可正常加载和原样保存；
- 空数组不阻断RemoteTool已保存映射的目标连接；

### 3.6 配置

- 默认值；
- 完整合法配置；
- 缺失文件；
- 无读取权限；
- 空文件；
- 损坏JSON；
- 错误schema_version；
- 重复device_id；
- 重复本地端口；
- 原子写入成功；
- 写入失败时旧文件不损坏；
- DPAPI加解密；
- 不同Windows用户不能直接解密另一用户密钥。

## 4. 集成测试组件

测试辅助程序至少包含：

- EchoServer：回显任意字节；
- SlowEchoServer：可控制读取和写出速度；
- HalfCloseServer：验证TCP半关闭；
- HttpTestServer：返回HTML、CSS、JS、图片和并发API请求；
- FaultProxy：按配置分片、延迟、断开或阻塞TCP；
- TestClock：控制心跳和退避时间；
- ProcessHarness：启动、等待、终止RemoteTool Core和Agent进程。

## 5. Phase 1 集成场景

| ID | 场景 | 预期 |
|---|---|---|
| P1-01 | 一个Agent连接 | ONLINE |
| P1-02 | 两个不同Agent连接 | 均ONLINE |
| P1-03 | 重复device_id | 新连接被拒绝 |
| P1-04 | Agent进程终止 | 超时内OFFLINE |
| P1-05 | RemoteTool重启 | Agent退避后重连 |
| P1-06 | 心跳ACK丢失 | Agent主动重连 |
| P1-07 | 半帧后断开 | 无崩溃、资源释放 |
| P1-08 | 超长帧 | 连接断开并记录错误码 |

## 6. Phase 2 集成场景

| ID | 场景 | 数据量 | 预期 |
|---|---|---:|---|
| P2-01 | Echo小数据 | 1 B | 一致 |
| P2-02 | DATA边界 | 16 KiB | 一致 |
| P2-03 | 自动分帧 | 64 KiB | 一致 |
| P2-04 | 随机数据 | 100 MiB | SHA-256一致 |
| P2-05 | 目标拒绝 | - | 明确失败、无泄漏 |
| P2-06 | 目标超时 | - | 在规定时间失败 |
| P2-07 | 目标不允许 | - | Agent拒绝 |
| P2-08 | 本地半关闭 | 1 MiB响应 | 响应完整后关闭 |
| P2-09 | Tunnel中断 | 传输中 | Session全部关闭 |

## 7. Phase 3并发和背压

### 7.1 同一映射多连接

- 同时建立不少于32个连接；
- 每个连接使用不同随机数据流；
- 校验每个连接数据只回到自身；
- 随机关闭其中一半；
- 其余连接继续正常传输；
- 再补足到原并发数量。

### 7.2 多映射

- 至少4个映射；
- 总计128个Session；
- 每个映射目标不同；
- 停止一个映射，仅对应Session关闭；
- 其他映射心跳和数据不中断。

### 7.3 慢消费者

- Session A目标停止读取；
- Session B持续echo；
- 心跳持续正常；
- A达到高水位后暂停源读取；
- B延迟不得出现数量级恶化；
- A恢复读取后缓冲下降并继续。

### 7.4 上限

- 单映射连接不因达到32个而被拒绝；
- 第129个单Agent连接被拒绝；
- 另一个Agent仍可独立建立连接；
- 关闭一个Session后该Agent可立即建立一个新连接；
- 拒绝不影响已有连接；
- UI计数正确；
- 日志错误码正确。

## 8. Web验证

HttpTestServer页面包含：

- 1个HTML；
- 2个CSS；
- 3个JS；
- 20张小图片；
- 10个并发API请求；
- 一个1 MiB下载；
- keep-alive与新建连接混合。

验证：

- Chrome和Edge通过 `http://127.0.0.1:<port>` 加载成功；
- 所有资源状态正确；
- 多次刷新可用；
- 同时打开至少3个窗口可用；
- 一个窗口关闭不影响另外窗口；
- 不要求RemoteTool理解HTTP内容。

HTTPS目标同样作为透明TCP测试；证书验证由浏览器处理。

## 9. SSH验证

使用真实OpenSSH Server或隔离测试容器：

- 一个客户端登录并执行命令；
- 三个客户端同时登录；
- 每个客户端连续执行100条命令；
- 一个客户端执行持续输出命令；
- 随机关闭其中一个客户端；
- 其他客户端保持可用；
- SFTP不属于MVP验收，但通过同一SSH映射工作不应被主动阻止。

RemoteTool和Agent日志不得出现SSH认证内容。

## 10. 安全测试

- 无PSK连接失败；
- 错误PSK连接失败；
- 一个设备PSK不能冒充另一device_id；
- 禁用设备连接失败；
- 删除设备后旧PSK失效；
- 短码过期；
- 短码使用一次后失效；
- 连续失败达到上限后失效；
- 捕获流量搜索已知SESSION_DATA明文，结果不存在；
- 捕获流量搜索device_key，结果不存在；
- 篡改TLS数据连接失败；
- 配置中不出现明文长期PSK；
- 日志中不出现PSK或SESSION_DATA；
- Release包不存在 `insecure-dev` 开关或二进制；
- `target_policy` 兼容字段不被误判为运行时安全边界。

## 11. 故障注入

- TCP每1字节分片；
- 随机1～500毫秒延迟；
- 传输中立即RST；
- 只关闭写方向；
- RemoteTool进程强制终止；
- Agent进程强制终止；
- 目标服务重启；
- Windows网卡禁用后恢复；
- 系统睡眠后恢复；
- 本地端口被其他程序占用；
- 配置目录只读；
- 模拟磁盘写入失败；
- 系统时间向前/向后调整，超时仍基于单调时钟。

每个故障场景要求：无崩溃、无死锁、句柄最终释放、界面状态准确、错误码明确。

## 12. Legacy 性能与资源基线

Demo不是性能产品，但需要建立回归基线。建议在普通Windows x64电脑记录：

- 空闲RemoteTool内存；
- 空闲Agent内存；
- 1、32、128 Session内存；
- 单Session吞吐；
- 32 Session总吞吐；
- 心跳延迟；
- 30分钟混合负载下的句柄数、线程数、内存和重连趋势；
- 条件允许时补充8小时扩大部署观察。

硬性要求：

- 空闲时不得忙轮询单核；
- Session关闭后Socket和计时器数量回落；
- 30分钟强制测试不出现持续线性资源增长；如执行8小时测试，同样不得持续线性增长；
- 控制心跳不能因单一大流量Session超时。

具体吞吐数值在首次稳定实现后记录为后续回归基线，不在编码前虚构指标。

## 13. Legacy Windows人工验收

Windows 10 x64、Windows 11 x64和Windows Server 2016 x64（桌面体验）分别执行：

1. 解压RemoteTool绿色包；
2. 双击启动，无管理员提示；
3. 添加设备并生成配对信息；
4. 解压Agent包并配置；
5. 双击Agent，显示ONLINE；
6. 添加SSH和Web映射；
7. 用系统或第三方SSH客户端建立三个连接；
8. 用Chrome/Edge打开并多次刷新Web；
9. 断开现场网络再恢复；
10. 确认Agent自动重连；
11. 重启RemoteTool，配置恢复；
12. 删除设备，旧Agent不能再次上线；
13. 普通用户账户重复验证。

## 14. 发布阻断条件

出现以下任一情况不得发布：

- 已知远程代码执行、认证绕过或明文密钥问题；
- Legacy 或任何明文数据面可进入正式 Release；
- SecureChannel、M/E 端到端业务网关、真实配对或 RemoteE 最终授权未完成；
- RemoteS 能读取业务明文或从产品状态获得目标授权详情；
- RemoteS 同时无法写最小审计与 Windows Event Log，却仍接受新公网登录；
- Release可退回明文；
- 多Session数据串线；
- 关闭一个Session导致其他Session异常；
- Web并发资源无法稳定加载；
- Agent掉线后RemoteTool残留不可清理连接；
- 配置损坏被静默覆盖；
- 需要管理员权限才能正常启动；
- Windows 10 x64、Windows 11 x64或Windows Server 2016 x64（桌面体验）任一正式支持基线的核心验收未执行；
- 第三方许可证未确认。

此外，正式对外产物未签名、三角色单 EXE 未完成、30 分钟混合稳定性测试未执行或三平台
实机矩阵未执行时均不得发布。8 小时 soak 未执行本身不阻断首个正式版本。

## 15. 测试报告模板

```markdown
# Test Report

- Version/Commit:
- OS:
- Compiler:
- Build type:

## Automated
- Unit: pass/fail
- Integration: pass/fail
- E2E: pass/fail
- Security negative: pass/fail
- Disabled (not counted):

## Manual
- SSH multi-connection: pass/fail
- Web multi-window: pass/fail
- Reconnect: pass/fail
- Direct/Relay actual route: pass/fail
- Windows service/IPC/SID: pass/fail
- Signed single-EXE release: pass/fail

## Stability
- Duration:
- Peak sessions:
- Initial/final memory:
- Initial/final handles:
- Initial/final threads:
- Reconnect/error trend:

## Security
- SecureChannel / pairing:
- Relay capture and metadata check:
- Whitelist / YOLO / revoke:
- Secret-log scan:

## Known issues
- ...
```
