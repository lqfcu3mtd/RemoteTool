# RemoteTool FRP Relay 纵向规格

版本：1
状态：阶段 D 本机代码与等价自动化完成；阶段 E 增加产品授权插件；真实 FRP 运行依赖环境门禁
更新日期：2026-08-10

## 1. 范围与信任边界

阶段 D 使用仓库固定的 FRP v0.69.1、独立 `frpc` / `frps`、预置的高熵测试身份和静态目标
授权，验证一条 Relay 数据路径：

```text
本地 TCP 客户端
  -> RemoteM 127.0.0.1 用户端口
  -> M SecureMappingGateway
  -> RemoteM frpc STCP visitor 的 127.0.0.1 端口
  -> RemoteS frps 单一公网 TCP 端口
  -> RemoteE frpc STCP proxy
  -> E SecureMappingGateway 的 127.0.0.1 端口
  -> 预置的 numeric IPv4 TCP 目标
```

RemoteS、公网、FRP TLS、FRP token 和 STCP secret 都不属于 M/E 产品身份或业务保密边界。
每条 visitor 字节流仍必须建立阶段 C `SecureChannel`，逐连接固定双方 SPKI 公钥并重新执行
ECDHE。不存在 Legacy、明文、弱套件或其他协议 fallback。

FRP 不直接连接现场目标。RemoteE STCP `localIP` / `localPort` 只能指向 E 网关的回环端口；
目标只保存在 RemoteE 的静态授权映射中，不能从 Relay 字节流、FRP Store 或 RemoteS 下发。
网关不增加跨连接多路复用。

## 2. 监听面

Windows 回环安全网关在绑定前请求独占地址。设置失败或端口冲突时不启动映射，
不允许复用一个活动监听端口。该约束也适用于 [Lite 本机测试](LITE_LOCAL.md)。

- RemoteS 对非回环地址只允许 `bindPort` 一个 TCP 监听；阶段 D 不启用 KCP、QUIC、HTTP(S)
  vhost、TCP mux、SSH gateway 或 Prometheus。阶段 E 只增加一个固定产品授权 HTTP plugin，
  plugin server 必须监听 `127.0.0.1`，不增加公网监听。
- RemoteS Admin 若启用，只能监听 `127.0.0.1`；`proxyBindAddr` 必须显式为
  `127.0.0.1`。STCP 本身不申请业务监听端口。
- RemoteM / RemoteE 的 Admin、Store、visitor、用户网关和 E 网关均只能监听
  `127.0.0.1`。Store 是私有文件，不是网络 listener。
- 启动后必须枚举实际 TCP/UDP listener；发现上述集合之外的监听即进入 Error 并停止相关
  FRP 实例。动态端口先通过 `127.0.0.1:0` 取得候选，再在有界重试内处理释放与启动之间的
  竞争；不得把端口 0 写入 FRP 配置。
- listener 审计是受控 PID 集合在 readiness 时刻的精确快照，不是持续内核 enforcement。
  调用方必须覆盖 Job 中的全部受控进程，并在进程重启/重连 readiness 后以新 PID 再审计；
  快照之后新出现的监听需要下一次审计才能发现。

## 3. FRP 服务端配置合同

生成器只产生以下语义；它只校验路径字段非空、绝对且可安全写入 TOML，不承担存在性、ACL
或 reparse 检查：

```toml
bindAddr = "<explicit address>"
bindPort = <1..65535>
proxyBindAddr = "127.0.0.1"
detailedErrorsToClient = false
log.to = "console"
log.level = "info"
log.disablePrintColor = true

transport.tls.force = true
transport.tls.certFile = "<server certificate>"
transport.tls.keyFile = "<server private key>"
transport.tls.trustedCaFile = "<client CA>"

auth.method = "token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "<token file>"

webServer.addr = "127.0.0.1"
webServer.port = <1..65535>
webServer.user = "<opaque random user>"
webServer.password = "<high entropy password>"
enablePrometheus = false
```

阶段 E 在上述固定基线后只允许生成以下插件段；端口必须与其他回环管理端口不同：

```toml
[[httpPlugins]]
name = "remotetool-relay-authorizer"
addr = "127.0.0.1:<authorization plugin port>"
path = "/frp-auth"
ops = ["Login", "NewProxy", "NewWorkConn"]
```

不得表达第二个插件、非回环地址、任意 path/ops、外部命令或用户提供的插件名称。完整的
grant、challenge、FRP user/proxy 命名与默认拒绝语义见
[RMC1 产品控制协议](CONTROL_PROTOCOL_SPEC.md)。

当前授权 run 对 E grant 的重新校验发生在 Login、NewProxy 与 NewWorkConn。固定 ops 不包含
NewUserConn/Ping，且 FRPS 会预建 work-connection 池；因此撤销可阻止后续授权 hook，但不会
清空已分配 worker 或结束现有 visitor 流。阶段 F 在定义并测试吊销语义前，不得声称“即时
撤销”；若要求拒绝每个后续 visitor，必须经产品审查后扩展固定 hook 集合。RemoteM 默认
900 秒仅限制 run 授权记录复用，不是 FRP 在线 control session 的强制时限。

证书、私钥、CA 与 token 路径字段缺失必须在生成时拒绝。每个进程的四个实际文件必须在
Supervisor 调用 verifier 前作为绝对普通文件打开，逐级拒绝 reparse，按 volume/file index
拒绝重复或 hardlink alias，并以拒写/拒删句柄持有到 runtime cleanup；verifier 后与
`verify --strict_config=true` 后再次复核身份。不能依赖 FRP 缺证书时自动生成的自签名证书，
也不能依赖客户端缺 CA 时的 `InsecureSkipVerify` 行为。私有目录 ACL 属阶段 G 本机边界门禁，
阶段 D 不声称已经验证服务身份 ACL。

## 4. FRP 客户端配置合同

RemoteM / RemoteE `frpc` 使用相同的严格公共配置：

```toml
clientID = "<opaque random client id>"
user = "<opaque role namespace>"
serverAddr = "<explicit RemoteS address>"
serverPort = <1..65535>
loginFailExit = false
log.to = "console"
log.level = "info"
log.disablePrintColor = true

transport.protocol = "tcp"
transport.wireProtocol = "v2"
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = true
transport.tls.certFile = "<client certificate>"
transport.tls.keyFile = "<client private key>"
transport.tls.trustedCaFile = "<server CA>"
transport.tls.serverName = "<certificate DNS SAN>"

auth.method = "token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "<token file>"

webServer.addr = "127.0.0.1"
webServer.port = <1..65535>
webServer.user = "<opaque random user>"
webServer.password = "<high entropy password>"
store.path = "<private absolute store.json>"
```

生成器不接受 KCP、QUIC、WebSocket、vhost、plugin、literal token、`exec` token source、
非回环 Admin、空 server name、相对路径、控制字符或 TOML 注入字符。

## 5. STCP Store 合同

RemoteE 只创建以下 proxy 请求；字段集合必须精确匹配：

```json
{"name":"<opaque proxy id>","type":"stcp","stcp":{"enabled":true,"localIP":"127.0.0.1","localPort":<E_GATEWAY>,"secretKey":"<high entropy STCP secret>","allowUsers":["<RemoteM user>"]}}
```

RemoteM 只创建以下 visitor 请求：

```json
{"name":"<opaque visitor id>","type":"stcp","stcp":{"enabled":true,"serverUser":"<RemoteE user>","serverName":"<same proxy id>","secretKey":"<same STCP secret>","bindAddr":"127.0.0.1","bindPort":<VISITOR_PORT>}}
```

名称、user 和 secret 都是高熵 opaque 值；不得出现设备显示名、目标、端口、申请理由、
metadata 或 annotations。RemoteE 必须精确使用 `allowUsers=[RemoteM user]`，RemoteM visitor
必须显式给出 `serverUser`。STCP secret 对 RemoteS 可见，因此只用于 FRP 路由，不得作为
M/E 身份、授权或对 S 保密的密钥。

Store HTTP/JSON 解码采用 RemoteTool 自己的字段白名单和大小上限。未知字段、错误类型、名称
不匹配、非回环地址、端口越界或过短 secret 均拒绝。上游宽松忽略未知字段不能作为产品边界。

## 6. Admin、就绪与对账

- Admin 客户端只能连接 `127.0.0.1`，认证 API 始终发送 Basic Auth；密码不得进入日志或
  公开错误。
- `/healthz` 无认证且只证明 Admin HTTP 存活，不证明 FRP 已登录。
- RemoteE 通过 `GET /api/status` 等待精确的 STCP `name`、`type=stcp`、`source=store`、
  `status=running` 且 `err` 为空。
- 上游不提供 visitor running 状态；RemoteM 必须以 visitor 回环连接完成一次完整
  SecureChannel/mapping/echo 作为就绪证据。
- Store mutation 在上游可能先持久化、再 reload；HTTP 500 不代表没有写入。任何 mutation
  成功或失败后都重新 GET/list，以 RemoteTool 权威期望状态对账；不得把一次 HTTP 状态直接
  当作最终状态。

只允许固定的 health、status、Store CRUD 和 stop 路径；禁止通用 URL、重定向、代理、远端
host 或任意 `/api/config` 写入。

## 7. 进程生命周期

启动每个进程前重新执行既有 manifest、大小、SHA-256、PE x64 和版本验证，然后运行：

```text
frps.exe verify --config <absolute> --strict_config=true
frpc.exe verify --config <absolute> --strict_config=true
```

verify 必须在有界时间内退出 0，随后才以绝对路径执行
`--config <absolute> --strict_config=true`。不得经过 shell 或拼接命令行。stdout/stderr 有界
捕获并按秘密值扫描；验证或启动失败不回退到其他文件或配置。

`loginFailExit=false` 允许 frpc 在 RemoteS 断开后重连。停止顺序为：停止新业务、关闭网关并
等待连接归零、调用 M/E `/api/stop`、等待有界 grace，最后由受控 Job/进程管理器有界终止
仍存活的 frpc；两侧清空后再有界终止 frps。stock frps 没有 stop API，不能把强制终止描述
为应用层优雅停止。崩溃测试直接终止指定子进程，重启后必须重新读取 Store/status 并对账。

M/E 网关把最大授权连接数硬限制为 128，并按握手密文、待解密密文、明文/写队列、relay
chunk、在途 TLS record 与 8 条预认证 allowance 计算溢出安全的 128 MiB managed-buffer cap。
该门禁不包含 SSPI、证书、内核 socket 或分配器开销，因此不得描述为进程 RSS 上限。

## 8. RemoteS 可见元数据

即使 proxy/user/name 都使用 opaque 值，固定上游仍会在 Login 向 RemoteS 发送真实 Windows
hostname、OS、arch 和 FRP version；RemoteS 还可观察 STCP secret、allowUsers、连接时序和
流量大小。这些是已知泄露，不能声称 S 只看到匿名 ID。

只要不发送 metadata/annotations，且 STCP 永远指向 E 网关，RemoteS 不应获得现场目标地址、
目标端口、映射显示名、申请理由或业务明文。阶段 D 的抓包、日志、状态与 Store 扫描必须使用
已知 sentinel 证明该边界；缺少可执行 FRP 或抓包条件时明确记录 `NOT RUN`。

## 9. 验证门禁

- TOML golden、禁止键、路径/名称注入、端口边界和严格 `verify`；
- Store CRUD、401/404/409/500、未知字段、名称不匹配以及失败后 GET/list 对账；
- 错 STCP secret、错 `serverUser`、非回环 bind、端口占用和意外 listener；
- 每连接 SecureChannel 身份、mapping ID、generation 和连接上限；拒绝发生时不得连接目标；
- 1 B、16 KiB、64 KiB 和 100 MiB 等价数据面、真实 harness 1 MiB 双向 SHA-256；SSH、HTTP、
  SCP 属后续实机/协议客户端矩阵；半关闭、慢消费者、传输中断、M/E gateway 重建；
- M/E/S/frpc/frps 断开、取消、崩溃、重启、并发关闭和有序停止；
- S 的 stdout、状态、Store 和抓包不含业务 sentinel、目标 host/port、显示名或理由。

没有执行的真实 FRP、Windows 抓包或进程重启检查必须写 `NOT RUN`；等价网关 loopback 自动化
不能替代真实 STCP 通过，也不能推导产品已具备安全发布资格。
