# RemoteTool 产品控制协议（RMC1）

状态：阶段 E 线格式与安全边界

## 1. 范围

[Lite 内测](LITE_LOCAL.md) 使用隔离的临时连接，复用 RMC1 帧编解码与安全通道。
同机映射使用 RLT1 前导，跨机在线核验使用 RLP1 前导，SSH 申请为 RLS1。
双方核对后必须在 TLS 内分别确认角色和模式。在线核验只接受心跳及 E 发往 M 的
现场名称更新，拒绝所有申请、授权和业务数据。三种模式不互通，均不具备本规范的持久配对。

Lite SSH 申请模式有独立的消息子集。映射序号在每条已核对连接内连续递增、永不复用。
MappingMutation 只允许 M 提交 1～8 条明确的 IPv4、端口和 M 回环入口申请及统一原因。
E 从连接前锁定的本地登记表按完整地址和端口匹配，未登记直接拒绝，禁止自动审批。
Approval 只由现场发出，每次明确批准最多 30 分钟。Status 用于名称、已就绪的入口端口
及单次连接标识。Revocation 和 Error 使对应申请终止。控制帧 JSON 上限为 2048 字节。

控制和 SSH 数据使用同一监听端口上的独立 TCP 连接。TLS 前的 17 字节分流信息
仅区分控制连接与待匹配的数据连接，不构成授权。数据连接使用首次核对的临时身份
及双向 SPKI 固定，并在 TLS 内核对完整的 32 字节单次随机标识。只允许 E 连接本次控制
会话实际对端，服务端点从 E 登记表读取。每个 SSH 授权最多 4 个并发、256 个连接标识。
双方校验 SSH-2.0 标识行。SSH 服务身份、用户认证和文件访问权限由 SSH 客户端与服务端负责。
断开控制会话、撤销或到期时回收所属入口、握手及已建立连接。

RMC1 是 RemoteM、RemoteE 与 RemoteS 之间的新产品控制协议，只承载配对、身份证明、
映射状态、心跳和 Relay 授权控制。它必须运行在阶段 C 的已认证 `SecureChannel` 上，且与
阶段 D 的 mapping-open 和业务字节流使用不同连接。Legacy `RMT/1`、`SESSION_DATA` 和任意
业务负载不得进入 RMC1；收到跨协议数据时关闭该控制连接，不做协议或明文 fallback。

阶段 E 冻结身份、配对、Relay grant 与通用变更幂等语义。目标放行申请、白名单、YOLO、
吊销策略的具体消息属于阶段 F；枚举值即使预留，也不代表这些行为已经实现。

## 2. 帧

每帧使用 12 字节大端头：

| 偏移 | 长度 | 字段 | 约束 |
|---:|---:|---|---|
| 0 | 4 | magic | 固定 `RMC1` (`0x524d4331`) |
| 4 | 1 | version | 固定 `1` |
| 5 | 1 | flags | 固定 `0` |
| 6 | 2 | type | 仅接受已知控制消息类型 |
| 8 | 4 | payload_length | `1..65536` |

payload 必须是有效 UTF-8 的严格 JSON 对象。解析拒绝未知字段、重复字段、错误类型、非法
UTF-8、越界长度、未知版本/类型/flags 以及缓冲区上限外输入。解码失败不产生状态变更。

## 3. 身份与配对

- `device_id` 与 display name 只用于本地显示，可以重复或修改；不得参与 TLS pin、查找键、
  FRP user/proxy、命名空间、签名或授权决定。
- 只有 RemoteM 可以发起 M/E 或 M/S 配对。连接码只定位有界、一次性的内存会话，不作为
  PSK、KDF 输入或长期凭据。
- 双方用临时 ECDSA P-256 身份建立 Pairing SecureChannel，并从 RFC 5705 exporter 与按角色
  规范化的 transcript 得到相同六位数字。RemoteE/RemoteS 必须由本机用户明确同意且数字
  相同后，才生成长期 CNG ECDSA P-256 密钥。
- 双方交换 canonical SPKI DER 和 SHA-256 pin；接收方先核对 DER 与 pin，再验证对端对规范
  commit transcript 的 ECDSA 私钥持有证明。私钥和完整数字比较值不得写入协议日志。
- 绑定先原子写为 `Pending`，Pending 不得用于认证。双方 durable-ready 后才转为 `Active`；
  失败、取消或超时清理本地 Pending。崩溃后 Pending 只能恢复协议或清理，不得自动激活。

## 4. 变更幂等与代次

变更 envelope 精确包含 `request_id`、`mapping_id`、`generation` 和 `body`。去重键为
`authenticated_peer_key_id + request_id + mapping_id`，并保存 canonical request hash 与完整
结果：相同键和相同内容返回原结果；相同键不同内容返回冲突；旧 generation 与跳代都拒绝，
不修改状态。显示名永远不在去重键中。

配对 dispatcher 额外绑定其创建时的 pairing session ID，并使用每会话最多 32 项的有界内存
结果缓存：完全相同的 request ID 与规范请求返回原结果，同 ID 携带不同请求内容返回冲突；错误
session ID、未知枚举和缓存容量超限均拒绝，且不得污染或推进当前配对状态。缓存仅提供连接内
重试幂等性，不取代通用控制变更的持久去重 ledger。

## 5. Relay grant 与登录证明

RemoteM 仅在已有 Active M/E 与 M/S 绑定后签发 grant。固定字段绑定唯一 grant ID、M/E/S
公钥 ID、RemoteS 分配的租户命名空间、唯一 `stcp-relay` scope、generation、有效期和 ECDSA
签名。RemoteS 必须严格解码并验证 M 签名、audience、subject、namespace、scope、generation、
时间和吊销源；吊销源不可用也默认拒绝。

每次 RemoteE 登录使用 RemoteS 预先经已配对控制连接签发的一次性 challenge，并由 E 长期
私钥签名。challenge 即使证明失败也消费，过期、未知、重复或跨 grant 使用均拒绝。M 登录
同样使用 M/S 已配对身份和一次性 challenge 证明；FRP token/TLS/STCP secret 不替代产品身份。

## 6. FRP 授权插件边界

RemoteS 只允许一个产品内回环 HTTP 插件，固定路径 `/frp-auth`，操作集合固定为 `Login`、
`NewProxy`、`NewWorkConn`。插件只监听 `127.0.0.1`，限制请求头/体、并发数和总 deadline，
严格解析固定 FRP v0.69.1 请求/响应形状。

E Login 后的授权 run 记录保留 grant ID、issuer/subject/audience 与 generation；每次
`NewProxy`、`NewWorkConn` 都重新读取 M/S binding 和 grant 吊销状态，任何不匹配或状态不可用
均拒绝。当前固定 hook 集合不包含 `NewUserConn` 或 `Ping`：这能阻止后续授权 hook 接受已吊销
grant，但不能清除 FRP 预建的 work-connection 池，也不能终止已建立的 visitor 流。因此不得把
该行为描述为“吊销后立即断流”；阶段 F 必须明确新 visitor 与现有流的吊销语义，再按需扩展
FRP hook/运行时控制面。

RemoteM 的默认 900 秒只限制内存 run 授权记录的复用，不会强制关闭仍在线的 FRP control
session（固定 hook 集合没有 `Ping`）。run 记录过期或授权服务重启后，客户端提供的旧
`run_id` 不作为凭据；只有新的一次性 challenge 和有效签名通过，服务端才发新随机 run ID。
若旧 FRPS control 仍在线，FRP 可能暂时因相同 client ID 而拒绝新 control；运行时须在后续
产品集成中协调授权状态与 FRPS 的有界停止/重启，不得盲信旧 run ID 或无条件复活授权。

- RemoteM Login metadata 精确为 role、challenge、proof；user 为 `m-<namespace>`。
- RemoteE Login metadata 精确为 role、grant、challenge、proof；user 为 `e-<namespace>`。
- RemoteE NewProxy 仅允许 STCP，wire name 为
  `e-<namespace>.<32 lowercase hex opaque proxy id>`。
- run 过期/未知时只有新 challenge、签名和（RemoteE）当前 grant 验证成功后才可分配新 run ID；
  客户端提交的 previous `run_id` 不会作为恢复凭据。
- 未绑定身份、错误签名、过期/重放、跨租户、未知字段、非 STCP 或授权状态不可用一律拒绝。

grant、proof、challenge、配对数字、私钥和业务内容不得出现在响应错误或日志中。

## 7. 生命周期

控制读写队列、帧缓冲、challenge ledger 和 request ledger 必须有硬上限。握手、读、写、停止
和取消均有明确异步生命周期和有界 deadline；终态回调至多一次。控制连接断开不降低认证
要求，也不切换到 Legacy、明文或宽松 FRP 路径。
