# RemoteTool 产品身份与状态（阶段 E）

状态：阶段 E 数据模型与持久化边界

## 1. 密码学身份

产品身份是 ECDSA P-256 公钥及其 canonical SPKI DER 的 SHA-256 pin。内部 locator、binding ID、
grant ID 和 namespace 均由密码学安全随机源生成的 opaque 值构成。`device_id`、主机名、备注和
display name 都只是 UI 元数据，不能作为认证、授权、去重、路径或 FRP 名称的键。

长期密钥位于当前用户 Microsoft Software KSP：RemoteE 始终不可导出；RemoteM/RemoteS 默认
也不可导出，只有后续明确的密码加密备份策略可以选择 encrypted-export，绝不允许明文导出。
locator 精确为 `rmt-id-v1-{e|m|s}-` 加 32 个小写十六进制字符。临时配对密钥与失败的未绑定
长期密钥必须显式删除；已绑定持久密钥只由显式生命周期操作删除。

## 2. Binding

Binding 至少包含随机 binding ID、关系种类 M/E 或 M/S、本地角色、本地 key locator、M 公钥
pin、对端公钥 pin、创建时间、generation、状态和可选 M/S namespace。显示名可以重复，且
从不参与唯一性。相同显示名、不同公钥必须成为新的候选关系，不得覆盖旧 binding。

持久化状态只有 `Pending` 与 `Active`：

- `Pending`：本地私钥持有证明已验证且本地原子 prepare 成功，但双端 durable-ready/commit
  尚未收敛；不得用于 TLS pin、grant、FRP 登录、映射或业务连接。
- `Active`：可恢复提交协议已经收到对端 durable-ready 并完成本地原子 activate；只有此状态
  可以进入认证和授权快照。

失败、取消、超时会原子删除 Pending 并删除对应未绑定密钥。崩溃恢复不得猜测提交结果：读取
Pending 后只能继续同一绑定的恢复协议或由本机清理。跨机器无法提供瞬时数据库原子性；安全
不变量是任何一侧仍为 Pending/缺失时，端到端认证无法成功且不会产生授权访问。

## 3. 存储

产品状态使用 `ProductStateStore` 的严格 JSON、大小限制、私有路径检查和原子替换。repository
必须拒绝未知/重复字段、错误 schema、损坏 JSON、重复 binding ID、重复 Active peer identity、
本地 key locator 角色不符、无法重开密钥、SPKI 与记录 pin 不一致，以及任何验证/写入失败。
损坏状态不能回退为空配置或自动覆盖。

认证消费者只能取得经过密钥重开和 SPKI 复核的 Active 快照；不得直接读取未验证 JSON，亦不得
把 Pending 混入查询结果。display name 的修改不改变身份 key、namespace 或 generation。

## 4. 删除、备份与服务模式边界

阶段 E 只提供当前用户持久身份和安全删除原语。RemoteM/RemoteS 的密码加密备份格式、恢复冲突
处理，以及 RemoteE/RemoteS Windows Service 在 ProgramData、服务 SID 与 ACL IPC 下的密钥
所有权属于阶段 G/H，当前不得声称已完成。便携模式的 current-user KSP 身份不能自动当作服务
身份，也不能通过复制 locator 或状态 JSON 迁移私钥。
