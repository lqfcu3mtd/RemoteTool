# RemoteTool SecureChannel 规格

版本：1
状态：阶段 C 本机代码与自动化完成；实机/独立密码学复核待完成
更新日期：2026-08-09

## 1. 范围与唯一实现

`SecureChannel` 是 RemoteM 与 RemoteE 之间的端到端安全字节流。Direct 与 Relay 必须使用
相同接口和安全参数；RemoteS、公网和 FRP 均不属于信任根。

首个 Windows 产品只保留一个实现：Windows Schannel/SSPI + CNG/CryptoAPI。它使用操作系统
维护的成熟 TLS 实现，不新增第三方密码库，不扩展 Legacy mbedTLS 2.28 PSK，也不实现 Noise
或自定义加密协议。Legacy `TlsPskContext` 与 RMT/1 不属于本规格。

## 2. TLS 和身份参数

- 固定 TLS 1.2。Windows 10 和 Windows Server 2016 不支持作为统一基线的 TLS 1.3。
- 凭据使用兼容 Server 2016 的 `SCHANNEL_CRED`；不得依赖较新系统才有的
  `SCH_CREDENTIALS` / `TLS_PARAMETERS`。
- 双方均提供 ECDSA P-256 证书并证明私钥持有；证书只是 TLS 容器，产品身份是
  `SHA-256(SubjectPublicKeyInfo DER)` 的完整 32 字节固定值。
- 已配对连接必须常量时间比较预期 SPKI pin。`device_id`、显示名、完整证书、STCP secret、
  FRP token 和系统证书链都不能代替该固定值。
- 只接受 TLS 1.2 ECDHE-ECDSA + AES-GCM：
  `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` 或
  `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`。系统策略没有可用套件时返回不支持错误，不回退
  到 RSA 密钥交换、CBC、PSK、明文或其他协议。
- 禁止会话重连/恢复，确保每条连接重新执行 ECDHE 与私钥证明；收到 TLS 重协商请求时关闭
  连接。

每条连接必须查询并验证协商协议、套件、对端证书和 pin；只依赖 Schannel 握手返回成功不
足以进入 Open 状态。

## 3. 首次配对和数字比较

首次配对使用双方一次性、未预信任的 ECDSA P-256 TLS 身份。TLS 完成后连接保持
`PairingPending`，此时禁止业务读写。连接码只定位一次性 `pair_session_id`，不参与 PSK、
密钥派生或长期身份。

双方构造固定 158 字节 exporter context：

1. 12 字节 `RMT-PAIR` + 版本 1 头；
2. 16 字节 `pair_session_id`；
3. 角色标记 `M`、RemoteM 临时 SPKI pin、RemoteM 32 字节 nonce；
4. 角色标记 `E`、RemoteE 临时 SPKI pin、RemoteE 32 字节 nonce。

字段按角色固定，不按显示名或字节排序。任何全零 session、pin 或 nonce 都拒绝。双方通过
Schannel RFC 5705 exporter，标签固定为 `EXPORTER-RemoteTool-pairing-v1`，context 为上述
字节，派生比较材料并显示六位十进制数字。Schannel 不公开原始 TLS handshake transcript；
本方案绑定标准 exporter 和显式规范化配对 transcript。若独立密码学审查要求直接散列原始
握手字节，必须把它记录为方案阻断，不能虚构可用接口。

数字不一致、任一方拒绝、超时、取消或重复 session 时关闭连接并销毁临时身份。只有两端
明确确认后，阶段 E 才能交换、证明并原子提交长期公钥；阶段 C 的本地确认只允许样机进入
Open，不代表已经完成长期配对。

## 4. 异步生命周期

状态机为：

```text
Created -> Handshaking -> PairingPending|Open
Open -> ShuttingDownSend -> SendClosed -> Closed
Open -> ReceiveClosed -> ShuttingDownSend -> Closed
Open|SendClosed|ReceiveClosed -> Closing -> Closed
```

任何安全、协议、超时、取消或 I/O 失败进入 `Failed`，清理后不得复用。要求：

- 所有 SSPI context 操作、队列与回调在单一 Asio executor/strand 上串行；同一
  `CtxtHandle` 不得并发调用。
- 异步回调持有共享内部状态，不捕获可能失效的裸 `this`；禁止 detached thread。
- 正确处理 `SEC_E_INCOMPLETE_MESSAGE`、`SECBUFFER_EXTRA` 和
  `SEC_I_CONTINUE_NEEDED`；`SEC_I_RENEGOTIATE` 为协议错误，`close_notify` 后仍带有
  `SECBUFFER_EXTRA` 也必须拒绝，不能把尾随密文静默丢弃成正常关闭。
- 握手密文、待解密密文、明文和写队列都有硬上限。超限默认拒绝，不能用无限缓存或重试
  掩盖。
- 握手有界超时；`cancel()` 取消 timer 与 socket 操作、关闭 socket，并保证每个待完成回调
  至多调用一次。
- 正常关闭使用 `ApplyControlToken(SCHANNEL_SHUTDOWN)` 生成 `close_notify`，有界发送后
  停止写端。`async_shutdown_send` 必须先排空已经接受的写入，再发送 `close_notify` 和关闭 TCP
  写侧，同时保留 TLS 读侧，直到对端也发送 `close_notify` 或总关闭期限到期。取消和超时可以
  直接关闭 socket，但不能回退明文。
- 保留读侧不等于后台无限排空。只有调用方提交 `async_read_some` 后才读取和解密后续记录，
  从而把本地消费者背压一直传递到 TCP；调用方停止读取时，关闭总期限最终以失败结束该连接。
  网关在本地写入完成后必须继续提交读取，才能观察业务响应及对端 `close_notify`。
- `Open` 允许读写；`ShuttingDownSend` / `SendClosed` 只允许继续读取；`ReceiveClosed` 只允许
  完成写侧并将后续读取报告为 `PeerClosed`。其他状态均拒绝业务读写。

## 5. 稳定错误与日志

公开错误至少区分：参数/状态错误、握手超时、取消、I/O、缓冲区上限、TLS 协议、TLS 套件、
对端证书、pin 不匹配、exporter、配对拒绝和正常关闭。平台原始错误只作诊断元数据；日志不得
包含私钥、exporter、配对数字、完整证书、nonce、业务明文或会话密钥。

认证或安全参数失败必须关闭当前连接，不触发 Direct/Relay 切换、弱套件、Legacy、PSK 或
明文 fallback。

## 6. 兼容性和门禁

Schannel/CNG 是 Windows 系统组件，不产生 vendored TLS 静态库或额外许可证；安全更新依赖
Windows servicing。API 可编译不等于目标版本实机通过。正式发布前仍必须在受支持或具有
ESU/LTSC 安全更新资格的 Windows 10、Windows 11 与 Windows Server 2016 上验证握手、套件
策略、证书私钥、取消、关闭和互操作。普通 Windows 10 已结束常规支持，Server 2016 也必须
记录退出支持计划。

阶段 C 需要自动覆盖成功数据交换、错误 pin、不同 pairing context、超时、取消、并发关闭、
篡改、重协商/降级拒绝和资源上限；没有运行的实机或独立密码学审查必须记录 `NOT RUN`。
