# RemoteTool 文档索引

本目录同时保留当前 FRP 三端产品规范和 Legacy 两端实现资料。接手者必须先判断文档适用
范围，不能把 Legacy 的协议、绿色目录或发布结论套到新产品。

## 当前必读顺序

1. [../STATUS.md](../STATUS.md)：当前进度、验证证据、已知限制和发布状态的唯一真实来源。
2. [FRP 三端产品架构 V2](superpowers/specs/2026-08-09-frp-three-tier-architecture-v2.md)：
   当前产品、安全、运行形态和首版范围的规范基线。
3. [安全 FRP 产品路线图](superpowers/plans/2026-08-09-secure-frp-product-roadmap.md)：
   实施顺序、失败行为和阶段门禁。
4. [SecureChannel 规格](SECURE_CHANNEL_SPEC.md)：TLS、SPKI pin、配对数字和异步生命周期。
5. [FRP Relay 纵向规格](FRP_RELAY_SPEC.md)：STCP 配置、Store、网关、监听和进程合同。
6. [RMC1 产品控制协议](CONTROL_PROTOCOL_SPEC.md)：配对控制、幂等、Relay grant 和 FRP 授权。
7. [产品身份与状态规格](PRODUCT_IDENTITY_SPEC.md)：长期 CNG 身份与 Active/Pending binding。
8. [TEST_PLAN.md](TEST_PLAN.md)：Legacy 测试清单及 FRP V2 新门禁。
9. [CODING_STANDARDS.md](CODING_STANDARDS.md)：C++、分层、并发、验证和提交约定。
10. [ENVIRONMENT.md](ENVIRONMENT.md) 与 [INSTALL.md](INSTALL.md)：工具链和环境准备。

## 文档适用范围

| 文档 | 地位 | 用途 |
|---|---|---|
| `STATUS.md` | 当前、唯一进度事实 | 判断已实现、已验证、Disabled、未执行和发布阻断项 |
| FRP 三端产品架构 V2 | 当前规范 | RemoteM/S/E、信任、配对、控制、授权、服务、发布 |
| 安全 FRP 产品路线图 | 当前路线 | 阶段 A～I 的顺序与验收，不是已完成清单 |
| `SECURE_CHANNEL_SPEC.md` | 当前组件规范 | 阶段 C TLS、安全身份、数字比较和生命周期合同 |
| `FRP_RELAY_SPEC.md` | 当前组件规范 | 阶段 D FRP 配置、STCP Store、安全网关和进程合同 |
| `CONTROL_PROTOCOL_SPEC.md` | 当前组件规范 | 阶段 E RMC1 配对、控制、grant 和 FRP 授权合同 |
| `PRODUCT_IDENTITY_SPEC.md` | 当前组件规范 | 阶段 E 长期身份、binding 与持久化合同 |
| `TEST_PLAN.md` | 当前测试入口 | V2 门禁 + 保留的 Legacy 组件测试 |
| `DEVELOPMENT_SPEC.md` | Legacy 参考 | 旧 RemoteTool/Agent 两端 MVP 产品范围 |
| `PROTOCOL_SPEC.md` | Legacy 参考 | 旧 RMT/1 帧、消息和 Session 状态机 |
| `CONFIG_SPEC.md` | Legacy 参考 | 旧绿色目录与 JSON schema |
| `IMPLEMENTATION_PLAN.md` | 历史计划 | 旧 Phase 0～6，不再决定新产品实施顺序 |
| 2026-07-26 三端架构 | 历史提案 | V2 形成前的设计背景；冲突处由 V2 取代 |
| FRP Runtime Foundation 计划 | 部分执行的历史计划 | Tasks 1～6 已完成；7～12 暂停并等待新版前置阶段 |
| `AI_HANDOFF_PROMPT.md` | 当前接手入口 | 汇总必读顺序和下一代码任务；不能代替事实来源 |

文档与代码、测试不一致时，先确认当前行为并在 `STATUS.md` 记录。只有涉及产品行为、兼容性
或安全边界的选择才请求新决策；不得静默选择最方便的解释。

## 已确认的首版边界

- 三个角色：RemoteM 普通用户 GUI、RemoteS 单端口不可信中继、RemoteE 最终授权端。
- RemoteE 与 RemoteS 最终同时支持便携模式和低权限 Windows Service。
- Direct 与 Relay 由用户手动选择，均通过相同的 M/E 端到端安全网关；Auto 延后。
- `device_id` 只作为显示名；M/E 和 M/S 首次连接通过临时安全会话与双端数字确认绑定公钥。
- M 可以批量请求目标；E 同意后写入独立白名单，并可在 E 本机按 M 身份开启 YOLO。
- RemoteS 不获得业务明文、目标地址/端口、映射显示名、请求原因或白名单内容。
- 首版只支持 TCP 与 IPv4/DNS→IPv4；每个 E 默认最多 128 条活动业务连接。
- 正式发布要求三角色单 EXE、无 Legacy 入口、代码签名和 30 分钟混合稳定性测试。
- 8 小时 soak、Auto、IPv6、UDP、HA、自动更新和云备份不属于首版强制范围。

完整决策账本位于 FRP 三端产品架构 V2 第 23 节。

## 开发执行规则

- 先完成当前阶段门禁，再进入下一阶段；不以 GUI 或打包表象替代安全纵向链路。
- 每次行为变化同步对应规范、自动化和 `STATUS.md`。
- 不留下永远成功、吞错、未接线或只为通过测试的占位实现。
- 所有外部输入、异步生命周期、资源、队列和超时有界；安全失败默认拒绝。
- 未运行的检查写 `NOT RUN`；Disabled 测试不计入通过。
- 当前 Legacy 明文链路只能在受信任网络测试，不能进入正式发布。

## 其他参考

- [THIRD_PARTY.md](THIRD_PARTY.md)：第三方版本、许可证和运行时约束。
- [DEV_WORKFLOW.md](DEV_WORKFLOW.md)：历史协作流程；当前执行规则以根目录 `AGENTS.md` 和
  运行环境约束为准。
- [../OPERATION_MANUAL.md](../OPERATION_MANUAL.md)：Legacy 本机操作参考，只能用于受信任
  Loopback/隔离网络测试。
