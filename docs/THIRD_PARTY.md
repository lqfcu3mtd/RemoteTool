# 第三方软件声明

## Windows 系统安全组件（非捆绑第三方依赖）

阶段 C 的新产品 `SecureChannel` 使用 Windows 随系统提供并维护的 Schannel/SSPI 与
CNG/CryptoAPI，链接 `Secur32`、`Crypt32`、`Ncrypt`、`Bcrypt` 和 `Ws2_32`。这些组件不从
仓库构建、不静态嵌入发行物，也不增加第三方许可证文件；安全修复依赖目标 Windows SKU 的
servicing 状态。

新安全层不扩展下文固定的 Legacy mbedTLS 2.28，也不引入 Noise。统一兼容基线、协议与套件
限制见 [SecureChannel 规格](SECURE_CHANNEL_SPEC.md)。

## FRP

RemoteTool 的 FRP Runtime 基础使用以下固定上游版本：

- 名称：FRP（Fast Reverse Proxy）
- 上游项目：<https://github.com/fatedier/frp>
- 上游版本：`v0.69.1`
- 固定提交：`8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb`
- 许可证：Apache License 2.0（完整文本见子模块中的 [LICENSE](../third_party/frp/LICENSE)）
- Go 工具链：`third_party/frp/go.mod` 声明的 Go `1.25.0`
- 本地补丁：无。该子模块保持在上述上游提交，不包含 RemoteTool 本地补丁。

阶段 D 只使用 FRP 的 TCP wire v2、强制双向 FRP TLS、token 文件和 STCP Store。FRP TLS、
token 与 STCP secret 只保护/路由上游连接，均不替代 RemoteM/RemoteE 的 SecureChannel 身份
和业务保密边界。固定上游会向 RemoteS 暴露客户端真实 hostname、OS、arch、FRP version、
STCP 路由 secret、allowUsers 与流量时序；这些是已知元数据，不得被描述成匿名中继。配置与
运行约束见 [FRP Relay 规格](FRP_RELAY_SPEC.md)。

### 获取源码

FRP 源码通过 Git 子模块保存在 `third_party/frp`。克隆主仓库后执行：

```powershell
git submodule update --init --recursive third_party/frp
git -C third_party/frp rev-parse HEAD
git -C third_party/frp describe --tags --exact-match
```

后两条命令必须分别输出完整提交
`8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb` 和标签 `v0.69.1`。子模块 URL
记录在 `.gitmodules` 中，为 <https://github.com/fatedier/frp.git>。

### Windows x64 构建

在仓库根目录使用项目构建脚本。首次准备 Go 模块缓存时显式启用依赖下载：

```powershell
powershell -NoProfile -File tools/build-frp-runtime.ps1 -BootstrapDependencies -OutputDir build/frp/windows-amd64
```

模块缓存已准备后，使用不访问模块代理的可复现构建路径：

```powershell
powershell -NoProfile -File tools/build-frp-runtime.ps1 -OutputDir build/frp/windows-amd64
```

脚本固定 `GOOS=windows`、`GOARCH=amd64`、`CGO_ENABLED=0`，并在
`third_party/frp` 源码目录执行以下精确构建命令：

```text
go build -mod=readonly -trimpath -ldflags "-s -w" -tags "frpc,noweb" -o <out>/frpc.exe ./cmd/frpc
go build -mod=readonly -trimpath -ldflags "-s -w" -tags "frps,noweb" -o <out>/frps.exe ./cmd/frps
```

脚本同时固定 `GOTOOLCHAIN=local`、`GOWORK=off`、`GOENV=off`、
`GOAMD64=v1` 和 `GOFLAGS=-buildvcs=false`。最后一项阻止 Go 把父仓库的
revision/dirty 状态写入子模块产物，确保 bundle hash 只由固定源码、工具链和
构建参数决定。离线模式还固定 `GOPROXY=off`、`GOSUMDB=off`，并清空或禁用
`GOPRIVATE`、`GONOPROXY`、`GONOSUMDB`、`GOINSECURE` 等 direct-fetch
旁路；`GOFIPS140=off` 则固定标准 Go crypto 构建输入。

其中 `<out>` 是脚本解析后的绝对输出目录。构建脚本还会校验固定提交、Go
`1.25.x windows/amd64` 工具链，以及两个生成程序的版本输出均精确为 `0.69.1`。
