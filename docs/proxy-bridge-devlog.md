# 代理隔离模式（Proxy Bridge）全链路开发记录

本文档记录 Reims-Go Fork（`Lanzxr/Reims-Go`）中「代理隔离模式（Proxy Isolation）」从原型实现、多轮安全与性能加固、Rust 到纯 Go（`gvisor.dev/gvisor`）架构迁移、PR #336 评审问题修复到 Fork 长期维护与上游同步的完整工程演进过程。

## 1. 目标与核心约束

代理隔离模式用于在 QEMU macOS 虚拟机与宿主机上游代理（SOCKS5 / HTTP CONNECT）之间建立强隔离的网络网桥，解决普通 NAT 无法强制走指定代理以及直连泄漏、IPv6 泄漏和断网保护（fail-closed）问题。

| 设计维度 | 约束与实现 |
| --- | --- |
| 通信承载 | QEMU `socket` 后端经 `AF_UNIX` 双向长度前缀以太网帧传输 |
| Fail-Closed | 仅接受显式配置的上游代理；代理未就绪或断线时直接阻断出站流量 |
| 直连隔离 | 拦截 IPv6，阻止绕过代理访问宿主机环回地址及局域网私有网段（支持开关） |
| 凭证隔离 | 代理密码存入插件密钥存储，热切换仅在内存原子生效，不落盘明文 |
| 互斥保护 | 与 Guest Tools 的 Host DNS 模式严格互斥，防止双端 53 端口劫持冲突 |

## 2. 全链路演进阶段

| 阶段 | 相关分支 / 提交 | 关键变更 |
| --- | --- | --- |
| 阶段 1：Rust 原型实现 | `feat/proxy-bridge`（PR #217 / #218，已归档） | 引入独立 `smoltcp` Rust 边车进程 `reims-proxy-bridge`，验证 AF_UNIX 帧收发、`proxy_tcp` 与 `fake_ip` 双 DNS 模式及 Windows/macOS 联调 |
| 阶段 2：安全性与并发加固 | `feat/proxy-bridge` | 补齐 HTTP CONNECT 请求行 CRLF 注入校验、DNS 域名合法性校验、AF_UNIX 帧边界检查、IP 分片丢弃、单向长流保活超时与套接字所有权管理 |
| 阶段 3：DNS 性能与热切换防抖 | `feat/proxy-bridge` | 修复 TCP DNS 上游解析与端口转发逻辑；加入 `dnsResponseCache` TTL 缓存、并发同名请求合并（coalescing）与 `dnsEpoch` 世代隔离，消除热切换竞态 |
| 阶段 4：纯 Go 内嵌架构迁移 | `feat/proxy-bridge-go`（基于 `origin/main` `08fa112`） | 删除全部 Rust crate 及外部进程管理代码，使用内嵌 `gvisor.dev/gvisor` Netstack 构建 `internal/proxybridge`，实现进程内零开销热切换与全平台单二进制构建 |
| 阶段 5：UI 与架构约束对齐 | `feat/proxy-bridge-go` | 补齐虚拟机检查器（`VMInspectorConfig`）代理模式控件与布局样式；通过 Go 文件 750 行限制、未用 i18n 键检查、Frontend typecheck/build 及实机热切换/断网验证 |
| 阶段 6：PR #336 关闭与 Fork 自维护 | `feat/proxy-bridge-go` | 上游拒绝在主仓引入 `gvisor.dev/gvisor` 与新 Go 工具链要求并关闭 PR #336；将全部 6 项评审缺陷修复、遗留清理与全链路记录沉淀在个人 Fork 中长期维护 |
| 阶段 7：同步上游 `v0.3.1` 与 DNS 快速通道 | `feat/proxy-bridge-go`（基于 `upstream/main` `c2d8e38`） | 完成上游 `v0.3.1` 变基同步；在 `internal/proxybridge` 加入 `.local`/内网 PTR 本地秒回 NXDOMAIN、`fake_ip` 非 A 记录返回 NOERROR NODATA、以及经代理的 HTTP/2 DoH 连接池 + 350ms 竞速故障转移，消除开机及新域名 ~60 秒解析卡顿 |

## 3. PR #336 评审缺陷与遗留清理清单

在 PR #336 关闭前，代码审查与人工复核共指出以下问题，现均已在 `feat/proxy-bridge-go` 中修复并附带单元测试。

### 3.1 `acceptLoop` 永久失败后状态不一致

`internal/proxybridge/bridge.go` 原先在 `acceptLoop` 遇到永久 `Accept` 错误直接返回时，未重置 `active` 状态或清理套接字，导致 `IsActive()` 仍返回 `true`。现已加入有限次瞬时退避重试，并在永久失败时通过 `failAcceptLoop` 原子标记 `active=false, closed=true`、取消上下文并回收归属套接字（同时避免在 `acceptLoop` 协程内等待 `doneCh` 引起死锁）。对应单测：`TestBridgeMarksInactiveOnAcceptLoopFailure`。

### 3.2 TCP 网关 DNS 未回填 `domainCache`

`internal/proxybridge/tcp.go` 原先在 `proxy_tcp` 模式下将发往网关 `53/TCP` 的 DNS 查询直接透传，跳过了 `dnsCache` 与 `domainCache.recordResponse`。现已统一由 `serveGatewayDNSTCP` 与 `resolveGatewayDNSTCPQuery` 逐帧解析：复用安全校验、`dnsCache` 命中读写、`dnsEpoch` 隔离与 `domainCache` 回填，并通过 `adaptDNSReplyMaxLen` 在 TCP 传输下保留超过 1472 字节的完整响应（不误置 `TC=1`）。对应单测：`TestTCPDNSPopulatesDomainCacheAndPreservesLargeReply`。

### 3.3 UDP 固定域名会话回包源地址被覆盖

`internal/proxybridge/udp.go` 在 `runUDPSession` 中回填伪造源 IP 时未排除 `sess.pinnedDomain != ""` 的情况。当 `proxy_tcp` 模式下客体先对固定 IP 发包并绑定域名后，若代理返回的远端地址为真实解析 IP，会篡改回包源 IP，破坏客体 UDP socket 匹配。现改为仅在 `!isFake && sess.pinnedDomain == ""` 时采用远端 IPv4 源地址。对应单测：`TestUDPPinnedDomainPreservesGuestDstIP`。

### 3.4 前端检查器网络状态归一化与运行中修复

`frontend/src/components/vmPage/VMInspectorConfig.tsx` 原在 `applyNetwork` 成功与失败刷新分支中遗漏 `'proxy'` 归一化，会将代理模式误折叠为 `'nat'`，且缺少 `canRepairRunningProxy` 导致运行中代理修复按钮与状态条和 `VMNetworkSettings` 不一致。现已抽取 `normalizeNetMode` 统一全文件 5 处归一化，并补全运行中代理修复判定。

### 3.5 受管网络 `ExtraArgs` 跨模式注入缺口

`internal/app/macos_settings.go` 的 `ApplyVMSettings` 原先仅拒绝 `custom` 模式，未阻止在 `proxy` 模式下注入 `bridge` 参数（或反之）。现已抽离 `validateManagedNetworkExtraArgs` 并在切换或跨模式参数注入时统一返回 `parameters_managed`。对应单测：`TestValidateManagedNetworkExtraArgsRejectsCrossMode`。

### 3.6 Rust 时代遗留字段与文案清理

1. 从 `internal/proxybridge/config.go`、`bridge.go` 及 `internal/app/proxy_bridge.go` 移除不再使用的 `DataRoot`、`ErrUpdateQueued` 与 `DesiredConfig()`，并移除对应已废弃的多语言键 `network.log.proxy_hotswitch_queued`。
2. 更新 `internal/plugin/builtin/builtin.go` 中 `password` 字段说明，去除原外部进程管道与平台特定 API 描述，准确反映当前纯 Go 内存直读方式。

## 4. 个人 Fork 独立维护、自动构建与上游同步工作流

本仓库已切换为个人独立维护模式：不再向上游提交 PR，`origin` 指向个人 Fork（`Lanzxr/Reims-Go`），`upstream` 指向原仓库（`Nwflower/Reims-Go` 且推送地址设为 `DISABLED` 防误推）。

- 本地一键构建与发布脚本：[build-fork-local.ps1](../scripts/build-fork-local.ps1)，直接在本机完成测试、前端打包与 `build/bin/reims-go.exe` 编译（支持 `-Package` / `-PublishRelease` 通过 `gh` 推送至 `proxy-dev`，零 GitHub Actions 额度消耗）。
- 手动备用工作流：[fork-build.yml](../.github/workflows/fork-build.yml)（仅保留 `workflow_dispatch` 手动触发，已关闭推送自动触发与 Fork Actions 开关以节省额度）。
- 本地一键同步脚本：[sync-upstream.ps1](../scripts/sync-upstream.ps1)，安全拉取 `upstream/main`、更新 `origin/main` 并将 `feat/proxy-bridge-go` 变基推送到 `origin`。

手工命令如下：

```powershell
# 一键从 upstream/main 同步、校验并推送到个人 Fork
powershell -File ./scripts/sync-upstream.ps1 -Verify

# 本机构建 reims-go.exe（可选加上 -Package 打包，或 -PublishRelease 上传至 proxy-dev）
powershell -File ./scripts/build-fork-local.ps1 -SkipTests

# 或手动执行：
git fetch upstream
git fetch origin
git branch -f main upstream/main
git push origin main
git checkout feat/proxy-bridge-go
git rebase upstream/main
git push --force-with-lease origin feat/proxy-bridge-go
```

每次变基后执行仓库完整校验矩阵，确认文档、国际化、架构约束与跨平台构建全绿：

```powershell
go run ./scripts/i18ngen
node scripts/debug/check.mjs
node scripts/changelog.mjs check
node scripts/docs/adr-index.mjs check
pnpm --dir frontend test
pnpm --dir frontend typecheck
pnpm --dir frontend build
go test -count=1 -vet=all ./internal/proxybridge ./internal/app ./internal/plugin/... ./internal/macos/... ./internal/archtest ./internal/cli
```
