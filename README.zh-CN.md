# t3-auth-proxy

[English](./README.md) · **简体中文**

一个用 Go 编写的反向代理，为 T3 Code 自带的 Web 应用自动完成浏览器配对。访问网关放行浏览器后，代理通过本机 `t3` CLI 申请一次性凭证，由 T3 签发并管理原生会话。无需修改 T3 源码，不依赖浏览器自动化、独立会话存储或第三方 Go 包。

> [!WARNING]
> **代理不验证用户身份。** 任何能连接代理的客户端都可能获得 T3 会话，进而执行 Shell 命令、访问文件，或调用能使用宿主环境变量的 Agent。请在流量到达代理**之前**限制访问，只允许可信用户连接。不要把监听端口直接暴露给公网或不可信网络。浏览器请求头不能证明身份。

## 构建和运行

需要 Go 1.24 或更高版本。独立运行时，先让 T3 监听 `127.0.0.1:3774`，并确保能从 `PATH` 找到 `t3`。代理与上游应使用同一系统用户和相同的 `T3CODE_HOME`。如果已有 `t3code.service` 占用 `3773`，构建后请直接阅读[接入已有服务](#接入已有服务)，不要再启动一个监听进程。

```sh
go test -race ./...
go vet ./...
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/t3-auth-proxy ./cmd/t3-auth-proxy
```

首次使用时，在仓库根目录复制[示例配置](./configs/config.example.toml)：

```sh
cp -n configs/config.example.toml config.toml
./bin/t3-auth-proxy -config config.toml
```

默认读取工作目录下的 `config.toml`。配置只支持以下两个双引号字符串赋值和注释：

```toml
bind = "127.0.0.1:3773"
upstream = "http://127.0.0.1:3774"
```

- `bind`：必须显式指定主机和端口。建议保留默认回环地址，除非所有监听接口都已有外部访问控制。
- `upstream`：必须使用 HTTP、回环 IP 字面量和与 `bind` 不同的显式端口。不接受主机名、凭证、非根路径、查询参数或片段。

通过受保护的代理入口打开 Web 应用即可。仍可在 `/pair` 使用 T3 原生手动配对。

## 配对流程

兼容性基线为 [T3 Code v0.1.14](https://github.com/pingdotgg/t3code/tree/v0.1.14)。升级 T3 前请核对以下约定：

1. 自带 Web 应用请求 `GET /api/auth/session`。代理只考虑路径完全匹配、不带请求体、具有同源 Fetch Metadata 和 `Referer`、不带授权头或 DPoP 且不属于手动配对的请求。若存在 `Origin`，也必须同源。
2. T3 必须返回 `200` JSON，明确给出 `authenticated: false`，并声明支持一次性配对和浏览器 Cookie。只看未认证标志不够，因为远程客户端的凭证过期时也可能收到未认证响应。
3. 代理通过本机 CLI 申请有效期一分钟的凭证，向固定上游的 `/api/auth/browser-session` 提交凭证，检查原生 Cookie，再用它查询一次会话。只有验证成功才返回已认证的会话和原始 `Set-Cookie`。Cookie 必须仅限当前主机，具备 `HttpOnly`、`SameSite=Lax` 和 `Path=/`，HTTPS 下还须标记 `Secure`。

每个代理进程同时只运行一次配对，两次启动至少间隔一秒，单次配对最多六秒。忙碌或失败时返回原生响应，不重试、不共享 Cookie。缺失浏览器请求信息、会话响应异常或超过 32 KiB、手动配对和其他 API 请求都保留原生流程。代理不解决跨域预检问题。

请求的 `Host` 不决定上游地址。代理移除客户端传入的转发头并自行设置 `X-Forwarded-*`；只有来自回环连接的单个 `X-Forwarded-Proto: https` 会被采信。凭证交换不跟随重定向。失败日志使用固定消息；处理真实凭证时请勿使用 `curl -v` 或 Shell 命令跟踪。

### T3 兼容性核对位置

| v0.1.14 源码 | 核对内容 |
| --- | --- |
| `apps/web/src/environments/primary/auth.ts`、`httpLayer.ts` | 同源会话查询与独立的 `/pair` 流程 |
| `packages/contracts/src/environmentHttp.ts`、`auth.ts` | 会话响应字段与 `{credential}` 交换请求体 |
| `apps/server/src/cli/auth.ts`、`cliAuthFormat.ts` | `t3 auth pairing create --ttl 1m --base-url <origin> --json` 返回 `credential` |
| `apps/server/src/auth/http.ts`、`utils.ts`、`SessionStore.ts` | 原生 Cookie 名、属性和默认 30 天的有效期 |
| `packages/client-runtime/src/authorization/remote.ts`、`state/session.ts` | 远程环境使用过期 Bearer 或 DPoP 凭证时的会话查询 |

## 接入已有服务

可选的[安装脚本](./deploy/install.sh)面向**已有的 Linux systemd 用户服务**，不负责全新安装 T3。脚本会重启 T3，执行前请结束运行中的任务，确认端口 `3774` 空闲。

- 需要 Bash 5.1+、`systemctl --user`、`ss`、`curl` 和正在运行的 `t3code.service`。
- 在 `T3CODE_HOME`（默认 `~/.t3`）下，`service.env` 必须各定义一次 `T3CODE_HOST` 和 `T3CODE_PORT`。包装脚本 `run-service` 必须包含完全匹配的一行 `exec "$HOME/.local/bin/t3" __service-launcher`。

```sh
./deploy/install.sh ./bin/t3-auth-proxy 127.0.0.1
# 可选：需要 jq，且 t3 CLI 和数据目录须与服务一致。
./deploy/smoke.sh
```

安装脚本先将包装脚本和环境文件备份到 `auth-proxy/backup/`，再将 T3 移到回环端口 `3774`，由代理接管 `3773`，不修改 unit。[监督脚本](./deploy/supervise.sh)启动两个进程并转发终止信号；任一进程退出时，它会停止另一个进程，后续恢复取决于 unit 的重启策略。新服务未通过就绪检查时，安装脚本会尝试还原原文件并重启。变更 T3 监听地址可能导致 Cookie 名变化，需要重新建立会话。

[冒烟测试](./deploy/smoke.sh)使用临时 Cookie 文件创建真实的测试会话，检查会话复用并撤销会话。若清理失败，请通过 T3 CLI 找到并撤销对应的测试会话。模拟 HTTPS 转发不能替代网关和浏览器端到端验证。

### 操作与升级

```sh
systemctl --user status t3code.service
journalctl --user -u t3code.service
```

升级代理时，先重新构建并测试，再替换二进制并重启服务：

```sh
state="${T3CODE_HOME:-$HOME/.t3}/auth-proxy"
install -m 700 bin/t3-auth-proxy "$state/t3-auth-proxy.next"
mv "$state/t3-auth-proxy.next" "$state/t3-auth-proxy"
systemctl --user restart t3code.service
```

升级 T3 前，请在测试环境核对会话结构、CLI JSON、Cookie 属性、浏览器请求头、`/pair` 和服务启动器。升级后复查端口，运行冒烟测试。不要为兼容自动配对而关闭认证。

### 回滚

先比较备份和当前文件，保留部署后新增的设置。若没有其他修改，可直接恢复原服务：

```sh
base="${T3CODE_HOME:-$HOME/.t3}"
install -m 700 "$base/auth-proxy/backup/run-service" "$base/run-service"
install -m 600 "$base/auth-proxy/backup/service.env" "$base/service.env"
systemctl --user restart t3code.service
```

## 项目结构

| 路径 | 用途 |
| --- | --- |
| [cmd/t3-auth-proxy/](./cmd/t3-auth-proxy/) | 命令入口、监听和退出处理 |
| [internal/config/](./internal/config/) | 配置解析与校验 |
| [internal/netaddr/](./internal/netaddr/) | 主机与端口校验、监听地址族选择 |
| [internal/proxy/](./internal/proxy/) | HTTP 反向代理、浏览器配对及 CLI 调用 |
| [configs/](./configs/) | 仅存放示例配置 |
| [deploy/](./deploy/) | 可选的安装、进程监督和冒烟测试脚本 |
