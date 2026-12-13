# t3-auth-proxy

**English** · [简体中文](./README.zh-CN.md)

A Go reverse proxy that pairs the built-in T3 Code web app with a local T3 server. After your access gateway admits a browser, the proxy uses the local `t3` CLI to request a one-time credential. T3 issues and manages the browser session. The proxy needs no T3 source changes, browser automation, separate session store, or third-party Go packages.

> [!WARNING]
> **This proxy does not authenticate users.** Anyone who can reach the listener may obtain a T3 session, including access to shell commands, files, and agents that use the host environment. Restrict access to trusted users **before** traffic reaches the proxy. Never expose the listener directly to the internet or an untrusted network. Browser headers are not proof of identity.

## Build and run

Use Go 1.24 or later. For a standalone run, start T3 on `127.0.0.1:3774` and make `t3` available on `PATH`. Run the proxy as the same user with the same `T3CODE_HOME` as the server. If you already run `t3code.service` on port `3773`, build the binary and follow [Service integration](#service-integration) instead of starting a second listener.

```sh
go test -race ./...
go vet ./...
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/t3-auth-proxy ./cmd/t3-auth-proxy
```

From the repository root, copy the [example configuration](./configs/config.example.toml) on first use:

```sh
cp -n configs/config.example.toml config.toml
./bin/t3-auth-proxy -config config.toml
```

The default file is `config.toml` in the working directory. The parser accepts just two double-quoted string assignments and comments:

```toml
bind = "127.0.0.1:3773"
upstream = "http://127.0.0.1:3774"
```

- `bind` is an explicit host and port. Keep the loopback default unless external controls protect every interface you bind to.
- `upstream` must be an HTTP origin with a loopback IP literal and a different, explicit port. Hostnames, credentials, non-root paths, queries, and fragments are rejected.

Open the web app through your protected proxy endpoint. T3's own pairing flow remains available at `/pair`.

## How pairing works

The compatibility baseline is [T3 Code v0.1.14](https://github.com/pingdotgg/t3code/tree/v0.1.14). Check the following contract before upgrading T3:

1. The built-in web app requests `GET /api/auth/session`. The proxy only considers an exact, bodyless request with same-origin Fetch Metadata and `Referer`, no authorization or DPoP headers, and no explicit pairing context. A supplied `Origin` must also match.
2. T3 must return `200` JSON that explicitly reports `authenticated: false` and advertises one-time pairing and browser cookies. The boolean alone is insufficient: a remote client with expired credentials can also receive an unauthenticated response.
3. The proxy asks the local CLI for a one-minute credential, then posts it to `/api/auth/browser-session` on the configured upstream. It checks the native cookie and queries the session again with that cookie. Only a verified session and the original `Set-Cookie` are returned. The cookie must be host-only, `HttpOnly`, `SameSite=Lax`, scoped to `/`, and `Secure` for HTTPS.

Only one pairing runs at a time per proxy process, with at least one second between starts and a six-second pairing timeout. Busy or failed attempts fall back to the native response without retrying or sharing cookies. Missing browser metadata, unexpected or oversized session bodies (over 32 KiB), manual pairing, and other APIs stay on the native path. The proxy does not solve cross-origin preflight issues.

The incoming `Host` never selects the upstream. The proxy removes client-supplied forwarding headers and sets `X-Forwarded-*` itself. It trusts a single `X-Forwarded-Proto: https` only from loopback and does not follow redirects during the exchange. Failures use fixed log messages; avoid `curl -v` and shell tracing with live credentials.

### Where to check compatibility in T3

| Source in v0.1.14 | What to check |
| --- | --- |
| `apps/web/src/environments/primary/auth.ts`, `httpLayer.ts` | Same-origin session lookup and the separate `/pair` flow |
| `packages/contracts/src/environmentHttp.ts`, `auth.ts` | Session response fields and the `{credential}` exchange body |
| `apps/server/src/cli/auth.ts`, `cliAuthFormat.ts` | `t3 auth pairing create --ttl 1m --base-url <origin> --json` returns `credential` |
| `apps/server/src/auth/http.ts`, `utils.ts`, `SessionStore.ts` | Native cookie name, attributes and default 30-day lifetime |
| `packages/client-runtime/src/authorization/remote.ts`, `state/session.ts` | Remote session checks with expired Bearer or DPoP credentials |

## Service integration

The optional [installer](./deploy/install.sh) is for an **existing Linux systemd user service**, not a fresh T3 installation. It restarts T3. Finish active work and check that port `3774` is free first.

- Requires Bash 5.1+, `systemctl --user`, `ss`, `curl`, and an active `t3code.service`.
- Under `T3CODE_HOME` (default `~/.t3`), `service.env` must define `T3CODE_HOST` and `T3CODE_PORT` once each. The `run-service` wrapper must contain the exact line `exec "$HOME/.local/bin/t3" __service-launcher`.

```sh
./deploy/install.sh ./bin/t3-auth-proxy 127.0.0.1
# Optional: requires jq and the same t3 CLI and data directory as the service.
./deploy/smoke.sh
```

The installer backs up the wrapper and environment file under `auth-proxy/backup/`, moves T3 to loopback port `3774`, and puts the proxy on `3773`. The unit stays unchanged. The [supervisor](./deploy/supervise.sh) starts both processes, forwards shutdown signals, and stops the other process if one exits. Recovery then depends on the unit's restart policy. If the new service fails its readiness checks, the installer attempts to restore the original files and restart it. Changing T3's bind address can change its cookie name and require a new session.

The [smoke test](./deploy/smoke.sh) creates real test sessions using temporary cookie jars, checks reuse, and revokes the sessions. If cleanup fails, identify and revoke the test sessions with the T3 CLI. Simulated HTTPS forwarding is not an end-to-end test of your gateway or browser.

### Operations and upgrades

```sh
systemctl --user status t3code.service
journalctl --user -u t3code.service
```

To upgrade the proxy, rebuild and test first, then replace the binary and restart the service:

```sh
state="${T3CODE_HOME:-$HOME/.t3}/auth-proxy"
install -m 700 bin/t3-auth-proxy "$state/t3-auth-proxy.next"
mv "$state/t3-auth-proxy.next" "$state/t3-auth-proxy"
systemctl --user restart t3code.service
```

Before upgrading T3, verify the session schema, CLI JSON, cookie attributes, browser request headers, `/pair`, and service launcher in a test environment. Recheck ports and run the smoke test afterwards. Do not disable authentication to work around incompatibilities.

### Rollback

Compare the backups with the current files and preserve any later edits. If there are none, restore the original service with:

```sh
base="${T3CODE_HOME:-$HOME/.t3}"
install -m 700 "$base/auth-proxy/backup/run-service" "$base/run-service"
install -m 600 "$base/auth-proxy/backup/service.env" "$base/service.env"
systemctl --user restart t3code.service
```

## Repository layout

| Path | Purpose |
| --- | --- |
| [cmd/t3-auth-proxy/](./cmd/t3-auth-proxy/) | Command entry point, listener and shutdown |
| [internal/config/](./internal/config/) | Configuration parsing and validation |
| [internal/netaddr/](./internal/netaddr/) | Host and port validation, listener address family |
| [internal/proxy/](./internal/proxy/) | HTTP proxy, browser pairing and CLI integration |
| [configs/](./configs/) | Example configuration only |
| [deploy/](./deploy/) | Optional installation, supervision and smoke tests |
