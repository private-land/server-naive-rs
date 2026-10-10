# server-naive-agent

Rust implementation of the [NaiveProxy](https://github.com/klzgrad/naiveproxy) server agent. Communicates with the panel via **Connect-RPC over QUIC/H3** for config, user sync, and traffic reporting.

## Features

- **HTTP/2 CONNECT** — TLS + H2 proxy tunneling with UUID-based Basic Auth
- **HTTP/3 / QUIC** — Experimental H3 transport mode (panel-configured)
- **Connect-RPC panel integration** — Fetches node config, syncs users, reports traffic, and sends heartbeat via gRPC/QUIC
- **ACL routing** — Rule-based outbound routing with geo-data support and private IP blocking
- **Hot reload** — Automatic user list sync with connection kick on user removal/change
- **Auto resource tuning** — Derives max connections from `min(cpu_throughput, ram_budget, fd_limit)`
- **Graceful shutdown** — Connection draining, panel unregister, a final traffic report, and signal handling (SIGINT/SIGTERM); see [Panel client behavior](#panel-client-behavior)

## Usage

```bash
server-naive-agent \
  --node 1 \
  --server_host 127.0.0.1 \
  --port 8082 \
  --cert_file /root/.cert/server.crt \
  --key_file  /root/.cert/server.key
```

### CLI Arguments

| Argument | Env | Default | Description |
|----------|-----|---------|-------------|
| `--node` | `X_PANDA_NAIVE_NODE` | *required* | Node ID |
| `--server_host` | `X_PANDA_NAIVE_SERVER_HOST` | `127.0.0.1` | Panel server host |
| `--port` | `X_PANDA_NAIVE_PORT` | `8082` | Panel server port |
| `--server_name` | `X_PANDA_NAIVE_SERVER_NAME` | *(server_host)* | TLS SNI for panel connection |
| `--ca_file` | `X_PANDA_NAIVE_CA_FILE` | — | CA certificate path (None = system trust store) |
| `--cert_file` | `X_PANDA_NAIVE_CERT_FILE` | `/root/.cert/server.crt` | TLS certificate path |
| `--key_file` | `X_PANDA_NAIVE_KEY_FILE` | `/root/.cert/server.key` | TLS private key path |
| `--log_mode` | `X_PANDA_NAIVE_LOG_MODE` | `error` | Log level: `trace` / `debug` / `info` / `warn` / `error`. `info` and above also log every user tunnel (connection logs) |
| `--udp_log_window` | `X_PANDA_NAIVE_UDP_LOG_WINDOW` | `30s` | UoT connection logs: suppress a repeated target within this window; `0s` logs each target change |
| `--udp_log_capacity` | `X_PANDA_NAIVE_UDP_LOG_CAPACITY` | `16` | UoT connection logs: recently logged targets kept per tunnel (`1`–`256`) |
| `--data_dir` | `X_PANDA_NAIVE_DATA_DIR` | `/var/lib/naive-agent-node` | State persistence directory |
| `--acl_conf_file` | `X_PANDA_NAIVE_ACL_CONF_FILE` | — | ACL config file (.yaml) |
| `--block_private_ip` | `X_PANDA_NAIVE_BLOCK_PRIVATE_IP` | `true` | Block private/loopback IP destinations (SSRF protection) |
| `--refresh_geodata` | `X_PANDA_NAIVE_REFRESH_GEODATA` | `false` | Force refresh geoip/geosite databases on startup |
| `--panel_ip_version` | `X_PANDA_NAIVE_PANEL_IP_VERSION` | `v4` | Panel connection IP version: `v4` / `v6` / `auto` |
| `--max_connections` | `X_PANDA_NAIVE_MAX_CONNECTIONS` | `auto` | Max concurrent connections. `auto` derives a cap from system resources; pass a positive integer to override. |
| `--conn_idle_timeout` | `X_PANDA_NAIVE_CONN_IDLE_TIMEOUT` | `5m` | Connection idle timeout |
| `--tcp_connect_timeout` | `X_PANDA_NAIVE_TCP_CONNECT_TIMEOUT` | `5s` | TCP connect timeout to target |
| `--request_timeout` | `X_PANDA_NAIVE_REQUEST_TIMEOUT` | `5s` | Request header read timeout |
| `--tls_handshake_timeout` | `X_PANDA_NAIVE_TLS_HANDSHAKE_TIMEOUT` | `10s` | TLS handshake timeout |
| `--uplink_only_timeout` | `X_PANDA_NAIVE_UPLINK_ONLY_TIMEOUT` | `2s` | Grace period after client closes (upload EOF) |
| `--downlink_only_timeout` | `X_PANDA_NAIVE_DOWNLINK_ONLY_TIMEOUT` | `5s` | Grace period after remote closes (download EOF) |
| `--buffer_size` | `X_PANDA_NAIVE_BUFFER_SIZE` | `32768` | Relay buffer size in bytes |
| `--tcp_backlog` | `X_PANDA_NAIVE_TCP_BACKLOG` | `1024` | TCP listen backlog |
| `--tcp_nodelay` | `X_PANDA_NAIVE_TCP_NODELAY` | `true` | Enable TCP_NODELAY |
| `--fetch_users_interval` | `X_PANDA_NAIVE_FETCH_USERS_INTERVAL` | `60s` | User sync interval |
| `--report_traffics_interval` | `X_PANDA_NAIVE_REPORT_TRAFFICS_INTERVAL` | `100s` | Traffic report interval |
| `--heartbeat_interval` | `X_PANDA_NAIVE_HEARTBEAT_INTERVAL` | `180s` | Heartbeat interval |
| `--api_timeout` | `X_PANDA_NAIVE_API_TIMEOUT` | `15s` | Panel API timeout |

### Node token

server-agent can require every RPC to carry the node's token (`Authorization: Bearer <token>`). The agent reads it from the environment at startup, before its first RPC; it is not a CLI argument.

| Env | Description |
|-----|-------------|
| `X_PANDA_AGENT_TOKEN_FILE` | Path of a file holding the token; trailing newlines are ignored. **Recommended:** the token stays out of the unit file and `systemctl show`; make the file readable only by the service user. |
| `X_PANDA_AGENT_TOKEN` | The token itself |

- Set one of them, not both: both set fails startup. An empty variable counts as unset.
- A token file that is named but empty (or holds only newlines), or that cannot be read, fails startup, and so does a token with a newline or another control character: the node never runs without the token it was given.
- With neither set, the node sends no token. An agent in `compat` mode lets it through (counted as missing); one in `enforce` mode refuses it. A wrong or revoked token is refused in both modes.
- When the agent refuses the startup `Config` (`unauthenticated` or `permission_denied`), the agent exits with an error that says to check the node token; systemd restarts it under its restart policy.
- The token never appears in the log, in errors, or in the `Debug` output of the CLI arguments.

## Panel client behavior

`panel-core` and `panel-connect-rpc` are pinned to server-panel-rs commit `2377d82` (0.1.22); through it, connect-rust-h3 comes in at rev `3a626d6` (v0.2.1 plus the not-yet-released STOP_SENDING fix): when server-agent refuses a request early (for example a wrong node token), the node keeps the complete response the agent writes (RFC 9114 §4.1) and sees its code instead of `Remote reset`.

- **Traffic reports** — each report is one batch under a random batch ID. A batch the panel does not acknowledge is sent again at each following interval, unchanged and under the same ID (a server-agent that supports batch IDs counts it once), until it is acknowledged; one still unacknowledged after 3 h is dropped and logged. Traffic recorded meanwhile waits for the report after it.
- **User sync** — a `Users` response may be up to 16 MiB (roughly 700k users). A response with any entry that does not parse is rejected whole, and the node keeps the users it has; at startup it exits.
- **Registration** — at startup, a `state.json` saved under another node ID is discarded and the node registers anew. While running, a heartbeat checks the registration with `Verify` about every 10 min, and after 3 consecutive failed heartbeats; only `Verify` answering `false` makes the node register again (retried after 1 min, doubling up to 30 min).
- **Shutdown** — on SIGTERM or SIGINT, or when the server stops on an error, the agent closes the open connections (waiting up to 5 s), then stops the background tasks and waits for the traffic task's final report, which first retries a batch an earlier report left unacknowledged (up to 31 s for that task and 5 s for each of the other two, so up to 41 s; what is still unacknowledged then is logged and lost). Only then does it unregister the node, once; a failed unregister (an error, or the panel answering `false`) is logged and the agent exits as usual. Earlier versions unregistered first: the panel client then refused the final report ("Not registered"), and the traffic since the last report was lost; unregistering now comes up to about 41 s later. These are waits, not a bound on exit: unregistering has no overall timeout. A second SIGTERM or SIGINT does not cut shutdown short; SIGKILL (as systemd sends after `TimeoutStopSec`) does, and then the traffic not yet reported is lost and the node is not unregistered. The release build aborts on any panic (`panic = "abort"`), with no shutdown either: for instance when the signal handlers cannot be set up at startup. In a build where panics unwind, a failed signal task still shuts the agent down as above.

## Build

```bash
cargo build --release
```

Release binary is at `target/release/server-naive-agent`.

> Panel integration uses Connect-RPC over QUIC/H3 (`panel-connect-rpc`).

### Private dependencies

The direct and transitive private Git dependencies resolve to these v2-open
repositories. Crate and repository names are the same as in the original
organization.

| Crate | Repository | Tag or commit |
| --- | --- | --- |
| acl-engine-rs | v2-open/acl-engine-rs | v0.4.6 |
| dns-cache-rs | v2-open/dns-cache-rs | v0.2.1 |
| panel-core, panel-connect-rpc | v2-open/server-panel-rs | `2377d82` (0.1.22) |
| connect-rust-h3 | v2-open/connect-rust-h3 | `3a626d6` (0.2.1) |
| server-agent-proto-rs | v2-open/server-agent-proto-rs | `498a7b6` (0.4.3) |
| server-client-rs | v2-open/server-client-rs | v0.1.20 |

`Cargo.lock` records exact commits. The panel manifest still names three
`private-land` Git URLs, so root `Cargo.toml` uses `[patch]` to override those
sources with the same commits from v2-open. The old URLs are matching keys, not
the final source locations. Normal and test-only dependencies use the same
v2-open repositories.
[Cargo's patch documentation](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html#the-patch-section)

CI and Release enable Cargo's Git CLI fetching and rewrite `https://github.com/`
to carry the `GH_PAT` secret, which must be able to read the six repositories
in the table (Contents: read-only). Locally, configure Git credentials for
v2-open and set `CARGO_NET_GIT_FETCH_WITH_CLI=true`.

When upgrading a dependency, update its direct dependency or patch entry and
regenerate `Cargo.lock` with Cargo. Review the resulting Git commit IDs and
ensure every Git source in the resolved graph points to v2-open. Updating only
the direct panel URL leaves its private transitive dependencies behind.

### macOS build prerequisites

The `tokio-quiche` / `quiche` deps pull in vendored BoringSSL via `boring-sys`, which needs `cmake`:

```bash
brew install cmake
```

On systems where the active Xcode SDK is newer than the running OS (e.g. SDK 26.x on macOS 15.x), `tikv-jemalloc-sys`'s configure script may fail with `cannot run C compiled programs` because clang stamps `-mmacosx-version-min` to the SDK version. Workaround:

```bash
MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release
```

First clean BoringSSL build takes ~3–6 minutes; subsequent builds are incremental.

## Architecture

```
src/
  main.rs          — Entry point, panel lifecycle, graceful shutdown
  lib.rs           — Crate root, module re-exports
  server_runner.rs — TCP/QUIC accept loop, TLS handshake, H2/H3 setup
  handler.rs       — HTTP CONNECT request processing, auth, relay dispatch
  config.rs        — CLI argument parsing, panel config deserialization
  config_auto.rs   — Max connections auto-derivation from system resources
  acl.rs           — ACL routing engine (geo-data, SOCKS5/HTTP outbounds)
  logger.rs        — Tracing setup with local-time formatting
  error.rs         — Error types
  net.rs           — Socket helpers
  uot.rs           — UDP-over-TCP framing
  business/        — Panel type bridging (Connect-RPC manager, user/stats wrappers)
  core/
    hooks.rs       — Authenticator / StatsCollector / OutboundRouter traits
    server.rs      — Server struct holding shared dependencies
    connection.rs  — Per-user connection tracking and kick
    relay.rs       — Bidirectional relay with idle/half-close timeouts and stats
    dns.rs         — DNS resolution with private IP detection
    address.rs     — CONNECT target address parsing
    ip_filter.rs   — Private IP range detection
  transport/
    tls.rs         — rustls config, ALPN negotiation
    h2.rs          — H2 RecvStream/SendStream as AsyncRead/AsyncWrite
    h3.rs          — H3/QUIC transport (quinn + h3)
    padding.rs     — Random padding helpers
```

## License

Private.
