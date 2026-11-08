# server-naive-agent

Rust implementation of the [NaiveProxy](https://github.com/klzgrad/naiveproxy) server agent. Communicates with the panel via **Connect-RPC over QUIC/H3** for config, user sync, and traffic reporting.

## Features

- **HTTP/2 CONNECT** — TLS + H2 proxy tunneling with UUID-based Basic Auth
- **HTTP/3 / QUIC** — Experimental H3 transport mode (panel-configured)
- **Connect-RPC panel integration** — Fetches node config, syncs users, reports traffic, and sends heartbeat via gRPC/QUIC
- **ACL routing** — Rule-based outbound routing with geo-data support and private IP blocking, for CONNECT targets and for each UDP-over-TCP target; see [UDP-over-TCP](#udp-over-tcp)
- **Hot reload** — Automatic user list sync. When an update revokes a user's credential (the user removed, its UUID changed, or removed and added back by the panel, even with the same UUID), the tunnels that authenticated with that credential end at once, idle ones included; the user's tunnels opened after the update, and other users' tunnels, stay. A tunnel still being set up during the update is ended too (it checks its credential again once registered). See [Panel client behavior](#panel-client-behavior) for which revocations the node can see. Over HTTP/2, a tunnel that ends (kicked, idle, or its target gone) ends its stream at once without waiting for the client to finish its request; a client that is not reading gets 5 s to take the rest of the response before the stream is reset
- **Connection logs** — At `info`, one line for each user tunnel that connected and for each UDP-over-TCP target (deduplicated per tunnel), with the user, client address and actual target; asynchronous and bounded, so a connection never waits for log output; see [Connection logs](#connection-logs)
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
| `--block_private_ip` | `X_PANDA_NAIVE_BLOCK_PRIVATE_IP` | `true` | Block private/loopback IP destinations (SSRF protection). `--block_private_ip false` (or `=false`) turns it off; the flag alone means `true` |
| `--refresh_geodata` | `X_PANDA_NAIVE_REFRESH_GEODATA` | `false` | Force refresh geoip/geosite databases on startup |
| `--panel_ip_version` | `X_PANDA_NAIVE_PANEL_IP_VERSION` | `v4` | Panel connection IP version: `v4` / `v6` / `auto` |
| `--max_connections` | `X_PANDA_NAIVE_MAX_CONNECTIONS` | `auto` | Max concurrent connections. `auto` derives a cap from system resources; pass a positive integer to override. |
| `--conn_idle_timeout` | `X_PANDA_NAIVE_CONN_IDLE_TIMEOUT` | `60s` | Tunnel idle timeout: a TCP tunnel ends once neither direction has moved data for this long, a UDP-over-TCP tunnel once no datagram has been relayed either way (see [UDP-over-TCP](#udp-over-tcp)) |
| `--tcp_connect_timeout` | `X_PANDA_NAIVE_TCP_CONNECT_TIMEOUT` | `5s` | TCP connect timeout to target: one budget for the whole connect, including the DNS lookup a direct connect makes for a name the router did not resolve, not one per address. A plain `direct` connect tries at most 4 of the target's addresses, IPv4 first and the families alternating, the next one 250 ms after the last or at once when one fails (Happy Eyeballs, as hysteria's `auto`) |
| `--request_timeout` | `X_PANDA_NAIVE_REQUEST_TIMEOUT` | `5s` | Request header read timeout |
| `--tls_handshake_timeout` | `X_PANDA_NAIVE_TLS_HANDSHAKE_TIMEOUT` | `10s` | TLS handshake timeout |
| `--uplink_only_timeout` | `X_PANDA_NAIVE_UPLINK_ONLY_TIMEOUT` | `2s` | Grace period after client closes (upload EOF) |
| `--downlink_only_timeout` | `X_PANDA_NAIVE_DOWNLINK_ONLY_TIMEOUT` | `5s` | Grace period after remote closes (download EOF) |
| `--buffer_size` | `X_PANDA_NAIVE_BUFFER_SIZE` | `32768` | Relay buffer size in bytes |
| `--tcp_backlog` | `X_PANDA_NAIVE_TCP_BACKLOG` | `1024` | TCP listen backlog |
| `--tcp_nodelay` | `X_PANDA_NAIVE_TCP_NODELAY` | `true` | Enable TCP_NODELAY. `--tcp_nodelay false` (or `=false`) turns it off; the flag alone means `true` |
| `--block_bittorrent` | `X_PANDA_NAIVE_BLOCK_BITTORRENT` | `true` | Block BitTorrent: the handshake and HTTP tracker announces in CONNECT tunnels, DHT, UDP tracker connects and uTP in UDP-over-TCP, so that clients cannot join swarms from the node's address (see [BitTorrent blocking](#bittorrent-blocking)). `--block_bittorrent false` (or `=false`) turns it off; the flag alone means `true` |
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

### UDP-over-TCP

Clients carry UDP over a CONNECT tunnel to the magic address `sp.v2.udp-over-tcp.arpa` (v2) or `sp.udp-over-tcp.arpa` (v1). That address names no destination, so it is not routed: 0.3.4 and 0.3.5 routed it, and with `--block_private_ip` on (the default) answered every UoT tunnel with 403, since DNS cannot resolve it. Instead, every UDP target is routed like a CONNECT target:

- ACL rules match it as UDP (so `reject(all, udp/443)` applies), and `--block_private_ip` rejects private, loopback, link-local and multicast addresses in every spelling: IPv4, IPv6, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), `::`, a name that resolves to one, an IP sent as a name.
- A datagram goes only to the address its route checked: the router's resolved address for a name (no second lookup), or the IP itself. Of a name's addresses it takes the first IPv4 one, else the first, as hysteria's `auto` does; no other is tried when a send fails. An IPv4-mapped address (for TCP CONNECT targets too) is judged by IPv4 ACL rules, and goes out as IPv4.
- UDP through a SOCKS5 or HTTP outbound is not supported: a target routed to one is dropped like a rejected one (a QUIC client then falls back to TCP, which uses the proxy).
- A `direct` outbound with `bindDevice`, `bindIPv4`, `bindIPv6` or a `mode` other than `auto` applies them to UDP too; see [Custom direct outbounds and UDP](#custom-direct-outbounds-and-udp).
- **Per-packet mode** (v1, and v2 without connect): a datagram whose target is rejected, cannot be resolved, is not valid UTF-8 or cannot be sent is dropped alone, with a DEBUG line, and the tunnel goes on. Each tunnel keeps up to 32 routes for 30 s, drops included. An unknown address type ends the tunnel. **Connect mode** (v2): a refused target ends the tunnel before anything is sent.
- Datagrams leave from a socket of the destination's family (the IPv4 one bound when the tunnel opens, the IPv6 one at the first IPv6 destination), so IPv4 and IPv6 targets work on macOS and on hosts with `bindv6only` too. Replies from IPv4 targets are tagged as IPv4.
- Only datagrams sent count as upload traffic. A zero-length datagram is relayed like any other, both ways.
- Like a TCP tunnel, a UoT tunnel ends once no datagram has been relayed either way (sent to a target, or a reply written to the client) for `--conn_idle_timeout`; a client that stopped reading counts as idle. A tunnel whose request has not arrived within that time ends too.
- A kick (its credential revoked, see Hot reload above) ends the tunnel at once: also one still opening (a client stopped inside its request, a target still being routed). Datagrams the tunnel has not begun to send are dropped, and a reply the client is not reading is abandoned. When the client closes its sending side, the reply being written gets up to 5 s to finish before the tunnel closes, unless a kick comes first.

To refuse all UDP, add the ACL rule `reject(all, udp/0-65535)`: tunnels still open, and their datagrams are dropped. A rule naming the magic address has no effect, since that address is not routed.

#### Custom direct outbounds and UDP

A rule's `direct` outbound applies to the UDP targets it matches as it does to TCP ones, in UoT v1 and in both v2 modes. With a `wgcf` interface and the routing that sends traffic bound to it through WARP already deployed (the agent sets up neither), this sends the matching targets' TCP and UDP (QUIC included) through `wgcf`, and the rest by the default route:

```yaml
outbounds:
  - name: direct
    type: direct
  - name: warp
    type: direct
    direct:
      mode: 46
      bindDevice: wgcf

acl:
  inline:
    - warp(suffix:openai.com)
    - warp(suffix:chatgpt.com)
    - warp(suffix:netflix.com)
    - warp(geosite:google)
    - direct(all)
```

The names are examples. The agent only binds the sockets to the device; DNS lookups do not go through it.

- **What applies**: `bindDevice` (Linux only, `SO_BINDTODEVICE`), `bindIPv4` (the source of IPv4 datagrams), `bindIPv6` (the source of IPv6 datagrams) and `mode`. A bind address sets the source of its own family only: with `bindIPv4` alone, IPv6 datagrams leave unbound, as TCP does. `fastOpen`, `tcpNoDelay`, `tcpKeepAlive` and `connectTimeout` concern TCP alone; an outbound with only those sends UDP as a plain `direct` does.
- **Addresses and families**: datagrams go only to the addresses the route checked (the router's, with `--block_private_ip`; else the target's own IP; else, for a name, one lookup in the agent's DNS cache, both families), never through another resolver. `mode` picks among them: `4` and `6` that family alone, `46` and `auto` IPv4 first, `64` IPv6 first. The other family is tried only when binding, connecting or sending over the first fails, never because no reply came. A target with no address of a family the mode allows is dropped (per-packet mode; kept as a drop like a rejection) or ends the tunnel (connect mode).
- **Connect mode** picks its address when the tunnel opens and keeps it: the socket is bound as the outbound says and connected to the first address that works. When none does (the device is missing, the source address is not on this host, the family has no route), the tunnel ends before anything is sent.
- **Per-packet mode** routes each target on its own and keeps the outbound in the cached route, so two names on one address keep their own outbounds. Each outbound sends from its own socket of each family, bound for its first datagram of that family: at most 8 such sockets per tunnel, the least recently used closed for a ninth. A failed bind is kept apart (at most 8, the least recently hit replaced by a ninth; tried again after 1 s) and closes no socket; meanwhile that outbound's datagrams of the family move on to the other family its mode allows, and are dropped when it allows none. Replies from every socket come back, with their real source. A tunnel that only uses plain `direct` keeps its two sockets and nothing more.
- **No fallback**: a datagram that cannot leave through its outbound is dropped (per-packet) or ends the tunnel (connect mode); it never leaves from a plain socket instead.
- **A device that goes away**: a socket bound to a deleted device never sends again, even once a device of that name is back. In per-packet mode the socket is closed after its failed send, and the outbound's next datagram binds a new one, which works again once the device is back; a device that is only down keeps its socket, whose datagrams are dropped until the device is up. A connect-mode tunnel ends on a failed send, as on any. Meanwhile nothing goes out by another route.
- **A bind address only sets the source.** Which route a datagram takes is up to the system's rules for that source: with the device down (and, for IPv6, deleted) the kernel sends source-bound datagrams by the main table, by the default route, and TCP does the same. Only `bindDevice` keeps traffic on the device.

### BitTorrent blocking

Copyright monitors join popular swarms, note the addresses that trade with them and send notices to the hosting provider: a client downloading through the node shows the node's address. With `--block_bittorrent` (on by default) clients cannot join swarms from the node: what a client needs to find peers (the DHT, UDP and HTTP tracker requests) and plain peer connections are recognized by their first bytes (`acl_engine_rs::sniff::bittorrent`) and stopped, over H2 and H3 alike. The switch is read once per tunnel.

- **CONNECT tunnels.** The client's upload goes through a check before it reaches the target, each read as it comes in (the bytes a read adds while a write to the target waits included), until the first 4 KiB decide. Nothing is held back: what is not decided yet goes on at once. The BitTorrent handshake and an HTTP announce (a `GET` whose query has `info_hash` and `peer_id`) end the tunnel and close the target. The client had its `200` before the target was dialed, and the tunnel's `client target connected` line is logged (at `info`) before anything is checked, so blocked tunnels show in the connection log too.
- **UDP-over-TCP.** A datagram is checked for a DHT message, a UDP tracker connect or a uTP connection request: in connect mode the tunnel's first one, before it is sent (its target was routed, and its socket opened, as the tunnel opened); in per-packet mode (v1, and v2 per-packet) a target's first one, before it is routed or sent, "first" per the tunnel's route cache (32 targets, 30 seconds): a target is checked again once its entry has expired or was evicted. A tunnel found sending BitTorrent drops that datagram and every later one, to any target, closes its sockets at once (an outbound's too), and drops a reply still being written to the client, but stays, without a FIN, reading what the client sends until the client stops for `--conn_idle_timeout` (or its stream ends, or a kick comes): a client whose tunnel ended would open the next one with its next datagram. Dropped datagrams count as activity, not traffic.
- **HTTPS trackers and encrypted peer connections** (MSE/PE) look like any other TLS or random bytes. Without the DHT and plain trackers a client finds few peers; HTTPS trackers are blocked by name with an ACL rule, first in the list:

  ```yaml
  acl:
    inline:
      - reject(geosite:category-public-tracker)
      - direct(all)
  ```

  The node's geosite file is in sing format, where a category it does not have fails the whole ACL at startup; `category-public-tracker` is in the MetaCubeX file the node downloads. A client that already knows peers (from an earlier session, or added by hand) still reaches them over MSE once its plain connections are cut.
- **Cost.** Traffic that is not BitTorrent waits for nothing: no data is held, no dial is delayed. A tunnel decided by its first read, as almost all are, allocates nothing for the check, and each later read costs one branch; a check takes a few nanoseconds. With the switch off, nothing is checked.
- **Logs.** Each blocked tunnel is logged at `debug`, `BitTorrent blocked` with its target (a BitTorrent client tries many times a minute).

### Connection logs

Set `X_PANDA_NAIVE_LOG_MODE=info` (or `--log_mode info`; `debug` and `trace` include it) to log user tunnels. Each CONNECT tunnel whose outbound connected is one line, and so is each target of a UDP-over-TCP tunnel (deduplicated per tunnel, see below):

```text
26-10-09 12:00:01  INFO server_naive_agent::connection_log: client target connected user_id=42 conn_id=7 peer=198.51.100.8:51000 transport="h2" protocol="tcp" target_ip=192.0.2.5 target_domain="example.com" target_port=443
```

| Field | Meaning |
|-------|---------|
| `user_id` | The panel user ID (never the UUID or any other credential) |
| `conn_id` | The tunnel's ID, unique within the process; TCP and UoT tunnels share the counter |
| `peer` | The client address of the TLS (h2) or QUIC (h3) connection. IPv4 clients appear as plain IPv4 even on the dual-stack listeners; for h3 it is the address when the connection was accepted |
| `transport` | `"h2"` or `"h3"` |
| `protocol` | `"tcp"` (CONNECT) or `"udp"` (UDP-over-TCP) |
| `target_ip` | See below; `unknown` when not observable |
| `target_domain` | The host the client sent as a name, as sent (an IP sent as a name stays a name); `"unknown"` for an IP request. Cut to 2048 bytes |
| `target_port` | The requested port |

`target_ip` is what the tunnel actually reached:

- **Direct** (including custom-dial `direct` outbounds): the peer IP of the socket that connected. When several resolved addresses are tried and the first one is dead, this is the one that answered, not the first DNS answer.
- **Proxy outbound** (SOCKS5/HTTP): `unknown` for a name, since the proxy's address is not the target; an IP request logs that IP.
- **UoT connect mode**: the address the UDP socket connected to, logged once. **UoT per-packet mode**: the address a datagram was sent to, after it was sent in full.

A TCP line means the outbound dial returned, before the relay starts (the server answers 200 before it dials, so it is not a client acknowledgement). Failed dials, timeouts, router rejections and failed authentication are not logged at INFO; their DEBUG lines are unchanged. Logging performs no extra DNS or reverse lookups.

Each UoT tunnel keeps a lazy, bounded history of the targets it logged, keyed by the sent-to address and the requested name: a repeated target is suppressed for `--udp_log_window` (default `30s`) after it was last logged, alternating targets included, and the least recently used of `--udp_log_capacity` targets (default `16`, `1`–`256`) is evicted. `--udp_log_window 0s` logs every target change (a repeated target in a row stays suppressed). Both also read `X_PANDA_NAIVE_UDP_LOG_WINDOW` and `X_PANDA_NAIVE_UDP_LOG_CAPACITY`.

Every record is exactly one line. Client-supplied names are escaped wherever they are logged. In connection events, `target_domain` uses Rust debug escaping (a newline appears as `\n`, a right-to-left override as `\u{202e}`); in the `target` field of DEBUG lines, control characters (C0, DEL and C1), U+2028/2029 and the bidirectional controls U+200E/200F, U+202A–202E and U+2066–2069 show as `\u{..}` (a newline as `\u{a}`). Every other record, including error messages that quote a name, is escaped by the writer: line feeds and carriage returns (as `\n`, `\r`), the other C0 control characters except tabs, and DEL (as `\x07` and so on), and U+0085, U+2028/2029 and the bidirectional controls U+200E/200F, U+202A–202E and U+2066–2069 (as `\u{..}`); records longer than 8 KiB are cut (`... [truncated]`). Client text therefore cannot start a new log line.

Output is asynchronous and bounded: records go through an 8,192-record queue to a dedicated writer thread (64 KiB buffer), and a connection never waits for stdout. A connection event reserves its queue slot before it is built, so on a full queue the tunnel reads no event time, queries no socket and copies no name (the UoT dedup check before it does read a monotonic clock). Ordinary log lines are formatted on the calling thread and copied into the queue only if admitted. When the queue is full, new records (at any level) are dropped. When a counter changed, the writer reports it after processing records, at most once every 30 s, and once more before exiting if a change is still unreported, as a line from target `server_naive_agent::logging`:

```text
26-10-09 12:00:31  WARN server_naive_agent::logging: dropped_total=120 io_errors_total=0
```

`dropped_total` counts records refused at the queue; `io_errors_total` counts write and flush errors, not lost lines. Both at zero does not mean nothing was lost. On exit the agent stops accepting records and waits at most one second for the writer; with stdout blocked it exits anyway and the remaining records are lost. These are best-effort logs, not an audit trail. With INFO off, tunnels carry no log handle at all.

The targets above (`server_naive_agent::...`) are those of the release binary. Unit tests and benchmarks build the library crate, whose lines read `server_naive_rs::...`.

**Upgrading:** `--log_mode` now defaults to `error`, so a node with no `X_PANDA_NAIVE_LOG_MODE` no longer prints its startup INFO lines (such as `Node initialized`). Set `X_PANDA_NAIVE_LOG_MODE=info` to keep them; connection logs then turn on as well. Dependencies (pingora, quiche, the panel client, the ACL engine) now follow `log_mode` too, but are never more verbose than `info`.

## Panel client behavior

`panel-core` and `panel-connect-rpc` are pinned to server-panel-rs commit `c73c97c` (0.1.22 plus user list validation and credential grants, not yet tagged); through it, connect-rust-h3 comes in at rev `3a626d6` (v0.2.1 plus the not-yet-released STOP_SENDING fix): when server-agent refuses a request early (for example a wrong node token), the node keeps the complete response the agent writes (RFC 9114 §4.1) and sees its code instead of `Remote reset`.

- **Traffic reports** — each report is one batch under a random batch ID. A batch the panel does not acknowledge is sent again at each following interval, unchanged and under the same ID (a server-agent that supports batch IDs counts it once), until it is acknowledged; one still unacknowledged after 3 h is dropped and logged. Traffic recorded meanwhile waits for the report after it.
- **User sync** — a `Users` response may be up to 16 MiB (roughly 700k users). A response with any entry that does not parse, or whose user list is invalid as a whole (an ID outside 0..=2147483647, an ID twice, a user without a UUID, a UUID given to two users), is rejected whole: the node keeps the users it has, so the additions, removals and renewals in it wait for the next valid response; at startup it exits.
- **Revocation** — the node revokes what it receives: a user missing from the new list, a user with a new UUID, and a user a diff response lists as removed, even if the same response adds it back with the same UUID. Each ends the tunnels that authenticated with the old credential (see Hot reload); the user can authenticate again at once if it is still in the list. A removal and re-addition that both happen between two fetches and reach the node as an unchanged user (for example in a full list) cannot be seen, and its tunnels stay.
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
| panel-core, panel-connect-rpc | v2-open/server-panel-rs | `c73c97c` (0.1.22) |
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
  pingora_runner.rs — H2 server (pingora, TLS over TCP)
  quiche_runner.rs — H3 server (tokio-quiche, QUIC)
  handler.rs       — HTTP CONNECT request processing, auth, routing, relay dispatch
  config.rs        — CLI argument parsing, panel config deserialization
  config_auto.rs   — Max connections auto-derivation from system resources
  acl.rs           — ACL routing engine (geo-data, SOCKS5/HTTP outbounds)
  logger.rs        — Tracing setup: log_mode filters, connection log sink
  logging.rs       — Bounded log queue and writer thread, connection event format
  connection_log.rs — Per-tunnel connection log context, UoT target dedup
  error.rs         — Error types
  uot.rs           — UDP-over-TCP framing, per-target UDP routing and relay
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
    pingora_session.rs — pingora Session body ↔ tokio duplex bridge
    quiche_stream.rs — tokio-quiche stream channels as AsyncRead/AsyncWrite
    quiche_tls.rs  — Owned TLS cert/key paths for tokio-quiche
    padding.rs     — Naive padding transport (first 8 frames each way)
```

## License

Private.
