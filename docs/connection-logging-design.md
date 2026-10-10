# server-naive-rs 连接日志设计

本文定义 server-naive-rs 的用户连接日志：记录用户 ID、连接 ID、客户端源 IP、目标 IP 信息（按 3.3、3.4 记录出站 peer IP、实际发送 IP、请求 IP 或 `unknown`）、域名和端口；日志异步、有界输出，连接任务从不等待 stdout 或队列空位。执行步骤见 [connection-logging-plan.md](connection-logging-plan.md)。

- 状态：已实现于 `feat/connection-logs`。
- 基线：分支 `feat/node-auth`，提交 `2df9973`（0.3.5）。
- 参考实现：`/Users/support/xflash/server-anytls-rs`（分支 `feat/node-auth`，提交 `dda9440`）的 `src/logging.rs`、`src/connection_log.rs`、`src/logger.rs`；`/Users/support/xflash/server-hysteria2` 的 `docs/connection-logging-design.md`、`docs/connection-logging-review.md`、`internal/pkg/connlog/`。
- 已确认的决策（用户，2026-10-09）：`--log_mode` 默认值由 `info` 改为 `error`，与 anytls、hysteria2、mieru 一致；连接日志只在 `info`、`debug`、`trace` 下开启。

## 1. 目标与非目标

目标：

1. 开启 INFO 时，每条出站拨号成功的 TCP CONNECT 隧道、每条 `udp.connect(dest)` 成功的 UoT connect 模式隧道各输出一行结构化日志（成功条件见 3.5）；UoT 非 connect 模式按实际发送的目标去重记录，同一隧道可有多行（3.6）。每行字段足以单独解释：哪个用户、从哪个源地址、经由哪个承载（h2/h3）、请求了哪个目标域名/端口，以及按 3.4 取得的目标 IP（可能是实际 IP、请求 IP 或 `unknown`）。
2. 日志输出与连接任务解耦：连接任务从不等待 stdout，也从不等待队列空位；队列满时丢弃并计数。
3. 关闭 INFO（新的默认 `error`）时，连接日志路径零额外开销：不查询 socket peer、不复制域名、不读时钟、不建 UDP 历史。
4. stdout 卡死（例如采集端不读管道）时，进程退出最多为日志等待 1 秒，不挂死。
5. 每条日志严格一行；客户端提供的任何文本都不能伪造新日志行。

非目标：

- 不是无损审计：过载时任意级别的日志都可能丢弃（会计数并告警）。
- 不为补字段做额外 DNS、反向 DNS、SNI 嗅探或网络探测。
- 不增加日志文件、轮转或远程投递；输出仍是 stdout，由 systemd/journald 或采集代理收集。
- 不记录失败的目标连接、ACL 拒绝、认证失败（保留现有 DEBUG 诊断）。
- 不记录任何凭据：`Proxy-Authorization`、UUID、密码都不得进入日志。
- 不修复本次发现的 UoT 逐包 ACL 缺失问题（见第 12 节），另立任务。

## 2. 参考提交与经验来源

| 来源 | 提交 | 带来的设计/教训 |
| --- | --- | --- |
| anytls | `926a19f` | 认证成功后 INFO `client connected`（user_id、conn_id、peer） |
| anytls | `5300963` | 目标事件 `client target connected`；不在整个 relay 挂 span；INFO 关闭时跳过 peer 查询和 UDP 跟踪；IP 格式化不产生临时字符串；初版用 tracing-appender 有损队列（8192 条）+ 64 KiB 缓冲 |
| anytls | `aa3f74f` | 弃用 tracing-appender（其关闭路径在队列满时向已堵塞的 stdout 同步打印，导致退出挂死）；自研 worker：带外停止标志 + 1 秒有界等待；**先预留队列槽位再构造事件**；事件携带发生时间，由 worker 线程格式化；按秒缓存本地时间；UDP 有界 TTL/LRU 去重（30s/16），仅成功入队才新增/替换条目并更新记录时间（命中时的 LRU 使用时间照常更新） |
| anytls | `17d32dc` | 域名控制字符转义；IPv4-mapped 源地址规范化；连接事件前缀与 tracing 行对齐；整条记录写出，I/O 错误不拼接行；每连接共享一个日志上下文；计数器仅变化时告警；退出时补报最后一个告警周期之后的丢失；`MakeWriter` 借用而非克隆 |
| anytls | `a74df37` | conn_id 进程级唯一；普通记录在生产端和 worker 两处限制 8 KiB；worker 将普通记录中的换行/控制字符转义，保证一条记录一行 |
| anytls | `e87334b` | 依赖库 target 的默认级别跟随 log_mode（但不低于 INFO），`error` 模式下依赖库不再刷 INFO/WARN |
| hysteria2 | `03ca7b3` | Go 版同构实现；记录“原始请求域名”与“实际路由目标”的区别；直连可取得时使用实际连接的目标 IP；不把代理 peer 当作目标 IP；没有实际目标 IP 时，IP 字面量请求回退为该 IP，域名为 unknown；`select { case ch <- build(): default: }` 会在队列满时仍执行 build 的陷阱 |
| hysteria2 | `8ffa47f`、`6d12881` | 退出时补报丢失；UDP 去重按实际记录（截断后）的值比较；整条记录缓冲，短写/失败只丢整条并计数；断行补换行；地址长度上限 2048 字节 |

naive 直接移植 anytls 的 Rust 实现（`dda9440` 版本），只做第 3–8 节所述的适配。

## 3. 事件模型

### 3.1 为什么 naive 只有一种事件

anytls 的认证发生在 TLS 连接级别，一条连接承载多个流，所以先有 `client connected`，再有多条 `client target connected`。naive 不同：每个 HTTP/2 或 HTTP/3 CONNECT 请求都单独携带 `Proxy-Authorization`，认证和目标在同一请求里同时出现，`process_tunnel` 也是按 CONNECT 隧道向 `ConnectionManager` 注册（每条隧道一个 `conn_id`）。单独再打一行“认证成功”不会增加任何信息，只会让日志量翻倍。

因此 naive 只输出一种 INFO 事件：`client target connected`，每条成功隧道一行（UoT 的非 connect 模式按去重策略可能多行）。

### 3.2 输出格式

与现有 tracing 行使用同一前缀（时间 + 两个空格 + `INFO` + target），便于和其他三个仓库统一检索：

```text
26-10-09 12:00:01  INFO server_naive_agent::connection_log: client target connected user_id=42 conn_id=7 peer=198.51.100.8:51000 transport="h2" protocol="tcp" target_ip=192.0.2.5 target_domain="example.com" target_port=443
26-10-09 12:00:02  INFO server_naive_agent::connection_log: client target connected user_id=42 conn_id=8 peer=198.51.100.8:51000 transport="h3" protocol="udp" target_ip=192.0.2.53 target_domain="dns.example" target_port=53
26-10-09 12:00:03  INFO server_naive_agent::connection_log: client target connected user_id=42 conn_id=9 peer=198.51.100.8:51000 transport="h2" protocol="tcp" target_ip=unknown target_domain="example.org" target_port=443
```

示例地址为文档保留地址。时间格式沿用 `[year repr:last_two]-[month]-[day] [hour]:[minute]:[second]`（本地时区）。

target 前缀说明：生产二进制 `server-naive-agent` 的 `src/main.rs` 用 `mod acl; mod core; mod handler; ...` 把全部模块重新编译进二进制 crate，**不经过** lib crate `server_naive_rs`，所以生产环境中本仓库代码产生的 tracing 行 target 都是 `server_naive_agent::...`（依赖库与显式指定 target 的日志除外）。连接事件与丢失告警的前缀由 worker 手写，用 `concat!(env!("CARGO_CRATE_NAME"), "::connection_log")` / `"::logging"` 生成，使其与同一进程中本仓库其他行一致（生产为 `server_naive_agent`，lib 构建——单元测试与基准——中为 `server_naive_rs`）。测试断言前缀时同样使用 `env!("CARGO_CRATE_NAME")`。

### 3.3 字段定义

| 字段 | 定义 |
| --- | --- |
| `user_id` | 面板账户数值 ID（`i64`）。不是 UUID，不是密码 |
| `conn_id` | `ConnectionManager` 为每条 CONNECT 隧道分配的进程级递增 `u64`（TCP 与 UoT 共用）。进程重启后重新计数 |
| `peer` | 承载这条 CONNECT 的 TLS（h2）或 QUIC（h3）连接的客户端源地址 `ip:port`。IPv4-mapped IPv6（`::ffff:a.b.c.d`）规范化为纯 IPv4。h3 为接入时的值快照，QUIC 迁移后不更新 |
| `transport` | `"h2"`（pingora，TCP+TLS）或 `"h3"`（tokio-quiche，QUIC） |
| `protocol` | `"tcp"`（普通 CONNECT）或 `"udp"`（UoT） |
| `target_ip` | 见 3.4；不可观测时为 `unknown`（不加引号，与 anytls 一致） |
| `target_domain` | 客户端以**域名类型**提交的主机字符串，原样记录。分类依据请求解析得到的 `Address` 变体，而不是字符串能否再解析为 IP：`Address::from_authority` 返回 `Address::Domain` 的主机字符串（包括不带方括号的 IPv6 文本），或 UoT 的 FQDN 类型地址，记为域名；`Address::IPv4/IPv6`（`:authority` 为 IPv4 或 `[IPv6]`，UoT 的 IPv4/IPv6 类型地址）为 `"unknown"`。客户端若用域名类型发送 IP 文本（如 UoT FQDN 类型的 `"::1"`，或不带方括号的 IPv6 `:authority`），按原样记为域名，不解析或归一化为 IP 类型——与 anytls 一致。其 `target_ip`：UoT 中恒为实际发送使用的 IP；TCP 中按 3.4（直连取实际 peer，代理或 peer 不可观测时为 `unknown`，不回退）。同一 IP 用两种类型发送时在 UoT 去重中视为两个目标。以 Rust `{:?}` 输出：带引号，换行、回车、U+2028/2029、双向控制符（U+202A–202E、U+2066–2069、U+200E/200F）、`"`、`\` 全部转义。存储前截断到 2048 字节（字符边界） |
| `target_port` | 请求的目标端口 |
| 时间 | 事件发生时（准入成功时）采集的 `SystemTime`，不是后台写出时间 |

### 3.4 `target_ip` 的取值原则

| 路径 | `target_ip` |
| --- | --- |
| 普通直连（`OutboundType::Direct { dialer: None }`，`connect_direct`） | 连接成功后 `TcpStream::peer_addr()` 的 IP。不得使用 DNS 第一个候选：`connect_ip_list` 会逐个尝试，第一个可能失败 |
| 自定义拨号直连（`Direct { dialer: Some(handler) }`） | `handler.dial_tcp` 返回的 `Box<dyn AsyncTcpConn>` 的 `peer_addr()` |
| 代理出站（`OutboundType::Proxy`，即 SOCKS5/HTTP） | socket peer 是代理服务器，**不是**目标。请求为 IP 类型（`Address::IPv4/IPv6`）时记录该 IP，否则（域名类型，包括其中的 IP 文本）`unknown`。不得记录代理地址或 SOCKS BND.ADDR |
| UoT connect 模式（v2 `isConnect=1`） | `udp.connect(dest)` 使用的 `dest.ip()` |
| UoT 非 connect 模式（v1，或 v2 `isConnect=0`） | 本包 `send_to` 实际使用的 `dest.ip()` |

`peer_addr()` 是一次系统调用，只在队列准入成功后才执行（见 5.2）。

### 3.5 触发时机

- TCP：出站拨号 API（`connect_direct` / `dial_tcp`）返回 `Ok` 之后、进入 relay 之前。注意 naive 先回 200 再拨号，所以此事件表示“出站拨号已成功返回”，不表示“客户端已确认”。若 ACL 的 direct 出站开启了 TCP Fast Open（`fastOpen`，走自定义拨号路径），Linux 在已有 cookie 时可能在发出 SYN 之前就返回成功：此时事件不保证握手已完成，后续失败也不撤回事件；`peer_addr()` 若尚不可用，域名类型请求记录 `target_ip=unknown`，IP 类型请求按原规则回退为请求 IP（hysteria2 review 同样把“不启用出站 FastOpen”列为前提）。
- UoT connect 模式：`udp.connect(dest)` 成功后一次。
- UoT 非 connect 模式：某个数据报 `send_to` 成功且返回的字节数等于载荷长度后，经每隧道去重（3.6）决定是否输出。
- 不输出：认证失败、路由拒绝（403）、连接失败/超时、UDP 发送失败、短写。这些路径保持现有 DEBUG 日志。

### 3.6 UoT 目标去重（移植 anytls `UdpTargetLog`）

每条 UoT 隧道一个惰性、有界的历史（默认 16 项、窗口 30 秒）：

- 键：`(实际发送的 SocketAddr, 请求域名)`；同一 IP 不同域名、或同域名解析到不同 IP、或端口不同，都是不同目标。
- 命中且距该项上次**成功入队**不足窗口：抑制；命中只更新 LRU 使用时间 `used`，**不延长窗口**（不改 `logged`），持续活跃的目标每个窗口最多再记录一次。命中已过期条目但准入失败时，`used` 已更新、`logged` 与条目内容不变（与 anytls `record_at` 一致）。
- A/B 交替发送在窗口内各记录一次（anytls 初版只记“上一个目标”，交替时每包都打日志）。
- 满容量时淘汰最久未使用项。
- **只有成功入队才新增或替换条目、更新 `logged`**；队列满被拒时不新增条目、不改 `logged`（命中已有条目时 `used` 已在准入前更新），后续包可重试。
- **域名在准入成功后才构造**：`ConnectionLog::emit_udp(ip, port, build_domain)` 只在拿到队列槽位后调用 `build_domain`；闭包取得包里已解析出的 `String` 所有权，原地截断后移入 `Arc`，同一个 `Arc` 克隆进历史（与 anytls `record_at` 相同）。队列满时不分配。
- 去重比较用借用值：历史条目的域名与本包域名（按 2048 字节截断后的前缀）比较，不为比较分配。
- 历史 `Vec` 首次成功记录后才分配；INFO 关闭时完全不建。
- 域名以 `Arc<String>` 存放，入队事件与历史条目共享同一分配，不复制字符串。
- `--udp_log_window 0s`：只保留上一个成功记录的目标，恢复“连续相同目标抑制、变化即记录”。
- `--udp_log_capacity` 范围 1–256；构造 `LogSink` 时再 `clamp(1, 256)` 一次。

## 4. 模块与数据流

```text
pingora request_filter ─┐                                  ┌─ handle_direct_connect ─┐
quiche runner ──────────┴─> process_h{2,3}_request ──> process_tunnel ─┼─ handle_proxy_connect ──┼─> ConnectionLog::target_connected
   (peer, transport)          (auth, route)        (register conn_id,  └─ uot::handle_uot_stream ─┘        │
                                                    build ConnectionLog)        └─ UdpTargetLog ────────────┤
                                                                                                             ▼
                                         LogSink::emit ── try_reserve ──失败──> dropped += 1（不构造事件）
                                                              │成功
                                                              ▼
                                         构造 ConnectionEvent（时间、peer 查询、域名 Arc）→ 入队
                                                              ▼
                                  std::thread "naive-log-writer"：批量取出 → 时间缓存格式化 → 64 KiB BufWriter → stdout
```

新模块必须**同时**在 `src/lib.rs` 和 `src/main.rs` 中声明（`main.rs` 不使用 lib crate，见 3.2）。同一模块会被编译两次：lib 单元测试和 bin 单元测试各跑一遍；只被测试或 lib 使用的项在 bin 构建中可能触发 `dead_code`，用 `#[cfg(test)]` 或带原因注释的 `#[allow(dead_code)]` 处理（仓库已有此惯例）。`main.rs` 中引用新类型写 `crate::logging::...`，不能写 `server_naive_rs::logging::...`（那是另一份类型，与 bin 内的 `Server` 不兼容）。

| 文件 | 变更 |
| --- | --- |
| `src/logging.rs`（新增，`pub mod`） | 有界队列、`LogWriter`（普通 tracing 输出）、`LogSink`（连接事件）、`LogGuard`（有界退出）、`start_log_worker`、`TimestampCache`/`CachedLocalTime`、worker、普通记录转义与截断、`UdpLogPolicy` |
| `src/connection_log.rs`（新增，lib 中 `pub mod`，以便 bench 使用） | `ConnectionLog`（`pub`）上下文、`target_connected`、`emit_udp`、源地址规范化、`UdpTargetLog`（`pub`） |
| `src/logger.rs` | `init_logger(level, udp_policy) -> io::Result<LoggerGuard>`；过滤器默认级别跟随 log_mode（不低于 INFO）；`with_ansi(false)`；`CachedLocalTime`；仅 INFO 开启时提供 `LogSink` |
| `src/config.rs` | `log_mode` 默认 `error`；新增 `udp_log_window`、`udp_log_capacity` |
| `src/main.rs` | 持有 `LoggerGuard` 到 `main` 结束；把 `LogSink` 交给 `Server` |
| `src/core/server.rs` | `Server.connection_log: Option<LogSink>` 与 builder 方法 |
| `src/core/connection.rs` | `conn_id` 改为进程级静态计数器 |
| `src/handler.rs` | 入口传 `transport`；`process_tunnel` 建上下文；两个出站函数在成功后发事件 |
| `src/uot.rs` | 地址解析返回 `Address`；connect 模式事件；非 connect 模式 `UdpTargetLog` |
| `README.md`、`CLAUDE.md` | 新增“Connection logs”说明，更新默认 log_mode |

## 5. 异步输出管线（移植 anytls `src/logging.rs`）

### 5.1 结构

- 队列：`tokio::sync::mpsc::channel::<Record>(8192)`，按条数计。`Record = Connection(ConnectionEvent) | Text(Vec<u8>) | Wake`。
- worker：`std::thread::Builder::new().name("naive-log-writer")`，用 `blocking_recv`/`try_recv` 取记录。**必须是独立 OS 线程，不能是 tokio 任务**：h2 模式下 pingora 在 `spawn_blocking` 里运行自己的 runtime，日志可能来自任意 runtime 或非 runtime 线程；`blocking_recv` 在 runtime 线程内调用会 panic；退出阶段 runtime 也可能已在关闭。`try_reserve` 是同步调用，不需要 runtime。
- 批处理：每批最多 256 条，写入 64 KiB `BufWriter`，每批结束 flush 一次；低流量时一条也立即 flush。批次上限保证持续输入时也能检查停止标志。
- 计数：`dropped`、`io_errors`，`AtomicU64` + `Relaxed`；语义见 5.6。

### 5.2 先准入、后构造（核心）

```rust
fn enqueue(&self, build: impl FnOnce() -> Record) -> bool {
    if self.stopping.load(Ordering::Acquire) { return false; }
    match self.sender.try_reserve() {
        Ok(permit) => { permit.send(build()); true }   // 拿到槽位后才构造
        Err(_) => { self.counters.dropped.fetch_add(1, Ordering::Relaxed); false }
    }
}
```

- 禁止写成 `sender.try_send(build())`：参数先求值，队列满时也已执行了 `SystemTime::now()`、`peer_addr()` 系统调用和域名复制（等价于 hysteria2 记录的 Go `select` 陷阱）。
- 连接事件的被拒路径：一次原子读 + 一次 `try_reserve` 失败 + 一次原子加，无分配、无系统调用，不采集事件时间、不查询 peer、不复制域名。在此之前，UoT 去重会读一次单调时钟（3.6）；普通 tracing 记录已在调用线程格式化（5.4），被拒时只省去复制。
- 拿到 `Permit` 后 `send` 不会等待，事件构造发生在生产者线程，但格式化（时间、IP、域名转义、拼行）全部在 worker。

### 5.3 连接事件在 worker 格式化

`ConnectionEvent` 携带拥有所有权的原始值（`SystemTime`、`i64`、`u64`、`SocketAddr`、`&'static str`、`Option<IpAddr>`、`Option<Arc<String>>`、`u16`），worker 拼成一行：

```rust
const EVENT_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::connection_log");
write!(line, "{}  INFO {EVENT_TARGET}: ", cache.at(event.at))?;
write!(line, "client target connected user_id={} conn_id={} peer={} transport={:?} protocol={:?} target_ip=",
       event.user_id, event.conn_id, event.peer, event.transport, event.protocol)?;
match event.ip { Some(ip) => write!(line, "{ip}")?, None => line.write_all(b"unknown")? }
let domain = event.domain.as_deref().map(String::as_str).unwrap_or("unknown");
writeln!(line, " target_domain={domain:?} target_port={}", event.port)
```

`TimestampCache` 按事件的 Unix 秒缓存文本；秒变化（含时钟回拨、跨夏令时）时用该事件时间重新求本地偏移（`time::UtcOffset::local_offset_at`，失败回退 UTC）。排队中的旧事件仍用自己的时间。

### 5.4 普通 tracing 日志

- 普通诊断仍由 `tracing_subscriber::fmt` 在调用线程格式化（无法避免），但输出走同一个非阻塞队列：`fmt` 每个事件把整行一次性 `write_all`，`LogWriter::write` 把它作为一条 `Record::Text` 入队，同样先准入再复制。
- `MakeWriter` 返回 `&LogWriter`（借用），不为每个事件克隆 `Sender`（克隆会碰共享原子计数）。
- 空写入直接返回，不产生空记录。
- 生产端截断到 8 KiB（UTF-8 字符边界，末尾 `... [truncated]`），worker 再强制一次。
- worker 把普通记录中的 `\n`、`\r`、其他 C0 控制符、0x7F、U+0085、U+2028、U+2029 转义（制表符保留），保证一条记录一行：错误信息里可能带客户端提供的主机名。双向控制符（U+200E/200F、U+202A–202E、U+2066–2069）同样转义为 `\u{..}`：h3 `:authority` 解析失败的错误原样带客户端文本（`Invalid target address: {authority}`），不经过 `Address` 的日志安全 `Display`。
- 时间戳用 `CachedLocalTime`：每线程按秒缓存，避免每条重新做时区转换和格式化。
- `with_ansi(false)`：输出不是终端，颜色码只会污染采集。

### 5.5 记录大小上界

一条记录完整格式化后再一次性 `write_all` 进 `BufWriter`。只要每条记录小于 64 KiB 缓冲：`write_all` 要么把整条记录放进缓冲，要么在为它腾空间的 flush 失败时整条不放入（该条丢失）；`BufWriter` 在短写后保留尚未写出的字节，下一次写或 flush 时按原顺序续写，因此输出恢复后不会出现两条记录拼在一行（anytls `17d32dc`、`a74df37`；hysteria2 `8ffa47f` 的 Go 版用自管缓冲实现同一目标）。若输出永久失败或进程在续写前退出，最后可能留下一条被截断的半行。

- 普通记录 ≤ 8 KiB，转义最多 4 倍 → ≤ 32 KiB。
- 连接事件：naive 的 `:authority` 长度不受协议限制（只受 HTTP 头部上限约束），转义最多约 6 倍，因此**域名在构造事件时截断到 2048 字节**（`MAX_LOGGED_DOMAIN_BYTES`，字符边界）→ 单行 < 16 KiB。合法 DNS 名最长 253 字节，超长名字本来就无法直连解析，截断只影响垃圾输入。UoT 的 FQDN 由 1 字节长度编码，天然 ≤ 255。

### 5.6 丢失告警

计数语义沿用 anytls `dda9440`（不移植 hysteria2 按未写出记录核算的机制）：

- `dropped_total`：`try_reserve` 失败（队列满或已关闭）的次数，即**准入丢弃**；停止后被 `stopping` 标志直接拒绝的记录不计数。
- `io_errors_total`：worker 观察到的单条记录写入错误与批次 flush 错误的**次数**，不是丢失条数。记录写入错误时该条记录丢失，但不计入 `dropped_total`；flush 错误时缓冲中的数据保留待重试。
- 因此 `dropped_total=0` 且 `io_errors_total=0` 也不代表日志无损（例如退出超时遗留的记录）。

worker 在每批之后检查 `(dropped, io_errors)`：与上次成功写出的告警值不同、且距上次告警 ≥ 30 秒，才直接写一行（不经队列、不调用 tracing，避免递归）：

```text
26-10-09 12:00:31  WARN server_naive_agent::logging: dropped_total=120 io_errors_total=0
```

worker 退出前若计数仍与上次告警不同，再补写一行最终累计值。输出持续堵塞时告警本身也可能不可见。

### 5.7 有界退出

`LogGuard::drop`：

1. `stopping.store(true, Release)`：带外标志，即使队列已满也立即生效；此后所有新记录直接被拒。
2. `try_send(Record::Wake)` 唤醒空闲 worker（失败说明队列有记录，worker 本来就会醒）。
3. `done.recv_timeout(1s)`：最多等 1 秒。超时直接返回：**不在调用线程写 stdout/stderr、不 join 卡住的线程**。卡在 `write` 系统调用里的 worker 随进程结束。

worker 看到 `stopping` 后 `receiver.close()`，排空剩余记录、补报丢失、flush、发 `done`。所有输出（包括析构 flush）只发生在 worker 线程。

### 5.8 生命周期接线

- `main` 中 `let logger_guard = logger::init_logger(...)?;` 必须是具名绑定并声明在其他资源之前，使它最后析构，`Shutdown complete` 等最后几行也能排空。写成 `let _ = init_logger(...)` 会立即析构 guard，之后所有日志都被拒绝。
- `main` 返回 `Err` 的提前返回路径同样会析构 guard（RAII）。
- release 配置为 `panic = "abort"`：panic 时不运行析构，队列中的日志丢失。这是既有取舍，不改。
- 全局 subscriber 永远持有一个 `LogWriter`（Sender），通道不会因 Sender 全部释放而关闭；worker 的退出依赖 `stopping` + `receiver.close()`，不依赖 Sender 计数。

## 6. 性能策略汇总

| 措施 | 效果 |
| --- | --- |
| INFO 关闭时 `Server.connection_log = None` | 隧道不持有日志句柄；`target_connected`、`UdpTargetLog` 首行即返回，闭包不执行，peer 不查询 |
| 先 `try_reserve` 再构造 | 过载时连接事件的拒绝路径零分配、零系统调用（UoT 去重此前读一次单调时钟） |
| 事件结构化入队、worker 格式化 | 生产者不做时间格式化、IP 转字符串、转义、拼行 |
| `TimestampCache`/`CachedLocalTime` 按秒缓存 | 每秒最多一次时区计算与格式化（每个线程） |
| 只在生命周期节点记录，不在 relay 上挂 span | relay 没有逐 poll 的 span 开销；UoT 非 connect 模式在每个完整发出的数据报后做一次目标去重（读单调时钟、查有界历史；INFO 关闭时首行返回） |
| 每条隧道借用 `&LogSink`（`Server` 生命周期覆盖隧道） | 不为每条隧道克隆 `Sender` |
| `MakeWriter` 借用 `&LogWriter` | 普通日志不克隆 `Sender` |
| UoT 解析返回 `Address`，不再把 IP 格式化成 `String` | 非 connect 模式每包少一次分配（原 `read_addr_parser` 对 IPv4/IPv6 每包 `format!`）；FQDN 编码的字面 IP 仍走原来的快速路径，不查 DNS |
| UoT 域名只在准入成功后构造（`emit_udp` 闭包） | 队列满时 UDP 重试路径零分配 |
| UDP 历史惰性分配、`Arc<String>` 共享 | 单目标隧道不预付 16/256 项内存；记录与历史不复制域名 |
| 批量 256 条 + 64 KiB 缓冲 + 每批一次 flush | 减少系统调用 |
| criterion 基准 `benches/connection_log.rs` | 记录无 sink、正常入队、满队列拒绝、UDP 去重命中、首次目标的 ns/op，作为回归基线（不设硬阈值） |
| 依赖库 target 默认级别 `min(log_mode, INFO)` | `error` 模式下 pingora/quiche/panel 等依赖不再写 INFO/WARN；`debug` 时依赖仍停在 INFO，避免挤占有界队列。本仓库自身的 target 由现有 `("server", level)` 指令按前缀覆盖（`Targets` 用 `starts_with` 匹配，`server` 同时匹配 `server_naive_rs` 与 `server_naive_agent`） |

## 7. 正确性与安全

1. **不伪造日志行**：连接事件域名用 `{:?}`；普通记录由 worker 转义换行、控制符与双向控制符（集合见 5.4）；`Address` 的 `Display`（DEBUG/WARN 日志中 `target = %target` 使用）改为日志安全形式：域名中的控制符（`char::is_control`，即 C0、DEL 与 C1）、U+2028/2029 与双向控制符（U+200E/200F、U+202A–202E、U+2066–2069）输出为 `\u{..}`、`\` 输出为 `\\`；拨号使用的 `host()` 等保持原值（必须先审计所有 `Address` 的 `Display`/`to_string()` 调用，确认没有用于拨号或解析）。
2. **源地址规范化**：pingora 绑定 `[::]:port`、quiche 绑定双栈 UDP，IPv4 客户端以 `::ffff:a.b.c.d` 出现。只在构造 `ConnectionLog` 时规范化日志副本，且只转换 IPv4-mapped 地址：`SocketAddr::V6(v6)` 且 `v6.ip().to_ipv4_mapped()` 为 `Some(v4)` 时改为 `SocketAddr::new(v4.into(), v6.port())`，其他地址原样保留（`SocketAddr::new` 会清零 IPv6 的 scope_id/flowinfo，不能对所有地址无条件重建）。不改动任何用于 I/O 的地址（macOS 上向双栈 socket `send_to` 纯 IPv4 地址会失败）。
3. **conn_id 进程级唯一**：`ConnectionManager` 的计数器改为 `static NEXT_CONN_ID: AtomicU64`，即使测试或将来构造多个 manager，日志里的 `conn_id` 也不重复。
4. **不记录凭据**：只输出 `user_id`；`parse_basic_auth` 的结果、`Proxy-Authorization` 原文、UUID 都不得出现在任何级别的日志中。
5. **事件时间**是准入时刻；排队延迟不改变记录时间。

## 8. 配置

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--log_mode` | `X_PANDA_NAIVE_LOG_MODE` | `error`（原为 `info`） | `info`/`debug`/`trace` 开启连接日志 |
| `--udp_log_window` | `X_PANDA_NAIVE_UDP_LOG_WINDOW` | `30s` | UoT 重复目标抑制窗口；`0s` 只抑制连续相同目标 |
| `--udp_log_capacity` | `X_PANDA_NAIVE_UDP_LOG_CAPACITY` | `16` | 每条 UoT 隧道保存的目标数，1–256 |

队列容量（8192）、批大小（256）、缓冲（64 KiB）、普通记录上限（8 KiB）、域名上限（2048 B）、退出等待（1 s）、告警间隔（30 s）为代码常量。

默认值变更的运维影响：未显式配置 `log_mode` 的节点升级后不再输出启动阶段的 INFO 行（如 `Node initialized`、`max_connections resolved`）；需要时设置 `X_PANDA_NAIVE_LOG_MODE=info`，此时连接日志一并开启。`Makefile` 的 `LOG_MODE ?= info` 是开发用，保持不变。

## 9. 过载、故障与退出语义

- 输出变慢：新记录（任意级别）被丢弃并计数，连接不受影响；不会无限扩容，不为每条日志创建任务或线程。
- 队列内存上界：8192 × 每条记录（普通记录 ≤ 8 KiB，连接事件约 100 字节 + 域名）≈ 最坏 64 MiB 加通道开销；这不是进程总内存上界。UDP 历史另按“活跃 UoT 隧道数 × 容量”增长。
- 连接事件可能单独丢失；每行都带完整的用户、连接、源地址，可独立解释。
- 写失败：`io_errors` 加一，该条记录丢失（不计入 `dropped`，见 5.6）；后续记录不受影响。
- 退出：见 5.7。

## 10. 踩坑清单与本仓库对策

| 来源中的坑 | naive 的对策 |
| --- | --- |
| 只把写 stdout 异步化，调用端仍完整格式化连接日志 | 连接事件结构化入队，worker 格式化 |
| 队列满仍先构造事件（`try_send(build())` / Go `select` 求值顺序） | `try_reserve` 拿到 `Permit` 后才调用构造闭包，并有测试断言被拒时闭包不执行 |
| tracing-appender 关闭路径在队列满时同步打印到堵塞的 stdout，退出挂死 | 不引入 tracing-appender；带外停止标志 + 1 秒有界等待；调用线程不写任何输出；子进程 + 不读 stdout 管道的回归测试 |
| 测试先恢复输出再关闭，掩盖退出死锁 | 子进程测试在子进程退出前始终不读管道 |
| 在整个 relay 上挂 tracing span | 不挂 span；TCP 与 UoT connect 模式在连接成功后各尝试记录一次，UoT 非 connect 模式在完整发送后按目标去重记录 |
| 每条日志重新做本地时区格式化 | 按秒缓存；用事件时间而不是写出时间 |
| 把 DNS 第一个候选或代理 peer 当作目标 IP | 直连取成功 socket 的 `peer_addr()`；代理输出 unknown（IP 类型请求除外） |
| UDP 只记上一个目标，A/B 交替每包都打日志 | 每隧道 TTL/LRU 历史 |
| 被拒的 UDP 事件也写进去重历史，导致之后永远不记 | 只有成功入队才新增/替换条目、更新 `logged` |
| 命中延长窗口，持续流量永远不再记录 | 命中只更新 LRU 时间，不动 `logged` |
| 域名包含换行伪造日志行；普通错误日志里带客户端主机名 | `{:?}` 转义 + worker 转义普通记录 + `Address` 日志安全 `Display` |
| 超长记录绕过缓冲，短写后半条与下一条拼接 | 普通记录 ≤ 8 KiB；域名 ≤ 2048 B；每条记录 < 64 KiB |
| 双栈监听把 IPv4 客户端记成 `::ffff:` | 构造日志上下文时规范化 |
| 每个流/隧道克隆日志发送端 | 借用 `Server` 中的 `LogSink` |
| `MakeWriter` 每事件克隆 writer | 返回 `&LogWriter` |
| 丢失告警只报一次后再也不报，或退出前的丢失不报 | 计数变化才报（≤ 每 30 s），退出时补报 |
| 把 `dropped_total=0` 当作日志无损 | 文档与 README 明确两个计数的口径（5.6） |
| 规范化源地址时清零 IPv6 scope id | 只转换 IPv4-mapped 地址 |
| 队列满时仍为 UDP 事件分配域名 | `emit_udp` 闭包在准入后构造 |
| `log_mode=error` 时依赖库仍以 INFO 刷屏 | `with_default(level.min(INFO))` |
| conn_id 每个 manager 从 1 开始，跨实例重复 | 进程级静态计数器 |
| guard 被 `let _ =` 立即析构 / `process::exit` 跳过析构 | 具名绑定；naive 主流程无 `process::exit` |
| `blocking_recv` 在 runtime 线程调用会 panic；pingora 自带 runtime | worker 用独立 OS 线程 |
| 日志输出 UUID 等凭据（hysteria2 旧 authID 含 UUID） | 只输出数值 `user_id`，测试断言输出不含测试 UUID |

## 11. 测试矩阵

逐条对应执行文档中的任务；带“移植”的从 anytls 同名测试改写。

- `logging`（移植）：生产者不被卡住的输出阻塞；关闭时排空已接受记录；时间缓存按秒刷新（双向）；600 条跨批次全部写出且用事件时间；写失败计数不递归；满批次边界不丢记录；连接事件前缀与 tracing 行对齐；瞬时写错误不拼接行；计数只在变化时告警（`run_worker` 的告警间隔作为参数，测试传零以跨过节流窗口）；退出补报最后周期之后的丢失；超长文本 + 短写保持边界；普通记录转义为一行；超长文本截断带标记。
- `logging`（新增）：naive 行格式金样（字段顺序、`transport`/`protocol` 引号、`unknown`）；超长域名截断到 2048 字节且在字符边界；伪造换行的域名只产生一行。
- 准入测试（使用 `#[cfg(test)]` 的 `logging::test_sink`，不启动 worker，结果确定）：队列满/无 sink 时不构造事件、不查询 peer；事件拥有域名与发生时间；`emit_udp` 满队列时不构造域名；UDP A/B 交替与满队列后重试；零窗口；IP 类型与 FQDN 类型 IP 文本为不同目标；满队列时条目集合、域名与 `logged` 不变（`used` 可更新），释放槽位后可重试。UDP 历史相关测试放在 `connection_log` 自己的测试模块，以访问私有字段。
- `logger`（移植）：未读 stdout 的子进程能在期限内退出；依赖 target 跟随 log_mode（子进程，含 `server_naive_rs` 与 `server_naive_agent` 两个本 crate target）；仅 INFO 及以上提供 `LogSink`；日志级别解析。
- `config`：`log_mode` 默认 `error`；`udp_log_window`/`udp_log_capacity` 默认值（仅在相关环境变量未设置时断言）、`0s`、边界 0 与 257 被拒（显式传入两个参数，不受环境影响）。
- 静态检查：`connection_log.rs` 不含 `tracing::` 事件宏，保证无 sink 时没有回退到 tracing 的分支。
- `connection`：不同 manager 的 `conn_id` 不重复。
- `connection_log`：IPv4-mapped peer 输出为纯 IPv4，纯 IPv6 与带 scope id 的 IPv6 原样保留；IP 类型（`Address::IPv4/IPv6`）请求在无 peer 时回退为请求 IP；域名类型请求（含其中的 IP 文本）在无 peer 时为 `unknown`；超长域名被截断；UDP 去重复用原 `String` 缓冲；窗口过期与 LRU 淘汰；无 sink 时不建 UDP 历史。
- `handler`（直接驱动 `process_tunnel`，显式传入 `OutboundType`）：普通直连首个候选不可达时记录实际 peer；自定义拨号直连记录实际 peer；HTTP 代理 + 域名 → `unknown`；HTTP 代理 + IP 类型 IPv4/IPv6 → 该 IP；`transport` 字段；直连失败、代理握手失败、代理连接超时（断言确实返回 `Proxy connect timeout`）都不产生事件。
- `handler`（经真实入口 `process_h3_request_quiche`，内存构造 `IncomingH3Headers`，入口 future 绑定测试 subscriber）：拒绝路径的 DEBUG 诊断确实出现且目标被转义、没有伪造行、真实成功事件行数为零（按行解析事件头，不用全文子串）；认证成功/失败/格式错误三种请求的相应诊断确实出现，且连同按 `quiche_runner` 格式记录的返回错误在内，TRACE 下都不输出测试 UUID 或 Basic 原文。
- 端到端（真实 pingora + h2 客户端）：从 `127.0.0.1` 接入的连接日志 `peer` 为纯 IPv4，含 `user_id`、`transport="h2"`、实际 `target_ip`、端口，且不含测试 UUID。
- `uot`（IPv6 回环目标）：解析保留域名 / IPv4 / IPv6；FQDN 类型的 IP 文本不查 DNS，日志按原样记为域名；connect 模式一次事件；非 connect 模式 A/B 交替窗口内各一次；发送失败不产生事件（`fix/uot-routing` 起只丢该包、隧道继续，原为结束隧道）；INFO 关闭时无事件。
- `Address`：`Display` 转义控制符（C0、DEL、C1）、U+2028/2029 与列举的双向控制符（U+200E/200F、U+202A–202E、U+2066–2069），`host()` 保持原值。
- 基准：`benches/connection_log.rs` 五个场景的 ns/op 记录在实施汇报中。
- 静态检查：无 `TEMP(connection-logs)` 残留；`main.rs` 声明了新模块。

## 12. 已知边界与本次不处理的问题

- **UoT 没有逐包 ACL / 私网拦截**（已在 `fix/uot-routing` 修复）：日志改造时，`uot.rs` 的非 connect 模式对每个包直接 `resolve_target` + `send_to`，connect 模式也不经过 `OutboundRouter`。现在每个 UDP 目标都经 `OutboundRouter::route_udp`（ACL 按 UDP 匹配、私网拦截），只发往路由检查过的地址；日志仍记录实际发送的 IP（IPv4-mapped 目标按 IPv4 发送与记录）。
- **macOS 上 UoT 无法发往 IPv4 目标**（已在 `fix/uot-routing` 修复）：出站 socket 曾绑定 `[::]:0`，macOS（BSD）向其 `send_to` 纯 IPv4 地址返回 `EINVAL`。现在按地址族各用一个 socket（参照 anytls `5111909`）；日志改造时新增的 UoT 测试使用 IPv6 回环目标，之后的测试两种地址族都覆盖。
- TCP Fast Open：目标事件表示拨号 API 返回 `Ok`，开启 `fastOpen` 的 direct 出站可能在握手完成前返回（见 3.5）；不为此改变事件挂点。
- h3 的 `peer` 是 QUIC 接入时的快照，连接迁移后不更新。
- `conn_id` 仅进程内唯一；跨节点检索需结合节点与时间范围。
- 任意 `Write` 已阻塞在系统调用中时无法取消；退出只保证调用方最多等 1 秒。
- 过载丢弃可能丢掉 WARN/ERROR，没有优先队列。需要零丢失须另建持久化方案并接受背压。
