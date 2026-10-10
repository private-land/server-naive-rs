# server-naive-rs 连接日志执行计划

本计划实现 [connection-logging-design.md](connection-logging-design.md)。执行前完整阅读设计文档；两者冲突时以设计文档为准，并先向用户确认。

## 0. 执行约定

- **基线**：分支 `feat/node-auth`，提交 `2df9973`。开始前运行 `git status --short` 与 `git rev-parse HEAD`：若 HEAD 不是 `2df9973`，或除 `docs/connection-logging-*.md` 外还有未提交改动，停止并询问用户。
- **分支**：`git switch -c feat/connection-logs`（两个文档会随工作区带过去，在任务 9 一并提交）。
- **参考实现**：`/Users/support/xflash/server-anytls-rs` 的提交 `dda9440`。读取精确版本用 `git -C /Users/support/xflash/server-anytls-rs show dda9440:src/logging.rs`（`src/connection_log.rs`、`src/logger.rs`、`src/outbound.rs`、`src/core/hooks.rs`、`src/config.rs`、`README.md` 同理），不要读该仓库工作区中可能变动的文件。
- **模块双编译**：`src/main.rs` 用 `mod acl; mod core; mod handler; ...` 重新编译全部模块，不经过 lib crate（设计 3.2、第 4 节）。每个新模块必须**同时**在 `src/lib.rs` 与 `src/main.rs` 声明；`main.rs` 中引用新类型写 `crate::logging::...`；`cargo test` 会把模块内测试在 lib 与 bin 两个测试二进制中各跑一遍。
- **测试先行**：每个行为改动先写会失败的测试，确认失败原因正确，再实现。纯移植的模块可以连同其测试一起移植，但移植后的测试必须全部通过。
- **每个任务结束**都运行并通过：
  ```bash
  cargo fmt --check
  cargo clippy --all-targets --all-features -- -D warnings
  cargo test
  ```
  然后单独提交一次（conventional commit，英文，说明“为什么”）。
- **`dead_code` 规则**（bin 中私有模块的未用项、lib 中尚未接线的 `pub(crate)` 项都会在 `-D warnings` 下失败）：
  1. 后续任务才会接线的项，加 `#[allow(dead_code)] // TEMP(connection-logs): wired in task N`，任务 10 必须全部删除（`grep -rn "TEMP(connection-logs)" src` 无结果）。
  2. 永久只被测试或 lib 使用、在 bin 中必然未用的项（如 `LogWriter::dropped_records`），用 `#[cfg_attr(not(test), allow(dead_code))] // bin compiles this module privately; used by tests/benches` 或 `#[cfg(test)]`。
  3. 不得使用 crate 级 `#![allow(...)]`。
- **不做**：不改版本号、不打 tag、不推送、不改 CI；不修 UoT 逐包 ACL（设计第 12 节）。
- 私有依赖需要 v2-open 的 Git 凭据；如果 `cargo build` 因拉取依赖失败，停止并告知用户，不要改 `Cargo.toml` 的依赖来源。

## 任务 1：日志管线模块 `src/logging.rs`

**文件**：新增 `src/logging.rs`；`src/lib.rs` 增加 `pub mod logging;`；`src/main.rs` 增加 `mod logging;`；`Cargo.toml` 的 `time` 增加 `"formatting"` 特性（当前只靠 tracing-subscriber 的 `local-time` 间接启用）。

**步骤**：

1. 以 anytls `dda9440:src/logging.rs` 为蓝本整体移植（含测试模块），保留：`LOG_QUEUE_CAPACITY = 8192`、`MAX_TEXT_BYTES = 8 * 1024`、`SHUTDOWN_TIMEOUT = 1s`、`LOG_TIME_FORMAT`、`UdpLogPolicy`（默认 30 s / 16，`connection_sink` 中 `clamp(1, 256)`）、`Record`、`Counters`、`LogWriter`（`enqueue` 先 `try_reserve`）、`impl Write for &LogWriter`（空写入不入队、`bounded_text`）、`impl Write for LogWriter`、`MakeWriter` 返回 `&'a LogWriter`、`truncation_point`/`bounded_text`/`append_text_line`、`LogSink`、`LogGuard`（带外标志 + `Wake` + `recv_timeout`）、`start_log_worker`、`TimestampCache`、`CachedLocalTime`、`run_worker`（256 条批次、64 KiB `BufWriter`、整条记录格式化后再写、计数变化才告警、退出补报）。计数器语义**原样沿用**：`dropped` 只在 `try_reserve` 失败时增加；记录写入错误与批次 flush 错误只增加 `io_errors`（设计 5.6）。
2. 适配：
   - 线程名 `"naive-log-writer"`。
   - target 常量（与同一 crate 的其他 tracing 行一致，生产为 `server_naive_agent`）：
     ```rust
     const EVENT_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::connection_log");
     const LOGGING_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::logging");
     ```
     连接事件前缀 `"{}  INFO {EVENT_TARGET}: "`，告警行 `"{}  WARN {LOGGING_TARGET}: dropped_total={} io_errors_total={}"`；移植测试中写死的 `server_anytls_rs::...` 断言改为基于常量。
   - 用 naive 的单一事件替换 anytls 的 `ConnectionEvent`/`ConnectionEventKind`：
     ```rust
     #[derive(Debug)]
     pub(crate) struct ConnectionEvent {
         pub at: SystemTime,
         pub user_id: i64,
         pub conn_id: u64,
         pub peer: SocketAddr,              // 已规范化
         pub transport: &'static str,       // "h2" | "h3"
         pub protocol: &'static str,        // "tcp" | "udp"
         pub ip: Option<IpAddr>,            // None → unknown
         pub domain: Option<Arc<String>>,   // None → "unknown"；≤ MAX_LOGGED_DOMAIN_BYTES
         pub port: u16,
     }
     ```
     `write_connection` 输出 `client target connected user_id=.. conn_id=.. peer=.. transport="h2" protocol="tcp" target_ip=.. target_domain=".." target_port=..`（字段顺序固定，见设计 3.2）。
   - 新增 `pub(crate) const MAX_LOGGED_DOMAIN_BYTES: usize = 2048;` 与两个辅助函数：
     - `pub(crate) fn bounded_domain(name: &str) -> &str`：超过上限时在字符边界截断，返回借用切片，不分配；
     - `pub(crate) fn bound_domain_in_place(name: &mut String)`：同样的截断规则，对拥有的 `String` 原地 `truncate`（UoT 用，避免再复制）。
   - 测试辅助：在 `logging.rs` 模块级（不在 `tests` 子模块内）增加 `#[cfg(test)] pub(crate) fn test_sink(capacity: usize) -> (LogSink, LogWriter, TestQueue)`——直接用 `tokio::sync::mpsc::channel(capacity)` 构造 `LogWriter`，**不启动 worker**；`#[cfg(test)] pub(crate) struct TestQueue(Receiver<Record>)` 提供 `len()` 与 `try_recv_event() -> Option<ConnectionEvent>`。`logging::tests` 中的 `isolated()` 基于它实现；兄弟模块（`connection_log::tests`）也用它做确定性的准入测试，同时可以直接访问 `connection_log` 自己的私有字段（如 `UdpTargetLog.entries`、`record_at`）。依赖 `ConnectionLog` 的准入测试在任务 5、7 加入（设计 11）。
   - 本任务中尚无调用方的项（`LogSink::emit`、`ConnectionEvent` 等）按第 0 节规则 1 标记 `TEMP(connection-logs): wired in task 5`。
3. 新增测试：
   - `naive_connection_line_format`：用 `drain()` 辅助写一个 IPv4 直连事件、一个 `ip: None` + 域名事件、一个 UDP 事件，逐字比对整行（时间部分用 `TimestampCache::default().at(at)` 生成期望值）。
   - `bounded_domain_cuts_at_char_boundary`：3000 字节 ASCII 名截到 2048；跨越多字节字符时截到字符边界；短名原样返回且指针相同；`bound_domain_in_place` 结果与 `bounded_domain` 相同且不改变缓冲区指针。
   - `forged_domain_stays_on_one_line`：域名含 `\n`、`\r`、`\u{2028}`、`\u{202e}`、`"`、`\\`，输出只有一行且这些字符以转义形式出现。

**验收**：移植的 anytls 测试（`timestamp_cache_refreshes_only_on_second_changes_in_both_directions`、`worker_formats_event_time_and_flushes_every_accepted_event`、`worker_reports_output_failures_without_recursive_logging`、`full_batches_lose_no_records_at_boundaries`、`connection_events_align_with_tracing_prefix`、`transient_write_error_never_merges_records`、`shutdown_reports_loss_after_last_periodic_report`、`oversized_text_with_short_write_keeps_record_boundaries`、`ordinary_records_are_escaped_to_one_line`、`oversized_text_is_truncated_with_marker`）与新增测试全部通过。

**告警节流测试**（替代 anytls 的 `counters_are_reported_once_until_they_change`：原测试只运行约 60 ms，从不跨过 30 s 告警间隔，把“计数变化才告警”退化成“计数非零就告警”也能通过）：`run_worker` 增加参数 `report_interval: Duration`，`start_log_worker` 传常量 `REPORT_INTERVAL = 30s`；其他直接或经 `drain()` 调用 `run_worker` 的移植测试传 `REPORT_INTERVAL`，保持原语义。新测试 `loss_report_only_when_counters_change` 直接调用 `run_worker(.., Duration::ZERO)`（间隔为零，节流只剩“计数是否变化”这一个条件）：预置 `dropped = 3`；发一条记录并有界等待（轮询输出，最多 3 秒）它被写出，断言恰好一条 `dropped_total=3`；再发两条记录、每条都等到写出，断言仍只有一条告警；把 `dropped` 改为 4 后再发一条并等到写出，断言新增一条 `dropped_total=4`。把判断改成“计数非零”时该测试必须失败。

**提交**：`feat(logging): add a bounded log pipeline that formats connection events off the connection tasks`

## 任务 2：`src/logger.rs` 接入管线，`main.rs` 保留 guard

**步骤**：

1. 先写测试（移植自 anytls `dda9440:src/logger.rs` 测试模块；子进程探针环境变量改名为 `NAIVE_LOG_SHUTDOWN_PROBE`、`NAIVE_LOG_FILTER_PROBE`；子进程测试路径 `logger::tests::stalled_stdout_child`、`logger::tests::log_filter_child` 在 lib 与 bin 测试二进制中相同）：
   - `test_stalled_log_output_does_not_block_producers`
   - `test_background_writer_flushes_accepted_records_on_shutdown`
   - `test_shutdown_returns_with_unread_stdout`（子进程向 stdout 写满且父进程**从不读取**管道，子进程须在 5 秒内退出）
   - `test_dependency_targets_follow_log_mode`（依赖探针 target：`panel_core::tasks`、`quinn_proto::connection`、`acl_engine_rs`、`h3::client`；本 crate 探针两个都测：`server_naive_rs::handler` 与 `server_naive_agent::handler`；期望同 anytls：`error` 只见 error，`warn` 多依赖 warn，`info` 依赖到 info，`debug` 依赖仍停在 info、本 crate 两个 target 都到 debug）
   - `test_connection_sink_only_when_info_enabled`（Error/Warn → `None`，Info/Debug/Trace → `Some`）
   - 删除 `test_log_time_format_is_valid`（`LOG_TIME_FORMAT` 移到 `logging.rs`，由时间缓存测试覆盖）。
2. 实现：
   ```rust
   pub struct LoggerGuard { _worker: LogGuard, connection_sink: Option<LogSink> }
   impl LoggerGuard { pub fn connection_sink(&self) -> Option<LogSink> { self.connection_sink.clone() } }
   fn connection_sink_for(level: LogLevel, writer: &LogWriter, udp: UdpLogPolicy) -> Option<LogSink> {
       (level.to_level_filter() >= LevelFilter::INFO).then(|| writer.connection_sink(true, udp))
   }
   pub fn init_logger(level: &str, udp_policy: UdpLogPolicy) -> io::Result<LoggerGuard>
   ```
   过滤器 `("server_naive_rs", lvl)`、`("server", lvl)` 保持——`Targets` 按前缀（`starts_with`）匹配，`"server"` 已覆盖生产 target `server_naive_agent::*`；把 `.with_default(LevelFilter::INFO)` 改为 `.with_default(lvl.min(LevelFilter::INFO))`。fmt 层：`.with_writer(writer).with_ansi(false).with_target(true).with_timer(CachedLocalTime)`。删除 `LocalTime` 与本文件的 `LOG_TIME_FORMAT`。`pub mod log` 及其 `connection`/`authentication` 辅助函数保持不变（仍为 DEBUG）。
3. **同一任务内**修改 `src/main.rs:150`：
   ```rust
   let _logger_guard = logger::init_logger(&cli.log_mode, crate::logging::UdpLogPolicy::default())?;
   ```
   具名绑定（`_logger_guard` 会保留到 `main` 结束；`let _ = ...` 会立即析构 guard 并关闭所有日志），位置不变（紧接 `cli.validate()?` 之后，先于其他资源声明，因而最后析构）。任务 3 改用 CLI 策略，任务 4 改名并接入 sink。

**提交**：`feat(logger): write logs through the bounded worker and let dependency targets follow log_mode`

## 任务 3：配置

**文件**：`src/config.rs`、`src/main.rs`、`README.md`（CLI 表格）。

**步骤**：

1. 测试先行（`config.rs` 测试模块）：
   - `log_mode_defaults_to_error`：`CliArgs::try_parse_from(["agent", "--node", "1"])` 的 `log_mode == "error"`。该解析会读取 `X_PANDA_NAIVE_*` 环境变量；测试开头若发现 `X_PANDA_NAIVE_LOG_MODE` 已设置就 `return`（并打印跳过原因），不要在测试里 `set_var`（并行测试互相干扰）。
   - `udp_log_policy_cli_defaults_and_bounds`：移植 anytls `dda9440:src/config.rs` 同名测试（默认 30 s/16；`0s` 合法；容量 `0`、`257` 被拒），并隔离环境：默认值断言仅在 `X_PANDA_NAIVE_UDP_LOG_WINDOW` 与 `X_PANDA_NAIVE_UDP_LOG_CAPACITY` 均未设置时执行，否则打印原因并跳过默认值子用例；`0s`、容量 2、容量 0/257 的用例始终执行，且每次解析都**同时显式传入**窗口与容量两个参数，避免另一字段被环境值覆盖。不得在测试中调用 `set_var`/`remove_var`（并行测试共享进程环境）。
2. 实现：
   - `log_mode` 的 `default_value` 改为 `"error"`，文档注释写明 `info`/`debug`/`trace` 开启连接日志。`validate()` 已拒绝非法 `log_mode`，保持。
   - 新增：
     ```rust
     /// Suppress repeated UoT targets within this window; 0s logs each target change.
     #[arg(long, env = "X_PANDA_NAIVE_UDP_LOG_WINDOW", default_value = "30s", value_parser = parse_duration)]
     pub udp_log_window: Duration,
     /// Maximum recently logged UoT targets per tunnel (1..=256).
     #[arg(long, env = "X_PANDA_NAIVE_UDP_LOG_CAPACITY", default_value_t = 16,
           value_parser = clap::value_parser!(u16).range(1..=256))]
     pub udp_log_capacity: u16,
     ```
   - 更新 `config.rs` 中手工构造 `CliArgs` 的测试夹具补上新字段。
   - `main.rs`：`init_logger` 改用 `UdpLogPolicy { window: cli.udp_log_window, capacity: usize::from(cli.udp_log_capacity) }`（新字段因此在本任务就被读取，不产生 dead_code）。
   - README CLI 表格：`--log_mode` 默认改为 `error`，新增两行。

**提交**：`feat(config): default log_mode to error and add UoT log dedup options`

## 任务 4：`Server`、`ConnectionManager` 与 sink 接线

**文件**：`src/core/server.rs`、`src/core/connection.rs`、`src/main.rs`。

**步骤**：

1. 测试先行：`connection.rs` 新增 `test_ids_are_unique_across_managers`（移植 anytls `a74df37`）。
2. `connection.rs`：删除 `next_conn_id` 字段，改为 `static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);`，`register` 用它分配。
3. `server.rs`：`Server` 增加 `pub connection_log: Option<crate::logging::LogSink>`；`ServerBuilder` 增加同名 `Option` 字段与
   ```rust
   pub fn connection_log_sink(mut self, sink: crate::logging::LogSink) -> Self
   ```
   `build()` 透传；默认 `None`。现有构造 `Server` 的测试无需改动。
4. `main.rs`：`_logger_guard` 改名为 `logger_guard`；构造 `Server` 的链改成可变 `builder`，`if let Some(sink) = logger_guard.connection_sink() { builder = builder.connection_log_sink(sink); }`。检查 `main` 中没有 `std::process::exit`。

**验收**：`main.rs` 现有 `shutdown_*` 测试通过。

**提交**：`feat(core): carry the connection log sink on Server and make conn_id process-unique`

## 任务 5：连接日志上下文 `src/connection_log.rs` 与 `Address` 日志安全显示

**文件**：新增 `src/connection_log.rs`；`src/lib.rs` 增加 `pub mod connection_log;`（`pub` 便于 bench，见任务 8），`src/main.rs` 增加 `mod connection_log;`；`src/core/address.rs`。

**API**（借用 `Server` 中的 sink，不为每条隧道克隆 `Sender`）：

```rust
pub struct ConnectionLog<'a> {
    sink: Option<&'a LogSink>,
    user_id: UserId,
    conn_id: u64,
    peer: SocketAddr,              // 构造时规范化（只改 IPv4-mapped，见下）
    transport: &'static str,
}

impl<'a> ConnectionLog<'a> {
    pub fn new(sink: Option<&'a LogSink>, user_id: UserId, conn_id: u64,
               peer: SocketAddr, transport: &'static str) -> Self;
    pub fn enabled(&self) -> bool;                 // sink 存在且未停止
    pub fn udp_policy(&self) -> UdpLogPolicy;      // 无 sink 时为默认值
    /// 队列准入成功后才调用 `connected_ip`（可能是 peer_addr 系统调用）。
    pub fn target_connected(&self, protocol: &'static str, target: &Address,
                            connected_ip: impl FnOnce() -> Option<IpAddr>) -> bool;
    /// UoT 使用：域名在准入成功后才由闭包构造（先准入、后构造）。
    pub fn emit_udp(&self, ip: IpAddr, port: u16,
                    build_domain: impl FnOnce() -> Option<Arc<String>>) -> bool;
}

fn canonical_peer(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => peer,      // 保留 scope_id / flowinfo；SocketAddr::new 会清零它们
        },
        SocketAddr::V4(_) => peer,
    }
}
```

- `target_connected` 的构造闭包内：`Address::Domain(name, _)` → `Some(Arc::new(bounded_domain(name).to_owned()))`，`ip = connected_ip()`；`Address::IPv4/IPv6` → `domain = None`，`ip = connected_ip().or(Some(请求 IP))`。
- `emit_udp`：`build_domain` 只在 `LogSink::emit` 的构造闭包内调用。
- 没有 sink 时所有方法立即返回 `false`，闭包不执行。**不**保留 anytls 中“无 sink 时回退到 `tracing::info!`”的分支。
- 更新 `TEMP` 标记：`LogSink::emit` 等在 lib 中开始被本模块使用，但在 bin 中要到任务 6 才有调用方；本任务新增的 `ConnectionLog`（bin 中任务 6 接线）、`emit_udp`/`udp_policy`（任务 7 接线）同样按第 0 节规则 1 标记对应任务号。lib 中 `pub` 项不会触发 `dead_code`，只需关注 bin 构建与 `pub(crate)` 项。
- `src/core/address.rs`：`Display` 改为日志安全形式——`Domain` 分支逐字符输出，`\\` → `\\\\`，`c.is_control()` 或 U+2028/2029、U+200E/200F、U+202A–202E、U+2066–2069 → `\u{..}`，再输出 `:port`（参照 anytls `dda9440:src/core/hooks.rs` 的 `impl fmt::Display for Address`）；IPv4/IPv6 分支不变；`host()` 不变。已确认 `Address` 的 `Display` 只用于日志与测试断言，修改前用 `grep -rn "to_string()\|format!(" src | grep -i "target\|addr"` 再复核一次。

**测试先行**：

- 放在 `logging.rs` 测试模块（使用不启动 worker 的 `isolated()`，可直接读取 `Record`，结果确定，不依赖调度）：
  - `full_or_disabled_queue_skips_connection_event_construction`（移植）：容量 1，第一次 `target_connected` 占满唯一槽位，第二次的 `connected_ip` 闭包 `panic!` 不触发、返回 `false`、`dropped_records() == 1`，接收端仍只有第一条；`ConnectionLog::new(None, ..)` 时闭包同样不触发。
  - `admitted_event_owns_name_and_occurrence_time`（移植）：直接读取 `Record::Connection`，`event.at` 落在调用前后时间之间；修改原域名不影响已接受事件。
  - `emit_udp_builds_domain_only_after_admission`：满队列时 `build_domain` 闭包 `panic!` 不触发。
- 放在 `connection_log.rs` 测试模块（使用 `start_log_worker(Output)`，`drop(guard)` 后断言输出）：
  - `mapped_ipv4_peer_is_logged_as_ipv4`：peer `[::ffff:203.0.113.5]:54321` 输出 `peer=203.0.113.5:54321`；`[2001:db8::1]:443` 不变；`[fe80::1%3]:40000`（`SocketAddrV6::new(.., 3)`）的 scope id 保留。
  - `literal_ip_target_falls_back_to_requested_ip`：`Address::IPv4`、`Address::IPv6` 请求、闭包返回 `None` 时 `target_ip` 为请求 IP、`target_domain="unknown"`；`Address::Domain("2001:db8::8", ..)`（域名类型中的 IP 文本，例如不带方括号的 `:authority`）闭包返回 `None` 时 `target_ip=unknown`、`target_domain="2001:db8::8"`。
  - `domain_target_without_peer_is_unknown`：域名请求、闭包返回 `None`（代理出站，或 Fast Open 下 `peer_addr()` 尚不可用，见设计 3.5）时 `target_ip=unknown`、`target_domain` 为该域名。
  - `long_domain_is_bounded`：3000 字节域名的事件中域名长度 2048。
- `address.rs`：`test_display_escapes_domain_for_logs`（移植 anytls `test_address_display_escapes_domain_for_logs`，并断言 `host()` 返回原始名）。

**提交**：`feat(logging): add the per-tunnel connection log context and log-safe address display`

## 任务 6：TCP CONNECT 路径（`src/handler.rs`）

**步骤**：

1. `process_tunnel` 增加参数 `transport: &'static str`；`process_h2_request_pingora` 传 `"h2"`，`process_h3_request_quiche` 传 `"h3"`。
2. `process_tunnel` 在 `conn_manager.register` 之后构造：
   ```rust
   let log = ConnectionLog::new(server.connection_log.as_ref(), user_id, conn_id, peer_addr, transport);
   ```
   并以 `&log` 传给 `handle_direct_connect`、`handle_proxy_connect`。**本任务不改 `uot::handle_uot_stream` 的签名与调用**（任务 7 处理）。
3. `handle_direct_connect`：
   - 自定义拨号分支：`dial_tcp` 成功后、`relay` 之前
     `log.target_connected("tcp", target, || remote_stream.peer_addr().ok().map(|a| a.ip()));`
   - 普通分支：`connect_direct` 成功后同样调用，闭包取 `TcpStream::peer_addr()`。
4. `handle_proxy_connect`：`dial_tcp` 成功后 `log.target_connected("tcp", target, || None);`（代理 socket 的 peer 是代理服务器）。该函数参数从 7 个变为 8 个，加函数级 `#[allow(clippy::too_many_arguments)]`（与 `handle_direct_connect` 已有做法一致）。
5. 不改变任何返回值、错误处理、DEBUG 日志和 relay 行为。删除剩余的 `TEMP(... task 6)` 标记。

**测试先行**：

- `handler.rs` 测试模块，直接驱动 `process_tunnel`：客户端侧 `tokio::io::duplex`，包一层 `NaivePaddedTransport::new(io)`；目标用本地 `TcpListener`；`Server` 用 builder 加入测试 sink（`start_log_worker(Output)` 的 `writer.connection_sink(true, Default::default())`）。**`process_tunnel` 接收已确定的 `OutboundType`，不会调用 `Server.router`，所以每个用例显式传入 `OutboundType`**：
  - `test_target_logs_follow_actual_outbound`（参照 anytls `dda9440:src/outbound.rs` 同名测试的表驱动结构）：
    | `OutboundType` | 请求 | 期望 `target_ip` | 期望 `target_domain` |
    | --- | --- | --- | --- |
    | `Direct { resolved: Some([::1, 127.0.0.1]), dialer: None }`（`resolved` 只含 IP；目标端口只在 127.0.0.1 上监听，`[::1]` 那次被拒，模拟“首个候选失败”） | `unresolved.invalid` | `127.0.0.1` | `"unresolved.invalid"` |
    | `Direct { resolved: Some([127.0.0.1]), dialer: Some(自定义拨号 handler) }` | `unresolved.invalid` | `127.0.0.1` | `"unresolved.invalid"` |
    | `Proxy(Arc::new(OutboundHandler::Http(Arc::new(Http::new("127.0.0.1:<假代理端口>")))))` | `unresolved.invalid` | `unknown` | `"unresolved.invalid"` |
    | 同上 | `203.0.113.8` | `203.0.113.8` | `"unknown"` |
    | 同上 | `[2001:db8::8]` | `2001:db8::8` | `"unknown"` |
    - 假 HTTP 代理：本地 `TcpListener`，读到 `\r\n\r\n` 后回 `HTTP/1.1 200 Connection established\r\n\r\n`，保持连接直到测试结束。
    - 自定义拨号 direct：用 `OutboundHandler::Direct { inner, custom_dial: true }` 包装 acl-engine 的 `Direct`，构造方式参照 `acl.rs` 现有 `custom_dial_direct_*` 测试。
    - 每行断言：恰好一行 `client target connected`、`user_id=42`、`conn_id=`、`peer=`、`transport="h2"`、`protocol="tcp"`、`target_port=<port>`。
  - `test_h3_transport_field`：`transport` 传 `"h3"`，断言 `transport="h3"`。
  - `test_failed_outbound_emits_no_target_event`：三种情况都没有成功事件——直连目标端口无监听；假 HTTP 代理读完 CONNECT 请求后直接关闭连接（握手失败）；假 HTTP 代理读完 CONNECT 请求后保持连接但永不回复，`ConnConfig.connect_timeout` 设为 100 ms，并断言 `process_tunnel` 返回的错误为 `Proxy connect timeout`（证明确实走了超时分支，而不是立即失败）。
- `handler.rs` 测试模块，**经真实请求入口** `process_h3_request_quiche`（`IncomingH3Headers` 字段全部公开，可在内存中构造：`headers` 为 `Vec<quiche::h3::Header>`；`send: PollSender::new(tx)`，`tx` 来自 `tokio::sync::mpsc::channel::<OutboundFrame>`；`recv` 为 `mpsc::Receiver<InboundFrame>`；`h3_audit_stats: Arc::new(H3AuditStats::new(0))`）。把整个入口 future 用 `tracing::instrument::WithSubscriber::with_subscriber` 绑定一个 DEBUG（凭据测试用 TRACE）级、写入同一个测试 `LogWriter` 的 subscriber：
  - `test_rejected_domain_cannot_forge_log_lines`：`:authority` 为 `x.invalid\n26-10-09 12:00:00  INFO server_naive_agent::connection_log: client target connected user_id=7:443`（若 h3 头部校验拒绝换行，则改用 `\u{2028}`、`\u{202e}` 等仍能通过的控制字符，并在测试注释中说明），认证有效，`Server.router` 返回 `Reject`。断言：**确实存在** `H3-quiche connection rejected` 诊断行且其中目标以转义形式出现；没有以伪造时间开头的行；按行解析，消息以 `client target connected ` 开头的真实 `INFO <EVENT_TARGET>` 事件行数量为零（伪造文字作为转义后目标字段的一部分出现在 DEBUG 行内是允许的，不要用全文子串不存在来断言）；响应通道收到 403。
  - `test_logs_never_contain_credentials`：用测试 UUID `"00000000-test-uuid-not-logged"`，分别跑认证成功（路由 `Reject`，不出站）、凭据错误（407）、`Proxy-Authorization` 格式错误三种请求，TRACE 级捕获。`process_h3_request_quiche` 在认证与拒绝之前没有 `spawn`，入口 future 内的诊断都能被绑定的 subscriber 捕获；生产中返回的错误由 `quiche_runner` 在 future 外以 `log::debug!(peer = %peer_addr, error = %e, "H3-quiche request error")` 记录，测试须在同一 subscriber 下用同样的格式记录返回的 `Err`，以覆盖错误文本。每个用例独立捕获、独立断言（现有分支的诊断各不相同，DEBUG 日志保持不变）：认证成功后路由拒绝——有 `H3-quiche CONNECT authenticated`、响应 403；凭据错误——有 `Authentication failed`、`H3-quiche request error`、响应 407；`Proxy-Authorization` 格式错误——`parse_basic_auth` 返回解析错误、有 `H3-quiche request error`、响应 407（该分支不调用 `log::authentication`，不要求 `Authentication failed`）。每个用例的输出都不含测试 UUID、不含 `Basic ` 后的 base64 原文。
- 端到端（`src/pingora_runner.rs` 测试模块，参照现有 `pingora_h2_connect_returns_200_with_padding` 的真实 pingora + rustls/h2 客户端搭建）：
  - `pingora_h2_connect_logs_user_source_and_target`：`make_test_server()` 的变体，认证器只接受测试 UUID 并返回 `user_id = 42`，builder 加 `connection_log_sink(...)`（连接事件经 sink 直接进入测试输出，不依赖 tracing subscriber；pingora 在自己的线程和 runtime 上运行）。客户端从 `127.0.0.1` 连接（服务端绑定 `[::]:port`，peer 以 `::ffff:127.0.0.1` 出现），CONNECT 到本地 TCP echo，收发一次后关闭；轮询输出最多 5 秒后 `drop(guard)`。断言恰好一行 `client target connected`，含 `user_id=42`、`peer=127.0.0.1:<客户端本地端口>`（**不是** `::ffff:`）、`transport="h2"`、`protocol="tcp"`、`target_ip=127.0.0.1`、`target_port=<echo 端口>`，且输出不含测试 UUID。
  - h3 端到端可选：`quiche_runner` 现有测试的服务端是手写 echo，不经过 `process_h3_request_quiche`；上面的内存 `IncomingH3Headers` 测试已覆盖 h3 入口。

**提交**：`feat(handler): log the user, source and actual target of each CONNECT tunnel`

## 任务 7：UoT 路径（`src/uot.rs` + `UdpTargetLog`）

**步骤**：

1. `read_socks_addr`、`read_addr_parser` 改为返回 `crate::core::Address`（IPv4/IPv6 不再格式化为 `String`；FQDN 保持 `Address::Domain`）。
2. `resolve_host(&dns, &host, port)` 改为 `resolve_target(&dns, &Address) -> Result<SocketAddr>`，**保持原行为**：`IPv4`/`IPv6` 直接返回；`Domain(host, port)` 先 `host.parse::<IpAddr>()`，成功即返回（原 `resolve_host` 对 FQDN 编码的字面 IP 不查 DNS），失败才调用 `crate::core::dns::resolve_socket_addr(&dns, &addr)`。
3. 保留原始 `Address` 到发送完成：
   - connect 模式：请求块返回 `(is_connect, fixed: Option<(Address, SocketAddr)>)`；`udp.connect(dest)` 成功后 `log.target_connected("udp", &request_addr, || Some(dest.ip()));`，`dest` 用于 I/O，`request_addr` 只用于日志，不重新解析。
   - 逐包模式：每包得到 `(target: Address, dest: SocketAddr)`，发送成功且 `sent == payload.len()` 时才 `target_log.record(log, target, dest)`（`target` 按值移入）。
4. `handle_uot_stream` 增加参数 `log: &ConnectionLog<'_>`（保留原 `user_id`、`peer_addr` 等参数）；参数从 7 个变为 8 个，加函数级 `#[allow(clippy::too_many_arguments)]`。`ConnectionLog` 为 `pub`（任务 5），`handle_uot_stream` 保持 `pub`，不触发 `private_interfaces`。同一提交更新 `handler.rs::process_tunnel` 的调用（传 `&log`）以及 `uot.rs` 现有测试的所有调用点（两个关闭测试等，传 `&ConnectionLog::new(None, ..)`）。
5. 在 `input` 循环中为本隧道建一个 `UdpTargetLog`（`input` future 独占，无需同步）。
6. `UdpTargetLog` 放在 `connection_log.rs`，从 anytls `dda9440:src/connection_log.rs` 移植 `UdpEntry`/`UdpTargetLog::record`/`record_at`，适配：
   - `record` 首行 `if !log.enabled() { return; }`（INFO 关闭时不读时钟、不分配历史）；策略取自 `log.udp_policy()`。
   - 去重比较用借用，键为完整的 `Option<&str>`（与 anytls 相同）：
     ```rust
     let domain = match &target {
         Address::Domain(name, _) => Some(bounded_domain(name)),   // 截断后的值，与记录值一致
         Address::IPv4(..) | Address::IPv6(..) => None,
     };
     let matching = self.entries.iter().position(|entry| {
         entry.dest == dest && entry.domain.as_deref().map(String::as_str) == domain
     });
     ```
     IPv4/IPv6 类型用 `None` 比较；FQDN 类型中的 IP 文本保持 `Some(原字符串)`，因此同一 IP 以两种类型发送会各记录一次（UoT FQDN ≤ 255 字节，实际不会截断）。
   - 准入：
     ```rust
     let mut saved_domain = None;
     let accepted = log.emit_udp(dest.ip(), dest.port(), || {
         let domain = match target {
             Address::Domain(mut name, _) => { bound_domain_in_place(&mut name); Some(Arc::new(name)) }
             _ => None,
         };
         saved_domain = domain.clone();   // 历史与事件共享同一分配
         domain
     });
     if !accepted { return; }            // 队列满：不新增/替换条目、不改 logged（命中时 used 已更新），后续包可重试
     ```
   - 窗口为零时只保留一项；满容量淘汰 `used` 最小项；命中只更新 `used`、不改 `logged`。
7. 不改变 UoT 的转发、统计、取消和关闭语义。

**测试先行**：

- `uot.rs`：修改现有 `read_addr_parser_*`、`read_socks_addr_*` 测试的断言为 `Address` 形状（不新增同名函数）；新增 `read_addr_parser_preserves_domain`、`read_socks_addr_preserves_domain`；`resolve_target_keeps_literal_fast_path`：`Address::Domain("127.0.0.1", 53)` 与 `Address::Domain("::1", 53)` 在使用一个“任何查询都失败”的 `DnsCache`（参照 dns-cache-rs `test-utils` 特性或 `core::dns` 现有测试的构造方式）时仍解析成功。
- `connection_log.rs` 测试模块（用 `logging::test_sink`，确定性；可直接访问私有的 `entries` 并用私有 `record_at(.., now)` 驱动显式时间）：
  - `udp_alternating_targets_and_full_queue_retry`（移植）
  - `zero_window_restores_logging_each_target_change`（移植）
  - `udp_ip_and_fqdn_literal_are_distinct_targets`：同一 `dest` 先以 `Address::IPv6` 再以 `Address::Domain("::1")` 记录，各产生一条事件；同类型重复命中被抑制。
  - `udp_full_queue_does_not_build_domain`（用显式时间构造“已过期条目命中但准入失败”）：满队列时 `UdpTargetLog::record` 不构造域名 `Arc`；历史中的条目集合、域名与 `logged` 不变（命中已有条目时 `used` 照常更新，这是 anytls 的 LRU 行为，不要求 `used` 不变）；释放一个槽位后同一目标可以再次记录。
- `connection_log.rs` 测试模块（移植并适配）：`test_udp_logs_destination_changes_without_cloning_names`（历史中 `Arc<String>` 的指针与原 `String` 缓冲区相同）、`udp_window_expires_and_history_evicts_least_recently_used`、`test_disabled_info_skips_udp_tracking`（无 sink 时历史为空）。
- `uot.rs` 集成（本地 UDP echo，**一律绑定 `[::1]:0`**：UoT 的出站 socket 绑定 `[::]:0`，macOS 上向纯 IPv4 地址 `send_to` 返回 `EINVAL`（Linux 可以），这是既有行为、不在本次修改范围，见设计第 12 节；用 IPv6 回环使测试在两个平台都成立）：
  - `uot_connect_mode_logs_target_once`：v2 `isConnect=1`，发 3 个包，日志恰好一条 `protocol="udp"`、`target_ip=::1`、`target_port=<echo 端口>`。
  - `uot_packet_mode_dedups_alternating_targets`：v2 `isConnect=0`，两个 echo 目标 A/B 交替各发 50 个包，日志恰好两条。
  - `uot_send_failure_emits_nothing`：逐包模式发往 `[::1]:0`（目标端口 0：macOS 返回 `EADDRNOTAVAIL`，Linux 返回 `EINVAL`，两平台都稳定失败）。现有实现用 `?` 传播发送错误，输入方向结束、隧道关闭（保持该行为）；断言 `handle_uot_stream` 在期限内返回、客户端读到 EOF、没有成功事件。正常目标在独立隧道中验证（上面的两条测试）。
  - `uot_packet_mode_disabled_logging_emits_nothing`：`ConnectionLog::new(None, ..)`，同样流量无 panic；`handle_uot_stream` future 用 `with_subscriber` 绑定一个 INFO 级、写入测试 `LogWriter` 的 subscriber（该函数内部用 `tokio::join!` 而非 `spawn`，future 内的诊断都能捕获）。先断言测试开始时在同一 subscriber 下发出的探针 INFO 行与 echo 回包都已出现（证明普通 tracing 已接到输出、流量确实走通），再按行解析断言连接事件行数为零（不要求整个输出为空）。

**提交**：`feat(uot): log UoT targets with bounded per-tunnel dedup and parse addresses without formatting`

## 任务 8：性能基准

**文件**：新增 `benches/connection_log.rs`；`Cargo.toml` 增加 `[[bench]] name = "connection_log" harness = false`。

用 criterion（已是 dev-dependency）测量并在最终汇报中记录 ns/op（不设硬阈值，不把 macOS 数字当作 Linux 承诺）：

- `no_sink`：`ConnectionLog::new(None, ..).target_connected(..)`。
- `admitted`：输出用 bench 内定义的计数 writer（包装 `std::io::sink()`，用 `AtomicU64` 统计写出的换行数）。用 criterion `iter_custom(|iters| ..)`：每个样本必须**恰好**执行 `iters` 次调用（criterion 以 `耗时 / iters` 计算 ns/op，不能截断），拆成每批至多 1024 次（远小于队列容量 8192）；只对每批调用本身计时，批次之间在计时外有界等待累计输出计数达到累计调用数，返回各批计时之和；逐次断言调用返回 `true`，最终断言 `dropped_records() == 0`。不得用 `LogWriter::flush()`（它直接返回成功）或固定 sleep 作为排空屏障。
- `full_queue_reject`：输出用 bench 内定义的 `GatedWriter`（第一次 `write` 时通过通道通知“已进入”，然后阻塞直到收到释放信号）。容量 1：发一条记录，等到“已进入”通知（worker 已取走它并阻塞在输出），再发一条占满唯一槽位；此后计时重复调用 `target_connected`，闭包内计数器断言调用次数为 0、`dropped_records()` 增量等于调用次数；计时结束释放 writer 并 drop guard。
- `udp_dedup_hit`：同一目标在窗口内重复 `record`（命中路径不入队）。
- `udp_first_target`：每次换新目标（容量 16），与 `admitted` 相同的 `iter_custom` + 计数 writer 同步方式，断言零丢弃。

基准需要访问 `ConnectionLog`、`UdpTargetLog`、`start_log_worker`：它们在 lib 中为 `pub`（`UdpTargetLog` 需同样设为 `pub`）。

**提交**：`bench: measure the connection log admission, rejection and UoT dedup paths`

## 任务 9：文档

1. `README.md` 新增 `### Connection logs` 小节（英文，参照 anytls `dda9440:README.md` 的同名小节改写）：开启方式（`X_PANDA_NAIVE_LOG_MODE=info`）、一行示例（生产 target `server_naive_agent::connection_log`）、字段含义、`target_ip` 的直连/代理/UoT 语义、UoT 去重与两个参数、异步有界输出、丢失告警（target `server_naive_agent::logging`；`dropped_total` 只统计队列准入丢弃，`io_errors_total` 是 I/O 错误次数而非丢失条数，二者为零不代表无损）、退出最多等 1 秒、尽力而为不是审计、域名与普通记录的转义、默认 `log_mode` 已改为 `error` 的升级说明。说明 `server_naive_rs` 前缀只出现在 lib 构建（单元测试、基准）中，生产二进制本仓库代码的 target 是 `server_naive_agent`。
2. `CLAUDE.md`：Architecture 中补一段 “Logging”：`logging.rs` 管线（先准入后构造、独立 OS 线程 worker、1 s 有界退出）、`connection_log.rs`、默认 `log_mode=error`、新模块须同时在 `lib.rs` 与 `main.rs` 声明。CLAUDE.md 中已过时的 `transport/tls.rs`、`h2.rs`、`h3.rs` 描述**不在本次范围**，不要顺手改。
3. 设计文档首部加一行“状态：已实现于 `feat/connection-logs`”。

**提交**：`docs: describe connection logs and the new log_mode default`（同时提交两个 `docs/connection-logging-*.md`）。

## 任务 10：最终验证

1. 运行：
   ```bash
   cargo fmt --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test
   cargo build --release
   cargo bench --bench connection_log
   ```
2. 静态检查（每条都应无结果或符合预期）：
   ```bash
   grep -rn "TEMP(connection-logs)" src                              # 无
   grep -rn "tracing_appender\|LocalTime::new" src                   # 无
   grep -rn "let _ = logger::init_logger\|let _ = init_logger" src   # 无
   grep -rn "try_send(Record::Connection\|try_send(.*build" src      # 无（Wake 除外）
   grep -rn "info_span\|\.instrument(" src/handler.rs src/uot.rs src/core/relay.rs  # 无新增
   grep -n "^mod logging;\|^mod connection_log;" src/main.rs         # 两行都在
   grep -rn "to_canonical" src                                       # 无（规范化用 to_ipv4_mapped，只在 connection_log.rs）
   grep -n "tracing::\|info!\|warn!\|debug!" src/connection_log.rs   # 无（无 sink 时不得回退到 tracing 事件；测试代码中的探针除外）
   ```
   凭据泄漏以任务 6 的运行时测试为准，静态 grep 只作补充。
3. 对照设计文档第 11 节测试矩阵逐项确认均有对应测试并通过；在最终汇报中列出测试总数、新增测试名与基准数字。
4. 可选：若有 Linux 环境，`cargo test` 在 Linux 上再跑一遍（子进程测试依赖管道语义）。
5. 汇报：提交列表、测试结果、设计偏差（如有）、仍未处理的问题（设计文档第 12 节）。不推送、不打 tag。

<!-- Codex Review: 2026-10-10, 7 rounds, 29 findings addressed, verdict: CLEAN -->
