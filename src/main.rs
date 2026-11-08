//! NaiveProxy server agent with panel integration
//!
//! Architecture:
//! - `core/`: Core proxy logic with hook traits for extensibility
//! - `transport/`: H2 transport layer (TLS + HTTP/2)
//! - `business/`: Business layer (panel API, auth, stats)
//! - `handler`: HTTP/2 CONNECT request processing
//! - `server_runner`: Server startup and accept loop

mod acl;
mod business;
mod config;
mod config_auto;
mod connection_log;
mod core;
mod dial;
mod error;
mod handler;
mod logger;
mod logging;
mod pingora_runner;
mod quiche_runner;
mod transport;
mod uot;

// jemalloc: actively returns freed memory to OS, preventing RSS growth under high connection churn
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use logger::log;

use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::business::{
    revocation_kicker, ApiManager, BackgroundTasks, NaiveAuthenticator, NaiveStatsCollector,
    NaiveUserManager, NodeType, PanelApi, PanelConfig, PanelStatsCollector, TaskConfig,
};
use crate::core::{hooks, ConnectionManager, Server};
use dns_cache_rs::DnsCache;
use panel_connect_rpc::agent_token_from_env;
use panel_core::BackgroundTasksHandle;

/// Fetches the initial user list and installs it, returning the number of
/// users. A missing list, or one panel-core refuses, fails startup: without
/// a valid first list there is nothing to serve.
async fn load_initial_users(
    api: &(impl PanelApi + ?Sized),
    users: &NaiveUserManager,
) -> Result<usize> {
    let Some(list) = api.fetch_users().await? else {
        anyhow::bail!("the panel returned no initial user list");
    };
    users.init(&list)?;
    Ok(list.len())
}

/// Build the panel client, with the node token server-agent authenticates
/// the node by when one is configured.
///
/// The token comes from `X_PANDA_AGENT_TOKEN`, or from the file
/// `X_PANDA_AGENT_TOKEN_FILE` names (see [`agent_token_from_env`]); an empty
/// variable counts as unset. With a token, every RPC carries it, from the
/// startup `Config` on; without one, none is sent. Both variables set, a
/// token file that is empty or cannot be read, or a token that is not a
/// valid header value is an error, so the node never runs without the token
/// it was given. Neither the log nor the errors contain the token.
fn build_api_manager(panel_config: PanelConfig) -> Result<ApiManager> {
    let api_manager = ApiManager::new(panel_config);
    match agent_token_from_env()? {
        Some(token) => {
            let api_manager = api_manager.try_with_agent_token(token)?;
            log::info!("Node token for server-agent configured");
            Ok(api_manager)
        }
        None => {
            log::info!(
                "No node token configured (X_PANDA_AGENT_TOKEN or X_PANDA_AGENT_TOKEN_FILE); an agent that enforces node authentication refuses this node"
            );
            Ok(api_manager)
        }
    }
}

/// The startup `Config` error, pointing at the node token when server-agent
/// refused the node: a Connect `unauthenticated` or `permission_denied`
/// error, which panel-connect-rpc formats as
/// "gRPC config request failed: <code>: <message>". Only a whole
/// `": "`-separated part counts as the code. Any other error is returned as
/// it is.
fn config_error_hint(err: anyhow::Error) -> anyhow::Error {
    let refused = err.chain().any(|cause| {
        cause
            .to_string()
            .split(": ")
            .any(|part| matches!(part, "unauthenticated" | "permission_denied"))
    });
    if refused {
        err.context(
            "server-agent refused this node: check its node token (X_PANDA_AGENT_TOKEN or X_PANDA_AGENT_TOKEN_FILE)",
        )
    } else {
        err
    }
}

/// Build the outbound router from ACL configuration, falling back to direct
/// routing if no ACL file is configured.
async fn build_router(
    config: &config::ServerConfig,
    refresh_geodata: bool,
    dns_cache: DnsCache,
) -> Result<Arc<dyn hooks::OutboundRouter>> {
    use crate::acl::AclRouter;

    if let Some(ref acl_path) = config.acl_conf_file {
        if !acl_path.exists() {
            return Err(anyhow!("ACL config file not found: {}", acl_path.display()));
        }
        let ext = acl_path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
            return Err(anyhow!(
                "Invalid ACL config file format: expected .yaml or .yml"
            ));
        }

        let acl_config = acl::load_acl_config(acl_path).await?;
        let engine =
            acl::AclEngine::new(acl_config, Some(config.data_dir.as_path()), refresh_geodata)
                .await?;

        log::info!(
            acl_file = %acl_path.display(),
            rules = engine.rule_count(),
            block_private_ip = config.block_private_ip,
            "ACL router loaded"
        );

        Ok(Arc::new(AclRouter::with_cache(
            engine,
            config.block_private_ip,
            dns_cache,
        )) as Arc<dyn hooks::OutboundRouter>)
    } else {
        log::info!(
            block_private_ip = config.block_private_ip,
            "No ACL config, using direct connection for all traffic"
        );
        Ok(Arc::new(hooks::DirectRouter::with_cache(
            config.block_private_ip,
            dns_cache,
        )) as Arc<dyn hooks::OutboundRouter>)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Install aws-lc-rs as the default crypto provider for rustls
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let cli = config::CliArgs::parse_args();
    cli.validate()?;

    let logger_guard = logger::init_logger(
        &cli.log_mode,
        crate::logging::UdpLogPolicy {
            window: cli.udp_log_window,
            capacity: usize::from(cli.udp_log_capacity),
        },
    )?;

    log::info!(
        server_host = %cli.server_host,
        port = cli.port,
        node = cli.node,
        "Starting Naive proxy server agent"
    );

    let conn_manager = ConnectionManager::new();

    let panel_config = PanelConfig {
        server_host: cli.server_host.clone(),
        server_port: cli.port,
        node_id: cli.node,
        node_type: NodeType::Naive,
        data_dir: cli.data_dir.clone(),
        api_timeout: cli.api_timeout,
        server_name: cli
            .server_name
            .clone()
            .unwrap_or_else(|| cli.server_host.clone()),
        ca_cert_path: cli.ca_file.clone(),
        ip_version: cli.panel_ip_version,
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
    };

    // The node token is set here, before the first RPC (`Config` below).
    let api_manager = Arc::new(build_api_manager(panel_config)?);

    // UserManager<String>: UUID strings used directly as auth keys (no hashing)
    let user_manager = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));

    // Fetch configuration from panel
    let node_config = api_manager
        .fetch_config()
        .await
        .map_err(config_error_hint)?;
    let naive_config = config::parse_naive_config(node_config)?;

    log::info!(
        network = %naive_config.network,
        port = naive_config.server_port,
        "Node config fetched"
    );

    let use_h3 = naive_config.network == config::NaiveNetwork::Udp;

    // Register node with panel
    api_manager.initialize(naive_config.server_port).await?;
    log::info!("Node initialized");

    let count = load_initial_users(api_manager.as_ref(), &user_manager).await?;
    log::info!(count, "Initial users loaded");

    let server_config = config::ServerConfig::from_remote(&naive_config, &cli)?;

    let authenticator: Arc<dyn hooks::Authenticator> =
        Arc::new(NaiveAuthenticator(Arc::clone(&user_manager)));
    let panel_stats = Arc::new(PanelStatsCollector::new());
    let stats_collector = Arc::new(NaiveStatsCollector(Arc::clone(&panel_stats)));

    // Shared DNS cache (DnsCache: Clone is cheap — Arc-backed)
    let dns_cache = dns_cache_rs::DnsCache::new();

    let router = build_router(&server_config, cli.refresh_geodata, dns_cache.clone()).await?;

    // Resolve max_connections once and log the result
    let resolved_max = config_auto::resolve(cli.max_connections);
    let bd = resolved_max.breakdown;
    let mode = match resolved_max.mode {
        config_auto::ResolveMode::Auto => "auto",
        config_auto::ResolveMode::Fixed => "fixed",
    };
    log::info!(
        mode = mode,
        value = resolved_max.value,
        cpus = resolved_max.cpus,
        total_mem_kb = resolved_max.total_mem_kb,
        nofile_soft = resolved_max.nofile_soft,
        cpu_cap = bd.cpu_cap,
        mem_cap = bd.mem_cap,
        fd_cap = bd.fd_cap,
        limiting = bd.limiting.as_str(),
        "max_connections resolved"
    );
    if resolved_max.mode == config_auto::ResolveMode::Fixed
        && config_auto::fixed_exceeds_auto_cap(resolved_max.value, &bd)
    {
        log::warn!(
            value = resolved_max.value,
            "max_connections=fixed exceeds the auto-derived safe cap"
        );
    }

    let conn_config = config::ConnConfig::from_cli(&cli, resolved_max.value);

    let conn_manager_for_shutdown = conn_manager.clone();

    let mut builder = Server::builder()
        .authenticator(Arc::clone(&authenticator))
        .stats(Arc::clone(&stats_collector) as Arc<dyn core::hooks::StatsCollector>)
        .router(router)
        .conn_manager(conn_manager)
        .conn_config(conn_config)
        .dns_cache(dns_cache);
    if let Some(sink) = logger_guard.connection_sink() {
        builder = builder.connection_log_sink(sink);
    }
    let server = Arc::new(builder.build());

    // Background tasks: user sync, traffic reporting, heartbeat
    let task_config = TaskConfig {
        fetch_users_interval: cli.fetch_users_interval,
        report_traffic_interval: cli.report_traffics_interval,
        heartbeat_interval: cli.heartbeat_interval,
    };

    let background_handle = start_background_tasks(
        task_config,
        Arc::clone(&api_manager),
        Arc::clone(&user_manager),
        Arc::clone(&panel_stats),
        conn_manager_for_shutdown.clone(),
        authenticator,
    );

    let cancel_token = CancellationToken::new();
    let signal_task = spawn_signal_task(cancel_token.clone(), wait_for_signal());

    let server_run = async {
        if use_h3 {
            quiche_runner::run_h3_server_quiche(server, &server_config).await
        } else {
            pingora_runner::run_h2_server_pingora(server, &server_config, cancel_token.clone())
                .await
        }
    };

    run_until_shutdown(
        server_run,
        &cancel_token,
        signal_task,
        &conn_manager_for_shutdown,
        background_handle,
        api_manager.as_ref(),
    )
    .await
}

/// Starts the panel side's background tasks: user sync, traffic reports
/// and heartbeat. Each user update that revokes credentials ends the
/// tunnels in `connections` that authenticated with them, and only those
/// (see [`revocation_kicker`]).
fn start_background_tasks<A: PanelApi>(
    config: TaskConfig,
    api: Arc<A>,
    users: Arc<NaiveUserManager>,
    stats: Arc<PanelStatsCollector>,
    connections: ConnectionManager,
    authenticator: Arc<dyn hooks::Authenticator>,
) -> BackgroundTasksHandle {
    BackgroundTasks::new(config, api, users, stats)
        .on_user_diff(revocation_kicker(connections, authenticator))
        .start()
}

/// Waits for SIGINT or SIGTERM (Ctrl-C elsewhere), logging which came.
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt()).expect("Failed to setup SIGINT");
        let mut sigterm = signal(SignalKind::terminate()).expect("Failed to setup SIGTERM");
        tokio::select! {
            _ = sigint.recv() => { log::info!("SIGINT received, shutting down..."); }
            _ = sigterm.recv() => { log::info!("SIGTERM received, shutting down..."); }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        log::info!("Shutdown signal received...");
    }
}

/// Spawns the task that cancels `cancel` when `wait_for_signal` ends; it
/// ends early once `cancel` is cancelled elsewhere.
///
/// The task holds a drop guard of `cancel` from its start, so `cancel` is
/// cancelled however the task ends: a signal, a signal stream that ended,
/// or a panic, such as failing to set up the signal handlers. The main task
/// then shuts the agent down instead of waiting for a cancel that would
/// never come. (In the release build a panic aborts the process instead.)
fn spawn_signal_task(
    cancel: CancellationToken,
    wait_for_signal: impl std::future::Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _cancel_on_exit = cancel.clone().drop_guard();
        tokio::select! {
            () = wait_for_signal => {}
            () = cancel.cancelled() => {}
        }
    })
}

/// Runs `server` until it ends or `cancel` is cancelled, then shuts the
/// agent down (see [`shutdown`]) and returns the server's result.
async fn run_until_shutdown(
    server: impl std::future::Future<Output = Result<()>>,
    cancel: &CancellationToken,
    signal_task: tokio::task::JoinHandle<()>,
    connections: &ConnectionManager,
    background: BackgroundTasksHandle,
    api: &impl PanelApi,
) -> Result<()> {
    let server_result = tokio::select! {
        result = server => result,
        _ = cancel.cancelled() => Ok(()),
    };

    cancel.cancel();
    if let Err(e) = signal_task.await {
        log::warn!(error = %e, "Signal task failed");
    }

    log::info!("Server stopped, performing graceful shutdown...");
    shutdown(connections, background, api).await;

    log::info!("Shutdown complete");
    server_result
}

/// How long shutdown waits for the connections to close.
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Ends the agent once the server has stopped, in this order, so that the
/// final traffic report goes out while the node is still registered:
///
/// 1. cancels every connection and waits up to [`DRAIN_TIMEOUT`] for them
///    to close;
/// 2. stops the background tasks, waiting for the traffic task's final
///    report, which first retries a batch an earlier report left
///    unacknowledged. panel-core waits up to 31 s for that task and 5 s
///    for each of the other two; what is unacknowledged then is logged
///    and lost;
/// 3. only then unregisters the node, once: after a successful unregister
///    the panel client forgets the node's registration, and a report fails
///    with "Not registered". A failed unregister (an error, or the panel
///    answering `false`) is logged, and shutdown goes on.
async fn shutdown(
    connections: &ConnectionManager,
    background: BackgroundTasksHandle,
    api: &impl PanelApi,
) {
    let cancelled = connections.cancel_all();
    if cancelled > 0 {
        log::info!("Cancelled {cancelled} connections, draining...");
        let drain_deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        loop {
            let remaining = connections.connection_count();
            if remaining == 0 {
                log::info!("All connections drained");
                break;
            }
            if tokio::time::Instant::now() >= drain_deadline {
                log::warn!("{remaining} connections remaining after drain timeout");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    // The final traffic report.
    background.shutdown().await;

    log::info!("Unregistering node...");
    if let Err(e) = api.unregister().await {
        log::warn!(error = %e, "Failed to unregister node");
    } else {
        log::info!("Node unregistered successfully");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::ffi::OsString;
    use std::io::Write;
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard};

    const TOKEN_ENV: &str = "X_PANDA_AGENT_TOKEN";
    const TOKEN_FILE_ENV: &str = "X_PANDA_AGENT_TOKEN_FILE";

    /// A token shaped like a real one; tests check it never shows up.
    const TOKEN: &str = "xpa1.naive.7.1.c2VjcmV0LXNpZ25hdHVyZQ";

    /// Serializes the tests that set the token variables.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Holds [`ENV_LOCK`] with the token variables set as given, and puts
    /// back their previous values when dropped.
    struct TokenEnv {
        saved: [(&'static str, Option<OsString>); 2],
        _lock: MutexGuard<'static, ()>,
    }

    impl TokenEnv {
        fn set(token: Option<&str>, file: Option<&Path>) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let saved = [
                (TOKEN_ENV, std::env::var_os(TOKEN_ENV)),
                (TOKEN_FILE_ENV, std::env::var_os(TOKEN_FILE_ENV)),
            ];
            match token {
                Some(token) => std::env::set_var(TOKEN_ENV, token),
                None => std::env::remove_var(TOKEN_ENV),
            }
            match file {
                Some(file) => std::env::set_var(TOKEN_FILE_ENV, file),
                None => std::env::remove_var(TOKEN_FILE_ENV),
            }
            Self { saved, _lock: lock }
        }
    }

    impl Drop for TokenEnv {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    fn panel_config(data_dir: &Path) -> PanelConfig {
        PanelConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: 8082,
            node_id: 7,
            node_type: NodeType::Naive,
            data_dir: data_dir.to_path_buf(),
            api_timeout: std::time::Duration::from_secs(1),
            server_name: "localhost".to_string(),
            ca_cert_path: None,
            ip_version: crate::business::IpVersion::V4,
            version: None,
        }
    }

    /// A shared buffer the captured log lines are written to.
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Builds the panel client with the token variables as given; returns
    /// the result and what was logged meanwhile.
    fn build_with_env(token: Option<&str>, file: Option<&Path>) -> (Result<()>, String) {
        let data_dir = tempfile::tempdir().unwrap();
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let result = {
            let _env = TokenEnv::set(token, file);
            tracing::subscriber::with_default(subscriber, || {
                build_api_manager(panel_config(data_dir.path())).map(drop)
            })
        };
        let logs = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        (result, logs)
    }

    /// Fails `case` when `text` contains the token, naming only `what` was
    /// checked: the text is never printed, so a leak stays out of the test
    /// output.
    #[track_caller]
    fn assert_no_token(text: &str, case: &str, what: &str) {
        assert!(
            !text.contains(TOKEN),
            "{case}: the token leaked into {what}"
        );
    }

    fn token_file(content: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    #[test]
    fn without_a_token_the_panel_client_sends_none() {
        let (result, logs) = build_with_env(None, None);
        result.unwrap();
        assert!(logs.contains("No node token"), "{logs}");
    }

    #[test]
    fn empty_token_variables_count_as_unset() {
        let (result, logs) = build_with_env(Some(""), Some(Path::new("")));
        result.unwrap();
        assert!(logs.contains("No node token"), "{logs}");
    }

    #[test]
    fn a_token_from_the_variable_is_used_and_not_logged() {
        const CASE: &str = "a_token_from_the_variable_is_used_and_not_logged";
        let (result, logs) = build_with_env(Some(TOKEN), None);
        assert!(result.is_ok(), "{CASE}: building the panel client failed");
        assert!(
            logs.contains("Node token for server-agent configured"),
            "{CASE}: no \"Node token ... configured\" log line"
        );
        assert_no_token(&logs, CASE, "the log");
    }

    #[test]
    fn a_token_from_the_file_is_used_and_not_logged() {
        const CASE: &str = "a_token_from_the_file_is_used_and_not_logged";
        let file = token_file(&format!("{TOKEN}\n"));
        let (result, logs) = build_with_env(None, Some(file.path()));
        assert!(result.is_ok(), "{CASE}: building the panel client failed");
        assert!(
            logs.contains("Node token for server-agent configured"),
            "{CASE}: no \"Node token ... configured\" log line"
        );
        assert_no_token(&logs, CASE, "the log");
    }

    /// The token reaches the panel client: only its check rejects a token
    /// with a control character (reading the variable accepts any text).
    /// Neither the error nor the log contains the token.
    #[test]
    fn a_token_the_panel_client_cannot_send_fails_startup() {
        const CASE: &str = "a_token_the_panel_client_cannot_send_fails_startup";
        let token = format!("{TOKEN}\tmore");
        let (result, logs) = build_with_env(Some(&token), None);
        let Err(err) = result else {
            panic!("{CASE}: startup did not fail");
        };
        let err = format!("{err:#}");
        assert!(
            err.contains("control character"),
            "{CASE}: the error does not name the control character"
        );
        assert_no_token(&err, CASE, "the error");
        assert_no_token(&logs, CASE, "the log");
    }

    #[test]
    fn both_token_variables_set_fail_startup() {
        const CASE: &str = "both_token_variables_set_fail_startup";
        let file = token_file(TOKEN);
        let (result, logs) = build_with_env(Some(TOKEN), Some(file.path()));
        let Err(err) = result else {
            panic!("{CASE}: startup did not fail");
        };
        let err = format!("{err:#}");
        assert!(
            err.contains(TOKEN_ENV) && err.contains(TOKEN_FILE_ENV),
            "{CASE}: the error does not name both variables"
        );
        assert_no_token(&err, CASE, "the error");
        assert_no_token(&logs, CASE, "the log");
    }

    #[test]
    fn an_empty_token_file_fails_startup() {
        let file = token_file("\n");
        let (result, _) = build_with_env(None, Some(file.path()));
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn a_missing_token_file_fails_startup() {
        let dir = tempfile::tempdir().unwrap();
        let (result, _) = build_with_env(None, Some(&dir.path().join("missing")));
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains(TOKEN_FILE_ENV), "{err}");
    }

    /// The CLI arguments hold no token, so their `Debug` cannot show it.
    #[test]
    fn cli_debug_output_does_not_contain_the_token() {
        const CASE: &str = "cli_debug_output_does_not_contain_the_token";
        let _env = TokenEnv::set(Some(TOKEN), None);
        let cli = config::CliArgs::try_parse_from(["server-naive-agent", "--node", "7"])
            .unwrap_or_else(|_| panic!("{CASE}: parsing the CLI failed"));
        let debug = format!("{cli:?} {cli:#?}");
        assert_no_token(&debug, CASE, "the Debug output of the CLI arguments");
    }

    #[test]
    fn config_rejected_as_unauthenticated_points_at_the_token() {
        let err = config_error_hint(anyhow!(
            "gRPC config request failed: unauthenticated: missing node token"
        ));
        let text = format!("{err:#}");
        assert!(
            text.contains(TOKEN_ENV) && text.contains(TOKEN_FILE_ENV),
            "{text}"
        );
        assert!(
            text.contains("unauthenticated: missing node token"),
            "{text}"
        );
    }

    #[test]
    fn config_rejected_as_permission_denied_points_at_the_token() {
        let err = config_error_hint(anyhow!("gRPC config request failed: permission_denied"));
        let text = format!("{err:#}");
        assert!(text.contains(TOKEN_FILE_ENV), "{text}");
    }

    #[test]
    fn a_rejection_deeper_in_the_error_chain_points_at_the_token() {
        let err = config_error_hint(
            anyhow!("gRPC config request failed: unauthenticated").context("startup"),
        );
        assert!(format!("{err:#}").contains(TOKEN_ENV), "{err:#}");
    }

    #[test]
    fn other_config_errors_are_unchanged() {
        for message in [
            "gRPC config request failed: unavailable: agent is restarting",
            "gRPC config request failed: not_found",
            "Server returned failure for config request",
            "Failed to build H3 transport to 127.0.0.1:8082: Permission denied (os error 13)",
            // The code names only count as the Connect code, not in a message.
            "gRPC config request failed: internal: unauthenticated upstream",
            "gRPC config request failed: unknown: permission_denied_by_proxy",
        ] {
            let err = config_error_hint(anyhow!("{message}"));
            assert_eq!(format!("{err:#}"), message);
        }
    }

    // The shutdown sequence, against a panel that behaves like
    // panel-connect-rpc after an unregister.

    use panel_core::{NodeConfigEnum, User, UserTraffic};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[derive(Debug, PartialEq)]
    enum PanelCall {
        /// `accepted`: the node was still registered. `traffic`:
        /// (user_id, upload, download, request_count) per user.
        Submit {
            accepted: bool,
            traffic: Vec<(i64, u64, u64, u64)>,
        },
        Unregister,
    }

    /// Records the traffic submits and the unregister, in order. Like
    /// panel-connect-rpc, it refuses traffic once the node is unregistered
    /// (the client then has no `register_id`: "Not registered"); a failed
    /// unregister (`unregister_fails`) leaves the node registered.
    #[derive(Default)]
    struct MockPanel {
        unregister_fails: bool,
        unregistered: AtomicBool,
        calls: Mutex<Vec<PanelCall>>,
    }

    #[async_trait::async_trait]
    impl PanelApi for MockPanel {
        async fn initialize(&self, _port: u16) -> Result<()> {
            Ok(())
        }

        async fn fetch_users(&self) -> Result<Option<Vec<User>>> {
            Ok(None)
        }

        async fn submit_traffic(&self, data: Vec<UserTraffic>) -> Result<()> {
            let accepted = !self.unregistered.load(Ordering::SeqCst);
            let mut traffic: Vec<_> = data
                .iter()
                .map(|t| (t.user_id, t.upload, t.download, t.request_count))
                .collect();
            traffic.sort_unstable();
            self.calls
                .lock()
                .unwrap()
                .push(PanelCall::Submit { accepted, traffic });
            if accepted {
                Ok(())
            } else {
                Err(anyhow!("Not registered"))
            }
        }

        async fn heartbeat(&self) -> Result<()> {
            Ok(())
        }

        async fn unregister(&self) -> Result<()> {
            self.calls.lock().unwrap().push(PanelCall::Unregister);
            if self.unregister_fails {
                return Err(anyhow!("Unregister failed: server returned false"));
            }
            self.unregistered.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn fetch_config(&self) -> Result<NodeConfigEnum> {
            Err(anyhow!("not used"))
        }
    }

    struct Agent {
        panel: Arc<MockPanel>,
        stats: Arc<PanelStatsCollector>,
        background: BackgroundTasksHandle,
        connections: ConnectionManager,
    }

    /// The agent's panel side as `main` builds it, with the periodic tasks
    /// an hour apart. Each task runs once when it starts; this waits for
    /// that traffic report (of a request recorded for it) and forgets it,
    /// so the final report is the only one left to come.
    async fn agent(panel: MockPanel) -> Agent {
        let panel = Arc::new(panel);
        let stats = Arc::new(PanelStatsCollector::new());
        stats.record_request(1);
        let hour = Duration::from_secs(3600);
        let background = BackgroundTasks::new(
            TaskConfig::new(hour, hour, hour),
            Arc::clone(&panel),
            Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string())),
            Arc::clone(&stats),
        )
        .start();
        let first_report = async {
            while panel.calls.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), first_report)
            .await
            .expect("no report at start");
        assert_eq!(
            std::mem::take(&mut *panel.calls.lock().unwrap()),
            [PanelCall::Submit {
                accepted: true,
                traffic: vec![(1, 0, 0, 1)],
            }]
        );
        Agent {
            panel,
            stats,
            background,
            connections: ConnectionManager::new(),
        }
    }

    /// Runs the shutdown sequence; returns the panel calls it made and the
    /// traffic left unreported.
    async fn shutdown_agent(agent: Agent) -> (Vec<PanelCall>, usize) {
        shutdown(&agent.connections, agent.background, agent.panel.as_ref()).await;
        let calls = std::mem::take(&mut *agent.panel.calls.lock().unwrap());
        (calls, agent.stats.reset_all().len())
    }

    fn final_report_then_unregister() -> [PanelCall; 2] {
        [
            PanelCall::Submit {
                accepted: true,
                traffic: vec![(7, 1000, 2000, 1)],
            },
            PanelCall::Unregister,
        ]
    }

    /// The final report goes out before the node is unregistered (after
    /// it, the panel client refuses to submit), so the traffic since the
    /// last report is not lost.
    #[tokio::test]
    async fn shutdown_reports_traffic_before_unregistering() {
        let agent = agent(MockPanel::default()).await;
        agent.stats.record_request(7);
        agent.stats.record_upload(7, 1000);
        agent.stats.record_download(7, 2000);
        let (calls, left) = shutdown_agent(agent).await;
        assert_eq!(calls, final_report_then_unregister());
        assert_eq!(left, 0, "traffic left over");
    }

    /// The connections are drained first: traffic recorded while a
    /// connection closes, before the drain ends, is in the final report.
    #[tokio::test]
    async fn shutdown_reports_traffic_recorded_during_the_drain() {
        let agent = agent(MockPanel::default()).await;
        let peer = "192.0.2.1:40000".parse().unwrap();
        let grant = core::Grant {
            user_id: 7,
            generation: 1,
        };
        let (conn_id, cancel) = agent.connections.register(grant, peer);
        let connections = agent.connections.clone();
        let stats = Arc::clone(&agent.stats);
        let connection = tokio::spawn(async move {
            cancel.cancelled().await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            stats.record_request(7);
            stats.record_upload(7, 1000);
            stats.record_download(7, 2000);
            connections.unregister(conn_id);
        });
        let (calls, left) = shutdown_agent(agent).await;
        connection.await.unwrap();
        assert_eq!(calls, final_report_then_unregister());
        assert_eq!(left, 0, "traffic left over");
    }

    /// A failed unregister (an error, or the panel answering `false`) is
    /// only logged: shutdown still ends, after the final report, and the
    /// node is unregistered once.
    #[tokio::test]
    async fn shutdown_goes_on_when_unregister_fails() {
        let agent = agent(MockPanel {
            unregister_fails: true,
            ..MockPanel::default()
        })
        .await;
        agent.stats.record_request(7);
        agent.stats.record_upload(7, 1000);
        agent.stats.record_download(7, 2000);
        let (calls, left) = tokio::time::timeout(Duration::from_secs(60), shutdown_agent(agent))
            .await
            .expect("shutdown did not end");
        assert_eq!(calls, final_report_then_unregister());
        assert_eq!(left, 0, "traffic left over");
    }

    // The wiring between the signal task and the main task: however the
    // signal task ends, the main task shuts the agent down.

    /// Runs the agent's main wait with `server` and a signal task that runs
    /// `wait_for_signal`, after recording user 7's traffic. Returns the
    /// server's result, whether the token was cancelled, and the panel
    /// calls. Fails the test if the agent has not shut down within 10 s.
    async fn run_agent(
        server: impl std::future::Future<Output = Result<()>>,
        wait_for_signal: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> (Result<()>, bool, Vec<PanelCall>) {
        let agent = agent(MockPanel::default()).await;
        agent.stats.record_request(7);
        agent.stats.record_upload(7, 1000);
        agent.stats.record_download(7, 2000);
        let cancel = CancellationToken::new();
        let signal_task = spawn_signal_task(cancel.clone(), wait_for_signal);
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            run_until_shutdown(
                server,
                &cancel,
                signal_task,
                &agent.connections,
                agent.background,
                agent.panel.as_ref(),
            ),
        )
        .await
        .expect("the agent never shut down");
        let calls = std::mem::take(&mut *agent.panel.calls.lock().unwrap());
        (result, cancel.is_cancelled(), calls)
    }

    /// A signal task that panics (as when the signal handlers cannot be set
    /// up, in a build where panics unwind) still cancels the token, and the
    /// agent shuts down: final report, then unregister.
    #[tokio::test]
    async fn a_signal_task_that_panics_still_shuts_the_agent_down() {
        let (result, cancelled, calls) = run_agent(std::future::pending(), async {
            panic!("signal handler setup failed (test)");
        })
        .await;
        assert!(result.is_ok());
        assert!(cancelled, "the token was not cancelled");
        assert_eq!(calls, final_report_then_unregister());
    }

    /// A signal task that ends, on a signal or because its signal stream
    /// ended, shuts the agent down.
    #[tokio::test]
    async fn a_signal_task_that_ends_shuts_the_agent_down() {
        let (result, cancelled, calls) = run_agent(std::future::pending(), async {}).await;
        assert!(result.is_ok());
        assert!(cancelled, "the token was not cancelled");
        assert_eq!(calls, final_report_then_unregister());
    }

    /// A server that stops on an error shuts the agent down and stops the
    /// signal task; its error is returned.
    #[tokio::test]
    async fn a_server_that_stops_shuts_the_agent_down() {
        let (result, cancelled, calls) = run_agent(
            async { Err(anyhow!("accept loop failed")) },
            std::future::pending(),
        )
        .await;
        assert_eq!(
            result.map_err(|e| e.to_string()),
            Err("accept loop failed".to_string())
        );
        assert!(cancelled, "the token was not cancelled");
        assert_eq!(calls, final_report_then_unregister());
    }

    // User sync, as `main` starts it.

    /// Serves one user update, then reports nothing new.
    struct UpdatingPanel(Mutex<Option<panel_core::UserUpdate>>);

    #[async_trait::async_trait]
    impl PanelApi for UpdatingPanel {
        async fn initialize(&self, _port: u16) -> Result<()> {
            Ok(())
        }

        async fn fetch_users(&self) -> Result<Option<Vec<User>>> {
            Err(anyhow!("not used: the task fetches updates"))
        }

        async fn fetch_user_update(&self) -> Result<Option<panel_core::UserUpdate>> {
            Ok(self.0.lock().unwrap().take())
        }

        async fn submit_traffic(&self, _data: Vec<UserTraffic>) -> Result<()> {
            Ok(())
        }

        async fn heartbeat(&self) -> Result<()> {
            Ok(())
        }

        async fn unregister(&self) -> Result<()> {
            Ok(())
        }

        async fn fetch_config(&self) -> Result<NodeConfigEnum> {
            Err(anyhow!("not used"))
        }
    }

    /// The panel removes user 1 and adds it back with the same UUID in one
    /// response: the user sync `main` starts ends user 1's tunnel, which
    /// authenticated before, and leaves user 2's.
    #[tokio::test]
    async fn user_sync_ends_the_tunnels_of_a_user_removed_and_added_back() {
        use crate::core::hooks::Authenticator as _;
        let user = |id: i64, uuid: &str| User {
            id,
            uuid: uuid.to_string(),
        };
        let users = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
        users.init(&[user(1, "uuid-a"), user(2, "uuid-b")]).unwrap();
        let auth = Arc::new(NaiveAuthenticator(Arc::clone(&users)));
        let connections = ConnectionManager::new();
        let peer = "192.0.2.1:40000".parse().unwrap();
        let (_, revoked) = connections.register(auth.authenticate_grant("uuid-a").unwrap(), peer);
        let (_, other) = connections.register(auth.authenticate_grant("uuid-b").unwrap(), peer);

        let panel = Arc::new(UpdatingPanel(Mutex::new(Some(panel_core::UserUpdate {
            users: vec![user(1, "uuid-a"), user(2, "uuid-b")],
            removed_ids: vec![1],
        }))));
        let hour = Duration::from_secs(3600);
        let background = start_background_tasks(
            TaskConfig::new(hour, hour, hour),
            panel,
            users,
            Arc::new(PanelStatsCollector::new()),
            connections.clone(),
            auth.clone(),
        );
        tokio::time::timeout(Duration::from_secs(5), revoked.cancelled())
            .await
            .expect("the tunnel of the revoked grant was not kicked");
        assert!(!other.is_cancelled());
        // A tunnel that authenticates now holds the new grant.
        assert!(auth.is_current(auth.authenticate_grant("uuid-a").unwrap()));
        background.shutdown().await;
        assert!(!other.is_cancelled());
    }

    /// Serves one fixed initial user list.
    struct InitialPanel(Option<Vec<User>>);

    #[async_trait::async_trait]
    impl PanelApi for InitialPanel {
        async fn initialize(&self, _port: u16) -> Result<()> {
            Ok(())
        }

        async fn fetch_users(&self) -> Result<Option<Vec<User>>> {
            Ok(self.0.clone())
        }

        async fn submit_traffic(&self, _data: Vec<UserTraffic>) -> Result<()> {
            Ok(())
        }

        async fn heartbeat(&self) -> Result<()> {
            Ok(())
        }

        async fn unregister(&self) -> Result<()> {
            Ok(())
        }

        async fn fetch_config(&self) -> Result<NodeConfigEnum> {
            Err(anyhow!("not used"))
        }
    }

    /// Startup fails, installing nothing and showing no UUID, when the
    /// panel sends no initial list or one panel-core refuses; a valid list
    /// is installed.
    #[tokio::test]
    async fn a_missing_or_invalid_initial_user_list_fails_startup() {
        const A: &str = "11111111-1111-1111-1111-111111111111";
        const B: &str = "22222222-2222-2222-2222-222222222222";
        let user = |id: i64, uuid: &str| User {
            id,
            uuid: uuid.to_string(),
        };
        let users = NaiveUserManager::new(|uuid: &str| uuid.to_string());
        let cases = [
            None,
            Some(vec![user(1, A), user(1, B)]),
            Some(vec![user(1, A), user(2, A)]),
            Some(vec![user(1, A), user(2, "")]),
            Some(vec![user(-1, A)]),
        ];
        for list in cases {
            let error = load_initial_users(&InitialPanel(list.clone()), &users)
                .await
                .expect_err("startup accepted the list");
            let shown = format!("{error:#}");
            assert!(!shown.contains(A) && !shown.contains(B), "{shown}");
            assert_eq!(users.user_count(), 0, "{list:?}");
        }
        let panel = InitialPanel(Some(vec![user(1, A), user(2, B)]));
        assert_eq!(load_initial_users(&panel, &users).await.unwrap(), 2);
        assert_eq!(users.authenticate(&A.to_string()), Some(1));
    }
}
