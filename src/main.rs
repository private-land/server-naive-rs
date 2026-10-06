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
mod core;
mod error;
mod handler;
mod logger;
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
    ApiManager, BackgroundTasks, NaiveAuthenticator, NaiveStatsCollector, NaiveUserManager,
    NodeType, PanelApi, PanelConfig, PanelStatsCollector, TaskConfig,
};
use crate::core::{hooks, ConnectionManager, Server};
use dns_cache_rs::DnsCache;
use panel_connect_rpc::agent_token_from_env;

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

    logger::init_logger(&cli.log_mode);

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

    // Fetch initial user list
    if let Some(users) = api_manager.fetch_users().await? {
        user_manager.init(&users);
        log::info!(count = users.len(), "Initial users loaded");
    }

    let server_config = config::ServerConfig::from_remote(&naive_config, &cli)?;

    let authenticator = Arc::new(NaiveAuthenticator(Arc::clone(&user_manager)));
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

    let server = Arc::new(
        Server::builder()
            .authenticator(authenticator)
            .stats(Arc::clone(&stats_collector) as Arc<dyn core::hooks::StatsCollector>)
            .router(router)
            .conn_manager(conn_manager)
            .conn_config(conn_config)
            .dns_cache(dns_cache)
            .build(),
    );

    // Background tasks: user sync, traffic reporting, heartbeat
    let task_config = TaskConfig {
        fetch_users_interval: cli.fetch_users_interval,
        report_traffic_interval: cli.report_traffics_interval,
        heartbeat_interval: cli.heartbeat_interval,
    };

    let conn_manager_for_kicks = conn_manager_for_shutdown.clone();
    let background_tasks = BackgroundTasks::new(
        task_config,
        Arc::clone(&api_manager),
        Arc::clone(&user_manager),
        Arc::clone(&panel_stats),
    )
    .on_user_diff(Arc::new(move |diff| {
        let kick_ids: Vec<i64> = diff
            .removed_ids
            .iter()
            .chain(diff.uuid_changed_ids.iter())
            .copied()
            .collect();
        if !kick_ids.is_empty() {
            let mut total_kicked = 0usize;
            for &uid in &kick_ids {
                total_kicked += conn_manager_for_kicks.kick_user(uid);
            }
            if total_kicked > 0 {
                log::info!(
                    kicked = total_kicked,
                    removed = diff.removed,
                    uuid_changed = diff.uuid_changed,
                    "Kicked connections for removed/changed users"
                );
            }
        }
    }));
    let background_handle = background_tasks.start();

    let cancel_token = CancellationToken::new();
    let cancel_token_clone = cancel_token.clone();

    let api_for_shutdown = Arc::clone(&api_manager);
    let shutdown_handle = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigint = signal(SignalKind::interrupt()).expect("Failed to setup SIGINT");
            let mut sigterm = signal(SignalKind::terminate()).expect("Failed to setup SIGTERM");
            tokio::select! {
                _ = sigint.recv() => { log::info!("SIGINT received, shutting down..."); }
                _ = sigterm.recv() => { log::info!("SIGTERM received, shutting down..."); }
                _ = cancel_token_clone.cancelled() => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { log::info!("Shutdown signal received..."); }
                _ = cancel_token_clone.cancelled() => {}
            }
        }
        cancel_token_clone.cancel();
        api_for_shutdown
    });

    let server_result = tokio::select! {
        result = async {
            if use_h3 {
                quiche_runner::run_h3_server_quiche(server, &server_config).await
            } else {
                pingora_runner::run_h2_server_pingora(
                    server,
                    &server_config,
                    cancel_token.clone(),
                )
                .await
            }
        } => result,
        _ = cancel_token.cancelled() => Ok(()),
    };

    cancel_token.cancel();

    log::info!("Server stopped, performing graceful shutdown...");

    let cancelled = conn_manager_for_shutdown.cancel_all();
    if cancelled > 0 {
        log::info!("Cancelled {cancelled} connections, draining...");
        let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let remaining = conn_manager_for_shutdown.connection_count();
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

    if let Ok(api_for_shutdown) = shutdown_handle.await {
        log::info!("Unregistering node...");
        if let Err(e) = api_for_shutdown.unregister().await {
            log::warn!(error = %e, "Failed to unregister node");
        } else {
            log::info!("Node unregistered successfully");
        }
        background_handle.shutdown().await;
    }

    log::info!("Shutdown complete");
    server_result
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
}
