//! Configuration module for Naive proxy server (Agent version)

use anyhow::{anyhow, Result};
use clap::Parser;
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

use crate::business::{IpVersion, NodeConfigEnum};
use crate::config_auto::MaxConnections;

fn parse_ip_version(s: &str) -> Result<IpVersion, String> {
    match s.to_lowercase().as_str() {
        "v4" | "ipv4" | "4" => Ok(IpVersion::V4),
        "v6" | "ipv6" | "6" => Ok(IpVersion::V6),
        "auto" => Ok(IpVersion::Auto),
        _ => Err(format!(
            "Invalid IP version '{}'. Use 'v4', 'v6', or 'auto'",
            s
        )),
    }
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    if let Ok(d) = humantime::parse_duration(s) {
        return Ok(d);
    }
    s.parse::<u64>().map(Duration::from_secs).map_err(|_| {
        format!(
            "Invalid duration '{}'. Use formats like '60s', '2m', '1h' or plain seconds",
            s
        )
    })
}

const DEFAULT_DATA_DIR: &str = "/var/lib/naive-agent-node";

/// CLI arguments for the Naive proxy server (Agent version)
///
/// Supports environment variables with X_PANDA_NAIVE_ prefix
#[derive(Parser, Debug, Clone)]
#[command(
    author,
    version,
    about = "Naive Proxy Server Agent with Panel Integration"
)]
#[command(rename_all = "snake_case")]
pub struct CliArgs {
    /// Panel server host (e.g. 127.0.0.1)
    #[arg(long, env = "X_PANDA_NAIVE_SERVER_HOST", default_value = "127.0.0.1")]
    pub server_host: String,

    /// Panel server port
    #[arg(long, env = "X_PANDA_NAIVE_PORT", default_value_t = 8082)]
    pub port: u16,

    /// Node ID from the panel (required)
    #[arg(long, env = "X_PANDA_NAIVE_NODE")]
    pub node: u32,

    /// TLS server name (SNI) for panel connection (defaults to server_host)
    #[arg(long, env = "X_PANDA_NAIVE_SERVER_NAME")]
    pub server_name: Option<String>,

    /// CA certificate path for panel TLS (None = system trust store)
    #[arg(long, env = "X_PANDA_NAIVE_CA_FILE")]
    pub ca_file: Option<String>,

    /// TLS certificate file path
    #[arg(
        long,
        env = "X_PANDA_NAIVE_CERT_FILE",
        default_value = "/root/.cert/server.crt"
    )]
    pub cert_file: String,

    /// TLS private key file path
    #[arg(
        long,
        env = "X_PANDA_NAIVE_KEY_FILE",
        default_value = "/root/.cert/server.key"
    )]
    pub key_file: String,

    /// Interval for fetching users
    #[arg(long, env = "X_PANDA_NAIVE_FETCH_USERS_INTERVAL", default_value = "60s", value_parser = parse_duration)]
    pub fetch_users_interval: Duration,

    /// Interval for reporting traffic
    #[arg(long, env = "X_PANDA_NAIVE_REPORT_TRAFFICS_INTERVAL", default_value = "100s", value_parser = parse_duration)]
    pub report_traffics_interval: Duration,

    /// Interval for sending heartbeat
    #[arg(long, env = "X_PANDA_NAIVE_HEARTBEAT_INTERVAL", default_value = "180s", value_parser = parse_duration)]
    pub heartbeat_interval: Duration,

    /// API request timeout
    #[arg(long, env = "X_PANDA_NAIVE_API_TIMEOUT", default_value = "15s", value_parser = parse_duration)]
    pub api_timeout: Duration,

    /// Log mode: trace, debug, info, warn, error. `info`, `debug` and
    /// `trace` also log every user tunnel (connection logs).
    #[arg(long, env = "X_PANDA_NAIVE_LOG_MODE", default_value = "error")]
    pub log_mode: String,

    /// Suppress repeated UoT targets within this window; 0s logs each target change.
    #[arg(long, env = "X_PANDA_NAIVE_UDP_LOG_WINDOW", default_value = "30s", value_parser = parse_duration)]
    pub udp_log_window: Duration,

    /// Maximum recently logged UoT targets per tunnel (1..=256).
    #[arg(
        long,
        env = "X_PANDA_NAIVE_UDP_LOG_CAPACITY",
        default_value_t = 16,
        value_parser = clap::value_parser!(u16).range(1..=256)
    )]
    pub udp_log_capacity: u16,

    /// Data directory for state persistence
    #[arg(long, env = "X_PANDA_NAIVE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,

    /// ACL config file (.yaml format)
    #[arg(long, env = "X_PANDA_NAIVE_ACL_CONF_FILE")]
    pub acl_conf_file: Option<PathBuf>,

    /// Block connections to private/loopback IP addresses (SSRF protection).
    /// `--block_private_ip false` turns it off; the flag alone means true.
    #[arg(
        long,
        env = "X_PANDA_NAIVE_BLOCK_PRIVATE_IP",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub block_private_ip: bool,

    /// Block BitTorrent: its handshake and HTTP tracker announces on TCP
    /// tunnels, DHT, UDP tracker connects and uTP on UDP-over-TCP, so that
    /// clients cannot join swarms from the node's address. HTTPS trackers
    /// are left to the ACL (geosite:category-public-tracker).
    /// `--block_bittorrent false` turns it off; the flag alone means true.
    #[arg(
        long,
        env = "X_PANDA_NAIVE_BLOCK_BITTORRENT",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub block_bittorrent: bool,

    /// Force refresh geoip and geosite databases on startup
    #[arg(
        long = "refresh_geodata",
        env = "X_PANDA_NAIVE_REFRESH_GEODATA",
        default_value_t = false
    )]
    pub refresh_geodata: bool,

    /// IP version for panel API connections: v4, v6, or auto
    #[arg(
        long = "panel_ip_version",
        env = "X_PANDA_NAIVE_PANEL_IP_VERSION",
        default_value = "v4",
        value_parser = parse_ip_version,
        help_heading = "Network"
    )]
    pub panel_ip_version: IpVersion,

    // ==================== Performance Tuning ====================
    /// Connection idle timeout — fires only when BOTH relay directions have
    /// gone silent for the full window.  Lowered from 5 min to 60 s to align
    /// with sing-box (which has no app-level idle and relies on QUIC's 30 s
    /// transport idle); a generous 2× QUIC idle keeps long-tail keep-alive
    /// idle from being cut prematurely while preventing 5-min lingering
    /// streams from piling up across rapid speedtest re-runs.
    #[arg(long, env = "X_PANDA_NAIVE_CONN_IDLE_TIMEOUT", default_value = "60s", value_parser = parse_duration, help_heading = "Performance")]
    pub conn_idle_timeout: Duration,

    /// TCP connect timeout to target server: one budget for the whole
    /// connect, the DNS lookup included, not one per address (a direct
    /// connect tries at most 4 addresses, IPv4 first, 250 ms apart)
    #[arg(long, env = "X_PANDA_NAIVE_TCP_CONNECT_TIMEOUT", default_value = "5s", value_parser = parse_duration, help_heading = "Performance")]
    pub tcp_connect_timeout: Duration,

    /// Timeout for reading request headers
    #[arg(long, env = "X_PANDA_NAIVE_REQUEST_TIMEOUT", default_value = "5s", value_parser = parse_duration, help_heading = "Performance")]
    pub request_timeout: Duration,

    /// TLS handshake timeout
    #[arg(long, env = "X_PANDA_NAIVE_TLS_HANDSHAKE_TIMEOUT", default_value = "10s", value_parser = parse_duration, help_heading = "Performance")]
    pub tls_handshake_timeout: Duration,

    /// Buffer size for data transfer in bytes
    #[arg(long, env = "X_PANDA_NAIVE_BUFFER_SIZE", default_value_t = 32 * 1024, help_heading = "Performance")]
    pub buffer_size: usize,

    /// TCP listen backlog for pending connections
    #[arg(
        long,
        env = "X_PANDA_NAIVE_TCP_BACKLOG",
        default_value_t = 1024,
        help_heading = "Performance"
    )]
    pub tcp_backlog: i32,

    /// Enable TCP_NODELAY for lower latency. `--tcp_nodelay false` turns it
    /// off; the flag alone means true.
    #[arg(
        long,
        env = "X_PANDA_NAIVE_TCP_NODELAY",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        help_heading = "Performance"
    )]
    pub tcp_nodelay: bool,

    /// After client closes (upload EOF), wait this long for remote to finish.
    ///
    /// After the client closes its upload (TCP half-close / QUIC END_STREAM),
    /// the relay propagates a FIN to the origin and then waits up to this long
    /// for the origin to send its response and close.  Needed for HTTP POST
    /// upload scenarios where the server processes the body before responding
    /// (e.g. speedtest.net upload typically needs 3–10 s to acknowledge).
    /// 30 s provides a safe margin; the idle_timeout handles genuinely silent
    /// connections.
    #[arg(long, env = "X_PANDA_NAIVE_UPLINK_ONLY_TIMEOUT", default_value = "30s", value_parser = parse_duration, help_heading = "Performance")]
    pub uplink_only_timeout: Duration,

    /// After remote closes (download EOF), wait this long for client to finish.
    ///
    /// Must be long enough to drain all in-flight data through the QUIC/H3
    /// pipeline to the client on high-latency international links.
    #[arg(long, env = "X_PANDA_NAIVE_DOWNLINK_ONLY_TIMEOUT", default_value = "30s", value_parser = parse_duration, help_heading = "Performance")]
    pub downlink_only_timeout: Duration,

    /// Maximum concurrent connections (use 'auto' to derive from system resources)
    #[arg(
        long,
        env = "X_PANDA_NAIVE_MAX_CONNECTIONS",
        default_value = "auto",
        help_heading = "Performance"
    )]
    pub max_connections: MaxConnections,
}

impl CliArgs {
    pub fn parse_args() -> Self {
        Self::parse()
    }

    pub fn validate(&self) -> Result<()> {
        if self.server_host.is_empty() {
            return Err(anyhow!("Server host is required (--server_host)"));
        }
        if self.port == 0 {
            return Err(anyhow!("Port must be a positive integer (--port)"));
        }
        if self.node == 0 {
            return Err(anyhow!("Node ID must be a positive integer"));
        }
        if self.cert_file.is_empty() {
            return Err(anyhow!(
                "TLS certificate file path is required (--cert_file)"
            ));
        }
        if self.key_file.is_empty() {
            return Err(anyhow!(
                "TLS private key file path is required (--key_file)"
            ));
        }

        let cert_path = std::path::Path::new(&self.cert_file);
        if !cert_path.exists() {
            return Err(anyhow!(
                "TLS certificate file not found: {}",
                self.cert_file
            ));
        }
        let key_path = std::path::Path::new(&self.key_file);
        if !key_path.exists() {
            return Err(anyhow!("TLS private key file not found: {}", self.key_file));
        }

        if self.fetch_users_interval.is_zero() {
            return Err(anyhow!("fetch_users_interval must be greater than 0"));
        }
        if self.report_traffics_interval.is_zero() {
            return Err(anyhow!("report_traffics_interval must be greater than 0"));
        }
        if self.heartbeat_interval.is_zero() {
            return Err(anyhow!("heartbeat_interval must be greater than 0"));
        }

        const VALID_LOG_MODES: &[&str] = &["trace", "debug", "info", "warn", "error"];
        if !VALID_LOG_MODES.contains(&self.log_mode.to_lowercase().as_str()) {
            return Err(anyhow!(
                "Invalid log_mode '{}'. Valid values: trace, debug, info, warn, error",
                self.log_mode
            ));
        }

        if let Some(ref ca) = self.ca_file {
            if !std::path::Path::new(ca).exists() {
                return Err(anyhow!("CA certificate file not found: {}", ca));
            }
        }

        if let Some(ref path) = self.acl_conf_file {
            if !path.exists() {
                return Err(anyhow!("ACL config file not found: {}", path.display()));
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
                return Err(anyhow!(
                    "Invalid ACL config file format: expected .yaml or .yml extension"
                ));
            }
        }

        Ok(())
    }
}

/// QUIC congestion control algorithm for a naive H3 node.
///
/// Underlying tokio-quiche with the `gcongestion` cargo feature supports
/// exactly three algorithms: Reno, CUBIC, and BBR**v2** (from the
/// gcongestion branch).  Anything the panel sends outside this set is
/// downgraded to BBR with a warn-level log so the misconfiguration is
/// visible instead of silently masked.
///
/// IMPORTANT: `Bbr` here resolves to BBR**v2** on the wire (mapped to
/// `bbr2_gcongestion` in `make_quiche_settings`).  quinn's `BbrConfig`
/// in the legacy code path was BBR**v1** — steady-state behaviour is
/// similar but startup and loss response differ.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// BBR (v2 via gcongestion). Default.
    #[default]
    Bbr,
    /// CUBIC — loss-based.
    Cubic,
    /// NewReno — classic loss-based algorithm.
    NewReno,
}

impl<'de> Deserialize<'de> for CongestionControl {
    /// Case-insensitive parser with the alias set the panel actually
    /// emits (`bbr` / `bbr2` / `bbrv2`, `cubic`, `reno` / `newreno` /
    /// `new_reno`).  `null` / empty string → `Bbr` (silent).  Any other
    /// string → `Bbr` + warn log so admin-visible misconfiguration
    /// doesn't get silently masked.  Centralising the alias list in one
    /// place keeps callers from each having to repeat the matching
    /// logic.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw: Option<String> = Option::deserialize(d)?;
        let raw = match raw {
            Some(s) => s,
            None => return Ok(Self::Bbr), // server-client-rs uses Option<String>; null → default
        };
        match raw.to_ascii_lowercase().as_str() {
            "" => Ok(Self::Bbr), // empty string from a misconfigured panel — silent
            "bbr" | "bbr2" | "bbrv2" => Ok(Self::Bbr),
            "cubic" => Ok(Self::Cubic),
            "reno" | "newreno" | "new_reno" => Ok(Self::NewReno),
            other => {
                tracing::warn!(
                    value = %other,
                    "Unrecognized server_quic_congestion_control value, falling back to BBR (= BBRv2 via gcongestion). \
                     Supported aliases: bbr/bbr2/bbrv2, cubic, reno/newreno/new_reno."
                );
                Ok(Self::Bbr)
            }
        }
    }
}

/// Transport network mode for a naive node.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NaiveNetwork {
    /// HTTP/2 over TLS (default).
    #[default]
    Tcp,
    /// HTTP/3 over QUIC.
    Udp,
}

impl std::fmt::Display for NaiveNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NaiveNetwork::Tcp => write!(f, "tcp"),
            NaiveNetwork::Udp => write!(f, "udp"),
        }
    }
}

/// Naive node configuration deserialized from panel API JSON.
///
/// The panel returns `NodeConfigEnum::Naive(json_string)`.
#[derive(Debug, Clone, Deserialize)]
pub struct NaiveConfig {
    pub server_port: u16,
    /// Transport mode: "tcp" (H2+TLS, default) or "udp" (H3+QUIC).
    #[serde(default)]
    pub network: NaiveNetwork,
    /// QUIC congestion control algorithm (H3 only).
    ///
    /// Wire name is `server_quic_congestion_control` — that's how
    /// `server-client-rs::NaiveConfig` (the source of this JSON,
    /// re-serialized by panel-connect-rpc) names the field.  Without
    /// this `rename` the panel value was silently dropped and we
    /// always fell back to BBR.
    #[serde(default, rename = "server_quic_congestion_control")]
    pub congestion_control: CongestionControl,
}

/// Parse a `NodeConfigEnum` into a `NaiveConfig`.
pub fn parse_naive_config(config_enum: NodeConfigEnum) -> Result<NaiveConfig> {
    match config_enum {
        NodeConfigEnum::Naive(json) => {
            serde_json::from_str(&json).map_err(|e| anyhow!("Failed to parse NaiveConfig: {}", e))
        }
        other => Err(anyhow!(
            "Expected Naive config, got {:?}",
            std::mem::discriminant(&other)
        )),
    }
}

/// Connection performance configuration
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // Some fields no longer consumed by the pingora / tokio-quiche backends but kept on the CLI surface.
pub struct ConnConfig {
    pub idle_timeout: Duration,
    pub uplink_only_timeout: Duration,
    pub downlink_only_timeout: Duration,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub buffer_size: usize,
    pub tcp_backlog: i32,
    pub tcp_nodelay: bool,
    pub max_connections: usize,
    /// Block BitTorrent (see `--block_bittorrent`); read once per tunnel.
    pub block_bittorrent: bool,
}

impl ConnConfig {
    pub fn from_cli(cli: &CliArgs, max_connections: usize) -> Self {
        Self {
            idle_timeout: cli.conn_idle_timeout,
            uplink_only_timeout: cli.uplink_only_timeout,
            downlink_only_timeout: cli.downlink_only_timeout,
            connect_timeout: cli.tcp_connect_timeout,
            request_timeout: cli.request_timeout,
            tls_handshake_timeout: cli.tls_handshake_timeout,
            buffer_size: cli.buffer_size,
            tcp_backlog: cli.tcp_backlog,
            tcp_nodelay: cli.tcp_nodelay,
            max_connections,
            block_bittorrent: cli.block_bittorrent,
        }
    }

    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout.as_secs()
    }

    pub fn uplink_only_timeout_secs(&self) -> u64 {
        self.uplink_only_timeout.as_secs()
    }

    pub fn downlink_only_timeout_secs(&self) -> u64 {
        self.downlink_only_timeout.as_secs()
    }
}

/// Runtime server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub acl_conf_file: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub block_private_ip: bool,
    /// QUIC congestion control algorithm (H3 only).
    pub congestion_control: CongestionControl,
}

impl ServerConfig {
    pub fn from_remote(remote: &NaiveConfig, cli: &CliArgs) -> Result<Self> {
        Ok(Self {
            port: remote.server_port,
            cert: Some(PathBuf::from(&cli.cert_file)),
            key: Some(PathBuf::from(&cli.key_file)),
            acl_conf_file: cli.acl_conf_file.clone(),
            data_dir: cli.data_dir.clone(),
            block_private_ip: cli.block_private_ip,
            congestion_control: remote.congestion_control.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_cli_args() -> CliArgs {
        CliArgs {
            server_host: "127.0.0.1".to_string(),
            port: 8082,
            node: 1,
            server_name: None,
            ca_file: None,
            cert_file: "/path/to/cert.pem".to_string(),
            key_file: "/path/to/key.pem".to_string(),
            fetch_users_interval: Duration::from_secs(60),
            report_traffics_interval: Duration::from_secs(100),
            heartbeat_interval: Duration::from_secs(180),
            api_timeout: Duration::from_secs(15),
            log_mode: "info".to_string(),
            udp_log_window: Duration::from_secs(30),
            udp_log_capacity: 16,
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            acl_conf_file: None,
            conn_idle_timeout: Duration::from_secs(300),
            tcp_connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_secs(10),
            buffer_size: 32 * 1024,
            tcp_backlog: 1024,
            tcp_nodelay: true,
            uplink_only_timeout: Duration::from_secs(30),
            downlink_only_timeout: Duration::from_secs(30),
            max_connections: MaxConnections::Fixed(10_000),
            block_private_ip: true,
            block_bittorrent: true,
            refresh_geodata: false,
            panel_ip_version: IpVersion::V4,
        }
    }

    fn create_test_cli_args_with_temp_certs() -> (CliArgs, tempfile::TempDir) {
        let temp_dir = tempfile::tempdir().unwrap();
        let cert_path = temp_dir.path().join("cert.pem");
        let key_path = temp_dir.path().join("key.pem");
        std::fs::write(&cert_path, "dummy cert").unwrap();
        std::fs::write(&key_path, "dummy key").unwrap();

        let cli = CliArgs {
            server_host: "127.0.0.1".to_string(),
            port: 8082,
            node: 1,
            server_name: None,
            ca_file: None,
            cert_file: cert_path.to_string_lossy().to_string(),
            key_file: key_path.to_string_lossy().to_string(),
            fetch_users_interval: Duration::from_secs(60),
            report_traffics_interval: Duration::from_secs(100),
            heartbeat_interval: Duration::from_secs(180),
            api_timeout: Duration::from_secs(15),
            log_mode: "info".to_string(),
            udp_log_window: Duration::from_secs(30),
            udp_log_capacity: 16,
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            acl_conf_file: None,
            block_private_ip: true,
            block_bittorrent: true,
            refresh_geodata: false,
            conn_idle_timeout: Duration::from_secs(300),
            tcp_connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_secs(10),
            buffer_size: 32 * 1024,
            tcp_backlog: 1024,
            tcp_nodelay: true,
            uplink_only_timeout: Duration::from_secs(30),
            downlink_only_timeout: Duration::from_secs(30),
            max_connections: MaxConnections::Fixed(10_000),
            panel_ip_version: IpVersion::V4,
        };
        (cli, temp_dir)
    }

    #[test]
    fn test_cli_args_validate_success() {
        let (cli, _temp_dir) = create_test_cli_args_with_temp_certs();
        assert!(cli.validate().is_ok());
    }

    #[test]
    fn test_cli_args_validate_empty_server_host() {
        let mut cli = create_test_cli_args();
        cli.server_host = "".to_string();
        assert!(cli.validate().is_err());
    }

    #[test]
    fn test_cli_args_validate_zero_port() {
        let mut cli = create_test_cli_args();
        cli.port = 0;
        assert!(cli.validate().is_err());
    }

    #[test]
    fn test_cli_args_validate_invalid_node_id() {
        let mut cli = create_test_cli_args();
        cli.node = 0;
        assert!(cli.validate().is_err());
    }

    #[test]
    fn test_cli_args_validate_ca_file_not_found() {
        let (mut cli, _temp_dir) = create_test_cli_args_with_temp_certs();
        cli.ca_file = Some("/nonexistent/ca.pem".to_string());
        assert!(cli.validate().is_err());
    }

    // ── CongestionControl ────────────────────────────────────────────────────

    #[test]
    fn test_congestion_control_default_is_bbr() {
        let cc = CongestionControl::default();
        assert_eq!(cc, CongestionControl::Bbr);
    }

    #[test]
    fn test_congestion_control_deserialize_bbr() {
        let cc: CongestionControl = serde_json::from_str(r#""bbr""#).unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
    }

    #[test]
    fn test_congestion_control_deserialize_cubic() {
        let cc: CongestionControl = serde_json::from_str(r#""cubic""#).unwrap();
        assert_eq!(cc, CongestionControl::Cubic);
    }

    #[test]
    fn test_congestion_control_deserialize_new_reno() {
        let cc: CongestionControl = serde_json::from_str(r#""new_reno""#).unwrap();
        assert_eq!(cc, CongestionControl::NewReno);
    }

    /// Unknown values now fall back to BBR (with a warn log we can't
    /// assert here without a tracing subscriber) instead of erroring.
    /// This matches the "panel admin can't accidentally break a node"
    /// design choice.
    #[test]
    fn test_congestion_control_unknown_value_falls_back_to_bbr() {
        let cc: CongestionControl = serde_json::from_str(r#""vegas""#).unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
        let cc: CongestionControl = serde_json::from_str(r#""bbr3""#).unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
        let cc: CongestionControl = serde_json::from_str(r#""garbage""#).unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
    }

    /// Panel-facing aliases the deserializer must accept.
    #[test]
    fn test_congestion_control_accepts_aliases() {
        for wire in ["bbr", "bbr2", "bbrv2", "BBR", "BBR2"] {
            let cc: CongestionControl = serde_json::from_str(&format!("\"{wire}\"")).unwrap();
            assert_eq!(cc, CongestionControl::Bbr, "wire={wire}");
        }
        for wire in ["cubic", "CUBIC", "Cubic"] {
            let cc: CongestionControl = serde_json::from_str(&format!("\"{wire}\"")).unwrap();
            assert_eq!(cc, CongestionControl::Cubic, "wire={wire}");
        }
        for wire in ["new_reno", "newreno", "reno", "NewReno", "RENO"] {
            let cc: CongestionControl = serde_json::from_str(&format!("\"{wire}\"")).unwrap();
            assert_eq!(cc, CongestionControl::NewReno, "wire={wire}");
        }
    }

    #[test]
    fn test_congestion_control_null_or_empty_is_bbr() {
        let cc: CongestionControl = serde_json::from_str("null").unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
        let cc: CongestionControl = serde_json::from_str(r#""""#).unwrap();
        assert_eq!(cc, CongestionControl::Bbr);
    }

    // ── NaiveConfig congestion_control ───────────────────────────────────────

    #[test]
    fn test_parse_naive_config_success() {
        let json = r#"{"server_port":443}"#;
        let config_enum = NodeConfigEnum::Naive(json.to_string());
        let config = parse_naive_config(config_enum).unwrap();
        assert_eq!(config.server_port, 443);
        assert_eq!(config.network, NaiveNetwork::Tcp);
        assert_eq!(config.congestion_control, CongestionControl::Bbr); // defaults to bbr
    }

    #[test]
    fn test_parse_naive_config_with_network() {
        let json = r#"{"server_port":443,"network":"udp"}"#;
        let config_enum = NodeConfigEnum::Naive(json.to_string());
        let config = parse_naive_config(config_enum).unwrap();
        assert_eq!(config.server_port, 443);
        assert_eq!(config.network, NaiveNetwork::Udp);
        assert_eq!(config.congestion_control, CongestionControl::Bbr); // still defaults
    }

    /// The panel's wire field name is `server_quic_congestion_control`
    /// (set by server-client-rs commit 5146b77).  This was silently
    /// dropped before we added the matching `#[serde(rename)]`.
    #[test]
    fn test_parse_naive_config_picks_up_panel_field_name() {
        for (wire, expected) in [
            ("bbr", CongestionControl::Bbr),
            ("bbr2", CongestionControl::Bbr),
            ("cubic", CongestionControl::Cubic),
            ("reno", CongestionControl::NewReno),
            ("new_reno", CongestionControl::NewReno),
        ] {
            let json = format!(
                r#"{{"server_port":443,"network":"udp","server_quic_congestion_control":"{wire}"}}"#
            );
            let config = parse_naive_config(NodeConfigEnum::Naive(json)).unwrap();
            assert_eq!(config.congestion_control, expected, "wire={wire}");
        }
    }

    /// Unknown panel-side values do NOT break the node — they default
    /// to BBR and emit a warn log.  The wire data is still considered
    /// valid JSON for the rest of the config.
    #[test]
    fn test_parse_naive_config_unknown_cc_does_not_fail() {
        let json = r#"{"server_port":443,"network":"udp","server_quic_congestion_control":"bbr3"}"#;
        let config = parse_naive_config(NodeConfigEnum::Naive(json.to_string())).unwrap();
        assert_eq!(config.server_port, 443);
        assert_eq!(config.congestion_control, CongestionControl::Bbr);
    }

    /// The legacy struct-field name (`congestion_control`) must NOT be
    /// honoured — that name was never on the wire and accepting it
    /// would mask future panel-side regressions.  Field is absent →
    /// default BBR.
    #[test]
    fn test_parse_naive_config_legacy_field_name_is_ignored() {
        let json = r#"{"server_port":443,"network":"udp","congestion_control":"cubic"}"#;
        let config = parse_naive_config(NodeConfigEnum::Naive(json.to_string())).unwrap();
        assert_eq!(
            config.congestion_control,
            CongestionControl::Bbr,
            "non-wire field name must be ignored"
        );
    }

    // ── ServerConfig propagation ─────────────────────────────────────────────

    #[test]
    fn test_parse_naive_config_wrong_variant() {
        let config_enum = NodeConfigEnum::Trojan("{}".to_string());
        assert!(parse_naive_config(config_enum).is_err());
    }

    #[test]
    fn test_server_config_from_remote() {
        let remote = NaiveConfig {
            server_port: 443,
            network: NaiveNetwork::Tcp,
            congestion_control: CongestionControl::Bbr,
        };
        let cli = create_test_cli_args();
        let config = ServerConfig::from_remote(&remote, &cli).unwrap();
        assert_eq!(config.port, 443);
        assert!(config.cert.is_some());
        assert!(config.key.is_some());
        assert_eq!(config.congestion_control, CongestionControl::Bbr);
    }

    #[test]
    fn test_server_config_propagates_cubic() {
        let remote = NaiveConfig {
            server_port: 443,
            network: NaiveNetwork::Udp,
            congestion_control: CongestionControl::Cubic,
        };
        let config = ServerConfig::from_remote(&remote, &create_test_cli_args()).unwrap();
        assert_eq!(config.congestion_control, CongestionControl::Cubic);
    }

    #[test]
    fn test_conn_config_from_cli() {
        let cli = create_test_cli_args();
        let config = ConnConfig::from_cli(&cli, 10_000);
        assert_eq!(config.max_connections, 10_000);
        assert_eq!(config.idle_timeout_secs(), 300);
        assert_eq!(config.uplink_only_timeout_secs(), 30);
        assert_eq!(config.downlink_only_timeout_secs(), 30);
    }

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("60").unwrap(), Duration::from_secs(60));
        assert!(parse_duration("invalid").is_err());
    }

    #[test]
    fn test_parse_ip_version_valid() {
        assert_eq!(parse_ip_version("v4").unwrap(), IpVersion::V4);
        assert_eq!(parse_ip_version("v6").unwrap(), IpVersion::V6);
        assert_eq!(parse_ip_version("auto").unwrap(), IpVersion::Auto);
    }

    #[test]
    fn test_parse_ip_version_invalid() {
        assert!(parse_ip_version("invalid").is_err());
    }

    #[test]
    fn test_validate_rejects_invalid_log_mode() {
        let (mut cli, _temp_dir) = create_test_cli_args_with_temp_certs();
        cli.log_mode = "foobar".to_string();
        assert!(
            cli.validate().is_err(),
            "validate() must reject unknown log_mode values"
        );
    }

    #[test]
    fn test_validate_accepts_valid_log_modes() {
        let (mut cli, _temp_dir) = create_test_cli_args_with_temp_certs();
        for mode in &["trace", "debug", "info", "warn", "error"] {
            cli.log_mode = mode.to_string();
            assert!(
                cli.validate().is_ok(),
                "log_mode '{}' should be valid",
                mode
            );
        }
    }

    // Parsing reads the X_PANDA_NAIVE_* environment. Tests share one process
    // environment, so they never set it: a default is asserted only while
    // its variable is unset, and every other case passes its flags itself.

    #[test]
    fn log_mode_defaults_to_error() {
        if std::env::var_os("X_PANDA_NAIVE_LOG_MODE").is_some() {
            println!("skipped: X_PANDA_NAIVE_LOG_MODE is set");
            return;
        }
        let cli = CliArgs::try_parse_from(["agent", "--node", "1"]).unwrap();
        assert_eq!(cli.log_mode, "error");
    }

    #[test]
    fn udp_log_policy_cli_defaults_and_bounds() {
        let set: Vec<_> = [
            "X_PANDA_NAIVE_UDP_LOG_WINDOW",
            "X_PANDA_NAIVE_UDP_LOG_CAPACITY",
        ]
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
        if set.is_empty() {
            let defaults = CliArgs::try_parse_from(["agent", "--node", "1"]).unwrap();
            assert_eq!(defaults.udp_log_window, Duration::from_secs(30));
            assert_eq!(defaults.udp_log_capacity, 16);
        } else {
            println!("skipped the default case: {set:?} set");
        }
        let parse = |window: &str, capacity: &str| {
            CliArgs::try_parse_from([
                "agent",
                "--node",
                "1",
                "--udp_log_window",
                window,
                "--udp_log_capacity",
                capacity,
            ])
        };
        let cli = parse("0s", "2").unwrap();
        assert!(cli.udp_log_window.is_zero());
        assert_eq!(cli.udp_log_capacity, 2);
        let cli = parse("30s", "256").unwrap();
        assert_eq!(cli.udp_log_capacity, 256);
        for invalid in ["0", "257"] {
            assert!(parse("30s", invalid).is_err(), "capacity {invalid}");
        }
    }

    // ── Boolean flags that default to true ──────────────────────────────────

    /// The boolean flags that default to true, by name.
    const ON_BY_DEFAULT: [(&str, &str); 3] = [
        ("--block_private_ip", "X_PANDA_NAIVE_BLOCK_PRIVATE_IP"),
        ("--tcp_nodelay", "X_PANDA_NAIVE_TCP_NODELAY"),
        ("--block_bittorrent", "X_PANDA_NAIVE_BLOCK_BITTORRENT"),
    ];

    /// What `cli` passes on for each of `ON_BY_DEFAULT`: `block_private_ip`
    /// to the `ServerConfig` the router is built from, `tcp_nodelay` to the
    /// `ConnConfig` target sockets are set up with, `block_bittorrent` to
    /// the `ConnConfig` the tunnels read it from.
    fn passed_on(cli: &CliArgs) -> [bool; 3] {
        let remote = NaiveConfig {
            server_port: 443,
            network: NaiveNetwork::Tcp,
            congestion_control: CongestionControl::Bbr,
        };
        let server = ServerConfig::from_remote(&remote, cli).unwrap();
        let conn = ConnConfig::from_cli(cli, 1);
        [
            server.block_private_ip,
            conn.tcp_nodelay,
            conn.block_bittorrent,
        ]
    }

    /// Parses `--node 1` and `args`.
    fn parse_flags(args: &[&str]) -> Result<CliArgs, clap::Error> {
        CliArgs::try_parse_from(["agent", "--node", "1"].iter().chain(args))
    }

    /// Each flag turns off with an explicit `false` in either spelling, and
    /// on with `true` or alone (the spelling deployed before the value could
    /// be given); the value reaches the configuration the agent runs with.
    #[test]
    fn bool_flags_turn_off_and_on_from_the_command_line() {
        for (index, (flag, _)) in ON_BY_DEFAULT.into_iter().enumerate() {
            let eq = |value: &str| format!("{flag}={value}");
            let cases: [(Vec<String>, bool); 5] = [
                (vec![flag.into()], true),
                (vec![flag.into(), "false".into()], false),
                (vec![eq("false")], false),
                (vec![flag.into(), "true".into()], true),
                (vec![eq("true")], true),
            ];
            for (args, want) in cases {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let cli = parse_flags(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
                assert_eq!(passed_on(&cli)[index], want, "{args:?}");
                // A flag before another one does not take it as its value.
                let mut before = args.clone();
                before.push("--log_mode");
                before.push("info");
                let cli = parse_flags(&before).unwrap_or_else(|e| panic!("{before:?}: {e}"));
                assert_eq!(passed_on(&cli)[index], want, "{before:?}");
                assert_eq!(cli.log_mode, "info", "{before:?}");
            }
            assert!(parse_flags(&[flag, "maybe"]).is_err(), "{flag} maybe");
        }
    }

    /// Runs the ignored test `fixture` (its full path) alone in a child
    /// process with each variable of `env` set, or removed for `None`, and
    /// fails unless it passes and prints "child ok": a test never changes
    /// this process's environment, which the others share.
    fn run_child_with_env(fixture: &str, env: &[(&str, Option<&str>)]) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", fixture, "--ignored", "--nocapture"])
            .env("NAIVE_CONFIG_CHILD", fixture)
            .stdin(std::process::Stdio::null());
        for &(name, value) in env {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("child ok"),
            "{fixture} {env:?}: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Whether this process is the child `run_child_with_env` started for
    /// `fixture`.
    fn is_child(fixture: &str) -> bool {
        std::env::var_os("NAIVE_CONFIG_CHILD").is_some_and(|name| name == fixture)
    }

    /// Each flag is on unless its variable says false, and the command line
    /// wins over the variable, in both directions. Each case runs in a child
    /// process, the only one with the variables set (or removed).
    #[test]
    fn bool_flags_from_the_environment() {
        for value in [None, Some("true"), Some("false")] {
            let env: Vec<_> = ON_BY_DEFAULT.iter().map(|(_, var)| (*var, value)).collect();
            run_child_with_env("config::tests::bool_flags_env_child", &env);
        }
    }

    #[test]
    #[ignore = "subprocess fixture for boolean flags from the environment"]
    fn bool_flags_env_child() {
        if !is_child("config::tests::bool_flags_env_child") {
            return;
        }
        for (index, (flag, var)) in ON_BY_DEFAULT.into_iter().enumerate() {
            let from_env = match std::env::var(var).ok().as_deref() {
                None | Some("true") => true,
                Some("false") => false,
                Some(other) => panic!("{var}={other:?}"),
            };
            let on = |args: &[&str]| passed_on(&parse_flags(args).unwrap())[index];
            assert_eq!(on(&[]), from_env, "{var}");
            assert!(on(&[flag]), "{flag} with {var}");
            assert!(on(&[flag, "true"]), "{flag} true with {var}");
            assert!(!on(&[flag, "false"]), "{flag} false with {var}");
            assert!(!on(&[&format!("{flag}=false")]), "{flag}=false with {var}");
        }
        println!("child ok");
    }
}
