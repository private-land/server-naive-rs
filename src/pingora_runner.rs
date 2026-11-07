//! H2 accept loop built on pingora (`pingora_proxy::http_proxy_service`).
//!
//! Pingora's `Server::run_forever()` is sync and takes ownership of the
//! calling thread, so we wrap it in `tokio::task::spawn_blocking` to expose
//! a `serve()` future that fits the rest of our async lifecycle.  When the
//! pingora server receives SIGINT/SIGTERM it cleans up its listeners and
//! returns; the surrounding cleanup in `main.rs` then runs.
//!
//! Reference: `private-land/naive-rs` `src/h2/server.rs` for the pingora
//! integration pattern.

use crate::config;
use crate::core::Server;
use crate::handler::process_h2_request_pingora;
use crate::logger::log;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use pingora::apps::HttpServerOptions;
use pingora::listeners::tls::TlsSettings;
use pingora::listeners::{TcpSocketOptions, ALPN};
use pingora::protocols::TcpKeepalive;
use pingora::proxy::{http_proxy_service, ProxyHttp, Session};
use pingora::server::configuration::ServerConf;
use pingora::server::{RunArgs, Server as PingoraServer, ShutdownSignal, ShutdownSignalWatch};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// TCP keepalive probing: detect dead peers in ~45s (3 probes × 15s) instead
/// of the OS default (~11 minutes on Linux).  Mirrors the legacy H2 path's
/// `TCP_KEEPALIVE_SECS = 15` setting.
const TCP_KEEPALIVE_IDLE_SECS: u64 = 15;
const TCP_KEEPALIVE_INTERVAL_SECS: u64 = 15;
const TCP_KEEPALIVE_COUNT: usize = 3;

/// Build the TCP socket options applied to accepted H2 connections.
///
/// Extracted as a free function so its keepalive intent is unit-testable —
/// the live behaviour cannot be observed from outside pingora's accepted
/// socket, but having an explicit `tcp_keepalive: Some(_)` is the contract
/// we want to lock in.
fn make_tcp_sock_opts() -> TcpSocketOptions {
    let mut opts = TcpSocketOptions::default();
    opts.tcp_keepalive = Some(TcpKeepalive {
        idle: Duration::from_secs(TCP_KEEPALIVE_IDLE_SECS),
        interval: Duration::from_secs(TCP_KEEPALIVE_INTERVAL_SECS),
        count: TCP_KEEPALIVE_COUNT,
        #[cfg(target_os = "linux")]
        user_timeout: Duration::from_secs(
            TCP_KEEPALIVE_IDLE_SECS + TCP_KEEPALIVE_INTERVAL_SECS * TCP_KEEPALIVE_COUNT as u64,
        ),
    });
    opts
}

/// How long pingora waits after starting graceful shutdown before forcibly
/// closing remaining connections.  The pingora default is 5 minutes, far
/// too long for our shutdown path which should be done in seconds.
const GRACE_PERIOD_SECONDS: u64 = 10;

/// Per-runtime drain budget after grace period ends.
const GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS: u64 = 5;

/// Custom shutdown watcher that ties pingora's graceful-shutdown trigger to
/// the rest of the process's `CancellationToken`.  Without this, pingora
/// installs its own SIGINT/SIGTERM handler and then calls
/// `std::process::exit(0)`, which races our main.rs cleanup (panel
/// unregister, connection drain).
struct CancelTokenShutdown(CancellationToken);

#[async_trait]
impl ShutdownSignalWatch for CancelTokenShutdown {
    async fn recv(&self) -> ShutdownSignal {
        self.0.cancelled().await;
        // We always request a graceful shutdown — the legacy server_runner
        // also did "graceful drain" before unregistering from the panel.
        ShutdownSignal::GracefulTerminate
    }
}

/// pingora `ProxyHttp` impl that delegates every CONNECT to our handler.
pub struct NaiveProxy {
    server: Arc<Server>,
}

/// Per-request context.  Naive does not stash state across pingora's
/// filter callbacks for H2 — every CONNECT is self-contained.
pub struct NaiveCtx;

#[async_trait]
impl ProxyHttp for NaiveProxy {
    type CTX = NaiveCtx;

    fn new_ctx(&self) -> Self::CTX {
        NaiveCtx
    }

    /// Intercept every downstream request.  Any non-CONNECT or
    /// authentication failure is answered with the matching status code and
    /// the request is considered handled (`Ok(true)`).  Authenticated
    /// CONNECT runs the bidirectional tunnel inline before returning.
    async fn request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> pingora::Result<bool> {
        let peer_addr = session
            .downstream_session
            .client_addr()
            .and_then(|a| a.as_inet().copied())
            .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));

        if let Err(e) =
            process_h2_request_pingora(Arc::clone(&self.server), session, peer_addr).await
        {
            log::debug!(peer = %peer_addr, error = %e, "H2-pingora request error");
        }
        Ok(true)
    }

    /// Required by `ProxyHttp` but unreachable: `request_filter` always
    /// returns `Ok(true)`, meaning the request is fully handled inside our
    /// CONNECT tunnel logic and pingora never needs an upstream peer.
    /// `unreachable!` would be the strongest signal but pingora may call
    /// this defensively on lifecycle hooks, so we return a precise error
    /// instead of crashing the worker.
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<pingora::upstreams::peer::HttpPeer>> {
        Err(pingora::Error::explain(
            pingora::ErrorType::InternalError,
            "naive proxy: upstream_peer called but request_filter handles every request",
        ))
    }
}

/// Run the Naive H2 server backed by pingora.
///
/// `cancel_token` ties pingora's shutdown trigger to the rest of the
/// process — when `cancel_token.cancel()` fires, pingora drains its
/// services and returns from `run()`, then this future resolves, then
/// `main.rs` proceeds to its own cleanup (panel unregister etc.).
///
/// We deliberately do NOT call `Server::run_forever()` even though pingora's
/// examples do: that method ends with `std::process::exit(0)`, which races
/// the cancellation cleanup in main.rs and would skip the panel unregister.
pub async fn run_h2_server_pingora(
    server: Arc<Server>,
    config: &config::ServerConfig,
    cancel_token: CancellationToken,
) -> Result<()> {
    let cert = config
        .cert
        .as_ref()
        .ok_or_else(|| anyhow!("cert required for H2 backend"))?;
    let key = config
        .key
        .as_ref()
        .ok_or_else(|| anyhow!("key required for H2 backend"))?;
    let cert_path = cert
        .to_str()
        .ok_or_else(|| anyhow!("cert path is not valid UTF-8: {}", cert.display()))?
        .to_owned();
    let key_path = key
        .to_str()
        .ok_or_else(|| anyhow!("key path is not valid UTF-8: {}", key.display()))?
        .to_owned();

    let port = config.port;
    let bind_addr = format!("[::]:{port}");

    // Override pingora's default 5-minute grace period — naive tunnels are
    // either short-lived (CONNECT) or already idle by the time we shut down,
    // and main.rs is waiting on us to finish so it can unregister from the
    // panel.  10s grace + 5s drain is the established naive-rs profile.
    let conf = ServerConf {
        grace_period_seconds: Some(GRACE_PERIOD_SECONDS),
        graceful_shutdown_timeout_seconds: Some(GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS),
        ..Default::default()
    };

    let mut pingora_server = PingoraServer::new_with_opt_and_conf(None, conf);
    pingora_server.bootstrap();

    let mut service = http_proxy_service(
        &pingora_server.configuration,
        NaiveProxy {
            server: Arc::clone(&server),
        },
    );

    // Enable CONNECT method on the embedded HTTP server.  Without this
    // pingora rejects CONNECT before our request_filter ever runs.
    if let Some(app) = service.app_logic_mut() {
        let mut opts = HttpServerOptions::default();
        opts.allow_connect_method_proxying = true;
        app.server_options = Some(opts);
    }

    let mut tls_settings =
        TlsSettings::intermediate(&cert_path, &key_path).map_err(|e| anyhow!("TLS error: {e}"))?;
    // Naive expects ALPN "h2"; H2H1 also accepts HTTP/1.1 negotiation.
    // We intentionally allow H1 so an H1 probe is answered with the same
    // 4xx error our H2 handler produces, instead of TLS-level rejection —
    // this preserves naive's "look like a normal HTTPS server" property.
    tls_settings.set_alpn(ALPN::H2H1);
    service.add_tls_with_settings(&bind_addr, Some(make_tcp_sock_opts()), tls_settings);

    pingora_server.add_service(service);

    log::info!(
        address = %bind_addr,
        tls = true,
        transport = "h2",
        backend = "pingora",
        max_connections = server.conn_config.max_connections,
        "Naive H2 server started (pingora)"
    );

    // Construct RunArgs INSIDE the closure: `Box<dyn ShutdownSignalWatch>`
    // is not `Send`, so it must not cross the spawn_blocking boundary.  The
    // CancellationToken on the other hand is Send + Sync, safe to capture.
    tokio::task::spawn_blocking(move || {
        let run_args = RunArgs {
            shutdown_signal: Box::new(CancelTokenShutdown(cancel_token)),
        };
        pingora_server.run(run_args)
    })
    .await
    .map_err(|e| anyhow!("pingora server thread panicked: {e}"))?;

    Ok(())
}

// ── Integration smoke ────────────────────────────────────────────────────────
//
// Pingora's `Server` owns its tokio runtime and exits the whole process on
// SIGTERM, which makes a true in-process integration test painful (the
// embedded runtime panics on drop if the test runtime is still active, and
// `run_forever` returns `!`).  We sidestep both by hosting pingora on a
// dedicated OS thread with its own `Runtime`, then talking to it from the
// test's tokio runtime via TLS + hyperium/h2.  The pingora thread is leaked
// at end-of-test — acceptable for a single short-lived integration run.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CongestionControl, ConnConfig, ServerConfig};
    use crate::core::hooks::{Authenticator, DirectRouter, StatsCollector};
    use crate::core::UserId;
    use rustls::pki_types::CertificateDer;
    use std::io::Write;
    use std::path::Path;
    use std::path::PathBuf;
    use std::time::Duration;
    use tempfile::NamedTempFile;

    struct AcceptAllAuth;
    impl Authenticator for AcceptAllAuth {
        fn authenticate(&self, _credential: &str) -> Option<UserId> {
            Some(1)
        }
    }

    struct NoopStats;
    impl StatsCollector for NoopStats {
        fn record_request(&self, _user_id: UserId) {}
        fn record_upload(&self, _user_id: UserId, _bytes: u64) {}
        fn record_download(&self, _user_id: UserId, _bytes: u64) {}
    }

    fn install_crypto() {
        static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        ONCE.get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    fn gen_cert_files() -> (NamedTempFile, NamedTempFile, CertificateDer<'static>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut cert_file = NamedTempFile::new().unwrap();
        cert_file.write_all(cert.pem().as_bytes()).unwrap();
        cert_file.flush().unwrap();
        let mut key_file = NamedTempFile::new().unwrap();
        key_file
            .write_all(signing_key.serialize_pem().as_bytes())
            .unwrap();
        key_file.flush().unwrap();
        let cert_der: CertificateDer<'static> = cert.into();
        (cert_file, key_file, cert_der)
    }

    fn pre_bind_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn test_conn_config() -> ConnConfig {
        ConnConfig {
            idle_timeout: Duration::from_secs(5),
            uplink_only_timeout: Duration::from_secs(2),
            downlink_only_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_secs(10),
            buffer_size: 32 * 1024,
            tcp_backlog: 1024,
            tcp_nodelay: true,
            max_connections: 4096,
            block_bittorrent: true,
        }
    }

    fn make_test_server() -> Arc<Server> {
        let dns_cache = dns_cache_rs::DnsCache::new();
        Arc::new(
            Server::builder()
                .authenticator(Arc::new(AcceptAllAuth))
                .stats(Arc::new(NoopStats))
                // Explicit DirectRouter with block_private_ip=false so the
                // test's 127.0.0.1 target is allowed through.  The
                // Server::builder default is block_private_ip=true.
                .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                .conn_config(test_conn_config())
                .dns_cache(dns_cache)
                .build(),
        )
    }

    fn make_test_server_config(port: u16, cert: &Path, key: &Path) -> ServerConfig {
        ServerConfig {
            port,
            cert: Some(cert.to_path_buf()),
            key: Some(key.to_path_buf()),
            acl_conf_file: None,
            data_dir: PathBuf::from("/tmp"),
            block_private_ip: false, // allow 127.0.0.1 target for test
            congestion_control: CongestionControl::Cubic,
        }
    }

    fn spawn_pingora(
        server: Arc<Server>,
        cfg: ServerConfig,
        cancel_token: CancellationToken,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let _ = run_h2_server_pingora(server, &cfg, cancel_token).await;
            });
        })
    }

    async fn wait_for_port(port: u16, timeout: Duration) {
        let start = std::time::Instant::now();
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return;
            }
            if start.elapsed() > timeout {
                panic!("pingora port {port} did not start listening within {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Integration smoke: TLS + H2 client opens a CONNECT stream against a
    /// real pingora server and asserts the 200 response + Padding header.
    /// Does NOT exercise the body-relay tunnel (upstream `127.0.0.1:1` is
    /// expected to fail connect; the handler logs and tears down).
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_connect_returns_200_with_padding() {
        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let server = make_test_server();
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());

        // Local cancel_token: leaked by the spawned pingora thread on
        // test exit; we don't fire it, so pingora keeps running until the
        // test process tears it down.
        let cancel = CancellationToken::new();
        let _pingora_thread = spawn_pingora(server, cfg, cancel);
        wait_for_port(port, Duration::from_secs(10)).await;

        // TLS client config trusting our self-signed cert, with ALPN h2.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));

        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.expect("tls");

        let (mut h2_client, conn) = h2::client::handshake(tls).await.expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("127.0.0.1:1") // refuses fast; we only assert the 200 here
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") // any non-empty value
            .header("proxy-authorization", "Basic dXNlcjp1dWlk") // user:uuid; AcceptAllAuth ok
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = h2_client.send_request(req, false).expect("send_request");

        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");

        assert_eq!(
            resp.status(),
            http::StatusCode::OK,
            "CONNECT must receive 200 OK"
        );
        assert!(
            resp.headers().contains_key("padding"),
            "200 response must carry naive Padding header"
        );

        // Cleanly close from client side so the bridge stops polling
        // read_body_or_idle and the handler can return promptly.
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
        let _ = h2_client; // drop
                           // The pingora thread is intentionally leaked here — the cancel_token
                           // we passed in is never fired, so pingora keeps running.  Process
                           // teardown reaps the thread.
    }

    /// Connection logs end to end: real pingora, an h2 client from
    /// 127.0.0.1 through the dual-stack `[::]` listener, one echo round
    /// trip. The client address is logged as plain IPv4 and the credential
    /// never appears. Events go through the sink straight to the output, so
    /// no tracing subscriber is involved (pingora runs on its own runtime).
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_connect_logs_user_source_and_target() {
        use crate::logging::{start_log_worker, MemoryOutput, UdpLogPolicy};
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const UUID: &str = "00000000-test-uuid-not-logged";
        struct OnlyUuid;
        impl Authenticator for OnlyUuid {
            fn authenticate(&self, credential: &str) -> Option<UserId> {
                (credential == UUID).then_some(42)
            }
        }

        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 1024).unwrap();
        let dns_cache = dns_cache_rs::DnsCache::new();
        let server = Arc::new(
            Server::builder()
                .authenticator(Arc::new(OnlyUuid))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                .conn_config(test_conn_config())
                .dns_cache(dns_cache)
                .connection_log_sink(writer.connection_sink(true, UdpLogPolicy::default()))
                .build(),
        );
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());
        let cancel = CancellationToken::new();
        let _pingora_thread = spawn_pingora(server, cfg, cancel);
        wait_for_port(port, Duration::from_secs(10)).await;

        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let client_port = tcp.local_addr().unwrap().port();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.expect("tls");
        let (mut h2_client, conn) = h2::client::handshake(tls).await.expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let credential = base64::engine::general_purpose::STANDARD.encode(format!("user:{UUID}"));
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("127.0.0.1:{echo_port}"))
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .header("proxy-authorization", format!("Basic {credential}"))
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = h2_client.send_request(req, false).expect("send_request");
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");
        assert_eq!(resp.status(), http::StatusCode::OK);

        // Naive padding frames, the first 8 each way: [2B length]
        // [1B padding length][data][padding]. The echo may come back split
        // over several frames.
        send_stream
            .send_data(
                bytes::Bytes::from_static(&[0, 4, 0, b'p', b'i', b'n', b'g']),
                false,
            )
            .expect("send ping");
        let mut body = resp.into_body();
        let mut received = Vec::new();
        let mut echoed = Vec::new();
        while echoed.len() < 4 {
            if received.len() >= 3 {
                let len = usize::from(u16::from_be_bytes([received[0], received[1]]));
                let frame = 3 + len + usize::from(received[2]);
                if received.len() >= frame {
                    echoed.extend_from_slice(&received[3..3 + len]);
                    received.drain(..frame);
                    continue;
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("echo timeout")
                .expect("tunnel closed before the echo")
                .expect("body error");
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(echoed, b"ping");
        let _ = send_stream.send_data(bytes::Bytes::new(), true);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !output.text().contains("client target connected") {
            assert!(std::time::Instant::now() < deadline, "no connection event");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(guard);
        let text = output.text();
        let events: Vec<_> = text
            .lines()
            .filter(|line| line.contains("client target connected"))
            .collect();
        assert_eq!(events.len(), 1, "{text}");
        for field in [
            "user_id=42 ".to_owned(),
            format!("peer=127.0.0.1:{client_port} "),
            "transport=\"h2\" ".to_owned(),
            "protocol=\"tcp\" ".to_owned(),
            "target_ip=127.0.0.1 ".to_owned(),
        ] {
            assert!(events[0].contains(&field), "no {field:?} in {}", events[0]);
        }
        assert!(
            events[0].ends_with(&format!(" target_port={echo_port}")),
            "{}",
            events[0]
        );
        assert!(!text.contains(UUID), "{text}");
        assert!(!text.contains(&credential), "{text}");
    }

    /// UDP-over-TCP end to end: the magic address is accepted without being
    /// routed (this router rejects every CONNECT target), and a datagram,
    /// routed as UDP, comes back through the padded H2 stream.
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_uot_round_trip() {
        use crate::core::hooks::{OutboundRouter, OutboundType};
        use crate::core::Address;

        struct UdpOnly(Address);
        #[async_trait]
        impl OutboundRouter for UdpOnly {
            async fn route(&self, _addr: &Address) -> OutboundType {
                OutboundType::Reject
            }
            async fn route_udp(&self, addr: &Address) -> OutboundType {
                if *addr != self.0 {
                    return OutboundType::Reject;
                }
                OutboundType::Direct {
                    resolved: None,
                    dialer: None,
                }
            }
        }

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let dns_cache = dns_cache_rs::DnsCache::new();
        let server = Arc::new(
            Server::builder()
                .authenticator(Arc::new(AcceptAllAuth))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(UdpOnly(Address::IPv4([127, 0, 0, 1], echo_port))))
                .conn_config(test_conn_config())
                .dns_cache(dns_cache)
                .build(),
        );
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());
        let _pingora_thread = spawn_pingora(server, cfg, CancellationToken::new());
        wait_for_port(port, Duration::from_secs(10)).await;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.expect("tls");
        let (mut h2_client, conn) = h2::client::handshake(tls).await.expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("sp.v2.udp-over-tcp.arpa:0")
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .header("proxy-authorization", "Basic dXNlcjp1dWlk")
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = h2_client.send_request(req, false).expect("send_request");
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");
        assert_eq!(resp.status(), http::StatusCode::OK);

        // v2 request (per-packet mode), then one datagram to the echo, in
        // one naive padding frame: [2B length][1B padding length][data].
        let mut data = vec![0x00, 0x01, 127, 0, 0, 1];
        data.extend_from_slice(&echo_port.to_be_bytes());
        data.extend_from_slice(&[0x00, 127, 0, 0, 1]);
        data.extend_from_slice(&echo_port.to_be_bytes());
        data.extend_from_slice(&[0, 4]);
        data.extend_from_slice(b"ping");
        let mut frame = (data.len() as u16).to_be_bytes().to_vec();
        frame.push(0);
        frame.extend_from_slice(&data);
        send_stream
            .send_data(bytes::Bytes::from(frame), false)
            .expect("send datagram");

        // The reply: [0x00][127.0.0.1][port][2B length]["ping"], maybe
        // split over several padding frames.
        let mut body = resp.into_body();
        let mut received = Vec::new();
        let mut reply = Vec::new();
        while reply.len() < 13 {
            if received.len() >= 3 {
                let len = usize::from(u16::from_be_bytes([received[0], received[1]]));
                let frame = 3 + len + usize::from(received[2]);
                if received.len() >= frame {
                    reply.extend_from_slice(&received[3..3 + len]);
                    received.drain(..frame);
                    continue;
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("reply timeout")
                .expect("tunnel closed before the reply")
                .expect("body error");
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        let mut expected = vec![0x00, 127, 0, 0, 1];
        expected.extend_from_slice(&echo_port.to_be_bytes());
        expected.extend_from_slice(&[0, 4]);
        expected.extend_from_slice(b"ping");
        assert_eq!(reply, expected);
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    }

    /// One naive frame of `data`: padded (`[2B length][1B padding length]
    /// [data]`, no padding) for a stream's first eight, raw after.
    fn naive_frame(sent: &mut usize, data: &[u8]) -> bytes::Bytes {
        *sent += 1;
        if *sent > 8 {
            return bytes::Bytes::copy_from_slice(data);
        }
        let mut frame = (data.len() as u16).to_be_bytes().to_vec();
        frame.push(0);
        frame.extend_from_slice(data);
        bytes::Bytes::from(frame)
    }

    /// The bytes the response body brings before it ends (END_STREAM or a
    /// reset), or `None` if it has not ended within `limit`.
    async fn body_until_end(body: &mut h2::RecvStream, limit: Duration) -> Option<usize> {
        let end = async {
            let mut received = 0;
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                received += chunk.len();
            }
            received
        };
        tokio::time::timeout(limit, end).await.ok()
    }

    /// BitTorrent blocking (on by default) through the H2 server: a TCP
    /// tunnel that starts with the BitTorrent handshake ends, the target
    /// having echoed nothing; a UoT tunnel whose first datagram is a DHT
    /// ping sends nothing out and gets nothing back, and stays for as long
    /// as the client keeps sending, past the idle timeout, then ends once
    /// it stops. The connection goes on: a new tunnel relays.
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_bittorrent_is_blocked_and_the_connection_goes_on() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let node = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_port = node.local_addr().unwrap().port();

        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let idle = Duration::from_secs(1);
        let dns_cache = dns_cache_rs::DnsCache::new();
        let server = Arc::new(
            Server::builder()
                .authenticator(Arc::new(AcceptAllAuth))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                .conn_config(ConnConfig {
                    idle_timeout: idle,
                    ..test_conn_config()
                })
                .dns_cache(dns_cache)
                .build(),
        );
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());
        let _pingora_thread = spawn_pingora(server, cfg, CancellationToken::new());
        wait_for_port(port, Duration::from_secs(10)).await;
        let mut client = h2_client(port, cert_der).await;

        // TCP: the handshake.
        let (mut body, mut send) = h2_connect(&mut client, echo_port).await;
        let mut sent = 0;
        let handshake = b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\x05";
        send.send_data(naive_frame(&mut sent, handshake), false)
            .unwrap();
        let echoed = body_until_end(&mut body, Duration::from_secs(5))
            .await
            .expect("the tunnel that sent the handshake went on");
        assert_eq!(echoed, 0, "the target echoed the handshake");

        // UoT, per-packet: a DHT ping first.
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("sp.v2.udp-over-tcp.arpa:0")
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .header("proxy-authorization", "Basic dXNlcjp1dWlk")
            .body(())
            .unwrap();
        let mut ready = client.clone().ready().await.expect("h2 ready");
        let (resp, mut send) = ready.send_request(req, false).expect("send_request");
        let resp = tokio::time::timeout(Duration::from_secs(5), resp)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut body = resp.into_body();
        let to_node = |payload: &[u8]| {
            let mut datagram = vec![0x00, 127, 0, 0, 1];
            datagram.extend_from_slice(&node_port.to_be_bytes());
            datagram.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            datagram.extend_from_slice(payload);
            datagram
        };
        let mut sent = 0;
        let mut first = vec![0x00, 0x01, 127, 0, 0, 1];
        first.extend_from_slice(&node_port.to_be_bytes());
        first.extend(to_node(b"d1:ad2:id20:\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11e1:q4:ping1:t2:aa1:y1:qe"));
        send.send_data(naive_frame(&mut sent, &first), false)
            .unwrap();
        let sending = tokio::time::Instant::now();
        while sending.elapsed() < idle + idle / 2 {
            send.send_data(naive_frame(&mut sent, &to_node(b"more")), false)
                .unwrap();
            assert_eq!(
                body_until_end(&mut body, Duration::from_millis(100)).await,
                None,
                "the blocked tunnel answered or ended"
            );
        }
        assert_eq!(
            body_until_end(&mut body, 3 * idle).await,
            Some(0),
            "the blocked tunnel did not idle out"
        );
        let mut buf = [0u8; 256];
        assert!(node.try_recv_from(&mut buf).is_err(), "a datagram went out");

        // The connection goes on.
        let (mut body, mut send) = h2_connect(&mut client, echo_port).await;
        let mut sent = 0;
        send.send_data(naive_frame(&mut sent, b"ping"), false)
            .unwrap();
        let mut received = Vec::new();
        while received.len() < 7 {
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("no echo")
                .expect("the new tunnel ended")
                .expect("body error");
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(&received[3..7], b"ping");
    }

    /// An h2 client of a server on `port` trusting `cert_der`, with a large
    /// connection window so one stream it stops reading cannot starve the
    /// others.
    async fn h2_client(
        port: u16,
        cert_der: CertificateDer<'static>,
    ) -> h2::client::SendRequest<bytes::Bytes> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.expect("tls");
        let (client, conn) = h2::client::Builder::new()
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(tls)
            .await
            .expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
    }

    /// Opens a CONNECT tunnel to `127.0.0.1:{target_port}` and requires 200.
    async fn h2_connect(
        client: &mut h2::client::SendRequest<bytes::Bytes>,
        target_port: u16,
    ) -> (h2::RecvStream, h2::SendStream<bytes::Bytes>) {
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("127.0.0.1:{target_port}"))
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .header("proxy-authorization", "Basic dXNlcjp1dWlk")
            .body(())
            .unwrap();
        let client = client.clone().ready().await.expect("h2 ready");
        let mut client = client;
        let (resp_fut, send_stream) = client.send_request(req, false).expect("send_request");
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");
        assert_eq!(resp.status(), http::StatusCode::OK);
        (resp.into_body(), send_stream)
    }

    /// Waits for the server to reset (release) the stream of `send_stream`.
    async fn stream_reset(
        send_stream: &mut h2::SendStream<bytes::Bytes>,
        limit: Duration,
    ) -> Option<h2::Reason> {
        tokio::time::timeout(limit, std::future::poll_fn(|cx| send_stream.poll_reset(cx)))
            .await
            .ok()
            .map(|reason| reason.expect("poll_reset"))
    }

    /// How a test target ends its side after writing.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum TargetEnd {
        /// Close the connection.
        Close,
        /// Keep it open, reading.
        Hold,
        /// Shut down its sending side only, and report what it reads.
        HalfClose,
    }

    /// A target that writes `data` to each connection, then ends as `end`
    /// says. With `HalfClose`, what it reads comes through the receiver.
    async fn spawn_writing_target(
        data: &'static [u8],
        end: TargetEnd,
    ) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (read_tx, read_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let read_tx = read_tx.clone();
                tokio::spawn(async move {
                    let _ = stream.write_all(data).await;
                    if end == TargetEnd::Close {
                        return;
                    }
                    if end == TargetEnd::HalfClose {
                        let _ = stream.shutdown().await;
                    }
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let _ = read_tx.send(buf[..n].to_vec());
                    }
                });
            }
        });
        (port, read_rx)
    }

    /// Reads naive padding frames (`[2B length][1B padding length][data]
    /// [padding]`, the first 8 each way) from `body` until `len` payload
    /// bytes have arrived, releasing the window as it goes. Returns them.
    async fn read_padded(body: &mut h2::RecvStream, len: usize) -> Vec<u8> {
        let mut received = Vec::new();
        let mut payload = Vec::new();
        while payload.len() < len {
            if received.len() >= 3 {
                let data = usize::from(u16::from_be_bytes([received[0], received[1]]));
                let frame = 3 + data + usize::from(received[2]);
                if received.len() >= frame {
                    payload.extend_from_slice(&received[3..3 + data]);
                    received.drain(..frame);
                    continue;
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("no data")
                .expect("response ended early")
                .expect("body error");
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        payload
    }

    /// A tunnel that ends while its client keeps the sending side open (and
    /// keeps reading) ends the response and releases the stream at once,
    /// instead of the request waiting for an END_STREAM the client may never
    /// send: ended by a kick, also after the target shut down its sending
    /// side (the client's upload still reaches it until then), or by the
    /// relay's idle timeout once the target has closed.
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_tunnel_end_releases_a_stream_the_client_keeps_open() {
        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let server = make_test_server();
        let conn_manager = server.conn_manager.clone();
        let idle = server.conn_config.idle_timeout;
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());
        let _pingora_thread = spawn_pingora(server, cfg, CancellationToken::new());
        wait_for_port(port, Duration::from_secs(10)).await;
        let mut client = h2_client(port, cert_der).await;

        for end in [TargetEnd::Hold, TargetEnd::HalfClose, TargetEnd::Close] {
            let (target, mut target_read) = spawn_writing_target(b"bye", end).await;
            let (mut body, mut send_stream) = h2_connect(&mut client, target).await;
            assert_eq!(read_padded(&mut body, 3).await, b"bye", "{end:?}");
            if end == TargetEnd::HalfClose {
                // The response ends (an empty END_STREAM frame may come
                // first), and the upload still reaches the target.
                while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
                    .await
                    .expect("response did not end")
                {
                    let chunk = chunk.expect("body error");
                    assert!(chunk.is_empty(), "{end:?}: {chunk:?}");
                }
                send_stream
                    .send_data(
                        bytes::Bytes::from_static(&[0, 4, 0, b'p', b'i', b'n', b'g']),
                        false,
                    )
                    .expect("send ping");
                let mut uploaded = Vec::new();
                while uploaded.len() < 4 {
                    let chunk = tokio::time::timeout(Duration::from_secs(5), target_read.recv())
                        .await
                        .expect("the upload did not reach the target")
                        .expect("target gone");
                    uploaded.extend_from_slice(&chunk);
                }
                assert_eq!(uploaded, b"ping", "{end:?}");
            }
            let limit = if end == TargetEnd::Close {
                idle + Duration::from_secs(3)
            } else {
                assert_eq!(conn_manager.kick_stale(1, |_| false), 1, "{end:?}");
                Duration::from_secs(3)
            };
            // Keep reading, never finishing the request.
            let drain = async {
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                std::future::pending::<()>().await
            };
            let reason = tokio::select! {
                reason = stream_reset(&mut send_stream, limit) => reason,
                () = drain => unreachable!(),
            };
            assert_eq!(reason, Some(h2::Reason::NO_ERROR), "{end:?}");
        }
    }

    /// A client that stops reading cannot hold its stream once the tunnel
    /// is kicked: after the shutdown bound the stream is reset with an error
    /// (its response was cut short), and the connection's other streams
    /// carry on.
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_kick_releases_a_stream_the_client_stopped_reading() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        static FLOOD: [u8; 4 * 1024 * 1024] = [0u8; 4 * 1024 * 1024];
        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let server = make_test_server();
        let conn_manager = server.conn_manager.clone();
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());
        let _pingora_thread = spawn_pingora(server, cfg, CancellationToken::new());
        wait_for_port(port, Duration::from_secs(10)).await;

        let (flood, _) = spawn_writing_target(&FLOOD, TargetEnd::Hold).await;
        let mut client = h2_client(port, cert_der).await;
        let (mut body, mut send_stream) = h2_connect(&mut client, flood).await;
        // Take a whole stream window without releasing it: the server can
        // send nothing more, and the bridge's response write blocks.
        let mut taken = 0;
        while taken < 65_535 {
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("the window did not fill")
                .expect("response ended early")
                .expect("body error");
            taken += chunk.len();
        }
        assert_eq!(conn_manager.kick_stale(1, |_| false), 1);
        // An error reset: the response was cut short, not ended.
        let reason = stream_reset(&mut send_stream, Duration::from_secs(20)).await;
        assert_eq!(reason, Some(h2::Reason::INTERNAL_ERROR));
        drop(body);

        // Another tunnel on the same connection still works.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let (mut body, mut send_stream) = h2_connect(&mut client, echo_port).await;
        send_stream
            .send_data(
                bytes::Bytes::from_static(&[0, 4, 0, b'p', b'i', b'n', b'g']),
                false,
            )
            .expect("send ping");
        assert_eq!(read_padded(&mut body, 4).await, b"ping");
    }

    // ── Revocation, end to end ───────────────────────────────────────────
    //
    // A real NaiveUserManager behind the server, updated the way panel-core
    // updates it (install the list, then call `on_user_diff` with the diff),
    // with the callback main.rs installs.

    /// How a test revokes user 1's credential.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Revocation {
        /// The panel removes the user.
        Removed,
        /// The user's UUID changes.
        UuidChanged,
        /// The panel removes the user and adds it back, with the same UUID,
        /// in one update.
        RemovedAndReadded,
    }

    const UUID_A: &str = "00000000-0000-4000-8000-00000000000a";
    const UUID_A2: &str = "00000000-0000-4000-8000-0000000000a2";
    const UUID_B: &str = "00000000-0000-4000-8000-00000000000b";

    fn panel_user(id: i64, uuid: &str) -> panel_core::User {
        panel_core::User {
            id,
            uuid: uuid.to_string(),
        }
    }

    /// A pingora server authenticating against `users`, routing direct to
    /// loopback targets (TCP and UDP), with an idle timeout far beyond the
    /// tests' waits: a tunnel that ends within them was kicked.
    fn spawn_revocable_server(
        users: &Arc<crate::business::NaiveUserManager>,
        port: u16,
        cert: &Path,
        key: &Path,
    ) -> (Arc<Server>, Arc<dyn Fn(panel_core::UserDiff) + Send + Sync>) {
        use crate::business::{revocation_kicker, NaiveAuthenticator};
        let auth: Arc<dyn Authenticator> = Arc::new(NaiveAuthenticator(Arc::clone(users)));
        let dns_cache = dns_cache_rs::DnsCache::new();
        let server = Arc::new(
            Server::builder()
                .authenticator(Arc::clone(&auth))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                .conn_config(ConnConfig {
                    idle_timeout: Duration::from_secs(120),
                    ..test_conn_config()
                })
                .dns_cache(dns_cache)
                .build(),
        );
        let kick = revocation_kicker(server.conn_manager.clone(), auth);
        let cfg = make_test_server_config(port, cert, key);
        let _pingora_thread = spawn_pingora(Arc::clone(&server), cfg, CancellationToken::new());
        (server, kick)
    }

    /// A TCP target that echoes every connection.
    async fn spawn_tcp_echo() -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// A UDP target that echoes every datagram.
    async fn spawn_udp_echo() -> u16 {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        port
    }

    /// A CONNECT to `authority` as the user of `uuid`; the response status,
    /// and the tunnel's streams.
    async fn connect_as(
        client: &h2::client::SendRequest<bytes::Bytes>,
        authority: &str,
        uuid: &str,
    ) -> (
        http::StatusCode,
        h2::RecvStream,
        h2::SendStream<bytes::Bytes>,
    ) {
        use base64::Engine as _;
        let credential = base64::engine::general_purpose::STANDARD.encode(format!("user:{uuid}"));
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(authority)
            .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .header("proxy-authorization", format!("Basic {credential}"))
            .body(())
            .unwrap();
        let mut client = client.clone().ready().await.expect("h2 ready");
        let (resp_fut, send_stream) = client.send_request(req, false).expect("send_request");
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("recv_response timeout")
            .expect("recv_response error");
        (resp.status(), resp.into_body(), send_stream)
    }

    /// An open TCP tunnel to an echo target.
    struct TcpTunnel {
        body: h2::RecvStream,
        send: h2::SendStream<bytes::Bytes>,
    }

    impl TcpTunnel {
        /// Opens one as the user of `uuid`, and checks it relays.
        async fn open(
            client: &h2::client::SendRequest<bytes::Bytes>,
            echo_port: u16,
            uuid: &str,
        ) -> Self {
            let (status, body, send) =
                connect_as(client, &format!("127.0.0.1:{echo_port}"), uuid).await;
            assert_eq!(status, http::StatusCode::OK);
            let mut tunnel = Self { body, send };
            tunnel.round_trip().await;
            tunnel
        }

        /// One echo round trip (in a naive padding frame).
        async fn round_trip(&mut self) {
            self.send
                .send_data(
                    bytes::Bytes::from_static(&[0, 4, 0, b'p', b'i', b'n', b'g']),
                    false,
                )
                .expect("send ping");
            assert_eq!(read_padded(&mut self.body, 4).await, b"ping");
        }
    }

    /// Opens a UoT tunnel (v2, per-packet) as the user of `uuid`, and checks
    /// one datagram comes back from the echo.
    async fn open_uot(
        client: &h2::client::SendRequest<bytes::Bytes>,
        udp_echo_port: u16,
        uuid: &str,
    ) -> (h2::RecvStream, h2::SendStream<bytes::Bytes>) {
        let (status, mut body, mut send) =
            connect_as(client, "sp.v2.udp-over-tcp.arpa:0", uuid).await;
        assert_eq!(status, http::StatusCode::OK);
        let port = udp_echo_port.to_be_bytes();
        let mut data = vec![0x00, 0x01, 127, 0, 0, 1, port[0], port[1]];
        data.extend_from_slice(&[0x00, 127, 0, 0, 1, port[0], port[1], 0, 4]);
        data.extend_from_slice(b"ping");
        let mut frame = (data.len() as u16).to_be_bytes().to_vec();
        frame.push(0);
        frame.extend_from_slice(&data);
        send.send_data(bytes::Bytes::from(frame), false)
            .expect("send datagram");
        let mut expected = vec![0x00, 127, 0, 0, 1, port[0], port[1], 0, 4];
        expected.extend_from_slice(b"ping");
        assert_eq!(read_padded(&mut body, expected.len()).await, expected);
        (body, send)
    }

    /// Whether the response of a tunnel ends (or its stream is reset)
    /// within `limit`, the client still reading and never finishing its
    /// request.
    async fn ends_within(body: &mut h2::RecvStream, limit: Duration) -> bool {
        let end = async {
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
        };
        tokio::time::timeout(limit, end).await.is_ok()
    }

    /// Waits until `count` tunnels are registered.
    async fn wait_for_tunnels(server: &Server, count: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while server.conn_manager.connection_count() != count {
            assert!(
                std::time::Instant::now() < deadline,
                "{} tunnels registered, not {count}",
                server.conn_manager.connection_count()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Revoking user 1 (as `revocation` says) ends its established, idle
    /// tunnels, TCP and UDP-over-TCP, at once; user 2's tunnel stays. A
    /// tunnel user 1 opens after the renewal, before the kick runs, survives
    /// that late kick and a repeated one; the revoked credential no longer
    /// opens tunnels.
    async fn revocation_ends_only_the_revoked_tunnels(revocation: Revocation) {
        install_crypto();
        let (cert_file, key_file, cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let users = Arc::new(crate::business::NaiveUserManager::new(|uuid: &str| {
            uuid.to_string()
        }));
        users
            .init(&[panel_user(1, UUID_A), panel_user(2, UUID_B)])
            .unwrap();
        let (server, kick) =
            spawn_revocable_server(&users, port, cert_file.path(), key_file.path());
        wait_for_port(port, Duration::from_secs(10)).await;
        let echo = spawn_tcp_echo().await;
        let udp_echo = spawn_udp_echo().await;
        let client_a = h2_client(port, cert_der.clone()).await;
        let client_b = h2_client(port, cert_der).await;

        let mut a_tcp = TcpTunnel::open(&client_a, echo, UUID_A).await;
        let (mut a_uot, _a_uot_send) = open_uot(&client_a, udp_echo, UUID_A).await;
        let mut b_tcp = TcpTunnel::open(&client_b, echo, UUID_B).await;
        wait_for_tunnels(&server, 3).await;
        // Idle: nothing in flight on any tunnel.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The update is installed; its kick has not run yet.
        let (diff, renewed_uuid) = match revocation {
            Revocation::Removed => (users.update(&[panel_user(2, UUID_B)]), UUID_A),
            Revocation::UuidChanged => (
                users.update(&[panel_user(1, UUID_A2), panel_user(2, UUID_B)]),
                UUID_A2,
            ),
            Revocation::RemovedAndReadded => (
                users.update_with_removals(&[panel_user(1, UUID_A), panel_user(2, UUID_B)], &[1]),
                UUID_A,
            ),
        };
        let diff = diff.unwrap();
        assert_eq!(diff.revoked_ids, [1], "{revocation:?}");
        if revocation != Revocation::RemovedAndReadded {
            let (status, _, _) = connect_as(&client_a, &format!("127.0.0.1:{echo}"), UUID_A).await;
            assert_eq!(
                status,
                http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "{revocation:?}"
            );
        }
        if revocation == Revocation::Removed {
            // Renewed: back with its UUID, in a later update that revokes
            // nothing (so it has no kick of its own).
            let readded = users
                .update(&[panel_user(1, UUID_A), panel_user(2, UUID_B)])
                .unwrap();
            assert!(readded.revoked_ids.is_empty());
        }
        let mut a_renewed = TcpTunnel::open(&client_a, echo, renewed_uuid).await;

        // The kick runs late, after the renewed tunnel registered.
        kick(diff.clone());
        assert!(
            ends_within(&mut a_tcp.body, Duration::from_secs(5)).await,
            "{revocation:?}: the idle TCP tunnel went on"
        );
        assert!(
            ends_within(&mut a_uot, Duration::from_secs(5)).await,
            "{revocation:?}: the idle UoT tunnel went on"
        );
        wait_for_tunnels(&server, 2).await;
        b_tcp.round_trip().await;
        a_renewed.round_trip().await;

        // The same kick again changes nothing.
        kick(diff);
        b_tcp.round_trip().await;
        a_renewed.round_trip().await;
        assert!(!ends_within(&mut a_renewed.body, Duration::from_millis(200)).await);
        assert!(!ends_within(&mut b_tcp.body, Duration::from_millis(200)).await);
        assert_eq!(server.conn_manager.connection_count(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_removing_a_user_ends_its_idle_tunnels() {
        revocation_ends_only_the_revoked_tunnels(Revocation::Removed).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_changing_a_uuid_ends_the_old_credentials_idle_tunnels() {
        revocation_ends_only_the_revoked_tunnels(Revocation::UuidChanged).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_h2_removing_and_readding_a_user_with_its_uuid_ends_its_idle_tunnels() {
        revocation_ends_only_the_revoked_tunnels(Revocation::RemovedAndReadded).await;
    }

    /// #3: TCP keepalive must be explicitly set so dead peers are detected
    /// in ~45s (3 × 15s) instead of the OS default (~11 minutes on Linux).
    #[test]
    fn tcp_sock_opts_set_keepalive() {
        let opts = make_tcp_sock_opts();
        let ka = opts.tcp_keepalive.expect("tcp_keepalive must be Some");
        assert_eq!(ka.idle, Duration::from_secs(15));
        assert_eq!(ka.interval, Duration::from_secs(15));
        assert_eq!(ka.count, 3);
    }

    /// Verifies the graceful shutdown wiring: firing the CancellationToken
    /// must make pingora `run()` return (instead of `process::exit(0)` from
    /// `run_forever()`), so main.rs can run its panel-unregister cleanup.
    #[tokio::test(flavor = "multi_thread")]
    async fn pingora_graceful_shutdown_via_cancel_token() {
        install_crypto();
        let (cert_file, key_file, _cert_der) = gen_cert_files();
        let port = pre_bind_port();
        let server = make_test_server();
        let cfg = make_test_server_config(port, cert_file.path(), key_file.path());

        let cancel = CancellationToken::new();
        let pingora_thread = spawn_pingora(server, cfg, cancel.clone());
        wait_for_port(port, Duration::from_secs(10)).await;

        // Trigger our graceful shutdown signal.
        cancel.cancel();

        // The pingora OS thread must exit within a reasonable window.
        // Use spawn_blocking to await the join handle without blocking the
        // tokio worker.
        let join_result = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::task::spawn_blocking(move || pingora_thread.join()),
        )
        .await;

        match join_result {
            Ok(Ok(Ok(()))) => {
                // pingora thread exited cleanly — the CancelTokenShutdown
                // watcher delivered ShutdownSignal::GracefulTerminate and
                // run() returned (i.e., we are NOT in run_forever's
                // process::exit path).
            }
            Ok(Ok(Err(_panic))) => panic!("pingora thread panicked during shutdown"),
            Ok(Err(_join)) => panic!("spawn_blocking join failed"),
            Err(_elapsed) => panic!(
                "pingora did not shut down within 20s of cancel_token — \
                 run_forever's process::exit(0) is likely still being used \
                 or the custom ShutdownSignalWatch did not wire correctly"
            ),
        }
    }
}
