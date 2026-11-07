//! H3/QUIC accept loop built on tokio-quiche.
//!
//! `run_h3_server_quiche` is the entry called from `main.rs` when the node
//! is configured for UDP/H3.  Pairs with `transport::quiche_stream` for the
//! per-stream `AsyncRead`/`AsyncWrite` adapters and with
//! `handler::process_h3_request_quiche` for naive-protocol CONNECT handling.

use crate::config;
use crate::core::Server;
use crate::handler::process_h3_request_quiche;
use crate::logger::log;
use crate::transport::quiche_tls::QuicheTlsPaths;
use anyhow::Result;
use futures_util::{SinkExt as _, StreamExt};
use quiche::h3::Header;
use std::sync::Arc;
use tokio_quiche::http3::driver::{IncomingH3Headers, OutboundFrame, ServerH3Event};
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::settings::QuicSettings;
use tokio_quiche::QuicConnectionStream;

/// Bind a UDP socket to a tokio-quiche HTTP/3 listener.  Returns the
/// `QuicConnectionStream` for the bound socket; each `next().await` yields one
/// accepted (handshake-complete) QUIC connection.
pub fn bind_h3_listener(
    socket: tokio::net::UdpSocket,
    settings: QuicSettings,
    tls: &QuicheTlsPaths,
) -> Result<QuicConnectionStream<DefaultMetrics>> {
    use tokio_quiche::settings::{CertificateKind, ConnectionParams, Hooks, TlsCertificatePaths};

    let tls_paths = TlsCertificatePaths {
        cert: tls.cert(),
        private_key: tls.private_key(),
        kind: CertificateKind::X509,
    };
    let params = ConnectionParams::new_server(settings, tls_paths, Hooks::default());

    let listeners = tokio_quiche::listen([socket], params, DefaultMetrics)
        .map_err(|e| anyhow::anyhow!("tokio_quiche::listen failed: {e}"))?;

    listeners
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("tokio_quiche::listen returned no listener"))
}

/// Build the per-connection HTTP/3 driver settings.
///
/// NaiveProxy uses HTTP CONNECT tunneling, which requires
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL=1` (RFC 9220).  Cronet/sing-box clients
/// open the first CONNECT stream before the server's SETTINGS arrive
/// (succeeds) but refuse all subsequent CONNECT streams once SETTINGS is
/// processed and the flag is absent — exactly the bug that broke multi-thread
/// speed tests in the legacy quinn path (v0.1.2 fix).  We carry that lesson
/// forward here.
///
#[allow(dead_code)]
pub fn make_h3_settings() -> Http3Settings {
    Http3Settings {
        enable_extended_connect: true,
        ..Default::default()
    }
}

/// Send a minimal `200 OK` response on the CONNECT stream described by
/// `headers`.  The full handler (auth, padding, routing, relay) gets layered
/// on top of this in later steps.
///
/// The empty-body+fin frame after the headers is required: without it the
/// frame_sender drop terminates the stream as RemoteTerminate / CANCELLED
/// and the client never sees the headers.
#[allow(dead_code)]
pub async fn respond_200_to_connect(headers: IncomingH3Headers) {
    use tokio_quiche::buf_factory::BufFactory;
    use tokio_quiche::quiche::BufFactory as _;

    let IncomingH3Headers {
        send: mut frame_sender,
        ..
    } = headers;
    let response = vec![Header::new(b":status", b"200")];
    if frame_sender
        .send(OutboundFrame::Headers(response, None))
        .await
        .is_err()
    {
        return;
    }
    let empty = BufFactory::buf_from_slice(&[]);
    let _ = frame_sender.send(OutboundFrame::Body(empty, true)).await;
}

/// QUIC connection idle timeout — generous to survive cronet's
/// keep-alive cadence on long-lived tunnels.
const QUIC_MAX_IDLE_TIMEOUT_SECS: u64 = 120;

/// Per-connection flow-control window (~16 MB) — speedtest single-stream
/// uses one CONNECT and benefits from a large window.
const QUIC_INITIAL_MAX_DATA: u64 = 16 * 1024 * 1024;

/// Per-stream flow-control window (~2 MB local / 2 MB remote).
const QUIC_INITIAL_MAX_STREAM_DATA: u64 = 2 * 1024 * 1024;

/// Per-connection ceiling on concurrent bidirectional streams.  sing-box
/// uses `1 << 60`; we mirror it (well under QUIC VarInt's 2^62 ceiling).
/// Going to `u64::MAX` overflows VarInt on the wire and aborts the
/// handshake with "illegal value" — caught the hard way during PoC dev.
const QUIC_MAX_BIDI_STREAMS: u64 = 1u64 << 60;

/// Per-connection ceiling on unidirectional streams.  Only used by H3 for
/// the control stream + QPACK encoder/decoder streams; 256 is generous.
const QUIC_MAX_UNI_STREAMS: u64 = 256;

/// Build a `QuicSettings` for the tokio-quiche server.
///
/// Returned as a free function so unit tests can exercise every CC variant
/// without spinning up a real QUIC endpoint.
pub fn make_quiche_settings(cc: &config::CongestionControl) -> QuicSettings {
    use config::CongestionControl;

    // `QuicSettings` is `#[non_exhaustive]`, so we start from Default and
    // overwrite only the fields we care about.  tokio-quiche already defaults
    // `alpn` to `[b"h3"]`, but we set it explicitly to document the contract:
    // a regression that nukes the field would still fail A3 here.
    let mut settings = QuicSettings::default();
    settings.alpn = vec![b"h3".to_vec()];

    // CC mapping: the strings come from quiche's
    // `CongestionControlAlgorithm::FromStr` impl (quiche 0.29).  BBRv2 needs
    // the `gcongestion` cargo feature — already enabled on the dep.
    settings.cc_algorithm = match cc {
        CongestionControl::Bbr => "bbr2_gcongestion".to_string(),
        CongestionControl::Cubic => "cubic".to_string(),
        CongestionControl::NewReno => "reno".to_string(),
    };

    // Transport tuning that matches sing-box / quinn's effective profile.
    settings.max_idle_timeout = Some(std::time::Duration::from_secs(QUIC_MAX_IDLE_TIMEOUT_SECS));
    settings.initial_max_streams_bidi = QUIC_MAX_BIDI_STREAMS;
    settings.initial_max_streams_uni = QUIC_MAX_UNI_STREAMS;
    settings.initial_max_data = QUIC_INITIAL_MAX_DATA;
    settings.initial_max_stream_data_bidi_local = QUIC_INITIAL_MAX_STREAM_DATA;
    settings.initial_max_stream_data_bidi_remote = QUIC_INITIAL_MAX_STREAM_DATA;
    settings.initial_max_stream_data_uni = QUIC_INITIAL_MAX_STREAM_DATA;
    settings.enable_dgram = false;
    settings.disable_active_migration = true;

    settings
}

/// Bind a dual-stack IPv6 UDP socket (also accepts IPv4 traffic) on the given
/// port, falling back to an IPv4-only socket if the dual-stack bind fails.
fn bind_dual_stack_udp(port: u16) -> Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let addr_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    let try_v6 = || -> Result<tokio::net::UdpSocket> {
        let raw = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        raw.set_only_v6(false)?;
        raw.set_reuse_address(true)?;
        raw.bind(&SockAddr::from(addr_v6))?;
        raw.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = raw.into();
        Ok(tokio::net::UdpSocket::from_std(std_sock)?)
    };

    match try_v6() {
        Ok(s) => Ok(s),
        Err(v6_err) => {
            // Common causes: kernel built without IPv6, sysctl
            // `net.ipv6.bindv6only=1`, or the v6 socket address already in
            // use.  Surface the reason at warn so an operator running on a
            // v4-only host can tell why dual-stack didn't kick in.
            log::warn!(port = port, error = %v6_err, "IPv6 dual-stack UDP bind failed, falling back to IPv4-only");
            let addr_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
            let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            raw.set_reuse_address(true)?;
            raw.bind(&SockAddr::from(addr_v4))?;
            raw.set_nonblocking(true)?;
            let std_sock: std::net::UdpSocket = raw.into();
            Ok(tokio::net::UdpSocket::from_std(std_sock)?)
        }
    }
}

/// Run the Naive H3 server backed by tokio-quiche.
///
/// Mirrors [`crate::server_runner::run_h3_server`] but routes through the new
/// transport (`quiche_runner` + `transport/quiche_stream`).
pub async fn run_h3_server_quiche(
    server: Arc<Server>,
    config: &config::ServerConfig,
) -> Result<()> {
    use tokio::sync::Semaphore;

    let cert = config
        .cert
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("cert required for H3 backend"))?;
    let key = config
        .key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("key required for H3 backend"))?;
    let tls = QuicheTlsPaths::new(cert, key)?;
    let settings = make_quiche_settings(&config.congestion_control);

    let socket = bind_dual_stack_udp(config.port)?;
    let local_addr = socket.local_addr()?;
    let mut listener = bind_h3_listener(socket, settings, &tls)?;

    let conn_limiter = if server.conn_config.max_connections > 0 {
        Some(Arc::new(Semaphore::new(server.conn_config.max_connections)))
    } else {
        None
    };

    log::info!(
        address = %local_addr,
        tls = true,
        transport = "h3",
        backend = "quiche",
        max_connections = server.conn_config.max_connections,
        "Naive H3 server started (tokio-quiche)"
    );

    while let Some(conn_res) = listener.next().await {
        let initial = match conn_res {
            Ok(c) => c,
            Err(e) => {
                log::error!(error = %e, "QUIC accept error");
                continue;
            }
        };

        // Acquire connection permit (backpressure at limit).
        let permit = if let Some(ref limiter) = conn_limiter {
            match limiter.clone().acquire_owned().await {
                Ok(p) => Some(p),
                Err(_) => break, // semaphore closed → shutting down
            }
        } else {
            None
        };

        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let _permit = permit;

            let (driver, mut controller) = tokio_quiche::ServerH3Driver::new(make_h3_settings());
            let quic_conn = initial.start(driver);
            let peer_addr = quic_conn.peer_addr();

            log::connection(peer_addr, "new (quic-quiche)");
            log::debug!(peer = %peer_addr, "H3-quiche connection established");

            while let Some(event) = controller.event_receiver_mut().recv().await {
                match event {
                    ServerH3Event::Headers {
                        incoming_headers, ..
                    } => {
                        let server = Arc::clone(&server);
                        tokio::spawn(async move {
                            if let Err(e) =
                                process_h3_request_quiche(&server, incoming_headers, peer_addr)
                                    .await
                            {
                                log::debug!(peer = %peer_addr, error = %e, "H3-quiche request error");
                            }
                        });
                    }
                    ServerH3Event::Core(core_event) => {
                        // Connection-level signals: errors / shutdown break us out.
                        use tokio_quiche::http3::driver::H3Event;
                        match core_event {
                            H3Event::ConnectionError(err) => {
                                log::debug!(peer = %peer_addr, error = ?err, "H3-quiche conn error");
                                break;
                            }
                            H3Event::ConnectionShutdown(err) => {
                                log::debug!(peer = %peer_addr, error = ?err, "H3-quiche conn shutdown");
                                break;
                            }
                            _ => {} // SETTINGS / BodyBytesReceived / StreamClosed / ResetStream — ignore
                        }
                    }
                }
            }

            log::debug!(peer = %peer_addr, "H3-quiche connection closed");
            // Hold the quic_conn until the event loop ends to keep the driver alive.
            drop(quic_conn);
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CongestionControl;

    /// A3 — The H3 backend must advertise ALPN `h3` so QUIC clients (cronet,
    /// sing-box, quinn) can negotiate the H3 protocol on the connection.
    #[test]
    fn quiche_make_settings_alpn_h3() {
        let settings = make_quiche_settings(&CongestionControl::Cubic);
        assert_eq!(
            settings.alpn,
            vec![b"h3".to_vec()],
            "QUIC settings must advertise ALPN h3"
        );
    }

    // A4 — Map config::CongestionControl variants to the strings quiche's
    // `CongestionControlAlgorithm::FromStr` accepts.  Validated against the
    // quiche 0.29 docs:
    //   Reno              -> "reno"
    //   CUBIC             -> "cubic"
    //   Bbr2Gcongestion   -> "bbr2_gcongestion"   (requires `gcongestion` feature)

    #[test]
    fn quiche_make_settings_bbr2_when_bbr_requested() {
        let settings = make_quiche_settings(&CongestionControl::Bbr);
        assert_eq!(
            settings.cc_algorithm, "bbr2_gcongestion",
            "CC::Bbr must map to BBRv2 from the gcongestion branch"
        );
    }

    #[test]
    fn quiche_make_settings_cubic_when_cubic_requested() {
        let settings = make_quiche_settings(&CongestionControl::Cubic);
        assert_eq!(settings.cc_algorithm, "cubic");
    }

    #[test]
    fn quiche_make_settings_reno_when_newreno_requested() {
        let settings = make_quiche_settings(&CongestionControl::NewReno);
        assert_eq!(settings.cc_algorithm, "reno");
    }

    // ── A5 integration: real QUIC handshake — quinn client vs. quiche server ──
    mod integration {
        use super::super::*;
        use crate::config::CongestionControl;
        use futures_util::StreamExt;
        use rustls::pki_types::CertificateDer;
        use std::io::Write;
        use std::sync::Arc;
        use std::time::Duration;
        use tempfile::NamedTempFile;
        use tokio::net::UdpSocket;

        fn install_crypto() {
            static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            ONCE.get_or_init(|| {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            });
        }

        /// Generate a self-signed cert pair, write PEMs to temp files, and
        /// return the DER cert too so the quinn client can trust it.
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

        async fn quinn_connect(
            cert: CertificateDer<'static>,
            server_addr: std::net::SocketAddr,
        ) -> anyhow::Result<quinn::Connection> {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert)?;
            let mut tls = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let cc = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
            ));
            let mut ep = quinn::Endpoint::client("[::]:0".parse()?)?;
            ep.set_default_client_config(cc);
            Ok(ep.connect(server_addr, "localhost")?.await?)
        }

        /// A5 — Bringing up a quiche listener and connecting from a quinn
        /// client must complete the QUIC TLS 1.3 handshake with ALPN `h3`
        /// negotiated.
        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_accept_quic_handshake() {
            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);

            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();

            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            // Accept the InitialQuicConnection and call `.start(driver)` so
            // tokio-quiche actually drives the QUIC handshake.  Without the
            // driver the server never responds to the client's CHLO; we
            // discovered this the hard way in A5's first green attempt.
            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(15), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                if let Some(conn) = initial {
                    let (driver, mut controller) = tokio_quiche::ServerH3Driver::new(
                        tokio_quiche::http3::settings::Http3Settings::default(),
                    );
                    conn.start(driver);
                    // Keep the controller alive long enough for the handshake
                    // to flush through.  We don't read any events for A5.
                    let _ = tokio::time::timeout(
                        Duration::from_secs(15),
                        controller.event_receiver_mut().recv(),
                    )
                    .await;
                }
            });

            let conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");

            // ALPN check: quinn surfaces the negotiated protocol via
            // handshake_data downcast to rustls::HandshakeData.
            let hd = conn
                .handshake_data()
                .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .expect("handshake data should be rustls");
            assert_eq!(hd.protocol.as_deref(), Some(&b"h3"[..]), "ALPN must be h3");

            drop(conn);
            accept_task.abort();
        }

        // ── A6: server advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1 ──────
        //
        // We point a hyperium/h3 client at the quiche server and read the
        // SETTINGS frame the driver emits.  The driver is created with our
        // `make_h3_settings()`; the assertion catches the case where the
        // function forgets to flip `enable_extended_connect` on.

        async fn drive_h3_client(
            driver: &mut h3::client::Connection<h3_quinn::Connection, bytes::Bytes>,
            budget: Duration,
        ) {
            tokio::select! {
                _ = tokio::time::sleep(budget) => {}
                _ = std::future::poll_fn(|cx| driver.poll_close(cx)) => {}
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_advertises_extended_connect_setting() {
            use h3::ConnectionState as _;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);

            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            // Server task: accept one connection, start the H3 driver with
            // the production `make_h3_settings()`.  We don't process any
            // events for A6 — receiving SETTINGS on the client side is what
            // the test asserts.
            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                if let Some(conn) = initial {
                    let (driver, mut controller) =
                        tokio_quiche::ServerH3Driver::new(make_h3_settings());
                    conn.start(driver);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        controller.event_receiver_mut().recv(),
                    )
                    .await;
                }
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");

            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, send_req) = h3::client::new(h3_conn).await.unwrap();

            // Drive briefly so the client processes the server's SETTINGS frame.
            drive_h3_client(&mut h3_driver, Duration::from_millis(500)).await;

            assert!(
                send_req.settings().enable_extended_connect(),
                "quiche server MUST advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1"
            );

            accept_task.abort();
        }

        // ── A7: server responds 200 to a CONNECT request ────────────────────
        //
        // Pumps the H3 controller event stream: when we receive the first
        // `ServerH3Event::Headers`, hand the IncomingH3Headers to
        // `respond_200_to_connect` which sends `:status 200`.  The h3 client
        // verifies it receives a 200.

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_connect_responds_200() {
            use tokio_quiche::http3::driver::ServerH3Event;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);

            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                let Some(conn) = initial else { return };
                let (driver, mut controller) =
                    tokio_quiche::ServerH3Driver::new(make_h3_settings());
                conn.start(driver);

                // Pump events until we see Headers, then respond.
                while let Some(event) = controller.event_receiver_mut().recv().await {
                    if let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    {
                        respond_200_to_connect(incoming_headers).await;
                        break;
                    }
                }
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");

            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
            let driver_task =
                tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));

            // Give the server time to flush SETTINGS so its CONNECT advertisement
            // is in effect before we open the stream.
            tokio::time::sleep(Duration::from_millis(100)).await;

            let req = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("example.com:80")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();

            let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
                .await
                .expect("recv_response timed out")
                .expect("recv_response failed");

            assert_eq!(
                resp.status(),
                http::StatusCode::OK,
                "CONNECT must receive a 200 OK"
            );

            accept_task.abort();
            driver_task.abort();
        }

        // ── A10: full bidirectional echo through the new transport stack ───
        //
        // End-to-end assembly test:
        //   client CONNECT → 200 → upload UP_SIZE bytes + finish
        //                    → server reads via H3StreamReader
        //                    → server writes DOWN_SIZE bytes via H3StreamWriter
        //                    → server shuts down → client receives bytes + EOF
        //
        // This is the milestone the plan flags for the first cronet smoke
        // test.  No production-side stub: it exercises code that A6/A7/A8/A9
        // already turned green.

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_single_stream_bidirectional_echo() {
            use crate::transport::quiche_stream::{H3StreamReader, H3StreamWriter};
            use bytes::{Buf, Bytes};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio_quiche::http3::driver::ServerH3Event;

            const UP_SIZE: usize = 32 * 1024;
            const DOWN_SIZE: usize = 48 * 1024;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);
            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            let download_payload: Vec<u8> = (0..DOWN_SIZE).map(|i| (i % 256) as u8).collect();
            let download_for_server = download_payload.clone();

            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                let Some(conn) = initial else { return };
                let (driver, mut controller) =
                    tokio_quiche::ServerH3Driver::new(make_h3_settings());
                conn.start(driver);

                while let Some(event) = controller.event_receiver_mut().recv().await {
                    if let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    {
                        let IncomingH3Headers {
                            send: mut frame_sender,
                            recv,
                            ..
                        } = incoming_headers;

                        // Send 200 directly on the frame sender, then hand it to
                        // the writer adapter for the body relay.
                        let response = vec![Header::new(b":status", b"200")];
                        frame_sender
                            .send(OutboundFrame::Headers(response, None))
                            .await
                            .unwrap();

                        let mut reader = H3StreamReader::new(recv);
                        let mut writer = H3StreamWriter::new(frame_sender);

                        let mut up_buf = vec![0u8; UP_SIZE];
                        reader.read_exact(&mut up_buf).await.unwrap();

                        writer.write_all(&download_for_server).await.unwrap();
                        writer.shutdown().await.unwrap();
                        break;
                    }
                }
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");
            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
            let driver_task =
                tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));

            // Let SETTINGS flush so CONNECT is allowed before we send it.
            tokio::time::sleep(Duration::from_millis(100)).await;

            let upload_payload: Vec<u8> = (0..UP_SIZE).map(|i| ((i + 0x80) % 256) as u8).collect();

            let req = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("example.com:80")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();

            let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
                .await
                .expect("recv_response timed out")
                .expect("recv_response failed");
            assert_eq!(
                resp.status(),
                http::StatusCode::OK,
                "CONNECT must be accepted"
            );

            stream
                .send_data(Bytes::from(upload_payload.clone()))
                .await
                .unwrap();
            stream.finish().await.unwrap();

            // Pull the download stream to completion.
            let mut down_buf = Vec::with_capacity(DOWN_SIZE);
            loop {
                let chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
                    .await
                    .expect("download stalled")
                    .unwrap();
                match chunk {
                    Some(mut data) => {
                        let len = data.remaining();
                        let mut tmp = vec![0u8; len];
                        data.copy_to_slice(&mut tmp);
                        down_buf.extend_from_slice(&tmp);
                    }
                    None => break,
                }
            }

            assert_eq!(
                down_buf.len(),
                DOWN_SIZE,
                "client must receive the full download payload"
            );
            assert_eq!(down_buf, download_payload, "download bytes must match");

            accept_task.abort();
            driver_task.abort();
        }

        // ── A11: client FIN propagates as Ok(0) on the server's reader ─────
        //
        // The peer sending end_of_stream=true on a body frame must surface as
        // a clean EOF (0 bytes) on H3StreamReader, so `process_tunnel`'s relay
        // can propagate the half-close downstream.  Mirrors
        // `transport::h3::tests::test_upload_eof_propagates` for the new path.

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_upload_eof_propagates() {
            use crate::transport::quiche_stream::{H3StreamReader, H3StreamWriter};
            use bytes::Bytes;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio_quiche::http3::driver::ServerH3Event;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);
            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            const PAYLOAD: &[u8] = b"eof-test-payload";
            let (totals_tx, totals_rx) = tokio::sync::oneshot::channel::<usize>();

            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                let Some(conn) = initial else { return };
                let (driver, mut controller) =
                    tokio_quiche::ServerH3Driver::new(make_h3_settings());
                conn.start(driver);

                while let Some(event) = controller.event_receiver_mut().recv().await {
                    if let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    {
                        let IncomingH3Headers {
                            send: mut frame_sender,
                            recv,
                            ..
                        } = incoming_headers;

                        let response = vec![Header::new(b":status", b"200")];
                        frame_sender
                            .send(OutboundFrame::Headers(response, None))
                            .await
                            .unwrap();

                        let mut reader = H3StreamReader::new(recv);
                        let mut writer = H3StreamWriter::new(frame_sender);

                        // Drain the upload until EOF.  The asserted property
                        // is that `read` returns Ok(0) after the client's
                        // finish() — without that the loop would hang.
                        let mut total = 0usize;
                        let mut buf = vec![0u8; 1024];
                        loop {
                            let n = reader.read(&mut buf).await.unwrap();
                            if n == 0 {
                                break; // EOF — the property under test
                            }
                            total += n;
                        }

                        // Close our side cleanly so the client's recv_data
                        // returns None and the test can complete.
                        writer.shutdown().await.unwrap();
                        let _ = totals_tx.send(total);
                        break;
                    }
                }
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");
            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
            let driver_task =
                tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));

            tokio::time::sleep(Duration::from_millis(100)).await;

            let req = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("example.com:80")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();

            let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
                .await
                .expect("recv_response timed out")
                .expect("recv_response failed");
            assert_eq!(resp.status(), http::StatusCode::OK);

            stream
                .send_data(Bytes::copy_from_slice(PAYLOAD))
                .await
                .unwrap();
            stream.finish().await.unwrap();

            let server_total = tokio::time::timeout(Duration::from_secs(10), totals_rx)
                .await
                .expect("server task did not finish (EOF likely not propagating)")
                .expect("server task closed without reporting");

            assert_eq!(
                server_total,
                PAYLOAD.len(),
                "server must receive exactly the bytes the client sent before finish()"
            );

            accept_task.abort();
            driver_task.abort();
        }

        // ── A12: N parallel CONNECT streams complete without HOL blocking ───
        //
        // Mirrors the two `green_multi_stream_*` tests in transport::h3.  We
        // open N CONNECT streams on the same H3 connection and verify each
        // delivers its full payload (one test for upload, one for download).
        // If quiche's per-stream channels share state in a way that head-of-
        // line blocks the others, the slowest stream will starve and the test
        // times out.

        const MULTI_N: usize = 8;
        const MULTI_CHUNK: usize = 64 * 1024;

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_multi_stream_upload_n8() {
            use crate::transport::quiche_stream::H3StreamReader;
            use bytes::Bytes;
            use std::sync::Mutex;
            use tokio::io::AsyncReadExt;
            use tokio_quiche::http3::driver::ServerH3Event;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);
            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            let totals: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::with_capacity(MULTI_N)));
            let totals_srv = Arc::clone(&totals);

            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                let Some(conn) = initial else { return };
                let (driver, mut controller) =
                    tokio_quiche::ServerH3Driver::new(make_h3_settings());
                conn.start(driver);

                let mut handles = Vec::with_capacity(MULTI_N);
                while handles.len() < MULTI_N {
                    let Some(event) = controller.event_receiver_mut().recv().await else {
                        break;
                    };
                    if let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    {
                        let IncomingH3Headers {
                            send: mut frame_sender,
                            recv,
                            ..
                        } = incoming_headers;
                        let totals_srv = Arc::clone(&totals_srv);
                        handles.push(tokio::spawn(async move {
                            let response = vec![Header::new(b":status", b"200")];
                            frame_sender
                                .send(OutboundFrame::Headers(response, None))
                                .await
                                .unwrap();

                            let mut reader = H3StreamReader::new(recv);
                            let mut total = 0usize;
                            let mut buf = vec![0u8; 4096];
                            loop {
                                let n = reader.read(&mut buf).await.unwrap();
                                if n == 0 {
                                    break;
                                }
                                total += n;
                            }
                            totals_srv.lock().unwrap().push(total);
                        }));
                    }
                }
                // Keep pumping events while the per-stream tasks finish so
                // the driver doesn't suspend on a pending CONTROL frame.
                let drain = tokio::spawn(async move {
                    while controller.event_receiver_mut().recv().await.is_some() {}
                });
                for h in handles {
                    h.await.unwrap();
                }
                drain.abort();
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");
            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
            let driver_task =
                tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));

            tokio::time::sleep(Duration::from_millis(100)).await;

            // Open N streams up front so they all coexist on the wire.
            let mut streams = Vec::with_capacity(MULTI_N);
            for _ in 0..MULTI_N {
                let req = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri("example.com:80")
                    .body(())
                    .unwrap();
                streams.push(send_req.send_request(req).await.unwrap());
            }

            tokio::time::sleep(Duration::from_millis(100)).await;

            let payload = Bytes::from(vec![b'U'; MULTI_CHUNK]);
            let mut client_handles = Vec::with_capacity(MULTI_N);
            for mut stream in streams {
                let payload = payload.clone();
                client_handles.push(tokio::spawn(async move {
                    let status =
                        tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
                            .await
                            .expect("recv_response timed out")
                            .expect("recv_response failed")
                            .status();
                    assert_eq!(status, 200);
                    tokio::time::timeout(Duration::from_secs(10), stream.send_data(payload))
                        .await
                        .expect("send_data timed out")
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), stream.finish())
                        .await
                        .expect("finish timed out")
                        .unwrap();
                }));
            }
            for h in client_handles {
                h.await.unwrap();
            }

            tokio::time::timeout(Duration::from_secs(15), accept_task)
                .await
                .expect("server task did not finish — multi-stream HOL block?")
                .unwrap();

            let counts = totals.lock().unwrap();
            assert_eq!(counts.len(), MULTI_N, "every stream must finish");
            for (i, &n) in counts.iter().enumerate() {
                assert_eq!(
                    n, MULTI_CHUNK,
                    "stream {i}: upload expected {MULTI_CHUNK} bytes, got {n}"
                );
            }

            driver_task.abort();
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_multi_stream_download_n8() {
            use crate::transport::quiche_stream::H3StreamWriter;
            use bytes::Buf as _;
            use tokio::io::AsyncWriteExt;
            use tokio_quiche::http3::driver::ServerH3Event;

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let tls = QuicheTlsPaths::new(cert_file.path(), key_file.path()).unwrap();
            let settings = make_quiche_settings(&CongestionControl::Cubic);
            let server_socket = UdpSocket::bind("[::1]:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();
            let mut listener =
                bind_h3_listener(server_socket, settings, &tls).expect("listener bind");

            let accept_task = tokio::spawn(async move {
                let initial = tokio::time::timeout(Duration::from_secs(10), listener.next())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|res| res.ok());
                let Some(conn) = initial else { return };
                let (driver, mut controller) =
                    tokio_quiche::ServerH3Driver::new(make_h3_settings());
                conn.start(driver);

                let mut handles = Vec::with_capacity(MULTI_N);
                while handles.len() < MULTI_N {
                    let Some(event) = controller.event_receiver_mut().recv().await else {
                        break;
                    };
                    if let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    {
                        let IncomingH3Headers {
                            send: mut frame_sender,
                            ..
                        } = incoming_headers;
                        handles.push(tokio::spawn(async move {
                            let response = vec![Header::new(b":status", b"200")];
                            frame_sender
                                .send(OutboundFrame::Headers(response, None))
                                .await
                                .unwrap();
                            let mut writer = H3StreamWriter::new(frame_sender);
                            let payload = vec![b'D'; MULTI_CHUNK];
                            writer.write_all(&payload).await.unwrap();
                            writer.shutdown().await.unwrap();
                        }));
                    }
                }
                let drain = tokio::spawn(async move {
                    while controller.event_receiver_mut().recv().await.is_some() {}
                });
                for h in handles {
                    h.await.unwrap();
                }
                drain.abort();
            });

            let quic_conn = tokio::time::timeout(
                Duration::from_secs(10),
                quinn_connect(cert_der, server_addr),
            )
            .await
            .expect("client connect should not time out")
            .expect("client connect should succeed");
            let h3_conn = h3_quinn::Connection::new(quic_conn);
            let (mut h3_driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
            let driver_task =
                tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));

            tokio::time::sleep(Duration::from_millis(100)).await;

            let mut streams = Vec::with_capacity(MULTI_N);
            for _ in 0..MULTI_N {
                let req = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri("example.com:80")
                    .body(())
                    .unwrap();
                streams.push(send_req.send_request(req).await.unwrap());
            }

            tokio::time::sleep(Duration::from_millis(100)).await;

            let mut client_handles = Vec::with_capacity(MULTI_N);
            for (idx, mut stream) in streams.into_iter().enumerate() {
                client_handles.push(tokio::spawn(async move {
                    let status =
                        tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
                            .await
                            .expect("recv_response timed out")
                            .expect("recv_response failed")
                            .status();
                    assert_eq!(status, 200);

                    let mut total = 0usize;
                    loop {
                        let chunk =
                            tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
                                .await
                                .unwrap_or_else(|_| {
                                    panic!("stream {idx}: download stalled after {total} bytes")
                                })
                                .unwrap();
                        match chunk {
                            Some(mut data) => {
                                total += data.remaining();
                                data.advance(data.remaining());
                            }
                            None => break,
                        }
                    }
                    (idx, total)
                }));
            }

            let mut totals = [0usize; MULTI_N];
            for h in client_handles {
                let (idx, total) = h.await.unwrap();
                totals[idx] = total;
            }

            tokio::time::timeout(Duration::from_secs(15), accept_task)
                .await
                .expect("server task did not finish — multi-stream HOL block?")
                .unwrap();

            for (i, &n) in totals.iter().enumerate() {
                assert_eq!(
                    n, MULTI_CHUNK,
                    "stream {i}: download expected {MULTI_CHUNK} bytes, got {n}"
                );
            }

            driver_task.abort();
        }

        // ── Revocation over real H3: `run_h3_server_quiche` with a real
        // NaiveUserManager, updated the way panel-core updates it (install
        // the list, then `on_user_diff`), with the callback main.rs installs.

        const UUID_A: &str = "00000000-0000-4000-8000-00000000000a";
        const UUID_A2: &str = "00000000-0000-4000-8000-0000000000a2";
        const UUID_B: &str = "00000000-0000-4000-8000-00000000000b";

        type H3Client = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
        type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;

        fn panel_user(id: i64, uuid: &str) -> panel_core::User {
            panel_core::User {
                id,
                uuid: uuid.to_string(),
            }
        }

        /// An h3 client connection (its own QUIC connection) to `addr`,
        /// retrying while the server starts.
        async fn h3_client(cert: CertificateDer<'static>, addr: std::net::SocketAddr) -> H3Client {
            let connect = async {
                loop {
                    if let Ok(conn) = quinn_connect(cert.clone(), addr).await {
                        return conn;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            let quic_conn = tokio::time::timeout(Duration::from_secs(10), connect)
                .await
                .expect("client connect should not time out");
            let (mut h3_driver, send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn))
                .await
                .unwrap();
            tokio::spawn(std::future::poll_fn(move |cx| h3_driver.poll_close(cx)));
            // Let SETTINGS flush so CONNECT is allowed before it is sent.
            tokio::time::sleep(Duration::from_millis(100)).await;
            send_req
        }

        /// A naive CONNECT to `authority` as the user of `uuid`.
        async fn h3_connect_as(
            client: &H3Client,
            authority: &str,
            uuid: &str,
        ) -> (http::StatusCode, H3Stream) {
            use base64::Engine as _;
            let credential =
                base64::engine::general_purpose::STANDARD.encode(format!("user:{uuid}"));
            let req = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(authority)
                .header("padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .header("proxy-authorization", format!("Basic {credential}"))
                .body(())
                .unwrap();
            let mut stream = client.clone().send_request(req).await.unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response())
                .await
                .expect("recv_response timed out")
                .expect("recv_response failed");
            (resp.status(), stream)
        }

        /// Reads naive padding frames until `len` payload bytes arrived.
        async fn h3_read_padded(stream: &mut H3Stream, len: usize) -> Vec<u8> {
            use bytes::Buf as _;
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
                let mut chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
                    .await
                    .expect("no data")
                    .expect("recv_data failed")
                    .expect("response ended early");
                while chunk.has_remaining() {
                    let part = chunk.chunk();
                    received.extend_from_slice(part);
                    let n = part.len();
                    chunk.advance(n);
                }
            }
            payload
        }

        /// One echo round trip, in a naive padding frame.
        async fn h3_round_trip(stream: &mut H3Stream) {
            stream
                .send_data(bytes::Bytes::from_static(&[
                    0, 4, 0, b'p', b'i', b'n', b'g',
                ]))
                .await
                .expect("send ping");
            assert_eq!(h3_read_padded(stream, 4).await, b"ping");
        }

        /// Opens a tunnel to the echo as the user of `uuid`, and checks it
        /// relays.
        async fn h3_open(client: &H3Client, echo_port: u16, uuid: &str) -> H3Stream {
            let (status, mut stream) =
                h3_connect_as(client, &format!("127.0.0.1:{echo_port}"), uuid).await;
            assert_eq!(status, http::StatusCode::OK);
            h3_round_trip(&mut stream).await;
            stream
        }

        /// Whether the tunnel's response ends (FIN or reset) within `limit`.
        async fn h3_ends_within(stream: &mut H3Stream, limit: Duration) -> bool {
            let end = async { while let Ok(Some(_)) = stream.recv_data().await {} };
            tokio::time::timeout(limit, end).await.is_ok()
        }

        async fn h3_wait_for_tunnels(server: &crate::core::Server, count: usize) {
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

        /// Revoking user 1 over H3 (`revocation`: "removed", "uuid changed"
        /// or "removed and added back" with the same UUID) ends its
        /// established, idle tunnel at once; user 2's tunnel stays. A tunnel
        /// user 1 opens after the renewal, before the kick runs, survives
        /// that late kick and a repeated one.
        async fn h3_revocation_ends_only_the_revoked_tunnels(revocation: &str) {
            use crate::business::{revocation_kicker, NaiveAuthenticator, NaiveUserManager};
            use crate::core::hooks::{Authenticator, DirectRouter, StatsCollector};
            use crate::core::{Server, UserId};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            struct NoopStats;
            impl StatsCollector for NoopStats {
                fn record_request(&self, _user_id: UserId) {}
                fn record_upload(&self, _user_id: UserId, _bytes: u64) {}
                fn record_download(&self, _user_id: UserId, _bytes: u64) {}
            }

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let users = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
            users
                .init(&[panel_user(1, UUID_A), panel_user(2, UUID_B)])
                .unwrap();
            let auth: Arc<dyn Authenticator> = Arc::new(NaiveAuthenticator(Arc::clone(&users)));
            let dns_cache = dns_cache_rs::DnsCache::new();
            let server = Arc::new(
                Server::builder()
                    .authenticator(Arc::clone(&auth))
                    .stats(Arc::new(NoopStats))
                    .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                    .conn_config(crate::config::ConnConfig {
                        // Far beyond the waits below: a tunnel that ends
                        // within them was kicked.
                        idle_timeout: Duration::from_secs(120),
                        uplink_only_timeout: Duration::from_secs(2),
                        downlink_only_timeout: Duration::from_secs(2),
                        connect_timeout: Duration::from_secs(1),
                        request_timeout: Duration::from_secs(5),
                        tls_handshake_timeout: Duration::from_secs(10),
                        buffer_size: 32 * 1024,
                        tcp_backlog: 1024,
                        tcp_nodelay: true,
                        max_connections: 64,
                        block_bittorrent: true,
                    })
                    .dns_cache(dns_cache)
                    .build(),
            );
            let kick = revocation_kicker(server.conn_manager.clone(), auth);

            let port = std::net::UdpSocket::bind("[::]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let cfg = crate::config::ServerConfig {
                port,
                cert: Some(cert_file.path().to_path_buf()),
                key: Some(key_file.path().to_path_buf()),
                acl_conf_file: None,
                data_dir: std::path::PathBuf::from("/tmp"),
                block_private_ip: false,
                congestion_control: CongestionControl::Cubic,
            };
            let server_task = tokio::spawn({
                let server = Arc::clone(&server);
                async move {
                    let _ = run_h3_server_quiche(server, &cfg).await;
                }
            });

            let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            tokio::spawn(async move {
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

            let addr: std::net::SocketAddr = format!("[::1]:{port}").parse().unwrap();
            let client_a = h3_client(cert_der.clone(), addr).await;
            let client_b = h3_client(cert_der, addr).await;
            let mut a_old = h3_open(&client_a, echo_port, UUID_A).await;
            let mut b = h3_open(&client_b, echo_port, UUID_B).await;
            h3_wait_for_tunnels(&server, 2).await;
            // Idle: nothing in flight.
            tokio::time::sleep(Duration::from_millis(200)).await;

            // The update is installed; its kick has not run yet.
            let (diff, renewed_uuid) = match revocation {
                "removed" => (users.update(&[panel_user(2, UUID_B)]), UUID_A),
                "uuid changed" => (
                    users.update(&[panel_user(1, UUID_A2), panel_user(2, UUID_B)]),
                    UUID_A2,
                ),
                "removed and added back" => (
                    users.update_with_removals(
                        &[panel_user(1, UUID_A), panel_user(2, UUID_B)],
                        &[1],
                    ),
                    UUID_A,
                ),
                other => panic!("unknown revocation {other}"),
            };
            let diff = diff.unwrap();
            assert_eq!(diff.revoked_ids, [1], "{revocation}");
            if revocation != "removed and added back" {
                let (status, _) =
                    h3_connect_as(&client_a, &format!("127.0.0.1:{echo_port}"), UUID_A).await;
                assert_eq!(
                    status,
                    http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "{revocation}"
                );
            }
            if revocation == "removed" {
                // Back with its UUID, in a later update that revokes nothing.
                let readded = users
                    .update(&[panel_user(1, UUID_A), panel_user(2, UUID_B)])
                    .unwrap();
                assert!(readded.revoked_ids.is_empty());
            }
            let mut a_renewed = h3_open(&client_a, echo_port, renewed_uuid).await;

            // The kick runs late, after the renewed tunnel registered.
            kick(diff.clone());
            assert!(
                h3_ends_within(&mut a_old, Duration::from_secs(5)).await,
                "{revocation}: the idle tunnel went on"
            );
            h3_wait_for_tunnels(&server, 2).await;
            h3_round_trip(&mut b).await;
            h3_round_trip(&mut a_renewed).await;

            // The same kick again changes nothing.
            kick(diff);
            h3_round_trip(&mut b).await;
            h3_round_trip(&mut a_renewed).await;
            assert_eq!(server.conn_manager.connection_count(), 2);
            server_task.abort();
        }

        /// One naive frame of `data`: padded (`[2B length][1B padding
        /// length][data]`, no padding) for a stream's first eight, raw after.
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

        /// BitTorrent blocking (on by default) through the H3 server: a TCP
        /// tunnel that starts with the BitTorrent handshake ends, the target
        /// having echoed nothing; a UoT tunnel whose first datagram is a DHT
        /// ping sends nothing out and gets nothing back, and stays for as
        /// long as the client keeps sending, past the idle timeout, then
        /// ends once it stops. The connection goes on: a new tunnel relays.
        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_h3_bittorrent_is_blocked_and_the_connection_goes_on() {
            use crate::core::hooks::{Authenticator, DirectRouter, StatsCollector};
            use crate::core::{Server, UserId};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            struct AnyUser;
            impl Authenticator for AnyUser {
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

            install_crypto();
            let (cert_file, key_file, cert_der) = gen_cert_files();
            let idle = Duration::from_secs(1);
            let dns_cache = dns_cache_rs::DnsCache::new();
            let server = Arc::new(
                Server::builder()
                    .authenticator(Arc::new(AnyUser))
                    .stats(Arc::new(NoopStats))
                    .router(Arc::new(DirectRouter::with_cache(false, dns_cache.clone())))
                    .conn_config(crate::config::ConnConfig {
                        idle_timeout: idle,
                        uplink_only_timeout: Duration::from_secs(2),
                        downlink_only_timeout: Duration::from_secs(2),
                        connect_timeout: Duration::from_secs(1),
                        request_timeout: Duration::from_secs(5),
                        tls_handshake_timeout: Duration::from_secs(10),
                        buffer_size: 32 * 1024,
                        tcp_backlog: 1024,
                        tcp_nodelay: true,
                        max_connections: 64,
                        block_bittorrent: true,
                    })
                    .dns_cache(dns_cache)
                    .build(),
            );
            let port = std::net::UdpSocket::bind("[::]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let cfg = crate::config::ServerConfig {
                port,
                cert: Some(cert_file.path().to_path_buf()),
                key: Some(key_file.path().to_path_buf()),
                acl_conf_file: None,
                data_dir: std::path::PathBuf::from("/tmp"),
                block_private_ip: false,
                congestion_control: CongestionControl::Cubic,
            };
            let server_task = tokio::spawn({
                let server = Arc::clone(&server);
                async move {
                    let _ = run_h3_server_quiche(server, &cfg).await;
                }
            });
            let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            tokio::spawn(async move {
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
            let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let node_port = node.local_addr().unwrap().port();
            let addr: std::net::SocketAddr = format!("[::1]:{port}").parse().unwrap();
            let client = h3_client(cert_der, addr).await;

            // TCP: the handshake.
            let (status, mut tcp) =
                h3_connect_as(&client, &format!("127.0.0.1:{echo_port}"), "any").await;
            assert_eq!(status, http::StatusCode::OK);
            let mut sent = 0;
            let handshake = b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\x05";
            tcp.send_data(naive_frame(&mut sent, handshake))
                .await
                .unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(5), async {
                let mut echoed = 0;
                while let Ok(Some(chunk)) = tcp.recv_data().await {
                    echoed += bytes::Buf::remaining(&chunk);
                }
                echoed
            })
            .await
            .expect("the tunnel that sent the handshake went on");
            assert_eq!(echoed, 0, "the target echoed the handshake");

            // UoT, per-packet: a DHT ping first.
            let (status, mut uot) =
                h3_connect_as(&client, "sp.v2.udp-over-tcp.arpa:0", "any").await;
            assert_eq!(status, http::StatusCode::OK);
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
            uot.send_data(naive_frame(&mut sent, &first)).await.unwrap();
            let sending = tokio::time::Instant::now();
            while sending.elapsed() < idle + idle / 2 {
                uot.send_data(naive_frame(&mut sent, &to_node(b"more")))
                    .await
                    .unwrap();
                let answered =
                    tokio::time::timeout(Duration::from_millis(100), uot.recv_data()).await;
                assert!(answered.is_err(), "the blocked tunnel answered or ended");
            }
            assert!(
                h3_ends_within(&mut uot, 3 * idle).await,
                "the blocked tunnel did not idle out"
            );
            let mut buf = [0u8; 256];
            assert!(node.try_recv_from(&mut buf).is_err(), "a datagram went out");

            // The connection goes on.
            let _tunnel = h3_open(&client, echo_port, "any").await;
            server_task.abort();
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_h3_removing_a_user_ends_its_idle_tunnel() {
            h3_revocation_ends_only_the_revoked_tunnels("removed").await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_h3_changing_a_uuid_ends_the_old_credentials_idle_tunnel() {
            h3_revocation_ends_only_the_revoked_tunnels("uuid changed").await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn quiche_h3_removing_and_readding_a_user_with_its_uuid_ends_its_idle_tunnel() {
            h3_revocation_ends_only_the_revoked_tunnels("removed and added back").await;
        }
    }
}
