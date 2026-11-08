//! HTTP/2 and HTTP/3 CONNECT request handler for NaiveProxy protocol.
//!
//! Naive clients connect via:
//!   CONNECT target:port HTTP/2 (over TLS via pingora) or HTTP/3 (over
//!     QUIC via tokio-quiche)
//!   Proxy-Authorization: Basic base64(username:password)
//!   Padding: <random 30-61 char value>
//!
//! The password field of Basic Auth contains the user's UUID.  On
//! successful auth the server responds 200 (with a Padding header) and
//! relays padded bytes for the first 8 frames then raw bytes thereafter.
//!
//! `process_h2_request_pingora` is the H2 entry; `process_h3_request_quiche`
//! is the H3 entry.  Both converge on the shared `process_tunnel<T:
//! AsyncRead + AsyncWrite + Send + 'static>`.

use crate::acl;
use crate::connection_log::ConnectionLog;
use crate::core::{copy_bidirectional_with_stats, hooks, Address, Grant, Server, UserId};
use crate::dial::{connect_first, deadline_after, dial_order, DialError, MAX_CONNECT_ATTEMPTS};
use crate::logger::log;
use crate::transport::pingora_session::{run_session_bridge, BRIDGE_BUF};
use crate::transport::quiche_stream::{H3StreamReader, H3StreamWriter};
use crate::transport::{generate_padding_header, NaivePaddedTransport};
use crate::uot;

use anyhow::{anyhow, Result};
use base64::Engine as _;
use socket2::{SockRef, TcpKeepalive};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// TCP keepalive interval for outbound connections.
const TCP_KEEPALIVE_SECS: u64 = 15;

/// How long a plain direct connect waits on its last attempt before it
/// starts the next address (at once when an attempt fails), as hysteria's
/// `auto` waits on IPv4 before it dials IPv6.
const CONNECT_ATTEMPT_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// Shutdown timeout — prevents infinite hang when peer is unresponsive.
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Parse HTTP Basic Auth header value and return the password portion.
///
/// Format: `Basic base64(username:password)` — the password after the colon
/// is the user's UUID credential.
pub fn parse_basic_auth(auth_header: &str) -> Result<String> {
    let encoded = auth_header
        .strip_prefix("Basic ")
        .ok_or_else(|| anyhow!("Expected 'Basic ' prefix in Proxy-Authorization header"))?;

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|e| anyhow!("Base64 decode failed: {}", e))?;

    let decoded_str =
        std::str::from_utf8(&decoded).map_err(|e| anyhow!("UTF-8 decode failed: {}", e))?;

    // Format is "username:password" — extract the password after the first colon.
    // If there is no colon, treat the whole string as the credential.
    Ok(match decoded_str.find(':') {
        Some(pos) => decoded_str[pos + 1..].to_string(),
        None => decoded_str.to_string(),
    })
}

// ── H2 entry point (pingora backend) ──────────────────────────────────────────

/// Send a status-only error response and close the response side.
///
/// Errors are intentionally swallowed (best-effort): if pingora cannot
/// flush a 4xx back to the peer the connection is already broken, so
/// surfacing the error to the caller would only obscure the *original*
/// failure that prompted the error response.  We trace-log so the
/// silent-drop path is observable when needed.
async fn send_pingora_status(session: &mut pingora::proxy::Session, status: u16) {
    let resp = match pingora::http::ResponseHeader::build(status, None) {
        Ok(r) => r,
        Err(e) => {
            log::debug!(status = status, error = %e, "send_pingora_status: build failed");
            return;
        }
    };
    if let Err(e) = session.write_response_header(Box::new(resp), true).await {
        log::debug!(status = status, error = %e, "send_pingora_status: write failed");
    }
}

/// Process a CONNECT request that arrived on the pingora backend.
///
/// Mirrors the legacy hyperium/h2 entry but adapts to pingora's `Session`:
/// pseudo-headers and body framing live on `session.downstream_session`, and
/// the body has to be pumped through a duplex bridge so the shared
/// `process_tunnel` keeps its `T: AsyncRead + AsyncWrite + Unpin + Send +
/// 'static` bound.
pub async fn process_h2_request_pingora(
    server: Arc<Server>,
    session: &mut pingora::proxy::Session,
    peer_addr: SocketAddr,
) -> Result<()> {
    use pingora::http::ResponseHeader;

    // Validate method — only CONNECT is accepted.  Build the err message
    // BEFORE the &mut session call so we don't borrow-conflict (and don't
    // need to clone Method).
    if session.req_header().method != http::Method::CONNECT {
        let err = anyhow!(
            "Expected CONNECT method, got {}",
            session.req_header().method
        );
        send_pingora_status(session, 405).await;
        return Err(err);
    }

    // Require the naive Padding header.
    if session.req_header().headers.get("padding").is_none() {
        send_pingora_status(session, 400).await;
        return Err(anyhow!("Missing naive Padding header from {peer_addr}"));
    }

    // Parse target authority from the CONNECT URI.
    let authority = session
        .req_header()
        .uri
        .authority()
        .map(|a| a.to_string())
        .ok_or_else(|| anyhow!("Missing authority in CONNECT request from {peer_addr}"))?;
    let target = Address::from_authority(&authority)
        .ok_or_else(|| anyhow!("Invalid target address: {authority}"))?;

    // Parse and authenticate.
    let auth_header_str = match session
        .req_header()
        .headers
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        Some(v) => v,
        None => {
            log::authentication(peer_addr, false);
            send_pingora_status(session, 407).await;
            return Err(anyhow!("Missing Proxy-Authorization header"));
        }
    };
    let credential = match parse_basic_auth(&auth_header_str) {
        Ok(c) => c,
        Err(e) => {
            send_pingora_status(session, 407).await;
            return Err(e);
        }
    };
    // The grant, not just the user: the tunnel ends once it is revoked.
    let grant = match server.authenticator.authenticate_grant(&credential) {
        Some(grant) => grant,
        None => {
            log::authentication(peer_addr, false);
            send_pingora_status(session, 407).await;
            return Err(anyhow!("Authentication failed for peer {peer_addr}"));
        }
    };
    log::authentication(peer_addr, true);
    log::debug!(peer = %peer_addr, user_id = grant.user_id, target = %target, "H2-pingora CONNECT authenticated");

    // Route the connection.
    let Some(tunnel) = route_tunnel(&server, &target).await else {
        log::debug!(peer = %peer_addr, target = %target, "H2-pingora rejected by router");
        send_pingora_status(session, 403).await;
        return Ok(());
    };

    // Send 200 with naive Padding response header.
    let mut resp =
        ResponseHeader::build(200, None).map_err(|e| anyhow!("build ResponseHeader: {e}"))?;
    resp.append_header("padding", generate_padding_header())
        .map_err(|e| anyhow!("append padding header: {e}"))?;
    session
        .write_response_header(Box::new(resp), false)
        .await
        .map_err(|e| anyhow!("write 200 response header: {e}"))?;

    // Duplex pair: relay sees `client_io` as a normal AsyncRead+AsyncWrite,
    // the body bridge shuttles bytes between the pingora `Session` and
    // `server_half`.
    //
    // The tunnel runs on its own task and the bridge inline. When
    // `process_tunnel` completes it drops `padded` (and the duplex's
    // client_io with it), so the bridge reads what the tunnel left, then EOF,
    // and ends the response; with the tunnel gone it no longer waits for the
    // client's END_STREAM. If the bridge ends first (e.g., peer closed the H2
    // session), dropping `server_half` surfaces EOF / broken pipe to the
    // relay, which then ends `process_tunnel`.
    //
    // A client that stops reading would block the bridge's response write
    // forever, so once the tunnel is gone the bridge gets the shutdown bound
    // to finish. Past it the bridge is dropped and the stream reset: pingora
    // only sends response data once h2 grants capacity, so nothing is half
    // queued, and `shutdown` resets a response that has not ended.
    let buf = std::cmp::max(server.conn_config.buffer_size, BRIDGE_BUF);
    let (client_io, server_half) = tokio::io::duplex(buf);
    let padded = NaivePaddedTransport::new(client_io);

    // Cancelled when the tunnel task ends, however it ends.
    let tunnel_done = CancellationToken::new();
    let done = tunnel_done.clone().drop_guard();
    let server_for_tunnel = Arc::clone(&server);
    let tunnel = tokio::spawn(async move {
        let _done = done;
        process_tunnel(
            &server_for_tunnel,
            padded,
            target,
            peer_addr,
            grant,
            tunnel,
            "h2",
        )
        .await
    });

    let bridged = tokio::select! {
        () = run_session_bridge(session, server_half, &tunnel_done) => true,
        () = async {
            tunnel_done.cancelled().await;
            tokio::time::sleep(SHUTDOWN_TIMEOUT).await;
        } => false,
    };
    if !bridged {
        log::debug!(peer = %peer_addr, "H2-pingora stream reset: the client did not take the tunnel's end");
        session.downstream_session.shutdown().await;
    }

    match tunnel.await {
        Ok(result) => result?,
        Err(join_err) => return Err(anyhow!("tunnel task join failed: {join_err}")),
    }

    Ok(())
}

// ── H3 entry point (tokio-quiche backend) ─────────────────────────────────────

/// Process a CONNECT request that arrived on the new tokio-quiche backend.
///
/// Mirrors [`process_h3_request`] but adapts to tokio-quiche's
/// `IncomingH3Headers`: pseudo-headers + raw headers come as `Vec<h3::Header>`
/// (not `http::HeaderMap`), and the body channels are mpsc-shaped instead of
/// the hyperium/h3 `RequestStream`.  Once the 200 response is emitted, the
/// stream is wrapped via [`H3StreamReader`] + [`H3StreamWriter`] +
/// [`tokio::io::join`] and handed to the shared [`process_tunnel`].
pub async fn process_h3_request_quiche(
    server: &crate::core::Server,
    headers: tokio_quiche::http3::driver::IncomingH3Headers,
    peer_addr: SocketAddr,
) -> Result<()> {
    use futures_util::SinkExt as _;
    use quiche::h3::{Header, NameValue as _};
    use tokio_quiche::http3::driver::OutboundFrame;

    let tokio_quiche::http3::driver::IncomingH3Headers {
        headers: header_list,
        send: mut frame_sender,
        recv,
        ..
    } = headers;

    // Helper: find a header by name (case-sensitive for pseudo-headers; the
    // h3 crate already lower-cases regular headers on the wire).
    let find = |name: &[u8]| -> Option<&[u8]> {
        header_list
            .iter()
            .find(|h| h.name() == name)
            .map(|h| h.value())
    };

    async fn send_status(
        frame_sender: &mut tokio_quiche::http3::driver::OutboundFrameSender,
        status_bytes: &'static [u8],
    ) {
        use tokio_quiche::buf_factory::BufFactory;
        use tokio_quiche::quiche::BufFactory as _;
        let resp = vec![Header::new(b":status", status_bytes)];
        let empty = BufFactory::buf_from_slice(&[]);
        let _ = frame_sender.send(OutboundFrame::Headers(resp, None)).await;
        let _ = frame_sender.send(OutboundFrame::Body(empty, true)).await;
    }

    // Validate method = CONNECT.
    let method = find(b":method").unwrap_or(b"");
    if method != b"CONNECT" {
        send_status(&mut frame_sender, b"405").await;
        return Err(anyhow!(
            "Expected CONNECT method, got {}",
            String::from_utf8_lossy(method)
        ));
    }

    // Naive marker — every real client sends a `padding` header on the request.
    if find(b"padding").is_none() {
        send_status(&mut frame_sender, b"400").await;
        return Err(anyhow!("Missing naive Padding header from {peer_addr}"));
    }

    // Parse :authority into a target address.
    let authority = find(b":authority")
        .and_then(|v| std::str::from_utf8(v).ok())
        .ok_or_else(|| anyhow!("Missing :authority in H3 CONNECT request"))?;
    let target = crate::core::Address::from_authority(authority)
        .ok_or_else(|| anyhow!("Invalid target address: {authority}"))?;

    // Proxy-Authorization is the only place credentials live.
    let auth_header = match find(b"proxy-authorization").and_then(|v| std::str::from_utf8(v).ok()) {
        Some(v) => v,
        None => {
            log::authentication(peer_addr, false);
            send_status(&mut frame_sender, b"407").await;
            return Err(anyhow!("Missing Proxy-Authorization header"));
        }
    };
    let credential = match parse_basic_auth(auth_header) {
        Ok(c) => c,
        Err(e) => {
            send_status(&mut frame_sender, b"407").await;
            return Err(e);
        }
    };

    // The grant, not just the user: the tunnel ends once it is revoked.
    let grant = match server.authenticator.authenticate_grant(&credential) {
        Some(grant) => grant,
        None => {
            log::authentication(peer_addr, false);
            send_status(&mut frame_sender, b"407").await;
            return Err(anyhow!("Authentication failed for peer {peer_addr}"));
        }
    };
    log::authentication(peer_addr, true);
    log::debug!(peer = %peer_addr, user_id = grant.user_id, target = %target, "H3-quiche CONNECT authenticated");

    let Some(tunnel) = route_tunnel(server, &target).await else {
        log::debug!(peer = %peer_addr, target = %target, "H3-quiche connection rejected");
        send_status(&mut frame_sender, b"403").await;
        return Ok(());
    };

    // Send 200 with Padding response header.  Naive expects this exact set.
    let padding_value = generate_padding_header();
    let response = vec![
        Header::new(b":status", b"200"),
        Header::new(b"padding", padding_value.as_bytes()),
    ];
    if let Err(e) = frame_sender
        .send(OutboundFrame::Headers(response, None))
        .await
    {
        return Err(anyhow!("Failed to send H3-quiche 200 response: {e}"));
    }

    // Wrap reader + writer into a single AsyncRead+AsyncWrite duplex, then
    // layer the naive padding.  `process_tunnel` is generic over T and
    // handles the rest (UoT detection, direct/proxy routing, relay+stats).
    let reader = H3StreamReader::new(recv);
    let writer = H3StreamWriter::new(frame_sender);
    let combined = tokio::io::join(reader, writer);
    let padded = NaivePaddedTransport::new(combined);

    process_tunnel(server, padded, target, peer_addr, grant, tunnel, "h3").await
}

// ── Shared tunnel logic ───────────────────────────────────────────────────────

/// How an accepted CONNECT tunnel is served.
enum Tunnel {
    /// UDP-over-TCP: the UoT relay routes the target of every datagram.
    Uot(uot::UotVersion),
    /// TCP to the target through the outbound the router chose.
    Tcp(hooks::OutboundType),
}

/// Routes a CONNECT target; `None` when the router rejects it. A UoT magic
/// address names no destination and is not routed: DNS cannot resolve it,
/// so the default router (unresolved names refused while private IPs are
/// blocked) would refuse every UoT tunnel.
async fn route_tunnel(server: &Server, target: &Address) -> Option<Tunnel> {
    if let Address::Domain(host, _) = target {
        if let Some(version) = uot::detect_uot(host) {
            return Some(Tunnel::Uot(version));
        }
    }
    match server.router.route(target).await {
        hooks::OutboundType::Reject => None,
        outbound => Some(Tunnel::Tcp(outbound)),
    }
}

/// Common post-auth tunnel processing (works for both H2 and H3).
/// `grant` is what the request authenticated with; `transport` is `"h2"` or
/// `"h3"`, for connection logs.
async fn process_tunnel<T>(
    server: &Server,
    mut padded: NaivePaddedTransport<T>,
    target: Address,
    peer_addr: SocketAddr,
    grant: Grant,
    tunnel: Tunnel,
    transport: &'static str,
) -> Result<()>
where
    T: tokio::io::AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let user_id = grant.user_id;
    // Register the tunnel with its grant, so that a revocation of that
    // grant kicks it.
    let (conn_id, cancel_token) = server.conn_manager.register(grant, peer_addr);
    let _guard = scopeguard::guard((), |_| {
        server.conn_manager.unregister(conn_id);
        log::debug!(conn_id = conn_id, "Connection unregistered");
    });
    // panel-core installs a user update before it kicks what the update
    // revoked, so a request authenticated just before an update can register
    // just after its kick. Checking the grant again, now that a kick would
    // reach this tunnel, closes that gap.
    if !server.authenticator.is_current(grant) {
        log::debug!(peer = %peer_addr, user_id = user_id, "Tunnel dropped: credential revoked during setup");
        return Ok(());
    }
    let log = ConnectionLog::new(
        server.connection_log.as_ref(),
        user_id,
        conn_id,
        peer_addr,
        transport,
    );

    // Record request stat.
    server.stats.record_request(user_id);

    let outbound_type = match tunnel {
        Tunnel::Uot(uot_version) => {
            log::debug!(
                peer = %peer_addr,
                user_id = user_id,
                version = ?uot_version,
                "UoT connection"
            );
            return uot::handle_uot_stream(
                padded,
                uot_version,
                server,
                user_id,
                peer_addr,
                cancel_token,
                &log,
            )
            .await;
        }
        Tunnel::Tcp(outbound_type) => outbound_type,
    };

    // Handle regular TCP tunnel based on outbound type.
    match outbound_type {
        hooks::OutboundType::Direct { resolved, dialer } => {
            handle_direct_connect(
                server,
                &mut padded,
                &target,
                resolved,
                dialer,
                peer_addr,
                user_id,
                cancel_token,
                &log,
            )
            .await
        }
        hooks::OutboundType::Proxy(handler) => {
            handle_proxy_connect(
                server,
                &mut padded,
                &target,
                handler,
                peer_addr,
                user_id,
                cancel_token,
                &log,
            )
            .await
        }
        hooks::OutboundType::Reject => Ok(()), // handled above
    }
}

// ── Relay ─────────────────────────────────────────────────────────────────────

/// Relay data between a padded transport stream and a remote TCP stream.
async fn relay<T, S>(
    server: &Server,
    padded: &mut NaivePaddedTransport<T>,
    remote_stream: &mut S,
    target: &Address,
    peer_addr: SocketAddr,
    user_id: UserId,
    cancel_token: CancellationToken,
) -> Result<()>
where
    T: tokio::io::AsyncRead + AsyncWrite + Unpin,
    S: tokio::io::AsyncRead + AsyncWrite + Unpin + Send,
{
    let relay_start = std::time::Instant::now();
    let stats = Arc::clone(&server.stats);
    // suppress_a_to_b_shutdown = false: propagate the client's half-close to
    // the origin via TCP FIN.  This matches sing-box's NaiveProxy server design
    // (its `CopyConn` calls `N.CloseWrite` on the destination once the source
    // reaches EOF) and is necessary for HTTP/1.1 + ooklaserver speedtest:
    //
    //   • Latency / download / upload all use one CONNECT tunnel per logical
    //     HTTP request.  The client sends its request, signals END_STREAM, and
    //     waits for the response; HTTP/1.1 servers reply with the full body
    //     once they see FIN.
    //
    //   • The relay has NO application-level half-close timer.  After EOF on
    //     one direction we just CloseWrite the peer and wait for natural EOF
    //     on the other direction (sing-box behaviour).  The QUIC idle timeout
    //     and the relay's coarse `idle_timeout` are the only safety nets — no
    //     `half_close_timeout` cuts the response mid-transfer anymore.
    let relay_fut = copy_bidirectional_with_stats(
        padded,
        remote_stream,
        server.conn_config.idle_timeout_secs(),
        server.conn_config.uplink_only_timeout_secs(),
        server.conn_config.downlink_only_timeout_secs(),
        server.conn_config.buffer_size,
        Some((user_id, stats)),
        false,
        server.conn_config.block_bittorrent,
    );

    let cancelled = tokio::select! {
        result = relay_fut => {
            let duration = relay_start.elapsed().as_secs();
            match result {
                Ok(r) => {
                    log::debug!(
                        peer = %peer_addr,
                        target = %target,
                        up = r.a_to_b,
                        down = r.b_to_a,
                        duration_secs = duration,
                        termination = %r.termination,
                        "Relay done"
                    );
                }
                Err(e) if crate::core::BitTorrentBlocked::is(&e) => {
                    log::debug!(peer = %peer_addr, target = %target, "BitTorrent blocked");
                }
                Err(e) => {
                    log::debug!(
                        peer = %peer_addr,
                        target = %target,
                        duration_secs = duration,
                        error = %e,
                        "Relay error"
                    );
                }
            }
            false
        }
        _ = cancel_token.cancelled() => {
            log::debug!(peer = %peer_addr, "Connection kicked");
            true
        }
    };

    if cancelled {
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, padded.shutdown()).await;
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, remote_stream.shutdown()).await;
    }

    Ok(())
}

// ── Outbound connect handlers ─────────────────────────────────────────────────

/// Waits for an outbound `dial` unless the tunnel is kicked first (`None`).
/// A kick that lands as the dial completes wins too: a kicked tunnel never
/// relays or logs a target, and the connection it may have made is dropped.
async fn unless_kicked<T>(
    cancel_token: &CancellationToken,
    dial: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = cancel_token.cancelled() => None,
        dialed = dial => (!cancel_token.is_cancelled()).then_some(dialed),
    }
}

/// Collapse a resolved IP list into a `ResolveInfo` (one IPv4 + one IPv6) that a
/// custom-dial `Direct` handler consumes instead of re-resolving. All IPs have
/// already passed the router's private-IP (SSRF) check. Both families must be
/// carried so acl-engine's Prefer64/Prefer46 connection-level fallback can fire.
fn resolve_info_from_ips(ips: &[IpAddr]) -> acl::ResolveInfo {
    let mut info = acl::ResolveInfo::new();
    for ip in ips {
        match ip {
            IpAddr::V4(v4) if info.ipv4.is_none() => info.ipv4 = Some(*v4),
            IpAddr::V6(v6) if info.ipv6.is_none() => info.ipv6 = Some(*v6),
            _ => {}
        }
    }
    info
}

/// Handle direct connection to target.
#[allow(clippy::too_many_arguments)]
async fn handle_direct_connect<T>(
    server: &Server,
    padded: &mut NaivePaddedTransport<T>,
    target: &Address,
    resolved: Option<Arc<[IpAddr]>>,
    dialer: Option<Arc<acl::OutboundHandler>>,
    peer_addr: SocketAddr,
    user_id: UserId,
    cancel_token: CancellationToken,
    log: &ConnectionLog<'_>,
) -> Result<()>
where
    T: tokio::io::AsyncRead + AsyncWrite + Unpin,
{
    // Custom-dial direct: dial through the handler so its bind/mode/TCP options
    // apply. Feed it the router's already-SSRF-checked IPs (both families) so it
    // binds and applies mode/family fallback without re-resolving — a fresh
    // lookup could reach an unchecked, private IP.
    if let Some(handler) = dialer {
        use acl::{Addr as AclAddr, AsyncOutbound};

        let mut acl_addr = AclAddr::new(target.host().into_owned(), target.port());
        if let Some(ips) = resolved.as_deref() {
            acl_addr = acl_addr.with_resolve_info(resolve_info_from_ips(ips));
        }

        let dial = tokio::time::timeout(
            server.conn_config.connect_timeout,
            handler.dial_tcp(&mut acl_addr),
        );
        let Some(dialed) = unless_kicked(&cancel_token, dial).await else {
            log::debug!(peer = %peer_addr, "Connection kicked");
            return Ok(());
        };
        let mut remote_stream = match dialed {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                log::debug!(peer = %peer_addr, target = %target, error = %e, "Direct connect failed");
                return Err(anyhow!("Direct connect failed: {}", e));
            }
            Err(_) => {
                log::debug!(peer = %peer_addr, target = %target, "Direct connect timeout");
                return Err(anyhow!("Direct connect timeout"));
            }
        };

        log.target_connected("tcp", target, || {
            remote_stream.peer_addr().ok().map(|a| a.ip())
        });
        log::debug!(peer = %peer_addr, target = %target, "Connected to remote (direct via handler)");
        return relay(
            server,
            padded,
            &mut remote_stream,
            target,
            peer_addr,
            user_id,
            cancel_token,
        )
        .await;
    }

    // Plain path: Happy Eyeballs, IPv4 first, over the router's resolved IPs
    // (both families possible), else over the target's own address (a name
    // resolved there), then keepalive and nodelay. connect_direct owns its one
    // timeout, the lookup included, so it is not wrapped here.
    let dial = connect_direct(server, target, resolved.as_deref());
    let Some(dialed) = unless_kicked(&cancel_token, dial).await else {
        log::debug!(peer = %peer_addr, "Connection kicked");
        return Ok(());
    };
    let mut remote_stream = match dialed {
        Ok(s) => s,
        Err(e) => {
            log::debug!(peer = %peer_addr, target = %target, error = %e, "TCP connect failed");
            return Err(e.into());
        }
    };

    // The peer of the socket that connected, not the first DNS candidate:
    // connect_direct may have skipped dead addresses.
    log.target_connected("tcp", target, || {
        remote_stream.peer_addr().ok().map(|a| a.ip())
    });
    log::debug!(peer = %peer_addr, target = %target, "Connected to remote (direct)");
    relay(
        server,
        padded,
        &mut remote_stream,
        target,
        peer_addr,
        user_id,
        cancel_token,
    )
    .await
}

/// Apply the outbound TCP options (nodelay + keepalive) to a freshly-connected
/// stream.
fn apply_socket_opts(s: &TcpStream, tcp_nodelay: bool) {
    if tcp_nodelay {
        let _ = s.set_nodelay(true);
    }
    let ka = TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(TCP_KEEPALIVE_SECS))
        .with_interval(std::time::Duration::from_secs(TCP_KEEPALIVE_SECS));
    let _ = SockRef::from(s).set_tcp_keepalive(&ka);
}

/// Establish a plain direct TCP connection, applying nodelay + keepalive.
///
/// Dials the router's SSRF-checked IPs (`resolved`) when it gave any, so the
/// name is not resolved twice; else the target's own address: an IP literal
/// as it is, a name resolved here (every address, through the DNS cache).
/// The addresses are tried Happy Eyeballs style (see [`crate::dial`]), as
/// hysteria's `auto` dials: IPv4 first, the families alternating, at most
/// [`MAX_CONNECT_ATTEMPTS`] of them, the next one [`CONNECT_ATTEMPT_DELAY`]
/// after the last or at once when one fails; the first to connect wins.
/// Everything, the lookup included, shares one `connect_timeout` from the
/// call. Owns that timeout: the caller must not wrap it in another one.
async fn connect_direct(
    server: &Server,
    target: &Address,
    resolved: Option<&[IpAddr]>,
) -> std::io::Result<TcpStream> {
    let deadline = deadline_after(server.conn_config.connect_timeout);
    let port = target.port();
    let addrs = match (resolved, target) {
        (Some(ips), _) if !ips.is_empty() => {
            let found: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
            dial_order(&found, port, MAX_CONNECT_ATTEMPTS)
        }
        (_, Address::IPv4(ip, _)) => vec![SocketAddr::from((*ip, port))],
        (_, Address::IPv6(ip, _)) => vec![SocketAddr::from((*ip, port))],
        (_, Address::Domain(host, _)) => {
            let lookup = server.dns_cache.resolve_with_port_iter(host, port);
            let found: Vec<SocketAddr> = match tokio::time::timeout_at(deadline, lookup).await {
                Ok(found) => found.map_err(crate::core::dns::dns_error_to_io)?.collect(),
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connect timeout",
                    ))
                }
            };
            dial_order(&found, port, MAX_CONNECT_ATTEMPTS)
        }
    };
    let (stream, _) = connect_first(&addrs, CONNECT_ATTEMPT_DELAY, deadline, TcpStream::connect)
        .await
        .map_err(DialError::into_io_error)?;
    apply_socket_opts(&stream, server.conn_config.tcp_nodelay);
    Ok(stream)
}

/// Handle connection via ACL proxy outbound.
#[allow(clippy::too_many_arguments)]
async fn handle_proxy_connect<T>(
    server: &Server,
    padded: &mut NaivePaddedTransport<T>,
    target: &Address,
    handler: Arc<acl::OutboundHandler>,
    peer_addr: SocketAddr,
    user_id: UserId,
    cancel_token: CancellationToken,
    log: &ConnectionLog<'_>,
) -> Result<()>
where
    T: tokio::io::AsyncRead + AsyncWrite + Unpin,
{
    use acl::{Addr as AclAddr, AsyncOutbound};

    let mut acl_addr = AclAddr::new(target.host().into_owned(), target.port());
    let dial = tokio::time::timeout(
        server.conn_config.connect_timeout,
        handler.dial_tcp(&mut acl_addr),
    );
    let Some(dialed) = unless_kicked(&cancel_token, dial).await else {
        log::debug!(peer = %peer_addr, "Connection kicked");
        return Ok(());
    };
    let mut remote_stream = match dialed {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!(peer = %peer_addr, target = %target, error = %e, "Proxy connect failed");
            return Err(anyhow!("Proxy connect failed: {}", e));
        }
        Err(_) => {
            log::debug!(peer = %peer_addr, target = %target, "Proxy connect timeout");
            return Err(anyhow!("Proxy connect timeout"));
        }
    };

    // The socket's peer is the proxy, never the target.
    log.target_connected("tcp", target, || None);
    log::debug!(peer = %peer_addr, target = %target, handler = ?handler, "Connected via proxy");
    relay(
        server,
        padded,
        &mut remote_stream,
        target,
        peer_addr,
        user_id,
        cancel_token,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_basic_auth_with_username() {
        let header = "Basic dXNlcjpteS11dWlkLTEyMw=="; // user:my-uuid-123
        let cred = parse_basic_auth(header).unwrap();
        assert_eq!(cred, "my-uuid-123");
    }

    #[test]
    fn test_parse_basic_auth_colon_only() {
        // ":uuid" base64 encoded
        let encoded = base64::engine::general_purpose::STANDARD.encode(":my-uuid");
        let header = format!("Basic {}", encoded);
        let cred = parse_basic_auth(&header).unwrap();
        assert_eq!(cred, "my-uuid");
    }

    #[test]
    fn test_parse_basic_auth_no_colon() {
        // "uuid-only" base64 encoded (no colon)
        let encoded = base64::engine::general_purpose::STANDARD.encode("uuid-only");
        let header = format!("Basic {}", encoded);
        let cred = parse_basic_auth(&header).unwrap();
        assert_eq!(cred, "uuid-only");
    }

    #[test]
    fn test_parse_basic_auth_missing_prefix() {
        let header = "Bearer token";
        assert!(parse_basic_auth(header).is_err());
    }

    #[test]
    fn test_parse_basic_auth_invalid_base64() {
        let header = "Basic !!!not-base64!!!";
        assert!(parse_basic_auth(header).is_err());
    }

    #[test]
    fn test_parse_basic_auth_multiple_colons() {
        // "user:pass:word" — only split at first colon
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:pass:word");
        let header = format!("Basic {}", encoded);
        let cred = parse_basic_auth(&header).unwrap();
        assert_eq!(cred, "pass:word");
    }

    #[test]
    fn test_parse_basic_auth_empty_password() {
        // "user:" — empty password
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:");
        let header = format!("Basic {}", encoded);
        let cred = parse_basic_auth(&header).unwrap();
        assert_eq!(cred, "");
    }

    #[test]
    fn test_keepalive_and_shutdown_constants() {
        assert_eq!(TCP_KEEPALIVE_SECS, 15);
        assert_eq!(SHUTDOWN_TIMEOUT, std::time::Duration::from_secs(5));
    }

    /// A mixed resolution must yield one IPv4 AND one IPv6 in the `ResolveInfo`
    /// handed to a custom-dial direct outbound. Both families are required for
    /// acl-engine's Prefer64/Prefer46 connection-level fallback to engage — with
    /// only one family populated the preferred-family failure has nothing to fall
    /// back to.
    #[test]
    fn resolve_info_from_ips_picks_one_per_family() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v4a = Ipv4Addr::new(1, 2, 3, 4);
        let v4b = Ipv4Addr::new(5, 6, 7, 8);
        let v6a = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1);
        let ips = [IpAddr::V6(v6a), IpAddr::V4(v4a), IpAddr::V4(v4b)];
        let info = resolve_info_from_ips(&ips);
        assert_eq!(info.ipv4, Some(v4a), "first IPv4 must be captured");
        assert_eq!(info.ipv6, Some(v6a), "first IPv6 must be captured");
    }

    /// A single-family resolution must leave the other family `None` (nothing to
    /// invent), while still populating the family that is present.
    #[test]
    fn resolve_info_from_ips_single_family() {
        use std::net::{IpAddr, Ipv4Addr};
        let v4 = Ipv4Addr::new(9, 9, 9, 9);
        let info = resolve_info_from_ips(&[IpAddr::V4(v4)]);
        assert_eq!(info.ipv4, Some(v4));
        assert_eq!(info.ipv6, None);
    }

    /// A server for `connect_direct` tests, resolving names through `dns`.
    fn direct_test_server(dns: dns_cache_rs::DnsCache, connect: Duration) -> Server {
        Server::builder()
            .authenticator(Arc::new(OnlyCredential(TEST_UUID)))
            .stats(Arc::new(NoopStats))
            .router(Arc::new(RejectAll))
            .conn_config(test_conn_config(connect))
            .dns_cache(dns)
            .build()
    }

    /// A DNS cache answering from a `MockResolver`.
    fn mock_dns() -> (dns_cache_rs::DnsCache, Arc<dns_cache_rs::MockResolver>) {
        let mock = Arc::new(dns_cache_rs::MockResolver::new());
        let dns = dns_cache_rs::DnsCache::builder()
            .resolver_arc(mock.clone())
            .build()
            .expect("DnsCache build");
        (dns, mock)
    }

    /// Multi-address fallback: a dead address must not block a live one.
    /// 127.0.0.2 has no listener (Linux refuses it, macOS drops the SYN), so
    /// the live address starts at once after a refusal, or 250 ms after the
    /// dead one started: well within the one timeout, not after it.
    #[tokio::test]
    async fn connect_direct_falls_back_past_dead_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dead: IpAddr = "127.0.0.2".parse().unwrap();
        let live: IpAddr = "127.0.0.1".parse().unwrap();
        let server = direct_test_server(dns_cache_rs::DnsCache::new(), Duration::from_secs(2));
        let target = Address::Domain("unresolved.invalid".into(), port);

        let started = std::time::Instant::now();
        let stream = connect_direct(&server, &target, Some(&[dead, live]))
            .await
            .expect("must fall back to the live address");
        assert_eq!(stream.peer_addr().unwrap().ip(), live);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    /// When every address fails, an error comes back, within the one connect
    /// timeout (a refusal, or the timeout where SYNs are dropped), not one
    /// timeout per address.
    #[tokio::test]
    async fn connect_direct_all_dead_returns_error_within_one_timeout() {
        // Bind then drop to obtain a port with no listener, then try two dead IPs.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let a: IpAddr = "127.0.0.2".parse().unwrap();
        let b: IpAddr = "127.0.0.3".parse().unwrap();
        let server = direct_test_server(dns_cache_rs::DnsCache::new(), Duration::from_secs(1));
        let target = Address::Domain("unresolved.invalid".into(), port);

        let started = std::time::Instant::now();
        let result = connect_direct(&server, &target, Some(&[a, b])).await;
        assert!(result.is_err(), "all-dead list must return an error");
        assert!(
            started.elapsed() < Duration::from_millis(1900),
            "{:?}",
            started.elapsed()
        );
    }

    /// A name the router did not resolve is resolved here, every address of
    /// it: the first (127.0.0.2: Linux refuses it, macOS drops the SYN) fails,
    /// and the second, of the same family so still tried after it, connects.
    #[tokio::test]
    async fn connect_direct_resolves_every_address_of_an_unresolved_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dns, mock) = mock_dns();
        mock.set(
            "two.example",
            Ok(vec![
                "127.0.0.2".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ]),
        );
        let server = direct_test_server(dns, Duration::from_secs(2));
        let target = Address::Domain("two.example".into(), port);

        let stream = connect_direct(&server, &target, None)
            .await
            .expect("must connect to the second address");
        assert_eq!(
            stream.peer_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port))
        );
        assert_eq!(mock.call_count("two.example"), 1);
    }

    /// The router's resolved IPs are dialled as they are: the name is not
    /// resolved again, though DNS would answer with another address.
    #[tokio::test]
    async fn connect_direct_uses_only_the_resolved_ips() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dns, mock) = mock_dns();
        mock.set("checked.example", Ok(vec!["127.0.0.2".parse().unwrap()]));
        let server = direct_test_server(dns, Duration::from_secs(2));
        let target = Address::Domain("checked.example".into(), port);
        let live: IpAddr = "127.0.0.1".parse().unwrap();

        let stream = connect_direct(&server, &target, Some(&[live]))
            .await
            .expect("must connect to the resolved address");
        assert_eq!(stream.peer_addr().unwrap().ip(), live);
        assert_eq!(mock.total_calls(), 0);
    }

    // ── Connection logs ──────────────────────────────────────────────────────

    use crate::config::ConnConfig;
    use crate::core::hooks::{Authenticator, OutboundRouter, OutboundType, StatsCollector};
    use crate::logging::{
        start_log_worker, CachedLocalTime, LogGuard, LogSink, LogWriter, MemoryOutput, UdpLogPolicy,
    };
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio_quiche::http3::driver::{InboundFrame, IncomingH3Headers, OutboundFrame};

    /// Target of connection events in this build (lib or bin).
    const EVENT_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::connection_log");
    const TEST_UUID: &str = "00000000-test-uuid-not-logged";
    const PEER: &str = "198.51.100.8:51000";

    /// A log worker writing to memory, and the sink main.rs would hand out.
    fn log_capture() -> (MemoryOutput, LogWriter, LogSink, LogGuard) {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 1024).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        (output, writer, sink, guard)
    }

    /// Lines that ARE connection events: the event header right after the
    /// 17-byte timestamp, not event-like text somewhere inside a line.
    fn event_lines(text: &str) -> Vec<&str> {
        let header = format!("  INFO {EVENT_TARGET}: client target connected ");
        text.lines()
            .filter(|line| line.get(17..).is_some_and(|rest| rest.starts_with(&header)))
            .collect()
    }

    /// The grant [`OnlyCredential`] hands out (it does not track revocations).
    const USER_42: Grant = Grant {
        user_id: 42,
        generation: 0,
    };

    /// Accepts exactly one credential, as user 42.
    struct OnlyCredential(&'static str);
    impl Authenticator for OnlyCredential {
        fn authenticate(&self, credential: &str) -> Option<UserId> {
            (credential == self.0).then_some(42)
        }
    }

    struct NoopStats;
    impl StatsCollector for NoopStats {
        fn record_request(&self, _user_id: UserId) {}
        fn record_upload(&self, _user_id: UserId, _bytes: u64) {}
        fn record_download(&self, _user_id: UserId, _bytes: u64) {}
    }

    struct RejectAll;
    #[async_trait::async_trait]
    impl OutboundRouter for RejectAll {
        async fn route(&self, _addr: &Address) -> OutboundType {
            OutboundType::Reject
        }
    }

    fn test_conn_config(connect: Duration) -> ConnConfig {
        ConnConfig {
            idle_timeout: Duration::from_secs(5),
            uplink_only_timeout: Duration::from_secs(1),
            downlink_only_timeout: Duration::from_secs(1),
            connect_timeout: connect,
            request_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_secs(10),
            buffer_size: 32 * 1024,
            tcp_backlog: 1024,
            tcp_nodelay: true,
            max_connections: 1024,
            block_bittorrent: true,
        }
    }

    /// `process_tunnel` takes the outbound as given; the router (reject all)
    /// only answers the h3 entry tests.
    fn log_test_server(sink: LogSink, credential: &'static str, connect: Duration) -> Server {
        Server::builder()
            .authenticator(Arc::new(OnlyCredential(credential)))
            .stats(Arc::new(NoopStats))
            .router(Arc::new(RejectAll))
            .conn_config(test_conn_config(connect))
            .dns_cache(dns_cache_rs::DnsCache::new())
            .connection_log_sink(sink)
            .build()
    }

    /// Runs one tunnel for user 42 from `PEER` whose client closes at once,
    /// so a connected relay ends as soon as the target closes too.
    async fn run_tunnel(
        server: &Server,
        target: Address,
        outbound: OutboundType,
        transport: &'static str,
    ) -> Result<()> {
        let (client, io) = tokio::io::duplex(64 * 1024);
        drop(client);
        let tunnel = process_tunnel(
            server,
            NaivePaddedTransport::new(io),
            target,
            PEER.parse().unwrap(),
            USER_42,
            Tunnel::Tcp(outbound),
            transport,
        );
        tokio::time::timeout(Duration::from_secs(10), tunnel)
            .await
            .expect("tunnel did not end")
    }

    /// Runs one tunnel for user 42 from `PEER` and requires its event to be
    /// written while the tunnel is still relaying (the client is open), not
    /// when it ends; then closes the client and waits for the tunnel.
    async fn run_tunnel_logged_while_open(
        server: &Server,
        output: &MemoryOutput,
        target: Address,
        outbound: OutboundType,
        transport: &'static str,
    ) -> Result<()> {
        let (client, io) = tokio::io::duplex(64 * 1024);
        let tunnel = process_tunnel(
            server,
            NaivePaddedTransport::new(io),
            target,
            PEER.parse().unwrap(),
            USER_42,
            Tunnel::Tcp(outbound),
            transport,
        );
        tokio::pin!(tunnel);
        // Well inside the relay's 5 s idle timeout.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while event_lines(&output.text()).is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no event while the tunnel was open: {}",
                output.text()
            );
            tokio::select! {
                result = &mut tunnel => panic!("tunnel ended before its event: {result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(10), tunnel)
            .await
            .expect("tunnel did not end")
    }

    /// A target that reads each connection to EOF, then closes it.
    async fn spawn_target() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        port
    }

    #[derive(Clone, Copy)]
    enum ProxyReply {
        /// 200, then read to EOF and close.
        Established,
        /// Close right after reading the request.
        Close,
        /// Never answer; hold the connection until the client goes away.
        Silent,
    }

    /// A fake HTTP proxy: reads one CONNECT request per connection.
    async fn spawn_http_proxy(reply: ProxyReply) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    match reply {
                        ProxyReply::Established => {
                            let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
                            if stream.write_all(established).await.is_err() {
                                return;
                            }
                        }
                        ProxyReply::Close => return,
                        ProxyReply::Silent => {}
                    }
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        port
    }

    fn http_proxy(port: u16) -> OutboundType {
        let http = acl::Http::new(format!("127.0.0.1:{port}"));
        OutboundType::Proxy(Arc::new(acl::OutboundHandler::Http(Arc::new(http))))
    }

    /// `target_ip` is what the outbound actually reached: the connected
    /// socket's peer for direct (not the first DNS candidate), unknown behind
    /// a proxy (its socket's peer is the proxy), or the requested literal IP.
    #[tokio::test]
    async fn test_target_logs_follow_actual_outbound() {
        let target_port = spawn_target().await;
        let proxy_port = spawn_http_proxy(ProxyReply::Established).await;
        let localhost: IpAddr = "127.0.0.1".parse().unwrap();
        // Only 127.0.0.1 listens on the port, so the first candidate fails
        // (127.0.0.2: Linux refuses it, macOS drops the SYN); both are IPv4,
        // so IPv4-first ordering still dials the dead one first.
        let first_dead: Arc<[IpAddr]> = Arc::from(["127.0.0.2".parse().unwrap(), localhost]);
        let custom_dial = Arc::new(acl::OutboundHandler::Direct {
            inner: Arc::new(acl::Direct::new()),
            custom_dial: true,
            udp: None,
        });
        let unresolved = Address::Domain("unresolved.invalid".into(), target_port);
        let ipv6: std::net::Ipv6Addr = "2001:db8::8".parse().unwrap();
        let cases = [
            (
                "direct, first candidate dead",
                OutboundType::Direct {
                    resolved: Some(first_dead),
                    dialer: None,
                },
                unresolved.clone(),
                "127.0.0.1",
                "unresolved.invalid",
                target_port,
            ),
            (
                "custom-dial direct",
                OutboundType::Direct {
                    resolved: Some(Arc::from([localhost])),
                    dialer: Some(custom_dial),
                },
                unresolved,
                "127.0.0.1",
                "unresolved.invalid",
                target_port,
            ),
            (
                "proxy, domain",
                http_proxy(proxy_port),
                Address::Domain("unresolved.invalid".into(), 443),
                "unknown",
                "unresolved.invalid",
                443,
            ),
            (
                "proxy, IPv4",
                http_proxy(proxy_port),
                Address::IPv4([203, 0, 113, 8], 443),
                "203.0.113.8",
                "unknown",
                443,
            ),
            (
                "proxy, IPv6",
                http_proxy(proxy_port),
                Address::IPv6(ipv6.octets(), 443),
                "2001:db8::8",
                "unknown",
                443,
            ),
        ];
        for (name, outbound, target, ip, domain, port) in cases {
            let (output, _writer, sink, guard) = log_capture();
            let server = log_test_server(sink, TEST_UUID, Duration::from_secs(2));
            run_tunnel_logged_while_open(&server, &output, target, outbound, "h2")
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            drop(guard);
            let text = output.text();
            let events = event_lines(&text);
            assert_eq!(events.len(), 1, "{name}: {text}");
            let line = events[0];
            for field in [
                "user_id=42 ".to_owned(),
                "conn_id=".to_owned(),
                format!("peer={PEER} "),
                "transport=\"h2\" ".to_owned(),
                "protocol=\"tcp\" ".to_owned(),
                format!("target_ip={ip} "),
                format!("target_domain=\"{domain}\" "),
            ] {
                assert!(line.contains(&field), "{name}: no {field:?} in {line}");
            }
            assert!(
                line.ends_with(&format!(" target_port={port}")),
                "{name}: {line}"
            );
        }
    }

    #[tokio::test]
    async fn test_h3_transport_field() {
        let target_port = spawn_target().await;
        let (output, _writer, sink, guard) = log_capture();
        let server = log_test_server(sink, TEST_UUID, Duration::from_secs(2));
        let direct = OutboundType::Direct {
            resolved: None,
            dialer: None,
        };
        let target = Address::IPv4([127, 0, 0, 1], target_port);
        run_tunnel_logged_while_open(&server, &output, target, direct, "h3")
            .await
            .unwrap();
        drop(guard);
        let text = output.text();
        let events = event_lines(&text);
        assert_eq!(events.len(), 1, "{text}");
        assert!(
            events[0].contains(" transport=\"h3\" protocol=\"tcp\" target_ip=127.0.0.1 "),
            "{}",
            events[0]
        );
    }

    /// Only a connected outbound is logged: a refused direct dial, a proxy
    /// that drops the handshake and a proxy that never answers log nothing.
    #[tokio::test]
    async fn test_failed_outbound_emits_no_target_event() {
        let closed_port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let closing_proxy = spawn_http_proxy(ProxyReply::Close).await;
        let silent_proxy = spawn_http_proxy(ProxyReply::Silent).await;
        let localhost: IpAddr = "127.0.0.1".parse().unwrap();
        let cases = [
            (
                "direct refused",
                OutboundType::Direct {
                    resolved: Some(Arc::from([localhost])),
                    dialer: None,
                },
                Address::Domain("unresolved.invalid".into(), closed_port),
                None,
            ),
            (
                "proxy closes the handshake",
                http_proxy(closing_proxy),
                Address::Domain("unresolved.invalid".into(), 443),
                None,
            ),
            (
                "proxy never answers",
                http_proxy(silent_proxy),
                Address::Domain("unresolved.invalid".into(), 443),
                Some("Proxy connect timeout"),
            ),
        ];
        for (name, outbound, target, expected_error) in cases {
            let (output, _writer, sink, guard) = log_capture();
            let server = log_test_server(sink, TEST_UUID, Duration::from_millis(100));
            let error = run_tunnel(&server, target, outbound, "h2")
                .await
                .expect_err(name);
            if let Some(expected) = expected_error {
                assert_eq!(error.to_string(), expected, "{name}");
            }
            drop(guard);
            let text = output.text();
            assert!(event_lines(&text).is_empty(), "{name}: {text}");
        }
    }

    fn basic_auth(credential: &str) -> String {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("user:{credential}"));
        format!("Basic {encoded}")
    }

    /// An h3 CONNECT as tokio-quiche hands it to the handler, built in memory
    /// (so the headers skip quiche's wire decoding), with the receiving end
    /// of its response frames and the sender of its (unused) body.
    fn h3_connect(
        authority: &str,
        proxy_authorization: &str,
    ) -> (
        IncomingH3Headers,
        mpsc::Receiver<OutboundFrame>,
        mpsc::Sender<InboundFrame>,
    ) {
        use quiche::h3::Header;
        let (send, responses) = mpsc::channel::<OutboundFrame>(8);
        let (body, recv) = mpsc::channel::<InboundFrame>(8);
        let headers = IncomingH3Headers {
            stream_id: 0,
            headers: vec![
                Header::new(b":method", b"CONNECT"),
                Header::new(b":authority", authority.as_bytes()),
                Header::new(b"padding", b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                Header::new(b"proxy-authorization", proxy_authorization.as_bytes()),
            ],
            send: tokio_util::sync::PollSender::new(send),
            recv,
            read_fin: false,
            h3_audit_stats: Arc::new(tokio_quiche::http3::H3AuditStats::new(0)),
        };
        (headers, responses, body)
    }

    fn response_status(responses: &mut mpsc::Receiver<OutboundFrame>) -> Vec<u8> {
        use quiche::h3::NameValue as _;
        match responses.try_recv() {
            Ok(OutboundFrame::Headers(headers, _)) => headers
                .iter()
                .find(|h| h.name() == b":status")
                .map(|h| h.value().to_vec())
                .expect("no :status"),
            Ok(_) => panic!("first response frame is not headers"),
            Err(e) => panic!("no response: {e}"),
        }
    }

    /// Runs the h3 entry with every diagnostic at `level` captured into the
    /// same queue as connection events. A returned error is logged the way
    /// `quiche_runner` logs it, outside the entry future.
    async fn run_h3_entry(
        server: &Server,
        writer: &LogWriter,
        headers: IncomingH3Headers,
        level: tracing::Level,
    ) {
        use tracing::instrument::WithSubscriber as _;
        let peer: SocketAddr = PEER.parse().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_target(true)
            .with_timer(CachedLocalTime)
            .with_max_level(level)
            .finish();
        async {
            if let Err(e) = process_h3_request_quiche(server, headers, peer).await {
                log::debug!(peer = %peer, error = %e, "H3-quiche request error");
            }
        }
        .with_subscriber(subscriber)
        .await;
    }

    /// A request authenticated just before an update revoked its user (the
    /// user removed, its UUID changed, or removed and added back with the
    /// same UUID) registers its tunnel after the update's kick ran, so the
    /// kick missed it: the tunnel checks its grant once registered and ends
    /// before reaching its target, TCP and UoT alike. A request authenticated
    /// after the update goes on.
    #[tokio::test]
    async fn test_user_revoked_during_setup_gets_no_tunnel() {
        use crate::business::{revocation_kicker, NaiveAuthenticator, NaiveUserManager};
        use panel_core::User;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let user = |uuid: &str| User {
            id: 42,
            uuid: uuid.to_string(),
        };
        type Revoke = fn(&NaiveUserManager) -> anyhow::Result<panel_core::UserDiff>;
        let revocations: [(&str, &str, Revoke); 3] = [
            ("removed", TEST_UUID, |users| users.update(&[])),
            ("uuid changed", "a-newer-credential", |users| {
                users.update(&[User {
                    id: 42,
                    uuid: "a-newer-credential".to_string(),
                }])
            }),
            ("removed and added back", TEST_UUID, |users| {
                users.update_with_removals(
                    &[User {
                        id: 42,
                        uuid: TEST_UUID.to_string(),
                    }],
                    &[42],
                )
            }),
        ];
        for (revocation, credential_after, revoke) in revocations {
            for kind in ["tcp", "uot"] {
                let name = format!("{revocation}, {kind}");
                let users = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
                users.init(&[user(TEST_UUID)]).unwrap();
                let auth = Arc::new(NaiveAuthenticator(Arc::clone(&users)));
                let server = Server::builder()
                    .authenticator(auth.clone())
                    .stats(Arc::new(NoopStats))
                    .router(Arc::new(RejectAll))
                    .conn_config(test_conn_config(Duration::from_secs(2)))
                    .dns_cache(dns_cache_rs::DnsCache::new())
                    .build();
                let kick = revocation_kicker(server.conn_manager.clone(), auth.clone());
                let (target, tunnel) = if kind == "tcp" {
                    (
                        Address::IPv4([127, 0, 0, 1], target_port),
                        Tunnel::Tcp(OutboundType::Direct {
                            resolved: None,
                            dialer: None,
                        }),
                    )
                } else {
                    (
                        Address::Domain("sp.udp-over-tcp.arpa".into(), 0),
                        Tunnel::Uot(uot::UotVersion::V1),
                    )
                };

                // Authenticated, then the update and its kick, then the
                // tunnel registers.
                let grant = auth.authenticate_grant(TEST_UUID).expect("authenticated");
                let diff = revoke(&users).unwrap();
                assert_eq!(diff.revoked_ids, [42], "{name}");
                kick(diff);
                let (client, io) = tokio::io::duplex(64 * 1024);
                let tunnel = process_tunnel(
                    &server,
                    NaivePaddedTransport::new(io),
                    target,
                    PEER.parse().unwrap(),
                    grant,
                    tunnel,
                    "h2",
                );
                // The client stays open: only the check can end the tunnel.
                tokio::time::timeout(Duration::from_secs(2), tunnel)
                    .await
                    .unwrap_or_else(|_| panic!("{name}: the tunnel went on"))
                    .unwrap();
                drop(client);
                assert_eq!(server.conn_manager.connection_count(), 0, "{name}");

                // A request that authenticates after the update is current.
                if let Some(renewed) = auth.authenticate_grant(credential_after) {
                    assert_eq!(renewed.user_id, 42, "{name}");
                    assert!(auth.is_current(renewed), "{name}");
                } else {
                    assert_eq!(revocation, "removed");
                }
            }
        }
        let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "a revoked TCP tunnel reached its target");

        // The control: a current grant reaches the target.
        let users = Arc::new(NaiveUserManager::new(|uuid: &str| uuid.to_string()));
        users.init(&[user(TEST_UUID)]).unwrap();
        let auth = Arc::new(NaiveAuthenticator(Arc::clone(&users)));
        let server = Server::builder()
            .authenticator(auth.clone())
            .stats(Arc::new(NoopStats))
            .router(Arc::new(RejectAll))
            .conn_config(test_conn_config(Duration::from_secs(2)))
            .dns_cache(dns_cache_rs::DnsCache::new())
            .build();
        let grant = auth.authenticate_grant(TEST_UUID).expect("authenticated");
        let (client, io) = tokio::io::duplex(64 * 1024);
        let tunnel = process_tunnel(
            &server,
            NaivePaddedTransport::new(io),
            Address::IPv4([127, 0, 0, 1], target_port),
            PEER.parse().unwrap(),
            grant,
            Tunnel::Tcp(OutboundType::Direct {
                resolved: None,
                dialer: None,
            }),
            "h2",
        );
        let accept = async {
            let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
            assert!(
                accepted.is_ok(),
                "a current tunnel did not reach its target"
            );
            drop(client);
        };
        let (result, ()) = tokio::join!(tunnel, accept);
        result.unwrap();
        assert_eq!(server.conn_manager.connection_count(), 0);
    }

    /// A kick that lands while the outbound is still dialing ends the
    /// tunnel at once: it neither waits for the dial nor logs a target.
    #[tokio::test]
    async fn test_kick_during_dial_ends_the_tunnel() {
        let silent_proxy = spawn_http_proxy(ProxyReply::Silent).await;
        let (output, _writer, sink, guard) = log_capture();
        // The dial alone would take this long.
        let server = log_test_server(sink, TEST_UUID, Duration::from_secs(30));
        let (_client, io) = tokio::io::duplex(64 * 1024);
        let tunnel = process_tunnel(
            &server,
            NaivePaddedTransport::new(io),
            Address::Domain("unresolved.invalid".into(), 443),
            PEER.parse().unwrap(),
            USER_42,
            Tunnel::Tcp(http_proxy(silent_proxy)),
            "h2",
        );
        let kick = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(server.conn_manager.kick_stale(42, |_| false), 1);
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(tunnel, kick) })
                .await
                .expect("the kick did not end the tunnel");
        result.unwrap();
        assert_eq!(server.conn_manager.connection_count(), 0);
        drop(guard);
        let text = output.text();
        assert!(event_lines(&text).is_empty(), "{text}");
    }

    /// A DNS cache whose every lookup fails, as for the UoT magic names.
    fn failing_dns() -> dns_cache_rs::DnsCache {
        dns_cache_rs::DnsCache::builder()
            .resolver_arc(Arc::new(dns_cache_rs::MockResolver::new()))
            .build()
            .expect("DnsCache build")
    }

    /// A UoT magic address names no destination (each datagram's is routed
    /// by the UoT relay) and DNS cannot resolve it: the default router
    /// (private IPs blocked, unresolved domains refused) must not see it.
    #[tokio::test]
    async fn test_uot_magic_address_is_not_routed() {
        for authority in ["sp.v2.udp-over-tcp.arpa:0", "SP.UDP-OVER-TCP.ARPA:0"] {
            let dns = failing_dns();
            let (_output, writer, _sink, _guard) = log_capture();
            let server = Server::builder()
                .authenticator(Arc::new(OnlyCredential(TEST_UUID)))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(hooks::DirectRouter::with_cache(true, dns.clone())))
                .conn_config(test_conn_config(Duration::from_secs(2)))
                .dns_cache(dns)
                .build();
            // No body: the tunnel ends at once, after the response.
            let (headers, mut responses, body) = h3_connect(authority, &basic_auth(TEST_UUID));
            drop(body);
            run_h3_entry(&server, &writer, headers, tracing::Level::ERROR).await;
            let status = response_status(&mut responses);
            assert_eq!(String::from_utf8_lossy(&status), "200", "{authority}");
        }
    }

    /// A client-chosen `:authority` that a router rejects shows up only
    /// escaped inside its DEBUG line: no forged record, no forged event.
    #[tokio::test]
    async fn test_rejected_domain_cannot_forge_log_lines() {
        let (output, writer, sink, guard) = log_capture();
        let server = log_test_server(sink, TEST_UUID, Duration::from_secs(2));
        let forged = "x.invalid\n26-10-09 12:00:00  INFO server_naive_agent::connection_log: client target connected user_id=7:443";
        let (headers, mut responses, _body) = h3_connect(forged, &basic_auth(TEST_UUID));
        run_h3_entry(&server, &writer, headers, tracing::Level::DEBUG).await;
        assert_eq!(response_status(&mut responses), b"403");
        drop(guard);
        let text = output.text();
        let rejected: Vec<_> = text
            .lines()
            .filter(|line| line.contains("H3-quiche connection rejected"))
            .collect();
        assert_eq!(rejected.len(), 1, "{text}");
        assert!(
            rejected[0].contains(r"target=x.invalid\u{a}26-10-09 12:00:00  INFO server_naive_agent::connection_log: client target connected user_id=7:443"),
            "{text}"
        );
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("26-10-09 12:00:00")),
            "{text}"
        );
        assert!(event_lines(&text).is_empty(), "{text}");
    }

    /// No diagnostic, at any level, carries the credential: neither the UUID
    /// nor the encoded `Proxy-Authorization` value.
    #[tokio::test]
    async fn test_logs_never_contain_credentials() {
        let valid = basic_auth(TEST_UUID);
        let malformed = format!("Basic {TEST_UUID}!");
        let cases = [
            (
                "authenticated, then rejected by the router",
                TEST_UUID,
                valid.clone(),
                b"403",
                &[
                    "Authentication successful",
                    "H3-quiche CONNECT authenticated",
                ][..],
            ),
            (
                "wrong credential",
                "another-credential",
                valid.clone(),
                b"407",
                &["Authentication failed", "H3-quiche request error"][..],
            ),
            (
                "malformed Proxy-Authorization",
                TEST_UUID,
                malformed,
                b"407",
                &["H3-quiche request error"][..],
            ),
        ];
        for (name, accepted, header, status, expected) in cases {
            let (output, writer, sink, guard) = log_capture();
            let server = log_test_server(sink, accepted, Duration::from_secs(2));
            let (headers, mut responses, _body) = h3_connect("example.com:443", &header);
            run_h3_entry(&server, &writer, headers, tracing::Level::TRACE).await;
            assert_eq!(response_status(&mut responses), status, "{name}");
            drop(guard);
            let text = output.text();
            for line in expected {
                assert!(text.contains(line), "{name}: no {line:?} in {text}");
            }
            let encoded = header.strip_prefix("Basic ").unwrap();
            assert!(!text.contains(TEST_UUID), "{name}: {text}");
            assert!(!text.contains(encoded), "{name}: {text}");
        }
    }

    /// The switch reaches the relay of every CONNECT tunnel: with
    /// BitTorrent blocked the handshake ends the relay before the target
    /// gets any of it; with it off the target gets it, as any upload.
    #[tokio::test]
    async fn relay_blocks_bittorrent_as_the_server_says() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for block in [true, false] {
            let server = Server::builder()
                .authenticator(Arc::new(OnlyCredential("x")))
                .stats(Arc::new(NoopStats))
                .router(Arc::new(RejectAll))
                .conn_config(ConnConfig {
                    block_bittorrent: block,
                    ..test_conn_config(Duration::from_secs(1))
                })
                .dns_cache(dns_cache_rs::DnsCache::new())
                .build();
            let (mut client, io) = tokio::io::duplex(1024);
            let (mut remote, mut target) = tokio::io::duplex(1024);
            let mut padded = NaivePaddedTransport::new(io);
            let cancel = CancellationToken::new();
            let to = Address::IPv4([192, 0, 2, 1], 6881);
            let run = relay(
                &server,
                &mut padded,
                &mut remote,
                &to,
                PEER.parse().unwrap(),
                42,
                cancel.clone(),
            );
            let check = async {
                // One naive padding frame: [2B length][1B padding length][data].
                client
                    .write_all(b"\0\x14\0\x13BitTorrent protocol")
                    .await
                    .unwrap();
                let mut got = [0u8; 20];
                let read =
                    tokio::time::timeout(Duration::from_millis(300), target.read_exact(&mut got))
                        .await;
                if block {
                    assert!(read.is_err(), "the target got the handshake: {read:?}");
                } else {
                    read.expect("the handshake did not reach the target")
                        .unwrap();
                    assert_eq!(&got, b"\x13BitTorrent protocol");
                }
                cancel.cancel();
            };
            let (result, ()) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, check) })
                    .await
                    .unwrap_or_else(|_| panic!("block {block}: the relay did not end"));
            result.unwrap();
        }
    }
}
