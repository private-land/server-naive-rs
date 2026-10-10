//! UDP-over-TCP (UoT) relay for NaiveProxy.
//!
//! When a client CONNECTs to one of the magic addresses below, the stream
//! carries UDP packets framed over the (already-padded) H2 tunnel.
//!
//! Magic addresses:
//!   v2: sp.v2.udp-over-tcp.arpa
//!   v1: sp.udp-over-tcp.arpa
//!
//! V2 wire format (after the 200 OK and padding):
//!   Request  = [1B isConnect][SocksaddrSerializer addr+port]
//!   Per-pkt  = [AddrParser addr+port (only if !isConnect)][2B len BE][payload]
//!
//! V1 uses only per-packet addressing (no initial Request).
//!
//! Address encodings:
//!   SocksaddrSerializer: 0x01=IPv4(4+2B)  0x04=IPv6(16+2B)  0x03=FQDN(1B+N+2B)
//!   AddrParser:          0x00=IPv4(4+2B)  0x01=IPv6(16+2B)  0x02=FQDN(1B+N+2B)

use anyhow::{anyhow, Result};
use dns_cache_rs::DnsCache;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::connection_log::{ConnectionLog, UdpTargetLog};
use crate::core::hooks::StatsCollector;
use crate::core::{Address, UserId};
use crate::logger::log;

/// Matches the shutdown timeout used in the TCP relay path.
const UOT_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

// ── Magic addresses ───────────────────────────────────────────────────────────

const MAGIC_V2: &str = "sp.v2.udp-over-tcp.arpa";
const MAGIC_V1: &str = "sp.udp-over-tcp.arpa";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UotVersion {
    V1,
    V2,
}

/// Returns `Some(version)` if `host` is a UoT magic address, `None` otherwise.
pub fn detect_uot(host: &str) -> Option<UotVersion> {
    if host.eq_ignore_ascii_case(MAGIC_V2) {
        Some(UotVersion::V2)
    } else if host.eq_ignore_ascii_case(MAGIC_V1) {
        Some(UotVersion::V1)
    } else {
        None
    }
}

// ── Address serialization ─────────────────────────────────────────────────────

/// Reads a `SocksaddrSerializer`-encoded address+port.
///
/// Type bytes: 0x01=IPv4  0x04=IPv6  0x03=FQDN. The FQDN type stays a
/// domain even when its text is an IP; IP types are never formatted.
async fn read_socks_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Address> {
    let ty = r.read_u8().await?;
    match ty {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Address::IPv4(ip, port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Address::IPv6(ip, port))
        }
        0x03 => {
            let len = r.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let domain =
                String::from_utf8(domain).map_err(|_| anyhow!("invalid FQDN in UoT request"))?;
            Ok(Address::Domain(domain, port))
        }
        other => Err(anyhow!("unknown SocksaddrSerializer type: {:#x}", other)),
    }
}

/// Reads an `AddrParser`-encoded address+port (per-packet addressing).
///
/// Type bytes: 0x00=IPv4  0x01=IPv6  0x02=FQDN, kept as in `read_socks_addr`.
async fn read_addr_parser<R: AsyncRead + Unpin>(r: &mut R) -> Result<Address> {
    let ty = r.read_u8().await?;
    match ty {
        0x00 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Address::IPv4(ip, port))
        }
        0x01 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Address::IPv6(ip, port))
        }
        0x02 => {
            let len = r.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let domain =
                String::from_utf8(domain).map_err(|_| anyhow!("invalid FQDN in UoT packet"))?;
            Ok(Address::Domain(domain, port))
        }
        other => Err(anyhow!("unknown AddrParser type: {:#x}", other)),
    }
}

/// Writes an `AddrParser`-encoded `SocketAddr`.
async fn write_addr_parser<W: AsyncWrite + Unpin>(w: &mut W, addr: SocketAddr) -> Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            w.write_u8(0x00).await?;
            w.write_all(&v4.ip().octets()).await?;
            w.write_u16(v4.port()).await?;
        }
        SocketAddr::V6(v6) => {
            w.write_u8(0x01).await?;
            w.write_all(&v6.ip().octets()).await?;
            w.write_u16(v6.port()).await?;
        }
    }
    Ok(())
}

/// Writes one UoT packet (per-packet address prefix + 2B length + payload).
async fn write_uot_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    from: SocketAddr,
    data: &[u8],
    is_connect: bool,
) -> Result<()> {
    if !is_connect {
        write_addr_parser(writer, from).await?;
    }
    writer.write_u16(data.len() as u16).await?;
    writer.write_all(data).await?;
    Ok(())
}

// ── DNS resolution ────────────────────────────────────────────────────────────

async fn resolve_target(dns: &DnsCache, target: &Address) -> Result<SocketAddr> {
    match target {
        Address::IPv4(ip, port) => Ok(SocketAddr::from((*ip, *port))),
        Address::IPv6(ip, port) => Ok(SocketAddr::from((*ip, *port))),
        // An IP sent as FQDN text needs no lookup either.
        Address::Domain(host, port) => match host.parse::<std::net::IpAddr>() {
            Ok(ip) => Ok(SocketAddr::new(ip, *port)),
            Err(_) => crate::core::dns::resolve_socket_addr(dns, target)
                .await
                .map_err(|e| anyhow!("DNS error for {}: {}", host, e)),
        },
    }
}

// ── UoT relay ─────────────────────────────────────────────────────────────────

/// Handle a UDP-over-TCP stream after the 200 OK has been sent.
///
/// `stream` is the padded H2 stream (implements `AsyncRead + AsyncWrite`).
///
/// Uses `tokio::join!` so the output half always reaches `h2_writer.shutdown()`
/// regardless of whether the relay ends naturally or is cancelled by `cancel`.
/// This ensures the H2 write side sends a clean FIN instead of an abrupt RST.
///
/// `log` records the targets datagrams were actually sent to: once after a
/// connect-mode `connect`, and per tunnel deduplicated in per-packet mode.
#[allow(clippy::too_many_arguments)]
pub async fn handle_uot_stream<S>(
    mut stream: S,
    version: UotVersion,
    dns: DnsCache,
    stats: Arc<dyn StatsCollector>,
    user_id: UserId,
    peer_addr: SocketAddr,
    cancel: CancellationToken,
    log: &ConnectionLog<'_>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // ── Read UoT request (v2 only) ────────────────────────────────────────────
    // Connect mode keeps the requested address for the log next to the
    // resolved one used for I/O.
    let (is_connect, fixed) = if version == UotVersion::V2 {
        let is_connect = stream.read_u8().await? != 0;
        let target = read_socks_addr(&mut stream).await?;
        let fixed = if is_connect {
            let dest = resolve_target(&dns, &target).await?;
            Some((target, dest))
        } else {
            None
        };
        log::debug!(
            peer = %peer_addr,
            is_connect,
            dest = ?fixed.as_ref().map(|(_, dest)| dest),
            "UoT v2 request"
        );
        (is_connect, fixed)
    } else {
        // V1: always per-packet addressing, no initial request.
        log::debug!(peer = %peer_addr, "UoT v1 connection");
        (false, None)
    };

    // ── Create UDP socket ─────────────────────────────────────────────────────
    // Bind dual-stack so we can send to both IPv4 and IPv6 destinations.
    let udp = Arc::new(match UdpSocket::bind("[::]:0").await {
        Ok(s) => s,
        Err(_) => UdpSocket::bind("0.0.0.0:0").await?,
    });

    if let Some((target, dest)) = &fixed {
        udp.connect(*dest).await?;
        log.target_connected("udp", target, || Some(dest.ip()));
    }

    let (mut h2_reader, mut h2_writer) = tokio::io::split(stream);

    let udp_send = Arc::clone(&udp);
    let udp_recv = Arc::clone(&udp);
    let stats_in = Arc::clone(&stats);
    let stats_out = Arc::clone(&stats);
    let dns2 = dns.clone();

    // When either direction ends (error or cancel), signal the other to stop.
    let inner = CancellationToken::new();
    let cancel_a = cancel.clone();
    let inner_a = inner.clone();

    // ── Input loop: H2 → UDP ──────────────────────────────────────────────────
    let input = async move {
        let mut payload_buf = vec![0u8; 65535];
        let mut targets = UdpTargetLog::default();
        'read: loop {
            let next = async {
                let destination: Option<(Address, SocketAddr)> = if is_connect {
                    None // connected socket; dest is implicit
                } else {
                    let target = read_addr_parser(&mut h2_reader).await?;
                    let dest = resolve_target(&dns2, &target).await?;
                    Some((target, dest))
                };

                let len = h2_reader.read_u16().await? as usize;
                if len == 0 {
                    return Ok::<_, anyhow::Error>(());
                }
                h2_reader.read_exact(&mut payload_buf[..len]).await?;
                let payload = &payload_buf[..len];

                let sent = match &destination {
                    None => udp_send.send(payload).await?,
                    Some((_, dest)) => udp_send.send_to(payload, *dest).await?,
                };
                stats_in.record_upload(user_id, sent as u64);
                // Only a datagram that left in full counts as a target.
                if let Some((target, dest)) = destination {
                    if sent == payload.len() {
                        targets.record(log, target, dest);
                    }
                }
                Ok(())
            };

            tokio::select! {
                r = next => {
                    if let Err(e) = r {
                        log::debug!(peer = %peer_addr, error = %e, "UoT input ended");
                        inner_a.cancel();
                        break 'read;
                    }
                }
                _ = cancel_a.cancelled() => { inner_a.cancel(); break 'read; }
                _ = inner_a.cancelled() => break 'read,
            }
        }
    };

    let cancel_b = cancel.clone();
    let inner_b = inner.clone();

    // ── Output loop: UDP → H2 ────────────────────────────────────────────────
    let output = async move {
        let mut buf = vec![0u8; 65535];
        'write: loop {
            tokio::select! {
                result = udp_recv.recv_from(&mut buf) => {
                    match result {
                        Ok((n, from)) => {
                            // write_uot_packet is awaited inside the handler; cancel
                            // is not checked mid-write (intentional: avoids partial frames).
                            if write_uot_packet(&mut h2_writer, from, &buf[..n], is_connect)
                                .await
                                .is_err()
                            {
                                inner_b.cancel();
                                break 'write;
                            }
                            stats_out.record_download(user_id, n as u64);
                        }
                        Err(e) => {
                            log::debug!(peer = %peer_addr, error = %e, "UoT output ended");
                            inner_b.cancel();
                            break 'write;
                        }
                    }
                }
                _ = cancel_b.cancelled() => { inner_b.cancel(); break 'write; }
                _ = inner_b.cancelled() => break 'write,
            }
        }

        // Always shut down the write half cleanly — gives the client a proper FIN
        // instead of an abrupt RST regardless of whether we exited due to cancel,
        // error, or natural EOF.
        let _ = tokio::time::timeout(UOT_SHUTDOWN_TIMEOUT, h2_writer.shutdown()).await;
    };

    tokio::join!(input, output);

    if cancel.is_cancelled() {
        log::debug!(peer = %peer_addr, "UoT connection kicked");
    }

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    // ── helpers ───────────────────────────────────────────────────────────────

    /// Wraps any `AsyncRead + AsyncWrite` and records whether `shutdown()` was called.
    struct ShutdownTracker<T> {
        inner: T,
        shutdown_called: Arc<AtomicBool>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for ShutdownTracker<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for ShutdownTracker<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_called.store(true, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl<T: Unpin> Unpin for ShutdownTracker<T> {}

    struct NoopStats;
    impl StatsCollector for NoopStats {
        fn record_request(&self, _: UserId) {}
        fn record_upload(&self, _: UserId, _: u64) {}
        fn record_download(&self, _: UserId, _: u64) {}
    }

    // ── shutdown-on-cancel ────────────────────────────────────────────────────

    /// RED → GREEN: shutdown() must be called on the H2 write half when the
    /// cancel token fires — not just on natural EOF.
    ///
    /// Before the fix the outer `tokio::select!` dropped both futures on cancel,
    /// so h2_writer.shutdown() was never reached.  After the fix `tokio::join!`
    /// keeps the output future alive long enough to call shutdown().
    #[tokio::test]
    async fn shutdown_called_on_cancel() {
        let shutdown_called = Arc::new(AtomicBool::new(false));

        // DuplexStream: dropping the client half makes the server half see EOF on reads.
        let (client, server) = tokio::io::duplex(1024);
        drop(client);

        let stream = ShutdownTracker {
            inner: server,
            shutdown_called: shutdown_called.clone(),
        };

        let cancel = CancellationToken::new();
        cancel.cancel(); // fire immediately

        handle_uot_stream(
            stream,
            UotVersion::V1,
            DnsCache::new(),
            Arc::new(NoopStats),
            1,
            "127.0.0.1:1".parse().unwrap(),
            cancel,
            &ConnectionLog::new(None, 1, 1, "127.0.0.1:1".parse().unwrap(), "h2"),
        )
        .await
        .unwrap();

        assert!(
            shutdown_called.load(Ordering::SeqCst),
            "h2_writer.shutdown() must be called when cancel token fires"
        );
    }

    /// Verify shutdown() is also called when the H2 read side reaches EOF
    /// (natural end — no external cancel involved).
    #[tokio::test]
    async fn shutdown_called_on_natural_eof() {
        let shutdown_called = Arc::new(AtomicBool::new(false));

        let (client, server) = tokio::io::duplex(1024);
        drop(client); // immediate EOF on reads

        let stream = ShutdownTracker {
            inner: server,
            shutdown_called: shutdown_called.clone(),
        };

        handle_uot_stream(
            stream,
            UotVersion::V1,
            DnsCache::new(),
            Arc::new(NoopStats),
            1,
            "127.0.0.1:1".parse().unwrap(),
            CancellationToken::new(), // never fired
            &ConnectionLog::new(None, 1, 1, "127.0.0.1:1".parse().unwrap(), "h2"),
        )
        .await
        .unwrap();

        assert!(
            shutdown_called.load(Ordering::SeqCst),
            "h2_writer.shutdown() must be called on natural EOF"
        );
    }

    // ── existing parse tests (unchanged) ─────────────────────────────────────

    #[test]
    fn detect_magic_v2() {
        assert_eq!(detect_uot(MAGIC_V2), Some(UotVersion::V2));
        assert_eq!(detect_uot("SP.V2.UDP-OVER-TCP.ARPA"), Some(UotVersion::V2));
    }

    #[test]
    fn detect_magic_v1() {
        assert_eq!(detect_uot(MAGIC_V1), Some(UotVersion::V1));
    }

    #[test]
    fn detect_normal_host() {
        assert_eq!(detect_uot("example.com"), None);
        assert_eq!(detect_uot("1.1.1.1"), None);
    }

    #[tokio::test]
    async fn read_socks_addr_ipv4() {
        let data = [0x01, 1, 2, 3, 4, 0x01, 0xbb]; // type=IPv4, 1.2.3.4:443
        let mut cursor = std::io::Cursor::new(&data);
        let addr = read_socks_addr(&mut cursor).await.unwrap();
        assert_eq!(addr, Address::IPv4([1, 2, 3, 4], 443));
    }

    #[tokio::test]
    async fn read_socks_addr_fqdn() {
        let domain = b"example.com";
        let mut data = vec![0x03, domain.len() as u8];
        data.extend_from_slice(domain);
        data.push(0x01);
        data.push(0xbb); // port 443
        let mut cursor = std::io::Cursor::new(&data);
        let addr = read_socks_addr(&mut cursor).await.unwrap();
        assert_eq!(addr, Address::Domain("example.com".into(), 443));
    }

    #[tokio::test]
    async fn read_addr_parser_ipv4() {
        let data = [0x00, 8, 8, 8, 8, 0x00, 53]; // type=IPv4, 8.8.8.8:53
        let mut cursor = std::io::Cursor::new(&data);
        let addr = read_addr_parser(&mut cursor).await.unwrap();
        assert_eq!(addr, Address::IPv4([8, 8, 8, 8], 53));
    }

    /// An IPv6 type parses to `Address::IPv6`; IP text in the FQDN type
    /// stays a domain (logged as requested, never reparsed).
    #[tokio::test]
    async fn read_socks_addr_preserves_domain() {
        let ipv6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut data = vec![0x04];
        data.extend_from_slice(&ipv6.octets());
        data.extend_from_slice(&443u16.to_be_bytes());
        data.extend_from_slice(&[0x03, 9]);
        data.extend_from_slice(b"127.0.0.1");
        data.extend_from_slice(&53u16.to_be_bytes());
        let mut cursor = std::io::Cursor::new(&data);
        let first = read_socks_addr(&mut cursor).await.unwrap();
        assert_eq!(first, Address::IPv6(ipv6.octets(), 443));
        let second = read_socks_addr(&mut cursor).await.unwrap();
        assert_eq!(second, Address::Domain("127.0.0.1".into(), 53));
    }

    #[tokio::test]
    async fn read_addr_parser_preserves_domain() {
        let ipv6: std::net::Ipv6Addr = "::1".parse().unwrap();
        let mut data = vec![0x01];
        data.extend_from_slice(&ipv6.octets());
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&[0x02, 3]);
        data.extend_from_slice(b"::1");
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&[0x02, 11]);
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&443u16.to_be_bytes());
        let mut cursor = std::io::Cursor::new(&data);
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap(),
            Address::IPv6(ipv6.octets(), 53)
        );
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap(),
            Address::Domain("::1".into(), 53)
        );
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap(),
            Address::Domain("example.com".into(), 443)
        );
    }

    /// IP text in the FQDN type never reaches DNS, as before addresses were
    /// parsed into `Address`.
    #[tokio::test]
    async fn resolve_target_keeps_literal_fast_path() {
        let resolver = Arc::new(dns_cache_rs::MockResolver::new()); // every query fails
        let dns = DnsCache::builder()
            .resolver_arc(Arc::clone(&resolver) as Arc<dyn dns_cache_rs::Resolver>)
            .build()
            .expect("DnsCache build");
        for (target, expected) in [
            (Address::Domain("127.0.0.1".into(), 53), "127.0.0.1:53"),
            (Address::Domain("::1".into(), 53), "[::1]:53"),
            (Address::IPv4([192, 0, 2, 1], 53), "192.0.2.1:53"),
            (
                Address::IPv6(std::net::Ipv6Addr::LOCALHOST.octets(), 53),
                "[::1]:53",
            ),
        ] {
            let resolved = resolve_target(&dns, &target).await.unwrap();
            assert_eq!(resolved, expected.parse::<SocketAddr>().unwrap());
        }
        assert_eq!(resolver.total_calls(), 0);
        // A real domain does go to DNS (and fails here).
        assert!(
            resolve_target(&dns, &Address::Domain("example.com".into(), 53))
                .await
                .is_err()
        );
        assert_eq!(resolver.total_calls(), 1);
    }

    #[tokio::test]
    async fn write_read_addr_parser_roundtrip() {
        let addr: SocketAddr = "192.168.1.1:8080".parse().unwrap();
        let mut buf = Vec::new();
        write_addr_parser(&mut buf, addr).await.unwrap();
        // type(1) + ipv4(4) + port(2) = 7 bytes
        assert_eq!(buf.len(), 7);
        assert_eq!(buf[0], 0x00); // IPv4 type
    }

    #[tokio::test]
    async fn write_addr_parser_ipv6() {
        let addr: SocketAddr = "[::1]:443".parse().unwrap();
        let mut buf = Vec::new();
        write_addr_parser(&mut buf, addr).await.unwrap();
        // type(1) + ipv6(16) + port(2) = 19 bytes
        assert_eq!(buf.len(), 19);
        assert_eq!(buf[0], 0x01); // IPv6 type
    }

    // ── Connection logs ──────────────────────────────────────────────────────

    use crate::logging::{start_log_worker, CachedLocalTime, LogSink, MemoryOutput, UdpLogPolicy};
    use std::time::Duration;
    use tokio::io::DuplexStream;

    /// Target of connection events in this build (lib or bin).
    const EVENT_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::connection_log");
    const PEER: &str = "198.51.100.8:51000";

    /// Lines that ARE connection events (event header after the timestamp).
    fn event_lines(text: &str) -> Vec<&str> {
        let header = format!("  INFO {EVENT_TARGET}: client target connected ");
        text.lines()
            .filter(|line| line.get(17..).is_some_and(|rest| rest.starts_with(&header)))
            .collect()
    }

    /// A UDP echo on IPv6 loopback. The UoT socket binds `[::]:0`, from which
    /// macOS refuses `send_to` to a plain IPv4 address; Linux allows it.
    async fn spawn_udp_echo() -> SocketAddr {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    /// `ty` + 16 address bytes + port, for an IPv6 `SocketAddr`.
    fn ipv6_addr(ty: u8, addr: SocketAddr) -> Vec<u8> {
        let SocketAddr::V6(v6) = addr else {
            panic!("not IPv6: {addr}");
        };
        [&[ty][..], &v6.ip().octets(), &v6.port().to_be_bytes()].concat()
    }

    /// A v2 request: isConnect, then a SocksaddrSerializer IPv6 address.
    fn v2_request(is_connect: bool, addr: SocketAddr) -> Vec<u8> {
        [vec![u8::from(is_connect)], ipv6_addr(0x04, addr)].concat()
    }

    /// One datagram, with an AddrParser IPv6 address unless in connect mode.
    fn datagram(to: Option<SocketAddr>, payload: &[u8]) -> Vec<u8> {
        let mut frame = to.map(|to| ipv6_addr(0x01, to)).unwrap_or_default();
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// Sends the request, then each datagram, reading its reply before the
    /// next one (`reply_prefix` address bytes precede a reply's length). Then
    /// closes its side and reads until the tunnel closes. Returns the
    /// replies' payloads.
    async fn uot_client(
        mut client: DuplexStream,
        request: Vec<u8>,
        datagrams: Vec<Vec<u8>>,
        reply_prefix: usize,
    ) -> Vec<Vec<u8>> {
        client.write_all(&request).await.unwrap();
        let mut replies = Vec::new();
        for datagram in datagrams {
            client.write_all(&datagram).await.unwrap();
            let mut header = vec![0u8; reply_prefix + 2];
            client.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[reply_prefix], header[reply_prefix + 1]]);
            let mut payload = vec![0u8; usize::from(len)];
            client.read_exact(&mut payload).await.unwrap();
            replies.push(payload);
        }
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        replies
    }

    /// Runs one v2 tunnel for user 42 against `client`, bounded in time.
    async fn run_uot(
        log: &ConnectionLog<'_>,
        client: impl std::future::Future<Output = Vec<Vec<u8>>>,
        server: DuplexStream,
    ) -> Vec<Vec<u8>> {
        let tunnel = handle_uot_stream(
            server,
            UotVersion::V2,
            DnsCache::new(),
            Arc::new(NoopStats),
            42,
            PEER.parse().unwrap(),
            CancellationToken::new(),
            log,
        );
        let (result, replies) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(tunnel, client)
        })
        .await
        .expect("UoT tunnel did not end");
        result.unwrap();
        replies
    }

    fn capture() -> (
        MemoryOutput,
        crate::logging::LogWriter,
        LogSink,
        crate::logging::LogGuard,
    ) {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 1024).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        (output, writer, sink, guard)
    }

    #[tokio::test]
    async fn uot_connect_mode_logs_target_once() {
        let echo = spawn_udp_echo().await;
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h3");
        let datagrams = [b"a", b"b", b"c"]
            .iter()
            .map(|payload| datagram(None, &payload[..]))
            .collect();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let replies = run_uot(
            &log,
            uot_client(client, v2_request(true, echo), datagrams, 0),
            server,
        )
        .await;
        assert_eq!(replies, [b"a", b"b", b"c"]);
        drop(guard);
        let text = output.text();
        let events = event_lines(&text);
        assert_eq!(events.len(), 1, "{text}");
        assert!(
            events[0].contains(" user_id=42 conn_id=7 peer=198.51.100.8:51000 transport=\"h3\" protocol=\"udp\" target_ip=::1 target_domain=\"unknown\" "),
            "{}",
            events[0]
        );
        assert!(
            events[0].ends_with(&format!(" target_port={}", echo.port())),
            "{}",
            events[0]
        );
    }

    #[tokio::test]
    async fn uot_packet_mode_dedups_alternating_targets() {
        let (a, b) = (spawn_udp_echo().await, spawn_udp_echo().await);
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
        let datagrams: Vec<_> = (0..100)
            .map(|i| datagram(Some(if i % 2 == 0 { a } else { b }), b"x"))
            .collect();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let replies = run_uot(
            &log,
            uot_client(client, v2_request(false, a), datagrams, 19),
            server,
        )
        .await;
        assert_eq!(replies.len(), 100);
        drop(guard);
        let text = output.text();
        let events = event_lines(&text);
        assert_eq!(events.len(), 2, "{text}");
        for (event, target) in events.iter().zip([a, b]) {
            assert!(
                event.contains(" protocol=\"udp\" target_ip=::1 target_domain=\"unknown\" "),
                "{event}"
            );
            assert!(
                event.ends_with(&format!(" target_port={}", target.port())),
                "{event}"
            );
        }
    }

    /// A datagram that cannot be sent (port 0 fails on macOS and Linux)
    /// ends the tunnel as before, and is never logged as a target.
    #[tokio::test]
    async fn uot_send_failure_emits_nothing() {
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
        let unreachable: SocketAddr = "[::1]:0".parse().unwrap();
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let client = async move {
            let request = [
                v2_request(false, unreachable),
                datagram(Some(unreachable), b"x"),
            ];
            client.write_all(&request.concat()).await.unwrap();
            // The tunnel closes its side: EOF, with no reply.
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "unexpected reply: {rest:?}");
            Vec::new()
        };
        run_uot(&log, client, server).await;
        drop(guard);
        let text = output.text();
        assert!(event_lines(&text).is_empty(), "{text}");
    }

    /// With INFO off there is no sink: datagrams flow and nothing is logged,
    /// while ordinary tracing still reaches the same output.
    #[tokio::test]
    async fn uot_packet_mode_disabled_logging_emits_nothing() {
        use tracing::instrument::WithSubscriber as _;
        let (a, b) = (spawn_udp_echo().await, spawn_udp_echo().await);
        let (output, writer, _sink, guard) = capture();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_target(true)
            .with_timer(CachedLocalTime)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let datagrams: Vec<_> = (0..10)
            .map(|i| datagram(Some(if i % 2 == 0 { a } else { b }), b"x"))
            .collect();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let replies = async {
            tracing::info!("uot probe");
            run_uot(
                &log,
                uot_client(client, v2_request(false, a), datagrams, 19),
                server,
            )
            .await
        }
        .with_subscriber(subscriber)
        .await;
        assert_eq!(replies.len(), 10);
        drop(guard);
        let text = output.text();
        assert!(text.contains("uot probe"), "{text}");
        assert!(event_lines(&text).is_empty(), "{text}");
    }
}
