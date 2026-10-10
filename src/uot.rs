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
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::connection_log::{ConnectionLog, UdpTargetLog};
use crate::core::hooks::OutboundType;
use crate::core::{Address, Server, UserId};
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
/// Every known type is read to its end, port included, so a name that is not
/// UTF-8 is that datagram's own error (the inner one): the caller reads past
/// its payload and drops it. The outer error ends the stream: an unknown type
/// (no length to skip by), or the stream ending inside the address.
async fn read_addr_parser<R: AsyncRead + Unpin>(r: &mut R) -> Result<Result<Address>> {
    let ty = r.read_u8().await?;
    match ty {
        0x00 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Ok(Address::IPv4(ip, port)))
        }
        0x01 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Ok(Address::IPv6(ip, port)))
        }
        0x02 => {
            let len = r.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            Ok(String::from_utf8(domain)
                .map(|domain| Address::Domain(domain, port))
                .map_err(|_| anyhow!("invalid FQDN in UoT packet")))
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

// ── Routing ───────────────────────────────────────────────────────────────────

/// Why the datagrams for a target are not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpDrop {
    Rejected,
    /// UDP through a proxy outbound is not supported.
    Proxied,
    LookupFailed,
}

impl UdpDrop {
    fn reason(self) -> &'static str {
        match self {
            UdpDrop::Rejected => "rejected by the router",
            UdpDrop::Proxied => "routed to a proxy, which UDP cannot use",
            UdpDrop::LookupFailed => "lookup failed",
        }
    }
}

/// Routes `target` as UDP, like a CONNECT target (ACL rules for UDP,
/// private-IP blocking), and returns the address to send to: an address the
/// router resolved, and so checked; else the target's own IP (an IP target
/// the router checked); else a lookup, which only happens when the router
/// left a name unresolved, i.e. private-IP blocking is off. An IPv4-mapped
/// address is sent as the IPv4 address it carries.
///
/// A custom direct outbound's dialing options (bind, mode, TCP options) are
/// not applied to UDP.
async fn route_target(server: &Server, target: &Address) -> Result<SocketAddr, UdpDrop> {
    let resolved = match server.router.route_udp(target).await {
        OutboundType::Direct { resolved, .. } => resolved,
        OutboundType::Proxy(_) => return Err(UdpDrop::Proxied),
        OutboundType::Reject => return Err(UdpDrop::Rejected),
    };
    let dest = match resolved.as_deref().and_then(<[_]>::first) {
        Some(ip) => SocketAddr::new(*ip, target.port()),
        None => match resolve_target(&server.dns_cache, target).await {
            Ok(dest) => dest,
            Err(e) => {
                log::debug!(target = %target, error = %e, "UoT target lookup failed");
                return Err(UdpDrop::LookupFailed);
            }
        },
    };
    Ok(SocketAddr::new(dest.ip().to_canonical(), dest.port()))
}

const UDP_ROUTE_CACHE_CAPACITY: usize = 32;
const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(30);

/// Per-tunnel routes of per-packet mode: every target a datagram names is
/// routed (`route_target`); a small cache keeps repeated targets off the
/// router and DNS. A drop is kept like a route, so a rejected or unresolvable
/// target is not routed again for every datagram.
#[derive(Default)]
struct UdpRoutes {
    entries: Vec<UdpRouteEntry>,
}

struct UdpRouteEntry {
    target: Address,
    route: Result<SocketAddr, UdpDrop>,
    /// When the route completed.
    at: Instant,
}

impl UdpRoutes {
    /// Where a datagram for `target` goes. An entry lasts a TTL after its
    /// route completed, however long the route took.
    async fn route(&mut self, server: &Server, target: &Address) -> Result<SocketAddr, UdpDrop> {
        let asked = Instant::now();
        if let Some(entry) = self.entries.iter().find(|entry| {
            entry.target == *target && asked.duration_since(entry.at) < UDP_ROUTE_CACHE_TTL
        }) {
            return entry.route;
        }
        let route = route_target(server, target).await;
        let now = Instant::now();
        self.entries.retain(|entry| {
            entry.target != *target && now.duration_since(entry.at) < UDP_ROUTE_CACHE_TTL
        });
        if self.entries.len() >= UDP_ROUTE_CACHE_CAPACITY {
            let oldest = (0..self.entries.len())
                .min_by_key(|&index| self.entries[index].at)
                .expect("the cache is full");
            self.entries.swap_remove(oldest);
        }
        self.entries.push(UdpRouteEntry {
            target: target.clone(),
            route,
            at: now,
        });
        route
    }
}

// ── UDP sockets ───────────────────────────────────────────────────────────────

/// The UDP sockets of a per-packet tunnel, one per address family: a datagram
/// leaves from a socket of its destination's family (macOS refuses IPv4
/// destinations on an IPv6 socket, and so does a host with `bindv6only`). The
/// IPv4 socket is bound when the tunnel opens; the IPv6 one (IPv6 only) for
/// the first IPv6 destination, so a tunnel that names none holds one socket.
/// Replies from both are relayed.
struct UdpSockets {
    v4: UdpSocket,
    v6: OnceLock<UdpSocket>,
    /// Signalled once `v6` is bound, for a receiver waiting on `v4` alone.
    v6_bound: Notify,
}

impl UdpSockets {
    async fn bind() -> std::io::Result<Self> {
        Ok(Self {
            v4: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
            v6: OnceLock::new(),
            v6_bound: Notify::new(),
        })
    }

    /// The socket for a datagram to `dest`, binding the IPv6 one on first
    /// use. A failed bind fails only this datagram.
    fn socket_for(&self, dest: &SocketAddr) -> std::io::Result<&UdpSocket> {
        if dest.is_ipv4() {
            return Ok(&self.v4);
        }
        if let Some(v6) = self.v6.get() {
            return Ok(v6);
        }
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        socket.set_only_v6(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        // Only this path sets `v6`, and it does not wait in between.
        let _ = self.v6.set(UdpSocket::from_std(socket.into())?);
        self.v6_bound.notify_one();
        Ok(self.v6.get().expect("just bound"))
    }

    async fn send_to(&self, payload: &[u8], dest: SocketAddr) -> std::io::Result<usize> {
        self.socket_for(&dest)?.send_to(payload, dest).await
    }

    /// The next datagram from either socket, and its source.
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            let socket = tokio::select! {
                ready = self.v4.readable() => {
                    ready?;
                    &self.v4
                }
                ready = self.v6_readable() => match ready? {
                    Some(v6) => v6,
                    // Bound just now: wait on it too.
                    None => continue,
                },
            };
            match socket.try_recv_from(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                received => return received,
            }
        }
    }

    /// Waits until the IPv6 socket may have a datagram; while there is no
    /// IPv6 socket, until one is bound (`None`).
    async fn v6_readable(&self) -> std::io::Result<Option<&UdpSocket>> {
        match self.v6.get() {
            Some(v6) => v6.readable().await.map(|()| Some(v6)),
            None => {
                self.v6_bound.notified().await;
                Ok(None)
            }
        }
    }
}

/// The UDP side of a tunnel.
enum UdpSide {
    /// Connect mode: a socket of the destination's family, connected to it.
    Connected(UdpSocket, SocketAddr),
    PerPacket(UdpSockets),
}

impl UdpSide {
    async fn open(connect_to: Option<SocketAddr>) -> std::io::Result<Self> {
        let Some(dest) = connect_to else {
            return Ok(UdpSide::PerPacket(UdpSockets::bind().await?));
        };
        let bind = if dest.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(dest).await?;
        Ok(UdpSide::Connected(socket, dest))
    }

    /// The next datagram and its source (in connect mode, the destination).
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            UdpSide::Connected(socket, dest) => Ok((socket.recv(buf).await?, *dest)),
            UdpSide::PerPacket(sockets) => sockets.recv_from(buf).await,
        }
    }
}

// ── UoT relay ─────────────────────────────────────────────────────────────────

/// What an opened tunnel relays with: whether it is in connect mode, its
/// connect-mode target (requested, and routed for I/O), and its UDP side.
type Opened = (bool, Option<(Address, SocketAddr)>, UdpSide);

/// Reads the UoT request (v2 only), routes a connect-mode target and opens
/// the UDP side. Connect mode keeps the requested address for the log next
/// to the routed one used for I/O.
async fn open_tunnel<S>(
    stream: &mut S,
    version: UotVersion,
    server: &Server,
    peer_addr: SocketAddr,
) -> Result<Opened>
where
    S: AsyncRead + Unpin,
{
    let (is_connect, fixed) = if version == UotVersion::V2 {
        let is_connect = stream.read_u8().await? != 0;
        let target = read_socks_addr(stream).await?;
        let fixed = if is_connect {
            let dest = route_target(server, &target)
                .await
                .map_err(|drop| anyhow!("UoT target {target} {}", drop.reason()))?;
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
    let udp = UdpSide::open(fixed.as_ref().map(|(_, dest)| *dest)).await?;
    Ok((is_connect, fixed, udp))
}

/// Handle a UDP-over-TCP stream after the 200 OK has been sent.
///
/// `stream` is the padded H2 stream (implements `AsyncRead + AsyncWrite`).
///
/// Every target is routed as UDP through `server.router` (ACL rules and
/// private-IP blocking, as for CONNECT targets), and datagrams go only to
/// the address its route gave (`route_target`). A connect-mode target that
/// is not routed ends the tunnel. In per-packet mode a datagram whose target
/// cannot be decoded, routed or looked up, or whose send fails, is dropped
/// on its own and the tunnel goes on; a stream that cannot be framed past
/// (an unknown address type) ends it. A zero-length datagram is relayed
/// like any other.
///
/// `cancel` (a kick) comes first at every step: it ends a tunnel still
/// opening, stops a datagram the tunnel has not begun to send, and abandons
/// a reply the client is not reading. Like a TCP tunnel, a tunnel that
/// relays no datagram either way for the connection idle timeout ends, and
/// so does one whose request has not arrived within it. Once the tunnel is opened, `tokio::join!`
/// keeps the output half alive until `h2_writer.shutdown()`, however the
/// relay ends, so the H2 write side sends a clean FIN instead of an abrupt
/// RST.
///
/// `log` records the targets datagrams were actually sent to: once after a
/// connect-mode `connect`, and per tunnel deduplicated in per-packet mode.
pub async fn handle_uot_stream<S>(
    mut stream: S,
    version: UotVersion,
    server: &Server,
    user_id: UserId,
    peer_addr: SocketAddr,
    cancel: CancellationToken,
    log: &ConnectionLog<'_>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // A client stopped inside its request, or a target still being routed,
    // cannot hold a kicked tunnel; a kick that lands as the opening
    // completes (or fails) ends it too, before anything is sent or logged.
    let idle = server.conn_config.idle_timeout;
    let opened = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        opened = open_tunnel(&mut stream, version, server, peer_addr) => Some(opened),
        _ = tokio::time::sleep(idle) => Some(Err(anyhow!("UoT request incomplete after the idle timeout"))),
    };
    let Some(opened) = opened.filter(|_| !cancel.is_cancelled()) else {
        log::debug!(peer = %peer_addr, "UoT connection kicked");
        let _ = tokio::time::timeout(UOT_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
        return Ok(());
    };
    let (is_connect, fixed, udp) = opened?;
    if let Some((target, dest)) = &fixed {
        log.target_connected("udp", target, || Some(dest.ip()));
    }

    let (mut h2_reader, mut h2_writer) = tokio::io::split(stream);
    let udp = &udp;
    let stats = &server.stats;

    // When either direction ends (error or cancel), signal the other to stop.
    let inner = CancellationToken::new();
    let cancel_a = cancel.clone();
    let inner_a = inner.clone();

    // When a datagram was last relayed either way (sent to a target, or a
    // reply written in full to the client), in ms since `started`; the
    // watchdog ends the tunnel once that is the idle timeout ago.
    let started = tokio::time::Instant::now();
    let last_relayed = &AtomicU64::new(0);
    let relayed = move || {
        let since = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        last_relayed.store(since, Ordering::Relaxed);
    };
    let quiet_until =
        move || started + Duration::from_millis(last_relayed.load(Ordering::Relaxed)) + idle;

    // ── Input loop: H2 → UDP ──────────────────────────────────────────────────
    let input = async move {
        let mut payload_buf = vec![0u8; 65535];
        let mut targets = UdpTargetLog::default();
        let mut routes = UdpRoutes::default();
        'read: loop {
            let next = async {
                let target = if is_connect {
                    None // connected socket; dest is implicit
                } else {
                    Some(read_addr_parser(&mut h2_reader).await?)
                };

                let len = h2_reader.read_u16().await? as usize;
                h2_reader.read_exact(&mut payload_buf[..len]).await?;
                let payload = &payload_buf[..len];

                // A kick that came while the datagram was read or routed
                // stops it; the loop then ends on the kick.
                let sockets = match udp {
                    UdpSide::Connected(socket, _) => {
                        if cancel_a.is_cancelled() {
                            return Ok::<_, anyhow::Error>(());
                        }
                        let sent = socket.send(payload).await?;
                        stats.record_upload(user_id, sent as u64);
                        relayed();
                        return Ok(());
                    }
                    UdpSide::PerPacket(sockets) => sockets,
                };
                // Per-packet mode: a datagram that cannot go is dropped alone.
                let target = match target.expect("per-packet mode reads a target") {
                    Ok(target) => target,
                    Err(e) => {
                        log::debug!(peer = %peer_addr, error = %e, "UoT datagram dropped");
                        return Ok(());
                    }
                };
                let dest = match routes.route(server, &target).await {
                    Ok(dest) => dest,
                    Err(drop) => {
                        log::debug!(
                            peer = %peer_addr,
                            target = %target,
                            reason = drop.reason(),
                            "UoT datagram dropped"
                        );
                        return Ok(());
                    }
                };
                if cancel_a.is_cancelled() {
                    return Ok(());
                }
                let sent = match sockets.send_to(payload, dest).await {
                    Ok(sent) => sent,
                    Err(e) => {
                        log::debug!(
                            peer = %peer_addr,
                            target = %target,
                            error = %e,
                            "UoT datagram dropped: send failed"
                        );
                        return Ok(());
                    }
                };
                stats.record_upload(user_id, sent as u64);
                relayed();
                // Only a datagram that left in full counts as a target.
                if sent == payload.len() {
                    targets.record(log, target, dest);
                }
                Ok(())
            };

            tokio::select! {
                biased;
                _ = cancel_a.cancelled() => { inner_a.cancel(); break 'read; }
                _ = inner_a.cancelled() => break 'read,
                r = next => {
                    if let Err(e) = r {
                        log::debug!(peer = %peer_addr, error = %e, "UoT input ended");
                        inner_a.cancel();
                        break 'read;
                    }
                }
            }
        }
    };

    let cancel_b = cancel.clone();
    let inner_b = inner.clone();

    // ── Output loop: UDP → H2 ────────────────────────────────────────────────
    let output = async move {
        let mut buf = vec![0u8; 65535];
        'write: loop {
            let (n, from) = tokio::select! {
                biased;
                _ = cancel_b.cancelled() => { inner_b.cancel(); break 'write; }
                _ = inner_b.cancelled() => break 'write,
                result = udp.recv(&mut buf) => match result {
                    Ok(received) => received,
                    Err(e) => {
                        log::debug!(peer = %peer_addr, error = %e, "UoT output ended");
                        inner_b.cancel();
                        break 'write;
                    }
                },
            };
            // A client that stops reading must not hold the tunnel: a kick
            // abandons the reply at once; when the other direction ends,
            // the frame being written gets the shutdown bound to finish,
            // unless a kick comes meanwhile.
            let write = write_uot_packet(&mut h2_writer, from, &buf[..n], is_connect);
            tokio::pin!(write);
            let written = tokio::select! {
                biased;
                _ = cancel_b.cancelled() => { inner_b.cancel(); break 'write; }
                written = &mut write => written,
                _ = inner_b.cancelled() => {
                    tokio::select! {
                        biased;
                        _ = cancel_b.cancelled() => {}
                        finished = tokio::time::timeout(UOT_SHUTDOWN_TIMEOUT, write) => {
                            if let Ok(Ok(())) = finished {
                                stats.record_download(user_id, n as u64);
                            }
                        }
                    }
                    break 'write;
                }
            };
            if written.is_err() {
                inner_b.cancel();
                break 'write;
            }
            stats.record_download(user_id, n as u64);
            relayed();
        }

        // Always shut down the write half cleanly — gives the client a proper FIN
        // instead of an abrupt RST regardless of whether we exited due to cancel,
        // error, or natural EOF.
        let _ = tokio::time::timeout(UOT_SHUTDOWN_TIMEOUT, h2_writer.shutdown()).await;
    };

    let inner_w = inner.clone();
    let watchdog = async move {
        loop {
            tokio::select! {
                biased;
                _ = inner_w.cancelled() => return,
                _ = tokio::time::sleep_until(quiet_until()) => {}
            }
            // A datagram may have been relayed while this slept.
            if quiet_until() <= tokio::time::Instant::now() {
                log::debug!(peer = %peer_addr, "UoT idle, closing");
                inner_w.cancel();
                return;
            }
        }
    };

    tokio::join!(input, output, watchdog);

    if cancel.is_cancelled() {
        log::debug!(peer = %peer_addr, "UoT connection kicked");
    }

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConnConfig;
    use crate::core::hooks::{DirectRouter, OutboundRouter, StatsCollector};
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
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

    /// The bytes recorded for user 42's tunnels.
    #[derive(Default)]
    struct Traffic {
        upload: AtomicU64,
        download: AtomicU64,
    }

    impl StatsCollector for Traffic {
        fn record_request(&self, _: UserId) {}
        fn record_upload(&self, _: UserId, bytes: u64) {
            self.upload.fetch_add(bytes, Ordering::Relaxed);
        }
        fn record_download(&self, _: UserId, bytes: u64) {
            self.download.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// The relay never authenticates.
    struct NoAuth;
    impl crate::core::hooks::Authenticator for NoAuth {
        fn authenticate(&self, _: &str) -> Option<UserId> {
            None
        }
    }

    fn test_server(router: Arc<dyn OutboundRouter>, dns: DnsCache, stats: Arc<Traffic>) -> Server {
        Server::builder()
            .authenticator(Arc::new(NoAuth))
            .stats(stats)
            .router(router)
            .conn_config(ConnConfig {
                idle_timeout: Duration::from_secs(5),
                uplink_only_timeout: Duration::from_secs(1),
                downlink_only_timeout: Duration::from_secs(1),
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(5),
                tls_handshake_timeout: Duration::from_secs(10),
                buffer_size: 32 * 1024,
                tcp_backlog: 1024,
                tcp_nodelay: true,
                max_connections: 1024,
            })
            .dns_cache(dns)
            .build()
    }

    /// Routes every target direct, private ones included.
    fn open_server() -> Server {
        let dns = DnsCache::new();
        let router = Arc::new(DirectRouter::with_cache(false, dns.clone()));
        test_server(router, dns, Arc::default())
    }

    /// A DNS cache that answers only `answers`; every other lookup fails.
    fn mock_dns(answers: &[(&str, std::net::IpAddr)]) -> DnsCache {
        let resolver = dns_cache_rs::MockResolver::new();
        for (name, ip) in answers {
            resolver.set(name, Ok(vec![*ip]));
        }
        DnsCache::builder()
            .resolver_arc(Arc::new(resolver))
            .build()
            .expect("DnsCache build")
    }

    fn http_proxy() -> OutboundType {
        let http = crate::acl::Http::new("127.0.0.1:1".to_string());
        OutboundType::Proxy(Arc::new(crate::acl::OutboundHandler::Http(Arc::new(http))))
    }

    fn direct() -> OutboundType {
        OutboundType::Direct {
            resolved: None,
            dialer: None,
        }
    }

    /// Routes UDP by port: `reject`'s targets are rejected, `proxy`'s go to a
    /// proxy, the rest direct; counts the routes. UoT never routes as TCP.
    struct PortRouter {
        reject: u16,
        proxy: u16,
        routed: AtomicUsize,
    }

    impl PortRouter {
        fn new(reject: u16, proxy: u16) -> Arc<Self> {
            Arc::new(Self {
                reject,
                proxy,
                routed: AtomicUsize::new(0),
            })
        }

        fn routed(&self) -> usize {
            self.routed.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl OutboundRouter for PortRouter {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, addr: &Address) -> OutboundType {
            self.routed.fetch_add(1, Ordering::SeqCst);
            match addr.port() {
                port if port == self.reject => OutboundType::Reject,
                port if port == self.proxy => http_proxy(),
                _ => direct(),
            }
        }
    }

    /// Sends `allow` direct and routes every other target with `inner`.
    struct AllowOnly {
        allow: Address,
        inner: DirectRouter,
    }

    #[async_trait::async_trait]
    impl OutboundRouter for AllowOnly {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, addr: &Address) -> OutboundType {
            if *addr == self.allow {
                return direct();
            }
            self.inner.route_udp(addr).await
        }
    }

    /// Answers every UDP route with the same outbound.
    struct FixedRouter(OutboundType);

    #[async_trait::async_trait]
    impl OutboundRouter for FixedRouter {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, _addr: &Address) -> OutboundType {
            self.0.clone()
        }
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
            &open_server(),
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
            &open_server(),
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
        let addr = read_addr_parser(&mut cursor).await.unwrap().unwrap();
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
            read_addr_parser(&mut cursor).await.unwrap().unwrap(),
            Address::IPv6(ipv6.octets(), 53)
        );
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap().unwrap(),
            Address::Domain("::1".into(), 53)
        );
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap().unwrap(),
            Address::Domain("example.com".into(), 443)
        );
    }

    /// A name that is not UTF-8 is read to its end, port included: it fails
    /// its datagram alone, and the next address reads on. An unknown type, or
    /// a stream that ends inside an address, fails the stream.
    #[tokio::test]
    async fn read_addr_parser_bad_name_fails_only_its_datagram() {
        let mut data = vec![0x02, 2, 0xff, 0xfe];
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&[0x00, 192, 0, 2, 1, 0, 53]);
        let mut cursor = std::io::Cursor::new(&data);
        assert!(read_addr_parser(&mut cursor).await.unwrap().is_err());
        assert_eq!(
            read_addr_parser(&mut cursor).await.unwrap().unwrap(),
            Address::IPv4([192, 0, 2, 1], 53)
        );
        let mut unknown = std::io::Cursor::new([0x07u8, 0, 0, 0]);
        assert!(read_addr_parser(&mut unknown).await.is_err());
        let mut cut_short = std::io::Cursor::new([0x02u8, 5, b'a']);
        assert!(read_addr_parser(&mut cut_short).await.is_err());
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

    // ── Routing ──────────────────────────────────────────────────────────────

    /// Datagrams go to the address the router resolved (and so checked),
    /// never to a fresh lookup; an IPv4-mapped address goes out as IPv4.
    #[tokio::test]
    async fn route_target_sends_to_the_routed_address() {
        let checked: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let router = Arc::new(FixedRouter(OutboundType::Direct {
            resolved: Some(Arc::from([checked])),
            dialer: None,
        }));
        // The lookup a relay would do itself answers differently.
        let dns = mock_dns(&[("example.test", "198.51.100.9".parse().unwrap())]);
        let server = test_server(router, dns, Arc::default());
        let name = Address::Domain("example.test".into(), 53);
        assert_eq!(
            route_target(&server, &name).await,
            Ok("203.0.113.7:53".parse().unwrap())
        );

        let server = test_server(
            Arc::new(FixedRouter(direct())),
            mock_dns(&[]),
            Arc::default(),
        );
        let mapped: std::net::Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();
        let dest = route_target(&server, &Address::IPv6(mapped.octets(), 53)).await;
        assert_eq!(dest, Ok("192.0.2.1:53".parse().unwrap()));
        let name = Address::Domain("unresolved.test".into(), 53);
        assert_eq!(
            route_target(&server, &name).await,
            Err(UdpDrop::LookupFailed)
        );
    }

    /// Repeated targets are routed once per TTL, drops included, and a full
    /// cache evicts its oldest entry.
    #[tokio::test(start_paused = true)]
    async fn udp_routes_cache_targets_for_a_ttl_up_to_capacity() {
        let router = PortRouter::new(1, 2);
        let server = test_server(router.clone(), mock_dns(&[]), Arc::default());
        let mut routes = UdpRoutes::default();
        let target = |port| Address::IPv4([192, 0, 2, 1], port);
        let sent_to = |port| Ok(SocketAddr::from(([192, 0, 2, 1], port)));

        for _ in 0..2 {
            assert_eq!(
                routes.route(&server, &target(1)).await,
                Err(UdpDrop::Rejected)
            );
            assert_eq!(
                routes.route(&server, &target(2)).await,
                Err(UdpDrop::Proxied)
            );
            assert_eq!(routes.route(&server, &target(53)).await, sent_to(53));
        }
        assert_eq!(router.routed(), 3);

        tokio::time::advance(UDP_ROUTE_CACHE_TTL).await;
        assert_eq!(routes.route(&server, &target(53)).await, sent_to(53));
        assert_eq!(router.routed(), 4);

        // Target 53 is now the oldest of a full cache.
        let capacity = UDP_ROUTE_CACHE_CAPACITY as u16;
        for port in 1000..1000 + capacity {
            tokio::time::advance(Duration::from_millis(1)).await;
            routes.route(&server, &target(port)).await.unwrap();
        }
        assert_eq!(routes.entries.len(), UDP_ROUTE_CACHE_CAPACITY);
        assert_eq!(router.routed(), 4 + usize::from(capacity));
        routes.route(&server, &target(53)).await.unwrap();
        assert_eq!(router.routed(), 5 + usize::from(capacity));
        // Evicting 1000 made room for 53; 1001 is still cached.
        routes.route(&server, &target(1001)).await.unwrap();
        assert_eq!(router.routed(), 5 + usize::from(capacity));
    }

    // ── Tunnels ──────────────────────────────────────────────────────────────

    use crate::logging::{start_log_worker, CachedLocalTime, LogSink, MemoryOutput, UdpLogPolicy};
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

    /// A UDP echo on `bind`.
    async fn spawn_udp_echo(bind: &str) -> SocketAddr {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    /// A UDP socket nothing reads: a datagram that reached it stays queued.
    async fn udp_sink(bind: &str) -> UdpSocket {
        UdpSocket::bind(bind).await.unwrap()
    }

    /// Nothing reached `sink`: a probe sent to it now is the first datagram
    /// it holds. Loopback delivers in order, and on macOS later than the
    /// send returns, so a datagram sent earlier would come before the probe.
    async fn assert_untouched(sink: &UdpSocket) {
        let addr = sink.local_addr().unwrap();
        let bind = if addr.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        };
        let prober = UdpSocket::bind(bind).await.unwrap();
        prober.send_to(b"probe", addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), sink.recv_from(&mut buf))
            .await
            .expect("the probe did not arrive")
            .unwrap();
        assert_eq!(
            (&buf[..n], from),
            (&b"probe"[..], prober.local_addr().unwrap()),
            "{addr} received a datagram"
        );
    }

    fn address(addr: SocketAddr) -> Address {
        match addr {
            SocketAddr::V4(v4) => Address::IPv4(v4.ip().octets(), v4.port()),
            SocketAddr::V6(v6) => Address::IPv6(v6.ip().octets(), v6.port()),
        }
    }

    /// `addr` as `::ffff:a.b.c.d`.
    fn ipv4_mapped(addr: SocketAddr) -> Address {
        let SocketAddr::V4(v4) = addr else {
            panic!("not IPv4: {addr}");
        };
        Address::IPv6(v4.ip().to_ipv6_mapped().octets(), v4.port())
    }

    /// `ipv4` + `ipv6` type bytes, then the address and port.
    fn encode(addr: &Address, [ipv4, ipv6, fqdn]: [u8; 3]) -> Vec<u8> {
        match addr {
            Address::IPv4(ip, port) => [&[ipv4][..], ip, &port.to_be_bytes()].concat(),
            Address::IPv6(ip, port) => [&[ipv6][..], ip, &port.to_be_bytes()].concat(),
            Address::Domain(name, port) => [
                &[fqdn, name.len() as u8][..],
                name.as_bytes(),
                &port.to_be_bytes(),
            ]
            .concat(),
        }
    }

    /// A v2 request: isConnect, then a SocksaddrSerializer address.
    fn v2_request(is_connect: bool, target: &Address) -> Vec<u8> {
        [
            vec![u8::from(is_connect)],
            encode(target, [0x01, 0x04, 0x03]),
        ]
        .concat()
    }

    /// One datagram, with an AddrParser address unless in connect mode.
    fn datagram(to: Option<&Address>, payload: &[u8]) -> Vec<u8> {
        let mut frame = to
            .map(|to| encode(to, [0x00, 0x01, 0x02]))
            .unwrap_or_default();
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// One reply: its source (per-packet mode only) and payload.
    async fn read_reply(
        client: &mut DuplexStream,
        is_connect: bool,
    ) -> (Option<SocketAddr>, Vec<u8>) {
        let from = if is_connect {
            None
        } else {
            let from = match client.read_u8().await.unwrap() {
                0x00 => {
                    let mut ip = [0u8; 4];
                    client.read_exact(&mut ip).await.unwrap();
                    SocketAddr::from((ip, client.read_u16().await.unwrap()))
                }
                0x01 => {
                    let mut ip = [0u8; 16];
                    client.read_exact(&mut ip).await.unwrap();
                    SocketAddr::from((ip, client.read_u16().await.unwrap()))
                }
                other => panic!("reply address type {other:#x}"),
            };
            Some(from)
        };
        let len = client.read_u16().await.unwrap();
        let mut payload = vec![0u8; usize::from(len)];
        client.read_exact(&mut payload).await.unwrap();
        (from, payload)
    }

    /// Sends the request and the datagrams, reads `replies` replies, then
    /// closes its side and reads until the tunnel closes: nothing more may
    /// come. Returns the replies.
    async fn uot_client(
        mut client: DuplexStream,
        request: Vec<u8>,
        datagrams: Vec<Vec<u8>>,
        replies: usize,
        is_connect: bool,
    ) -> Vec<(Option<SocketAddr>, Vec<u8>)> {
        client.write_all(&request).await.unwrap();
        client.write_all(&datagrams.concat()).await.unwrap();
        let mut received = Vec::new();
        for _ in 0..replies {
            received.push(read_reply(&mut client, is_connect).await);
        }
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "unexpected reply: {rest:?}");
        received
    }

    /// Runs one v2 tunnel for user 42 on `server` against `client`, bounded
    /// in time.
    async fn run_uot<T>(
        server: &Server,
        log: &ConnectionLog<'_>,
        client: impl std::future::Future<Output = T>,
        stream: DuplexStream,
    ) -> (Result<()>, T) {
        let tunnel = handle_uot_stream(
            stream,
            UotVersion::V2,
            server,
            42,
            PEER.parse().unwrap(),
            CancellationToken::new(),
            log,
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(tunnel, client)
        })
        .await
        .expect("UoT tunnel did not end")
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
        let echo = spawn_udp_echo("[::1]:0").await;
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h3");
        let datagrams = [b"a", b"b", b"c"]
            .iter()
            .map(|payload| datagram(None, &payload[..]))
            .collect();
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(true, &address(echo));
        let (result, replies) = run_uot(
            &open_server(),
            &log,
            uot_client(client, request, datagrams, 3, true),
            stream,
        )
        .await;
        result.unwrap();
        let payloads: Vec<_> = replies.into_iter().map(|(_, payload)| payload).collect();
        assert_eq!(payloads, [b"a", b"b", b"c"]);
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
        let (a, b) = (
            spawn_udp_echo("[::1]:0").await,
            spawn_udp_echo("[::1]:0").await,
        );
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
        let datagrams: Vec<_> = (0..100)
            .map(|i| datagram(Some(&address(if i % 2 == 0 { a } else { b })), b"x"))
            .collect();
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &address(a));
        let (result, replies) = run_uot(
            &open_server(),
            &log,
            uot_client(client, request, datagrams, 100, false),
            stream,
        )
        .await;
        result.unwrap();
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

    /// A per-packet datagram that cannot be sent (port 0 fails on macOS and
    /// Linux) is dropped alone: not counted, never logged as a target, and
    /// the next datagram still goes out.
    #[tokio::test]
    async fn uot_packet_mode_send_failure_drops_only_that_datagram() {
        let echo = spawn_udp_echo("[::1]:0").await;
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
        let stats = Arc::new(Traffic::default());
        let dns = DnsCache::new();
        let router = Arc::new(DirectRouter::with_cache(false, dns.clone()));
        let server = test_server(router, dns, stats.clone());
        let unsendable = address("[::1]:0".parse().unwrap());
        let datagrams = vec![
            datagram(Some(&unsendable), b"lost"),
            datagram(Some(&address(echo)), b"sent"),
        ];
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &unsendable);
        let (result, replies) = run_uot(
            &server,
            &log,
            uot_client(client, request, datagrams, 1, false),
            stream,
        )
        .await;
        result.unwrap();
        assert_eq!(replies, [(Some(echo), b"sent".to_vec())]);
        assert_eq!(stats.upload.load(Ordering::Relaxed), 4);
        assert_eq!(stats.download.load(Ordering::Relaxed), 4);
        drop(guard);
        let text = output.text();
        let events = event_lines(&text);
        assert_eq!(events.len(), 1, "{text}");
        assert!(
            events[0].ends_with(&format!(" target_port={}", echo.port())),
            "{}",
            events[0]
        );
    }

    /// With INFO off there is no sink: datagrams flow and nothing is logged,
    /// while ordinary tracing still reaches the same output.
    #[tokio::test]
    async fn uot_packet_mode_disabled_logging_emits_nothing() {
        use tracing::instrument::WithSubscriber as _;
        let (a, b) = (
            spawn_udp_echo("[::1]:0").await,
            spawn_udp_echo("[::1]:0").await,
        );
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
            .map(|i| datagram(Some(&address(if i % 2 == 0 { a } else { b })), b"x"))
            .collect();
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &address(a));
        let server = open_server();
        let (result, replies) = async {
            tracing::info!("uot probe");
            run_uot(
                &server,
                &log,
                uot_client(client, request, datagrams, 10, false),
                stream,
            )
            .await
        }
        .with_subscriber(subscriber)
        .await;
        result.unwrap();
        assert_eq!(replies.len(), 10);
        drop(guard);
        let text = output.text();
        assert!(text.contains("uot probe"), "{text}");
        assert!(event_lines(&text).is_empty(), "{text}");
    }

    /// Every per-packet target is routed as UDP, once per cache TTL: a
    /// rejected or proxied target's datagrams are dropped, uncounted and
    /// unlogged, and the tunnel goes on.
    #[tokio::test]
    async fn uot_packet_mode_routes_each_target() {
        // One address family, so the router's ports cannot coincide.
        let rejected = udp_sink("[::1]:0").await;
        let proxied = udp_sink("[::1]:0").await;
        let echo = spawn_udp_echo("[::1]:0").await;
        let router = PortRouter::new(
            rejected.local_addr().unwrap().port(),
            proxied.local_addr().unwrap().port(),
        );
        let stats = Arc::new(Traffic::default());
        let server = test_server(router.clone(), DnsCache::new(), stats.clone());
        let (output, _writer, sink, guard) = capture();
        let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
        let targets = [
            address(rejected.local_addr().unwrap()),
            address(echo),
            address(proxied.local_addr().unwrap()),
        ];
        let datagrams = (0..9)
            .map(|i| datagram(Some(&targets[i % 3]), b"x"))
            .collect();
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &targets[0]);
        let (result, replies) = run_uot(
            &server,
            &log,
            uot_client(client, request, datagrams, 3, false),
            stream,
        )
        .await;
        result.unwrap();
        assert!(replies.iter().all(|reply| reply.0 == Some(echo)));
        assert_untouched(&rejected).await;
        assert_untouched(&proxied).await;
        assert_eq!(router.routed(), 3);
        assert_eq!(stats.upload.load(Ordering::Relaxed), 3);
        drop(guard);
        let text = output.text();
        let events = event_lines(&text);
        assert_eq!(events.len(), 1, "{text}");
        assert!(
            events[0].ends_with(&format!(" target_port={}", echo.port())),
            "{}",
            events[0]
        );
    }

    /// With private IPs blocked, no datagram reaches a private address, by
    /// any spelling: IPv4, IPv6, IPv4-mapped, `::`, a name resolving to one,
    /// IP text in the FQDN type; the tunnel goes on.
    #[tokio::test]
    async fn uot_packet_mode_drops_private_targets() {
        let private4 = udp_sink("127.0.0.1:0").await;
        let private6 = udp_sink("[::1]:0").await;
        let (p4, p6) = (
            private4.local_addr().unwrap(),
            private6.local_addr().unwrap(),
        );
        let echo = spawn_udp_echo("[::1]:0").await;
        let localhost: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        // As the system resolver does, an IP text resolves to itself.
        let dns = mock_dns(&[("internal.test", localhost), ("127.0.0.1", localhost)]);
        let router = Arc::new(AllowOnly {
            allow: address(echo),
            inner: DirectRouter::with_cache(true, dns.clone()),
        });
        let stats = Arc::new(Traffic::default());
        let server = test_server(router, dns, stats.clone());
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let mut datagrams: Vec<_> = [
            address(p4),
            address(p6),
            ipv4_mapped(p4),
            Address::IPv6(std::net::Ipv6Addr::UNSPECIFIED.octets(), p6.port()),
            Address::Domain("internal.test".into(), p4.port()),
            Address::Domain("127.0.0.1".into(), p4.port()),
            Address::Domain("unresolved.test".into(), p4.port()),
        ]
        .iter()
        .map(|target| datagram(Some(target), b"private"))
        .collect();
        datagrams.push(datagram(Some(&address(echo)), b"public"));
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &address(p4));
        let (result, replies) = run_uot(
            &server,
            &log,
            uot_client(client, request, datagrams, 1, false),
            stream,
        )
        .await;
        result.unwrap();
        assert_eq!(replies, [(Some(echo), b"public".to_vec())]);
        assert_untouched(&private4).await;
        assert_untouched(&private6).await;
        assert_eq!(stats.upload.load(Ordering::Relaxed), 6);
    }

    /// A connect-mode target that is not routed ends the tunnel before any
    /// datagram is sent or a target logged.
    #[tokio::test]
    async fn uot_connect_mode_unrouted_target_ends_the_tunnel() {
        let target = udp_sink("[::1]:0").await;
        let port = target.local_addr().unwrap().port();
        let dns = DnsCache::new();
        let cases: [(&str, Arc<dyn OutboundRouter>, &str); 3] = [
            (
                "private",
                Arc::new(DirectRouter::with_cache(true, dns.clone())),
                "rejected by the router",
            ),
            (
                "rejected",
                PortRouter::new(port, 0),
                "rejected by the router",
            ),
            ("proxy", PortRouter::new(0, port), "routed to a proxy"),
        ];
        for (name, router, reason) in cases {
            let server = test_server(router, dns.clone(), Arc::default());
            let (output, _writer, sink, guard) = capture();
            let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let request = v2_request(true, &address(target.local_addr().unwrap()));
            let datagrams = vec![datagram(None, b"x")];
            let (result, replies) = run_uot(
                &server,
                &log,
                uot_client(client, request, datagrams, 0, true),
                stream,
            )
            .await;
            let error = result.expect_err(name).to_string();
            assert!(error.contains(reason), "{name}: {error}");
            assert!(replies.is_empty());
            assert_untouched(&target).await;
            drop(guard);
            let text = output.text();
            assert!(event_lines(&text).is_empty(), "{name}: {text}");
        }
    }

    /// Datagrams reach IPv4 and IPv6 targets alike, each from a socket of
    /// its family (macOS refuses IPv4 targets on an IPv6 socket); an
    /// IPv4-mapped target goes out, and its reply comes back, as IPv4.
    #[tokio::test]
    async fn uot_relays_ipv4_and_ipv6_targets() {
        let echo4 = spawn_udp_echo("127.0.0.1:0").await;
        let echo6 = spawn_udp_echo("[::1]:0").await;
        let datagrams = vec![
            datagram(Some(&address(echo4)), b"4"),
            datagram(Some(&address(echo6)), b"6"),
            datagram(Some(&ipv4_mapped(echo4)), b"m"),
            datagram(
                Some(&Address::Domain("127.0.0.1".into(), echo4.port())),
                b"d",
            ),
        ];
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let request = v2_request(false, &address(echo4));
        let (result, mut replies) = run_uot(
            &open_server(),
            &log,
            uot_client(client, request, datagrams, 4, false),
            stream,
        )
        .await;
        result.unwrap();
        // The two sockets' replies may interleave.
        replies.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            replies,
            [
                (Some(echo4), b"4".to_vec()),
                (Some(echo6), b"6".to_vec()),
                (Some(echo4), b"d".to_vec()),
                (Some(echo4), b"m".to_vec()),
            ]
        );

        for target in [address(echo4), ipv4_mapped(echo4), address(echo6)] {
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let request = v2_request(true, &target);
            let datagrams = vec![datagram(None, b"c")];
            let (result, replies) = run_uot(
                &open_server(),
                &log,
                uot_client(client, request, datagrams, 1, true),
                stream,
            )
            .await;
            result.unwrap();
            assert_eq!(replies, [(None, b"c".to_vec())], "{target}");
        }
    }

    /// A per-packet datagram whose name is not UTF-8 is dropped alone; an
    /// unknown address type ends the tunnel.
    #[tokio::test]
    async fn uot_packet_mode_undecodable_target() {
        let echo = spawn_udp_echo("[::1]:0").await;
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let mut bad_name = vec![0x02, 2, 0xff, 0xfe, 0, 53];
        bad_name.extend_from_slice(&[0, 3]);
        bad_name.extend_from_slice(b"bad");
        let datagrams = vec![bad_name, datagram(Some(&address(echo)), b"good")];
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let request = v2_request(false, &address(echo));
        let (result, replies) = run_uot(
            &open_server(),
            &log,
            uot_client(client, request, datagrams, 1, false),
            stream,
        )
        .await;
        result.unwrap();
        assert_eq!(replies, [(Some(echo), b"good".to_vec())]);

        let (mut client, stream) = tokio::io::duplex(64 * 1024);
        let client = async move {
            let request = v2_request(false, &address(echo));
            client.write_all(&request).await.unwrap();
            client.write_all(&[0x07, 0, 0, 0, 0]).await.unwrap();
            // The tunnel closes its side without a reply.
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            rest
        };
        let (result, rest) = run_uot(&open_server(), &log, client, stream).await;
        result.unwrap();
        assert!(rest.is_empty(), "unexpected reply: {rest:?}");
    }

    // ── Cancellation and zero-length datagrams ───────────────────────────────

    /// Never answers a route.
    struct HangingRouter;

    #[async_trait::async_trait]
    impl OutboundRouter for HangingRouter {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, _addr: &Address) -> OutboundType {
            std::future::pending().await
        }
    }

    /// Routes every target direct, kicking the tunnel while it routes
    /// `kick` (and then rejecting it, if `reject`).
    struct KickOnRoute {
        cancel: CancellationToken,
        kick: Option<Address>,
        reject: bool,
    }

    #[async_trait::async_trait]
    impl OutboundRouter for KickOnRoute {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, addr: &Address) -> OutboundType {
            if self.kick.as_ref() == Some(addr) {
                self.cancel.cancel();
                if self.reject {
                    return OutboundType::Reject;
                }
            }
            direct()
        }
    }

    /// Runs one v2 tunnel for user 42 on `server` with `cancel`, against
    /// `client`; both must end within `limit`.
    async fn run_cancellable<T>(
        server: &Server,
        cancel: CancellationToken,
        client: impl std::future::Future<Output = T>,
        stream: DuplexStream,
        limit: Duration,
    ) -> (Result<()>, T) {
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let tunnel = handle_uot_stream(
            stream,
            UotVersion::V2,
            server,
            42,
            PEER.parse().unwrap(),
            cancel,
            &log,
        );
        tokio::time::timeout(limit, async { tokio::join!(tunnel, client) })
            .await
            .expect("UoT tunnel did not end")
    }

    /// A kick ends a tunnel still opening: one whose client stopped inside
    /// the request, or whose connect-mode target is still being routed. The
    /// client then reads the tunnel's end.
    #[tokio::test]
    async fn uot_kick_ends_a_tunnel_still_opening() {
        let target = address("[::1]:9".parse().unwrap());
        let cases: [(&str, Server, Vec<u8>); 2] = [
            ("unfinished request", open_server(), vec![0x01]),
            (
                "target being routed",
                test_server(Arc::new(HangingRouter), DnsCache::new(), Arc::default()),
                v2_request(true, &target),
            ),
        ];
        for (name, server, request) in cases {
            let cancel = CancellationToken::new();
            let (mut client, stream) = tokio::io::duplex(1024);
            let kick = cancel.clone();
            let client = async move {
                client.write_all(&request).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                kick.cancel();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                rest
            };
            let (result, rest) =
                run_cancellable(&server, cancel, client, stream, Duration::from_secs(5)).await;
            result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(rest.is_empty(), "{name}: {rest:?}");
        }
    }

    /// Once the tunnel is kicked, no datagram goes out: not one routed as
    /// the kick lands (the router kicks while routing it, on a socket an
    /// echo round trip has made ready, so its send would complete at once),
    /// nor one the client sends along with the kick. In connect mode a kick
    /// while the target is routed ends the tunnel before it opens.
    #[tokio::test]
    async fn uot_kick_stops_datagrams_not_yet_sent() {
        let echo = spawn_udp_echo("[::1]:0").await;
        let sink = udp_sink("[::1]:0").await;
        let target = address(sink.local_addr().unwrap());
        for kick_while_routing in [true, false] {
            let cancel = CancellationToken::new();
            let router = Arc::new(KickOnRoute {
                cancel: cancel.clone(),
                kick: kick_while_routing.then(|| target.clone()),
                reject: false,
            });
            let server = test_server(router, DnsCache::new(), Arc::default());
            let (mut client, stream) = tokio::io::duplex(1024);
            let (kick, target) = (cancel.clone(), target.clone());
            let client = async move {
                let warm = datagram(Some(&address(echo)), b"warm");
                let request = [v2_request(false, &target), warm].concat();
                client.write_all(&request).await.unwrap();
                let reply = read_reply(&mut client, false).await;
                assert_eq!(reply, (Some(echo), b"warm".to_vec()));
                client
                    .write_all(&datagram(Some(&target), b"late"))
                    .await
                    .unwrap();
                if !kick_while_routing {
                    kick.cancel();
                }
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                rest
            };
            let (result, rest) =
                run_cancellable(&server, cancel, client, stream, Duration::from_secs(5)).await;
            result.unwrap();
            assert!(
                rest.is_empty(),
                "kick_while_routing={kick_while_routing}: {rest:?}"
            );
            assert_untouched(&sink).await;
        }

        let cancel = CancellationToken::new();
        let router = Arc::new(KickOnRoute {
            cancel: cancel.clone(),
            kick: Some(target.clone()),
            reject: false,
        });
        let server = test_server(router, DnsCache::new(), Arc::default());
        let (mut client, stream) = tokio::io::duplex(1024);
        let request = [v2_request(true, &target), datagram(None, b"late")].concat();
        let client = async move {
            client.write_all(&request).await.unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            rest
        };
        let (result, rest) =
            run_cancellable(&server, cancel, client, stream, Duration::from_secs(5)).await;
        result.unwrap();
        assert!(rest.is_empty(), "connect mode: {rest:?}");
        assert_untouched(&sink).await;
    }

    /// A kick that lands as the opening fails (the router kicks, then
    /// rejects the target) is a kick: the tunnel ends without error, and
    /// its stream is shut down within the bound.
    #[tokio::test]
    async fn uot_kick_wins_over_an_opening_that_fails() {
        let target = address("[::1]:9".parse().unwrap());
        let cancel = CancellationToken::new();
        let router = Arc::new(KickOnRoute {
            cancel: cancel.clone(),
            kick: Some(target.clone()),
            reject: true,
        });
        let server = test_server(router, DnsCache::new(), Arc::default());
        let shutdown_called = Arc::new(AtomicBool::new(false));
        let (mut client, stream) = tokio::io::duplex(1024);
        client.write_all(&v2_request(true, &target)).await.unwrap();
        let stream = ShutdownTracker {
            inner: stream,
            shutdown_called: shutdown_called.clone(),
        };
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        tokio::time::timeout(
            Duration::from_secs(5),
            handle_uot_stream(
                stream,
                UotVersion::V2,
                &server,
                42,
                PEER.parse().unwrap(),
                cancel,
                &log,
            ),
        )
        .await
        .expect("UoT tunnel did not end")
        .unwrap();
        assert!(shutdown_called.load(Ordering::SeqCst));
    }

    /// Answers each datagram with 64 datagrams of 1000 bytes, and signals
    /// once it has.
    async fn spawn_udp_flood() -> (SocketAddr, Arc<tokio::sync::Notify>) {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let flooded = Arc::new(tokio::sync::Notify::new());
        let signal = flooded.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_, from)) = socket.recv_from(&mut buf).await {
                for _ in 0..64 {
                    let _ = socket.send_to(&[0u8; 1000], from).await;
                }
                signal.notify_one();
            }
        });
        (addr, flooded)
    }

    /// How the client of a blocked reply write ends its tunnel.
    #[derive(Clone, Copy, Debug)]
    enum End {
        /// Kicked, never reading.
        Kick,
        /// Closes its sending side, never reading.
        HalfClose,
        /// Closes its sending side, then reads within the grace period.
        HalfCloseThenRead,
        /// Closes its sending side, then is kicked within the grace period.
        HalfCloseThenKick,
    }

    /// A client that stops reading replies cannot hold the tunnel. The
    /// first reply (1021 bytes framed) blocks on a 256-byte stream. A kick
    /// abandons it at once; closing the sending side gives it up to the
    /// shutdown bound to finish (completing and counting it if the client
    /// reads meanwhile), unless a kick comes first.
    #[tokio::test]
    async fn uot_blocked_reply_write_yields_to_the_tunnel_end() {
        let frame = 1 + 16 + 2 + 2 + 1000;
        for end in [
            End::Kick,
            End::HalfClose,
            End::HalfCloseThenRead,
            End::HalfCloseThenKick,
        ] {
            let (flood, flooded) = spawn_udp_flood().await;
            let flood = address(flood);
            let stats = Arc::new(Traffic::default());
            let dns = DnsCache::new();
            let router = Arc::new(DirectRouter::with_cache(false, dns.clone()));
            let server = test_server(router, dns, stats.clone());
            let cancel = CancellationToken::new();
            let (mut client, stream) = tokio::io::duplex(256);
            let request = [v2_request(false, &flood), datagram(Some(&flood), b"go")].concat();
            let ender = cancel.clone();
            let client = async move {
                client.write_all(&request).await.unwrap();
                // The replies are out: the first one's write is now blocked.
                flooded.notified().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut ended = tokio::time::Instant::now();
                match end {
                    End::Kick => ender.cancel(),
                    _ => client.shutdown().await.unwrap(),
                }
                let mut received = Vec::new();
                match end {
                    End::HalfCloseThenRead => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        client.read_to_end(&mut received).await.unwrap();
                    }
                    End::HalfCloseThenKick => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        ended = tokio::time::Instant::now();
                        ender.cancel();
                    }
                    End::Kick | End::HalfClose => {}
                }
                (ended, received, client)
            };
            let (result, (ended, received, _client)) =
                run_cancellable(&server, cancel, client, stream, UOT_SHUTDOWN_TIMEOUT * 3).await;
            result.unwrap();
            let took = ended.elapsed();
            let download = stats.download.load(Ordering::Relaxed);
            match end {
                End::Kick | End::HalfCloseThenKick => {
                    assert!(took < Duration::from_secs(1), "{end:?} took {took:?}");
                    assert_eq!(download, 0, "{end:?}");
                }
                End::HalfClose => {
                    let grace = UOT_SHUTDOWN_TIMEOUT - Duration::from_millis(500);
                    assert!(took >= grace, "{end:?} gave up after {took:?}");
                    assert!(took < UOT_SHUTDOWN_TIMEOUT * 2, "{end:?} took {took:?}");
                    assert_eq!(download, 0, "{end:?}");
                }
                End::HalfCloseThenRead => {
                    assert_eq!(received.len(), frame, "{end:?}");
                    assert_eq!(download, 1000, "{end:?}");
                }
            }
        }
    }

    /// A zero-length datagram is a datagram: it is sent, and its (empty)
    /// reply comes back, in both modes.
    #[tokio::test]
    async fn uot_relays_zero_length_datagrams() {
        let echo = spawn_udp_echo("[::1]:0").await;
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        for is_connect in [false, true] {
            let to = (!is_connect).then_some(address(echo));
            let datagrams = vec![datagram(to.as_ref(), b""), datagram(to.as_ref(), b"x")];
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let request = v2_request(is_connect, &address(echo));
            let (result, replies) = run_uot(
                &open_server(),
                &log,
                uot_client(client, request, datagrams, 2, is_connect),
                stream,
            )
            .await;
            result.unwrap();
            let from = (!is_connect).then_some(echo);
            assert_eq!(
                replies,
                [(from, Vec::new()), (from, b"x".to_vec())],
                "connect={is_connect}"
            );
        }
    }

    // ── Idle timeout ─────────────────────────────────────────────────────────

    /// A tunnel that relays nothing either way for the idle timeout ends,
    /// as a TCP tunnel does; one still opening too (its client stopped
    /// inside the request). Datagrams going both ways keep it open.
    #[tokio::test]
    async fn uot_idle_tunnel_ends() {
        let idle = Duration::from_millis(300);
        let echo = spawn_udp_echo("[::1]:0").await;
        for is_connect in [false, true] {
            let mut server = open_server();
            server.conn_config.idle_timeout = idle;
            let to = (!is_connect).then_some(address(echo));
            let (mut client, stream) = tokio::io::duplex(64 * 1024);
            let request = v2_request(is_connect, &address(echo));
            let client = async move {
                client.write_all(&request).await.unwrap();
                // Busy for over two idle timeouts: one datagram every third
                // of one.
                for i in 0..9 {
                    if i > 0 {
                        tokio::time::sleep(idle / 3).await;
                    }
                    client
                        .write_all(&datagram(to.as_ref(), b"x"))
                        .await
                        .unwrap();
                    read_reply(&mut client, is_connect).await;
                }
                // Then silent, with the stream left open.
                let quiet = tokio::time::Instant::now();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                (quiet.elapsed(), rest)
            };
            let (result, (quiet, rest)) = run_cancellable(
                &server,
                CancellationToken::new(),
                client,
                stream,
                Duration::from_secs(10),
            )
            .await;
            result.unwrap();
            assert!(rest.is_empty(), "connect={is_connect}: {rest:?}");
            assert!(
                quiet >= idle - Duration::from_millis(100) && quiet < idle * 5,
                "connect={is_connect}: closed {quiet:?} after the last datagram"
            );
        }

        let mut server = open_server();
        server.conn_config.idle_timeout = idle;
        let (mut client, stream) = tokio::io::duplex(1024);
        let client = async move {
            client.write_all(&[0x00, 0x04]).await.unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            rest
        };
        let started = std::time::Instant::now();
        let (result, rest) = run_cancellable(
            &server,
            CancellationToken::new(),
            client,
            stream,
            Duration::from_secs(10),
        )
        .await;
        assert!(result.is_err(), "an unfinished request is an error");
        assert!(rest.is_empty(), "{rest:?}");
        assert!(started.elapsed() < idle * 5, "took {:?}", started.elapsed());
    }
}
