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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::acl::{DirectMode, DirectUdpOptions, OutboundHandler};
use crate::connection_log::{ConnectionLog, UdpTargetLog};
use crate::core::hooks::OutboundType;
use crate::core::{Address, Server, UserId};
use crate::logger::log;
use acl_engine_rs::sniff::bittorrent;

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
    /// Routed to a `direct` outbound whose mode allows no family the
    /// target has an address of.
    NoAddress,
    /// The target's first datagram is BitTorrent (see `UdpRoutes::route`):
    /// the tunnel is blocked, not the datagram alone. Never cached.
    BitTorrent,
}

impl UdpDrop {
    fn reason(self) -> &'static str {
        match self {
            UdpDrop::Rejected => "rejected by the router",
            UdpDrop::Proxied => "routed to a proxy, which UDP cannot use",
            UdpDrop::LookupFailed => "lookup failed",
            UdpDrop::NoAddress => "has no address of a family its outbound's mode allows",
            UdpDrop::BitTorrent => "BitTorrent",
        }
    }
}

/// Where a routed target's datagrams go.
#[derive(Debug, Clone, PartialEq)]
enum UdpRoute {
    /// A plain `direct` outbound: out of the tunnel's own socket of this
    /// address's family.
    Plain(SocketAddr),
    /// A `direct` outbound with UDP options (bind address or device, IP
    /// mode): out of that outbound's own sockets alone.
    Bound(Arc<BoundRoute>),
}

/// A target routed through a `direct` outbound with UDP options.
#[derive(Debug, PartialEq)]
struct BoundRoute {
    /// The outbound's UDP options, which also tell its sockets apart from
    /// every other outbound's.
    udp: Arc<DirectUdpOptions>,
    /// The addresses its mode allows, in the order it tries them (see
    /// [`bound_dests`]); at least one.
    dests: [Option<SocketAddr>; 2],
}

/// Routes `target` as UDP, like a CONNECT target (ACL rules for UDP,
/// private-IP blocking), and returns where its datagrams go. Only to an
/// address the route checked: an address the router resolved; else the
/// target's own IP (an IP target the router checked); else a lookup through
/// `server.dns_cache`, which only happens when the router left a name
/// unresolved, i.e. private-IP blocking is off. Of a name's addresses, the
/// first IPv4 one, else the first, as hysteria's `auto` does. An
/// IPv4-mapped address is sent as the IPv4 address it carries.
///
/// A `direct` outbound with UDP options ([`OutboundHandler::udp`]) keeps its
/// route ([`UdpRoute::Bound`]), with the addresses its mode allows; one with
/// TCP options alone, or a plain one, sends from the tunnel's own sockets.
async fn route_target(server: &Server, target: &Address) -> Result<UdpRoute, UdpDrop> {
    let (resolved, dialer) = match server.router.route_udp(target).await {
        OutboundType::Direct { resolved, dialer } => (resolved, dialer),
        OutboundType::Proxy(_) => return Err(UdpDrop::Proxied),
        OutboundType::Reject => return Err(UdpDrop::Rejected),
    };
    if let Some(udp) = dialer.as_deref().and_then(OutboundHandler::udp) {
        let dests = bound_dests(&server.dns_cache, udp.mode, target, resolved.as_deref()).await?;
        return Ok(UdpRoute::Bound(Arc::new(BoundRoute {
            udp: udp.clone(),
            dests,
        })));
    }
    // IPv4 first, as hysteria's auto sends: the first IPv4 address, else
    // the first one.
    let ipv4_first = |ips: &[std::net::IpAddr]| {
        let v4 = ips.iter().find(|ip| ip.to_canonical().is_ipv4());
        v4.or_else(|| ips.first()).copied()
    };
    let dest = match resolved.as_deref().and_then(ipv4_first) {
        Some(ip) => SocketAddr::new(ip, target.port()),
        None => match resolve_target(&server.dns_cache, target).await {
            Ok(dest) => dest,
            Err(e) => {
                log::debug!(target = %target, error = %e, "UoT target lookup failed");
                return Err(UdpDrop::LookupFailed);
            }
        },
    };
    Ok(UdpRoute::Plain(SocketAddr::new(
        dest.ip().to_canonical(),
        dest.port(),
    )))
}

/// The addresses a target routed through an outbound with UDP options may
/// be sent to, in the order its `mode` tries them (acl-engine's: `auto` and
/// `46` IPv4 first, `64` IPv6 first, `4` and `6` that family alone): of the
/// checked addresses, the first IPv4 and the first IPv6, an IPv4-mapped one
/// being the IPv4 it carries, with the target's port. The checked addresses
/// are the router's (`resolved`); else the target's own IP; else, for a
/// name the router did not resolve (private-IP blocking off), those
/// `dns` gives, of both families.
async fn bound_dests(
    dns: &DnsCache,
    mode: DirectMode,
    target: &Address,
    resolved: Option<&[std::net::IpAddr]>,
) -> Result<[Option<SocketAddr>; 2], UdpDrop> {
    let port = target.port();
    let (mut v4, mut v6) = (None, None);
    let mut take = |ip: std::net::IpAddr| match SocketAddr::new(ip.to_canonical(), port) {
        dest @ SocketAddr::V4(_) => v4 = v4.or(Some(dest)),
        dest @ SocketAddr::V6(_) => v6 = v6.or(Some(dest)),
    };
    match (resolved.filter(|ips| !ips.is_empty()), target) {
        (Some(ips), _) => ips.iter().copied().for_each(&mut take),
        (None, Address::IPv4(ip, _)) => take(Ipv4Addr::from(*ip).into()),
        (None, Address::IPv6(ip, _)) => take(Ipv6Addr::from(*ip).into()),
        (None, Address::Domain(host, _)) => match host.parse::<std::net::IpAddr>() {
            Ok(ip) => take(ip),
            Err(_) => match dns.resolve_with_port_iter(host, port).await {
                Ok(addrs) => addrs.for_each(|addr| take(addr.ip())),
                Err(e) => {
                    log::debug!(target = %target, error = %e, "UoT target lookup failed");
                    return Err(UdpDrop::LookupFailed);
                }
            },
        },
    }
    let dests = match mode {
        DirectMode::Auto | DirectMode::Prefer46 => [v4, v6],
        DirectMode::Prefer64 => [v6, v4],
        DirectMode::Only4 => [v4, None],
        DirectMode::Only6 => [v6, None],
    };
    if dests == [None, None] {
        return Err(UdpDrop::NoAddress);
    }
    Ok(dests)
}

const UDP_ROUTE_CACHE_CAPACITY: usize = 32;
const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(30);

/// Per-tunnel routes of per-packet mode: every target a datagram names is
/// routed (`route_target`); a small cache keeps repeated targets off the
/// router and DNS. A drop is kept like a route, so a rejected or unresolvable
/// target is not routed again for every datagram. It is keyed by the target
/// as the datagram names it, so two names with one address keep their own
/// outbounds.
#[derive(Default)]
struct UdpRoutes {
    entries: Vec<UdpRouteEntry>,
}

struct UdpRouteEntry {
    target: Address,
    route: Result<UdpRoute, UdpDrop>,
    /// When the route completed.
    at: Instant,
}

impl UdpRoutes {
    /// Where a datagram for `target` goes. An entry lasts a TTL after its
    /// route completed, however long the route took.
    ///
    /// With BitTorrent blocked, `datagram` is the one for `target`: when
    /// `target` is not in the cache (its first datagram, or the first since
    /// its entry expired or was evicted), it goes through
    /// `bittorrent::check_udp` before the route, and BitTorrent is
    /// [`UdpDrop::BitTorrent`], neither routed nor kept.
    async fn route(
        &mut self,
        server: &Server,
        target: &Address,
        datagram: Option<&[u8]>,
    ) -> Result<UdpRoute, UdpDrop> {
        let asked = Instant::now();
        if let Some(entry) = self.entries.iter().find(|entry| {
            entry.target == *target && asked.duration_since(entry.at) < UDP_ROUTE_CACHE_TTL
        }) {
            return entry.route.clone();
        }
        if datagram.is_some_and(|datagram| bittorrent::check_udp(target.port(), datagram)) {
            return Err(UdpDrop::BitTorrent);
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
            route: route.clone(),
            at: now,
        });
        route
    }
}

// ── UDP sockets ───────────────────────────────────────────────────────────────

/// The most sockets of outbounds with UDP options a per-packet tunnel holds
/// at once (an outbound's IPv4 and IPv6 sockets count apart): one more takes
/// the place of the one used least recently. Failed binds are kept apart, at
/// most as many of them, one more taking the place of the one hit least
/// recently: a failure never closes a socket.
const BOUND_SOCKETS_MAX: usize = 8;

/// How long a failed bind of an outbound's socket is kept: its family's
/// datagrams through that outbound are dropped meanwhile, rather than each
/// trying again.
const BOUND_SOCKET_RETRY: Duration = Duration::from_secs(1);

/// A socket of an outbound with UDP options, in a per-packet tunnel.
struct BoundSocket {
    udp: Arc<DirectUdpOptions>,
    ipv6: bool,
    /// The socket, or when binding it failed: the backoff runs from that
    /// time alone (see [`BOUND_SOCKET_RETRY`]).
    socket: Result<Arc<UdpSocket>, Instant>,
    /// When it was last used — a send, or a datagram it dropped while its
    /// bind is backing off: the least recent goes first when there is no
    /// room.
    used: Instant,
}

/// The UDP sockets of a per-packet tunnel. A datagram leaves from a socket
/// of its destination's family (macOS refuses IPv4 destinations on an IPv6
/// socket, and so does a host with `bindv6only`) and of its route's
/// outbound; the replies of all of them are relayed.
///
/// Plain direct: IPv4 from `v4`, bound when the tunnel opens; IPv6 from
/// `v6` (IPv6 only), bound for the first IPv6 destination, so a tunnel that
/// names none holds one socket. An outbound with UDP options: from its own
/// socket of the family in `bound`, bound for its first destination of that
/// family; never from another outbound's, nor a plain one.
struct UdpSockets {
    v4: UdpSocket,
    v6: OnceLock<UdpSocket>,
    /// Signalled once a socket is added, for a receiver waiting on the
    /// others.
    added: Notify,
    /// At most [`BOUND_SOCKETS_MAX`] sockets and as many failed binds; made
    /// by the first outbound socket, so a tunnel that never uses one never
    /// locks it. Locked only while no await is pending.
    bound: OnceLock<Mutex<Vec<BoundSocket>>>,
}

impl UdpSockets {
    async fn bind() -> std::io::Result<Self> {
        Ok(Self {
            v4: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
            v6: OnceLock::new(),
            added: Notify::new(),
            bound: OnceLock::new(),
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
        self.added.notify_one();
        Ok(self.v6.get().expect("just bound"))
    }

    async fn send_to(&self, payload: &[u8], dest: SocketAddr) -> std::io::Result<usize> {
        self.socket_for(&dest)?.send_to(payload, dest).await
    }

    /// The socket of `udp`'s outbound of the family (IPv6 with `ipv6`): the
    /// one it has, else one `udp` binds now, unless its last bind failed
    /// less than [`BOUND_SOCKET_RETRY`] ago.
    fn bound_socket(
        &self,
        udp: &Arc<DirectUdpOptions>,
        ipv6: bool,
    ) -> std::io::Result<Arc<UdpSocket>> {
        let now = Instant::now();
        let mut bound = self
            .bound
            .get_or_init(Mutex::default)
            .lock()
            .expect("never poisoned: nothing panics while it is locked");
        let mine = |socket: &BoundSocket| socket.ipv6 == ipv6 && Arc::ptr_eq(&socket.udp, udp);
        if let Some(socket) = bound.iter_mut().find(|socket| mine(socket)) {
            match &socket.socket {
                Ok(open) => {
                    socket.used = now;
                    return Ok(open.clone());
                }
                Err(failed) if now.duration_since(*failed) < BOUND_SOCKET_RETRY => {
                    // Used, for eviction; its backoff still runs from the
                    // failure.
                    socket.used = now;
                    return Err(std::io::Error::other(format!(
                        "its bind failed less than {BOUND_SOCKET_RETRY:?} ago"
                    )));
                }
                Err(_) => {}
            }
        }
        let made = udp.bind(ipv6).and_then(UdpSocket::from_std);
        bound.retain(|socket| !mine(socket));
        // Room among the entries of the kind to be added: the socket, or the
        // failed bind, used least recently goes.
        let open = made.is_ok();
        let of_kind = || {
            bound
                .iter()
                .enumerate()
                .filter(|(_, socket)| socket.socket.is_ok() == open)
        };
        if of_kind().count() >= BOUND_SOCKETS_MAX {
            let (oldest, _) = of_kind()
                .min_by_key(|(_, socket)| socket.used)
                .expect("the kind is full");
            if open {
                log::debug!(
                    ipv6 = bound[oldest].ipv6,
                    "UoT closing the socket of an outbound used least recently"
                );
            }
            bound.swap_remove(oldest);
        }
        let socket = match made {
            Ok(socket) => Arc::new(socket),
            Err(e) => {
                bound.push(BoundSocket {
                    udp: udp.clone(),
                    ipv6,
                    socket: Err(now),
                    used: now,
                });
                return Err(e);
            }
        };
        bound.push(BoundSocket {
            udp: udp.clone(),
            ipv6,
            socket: Ok(socket.clone()),
            used: now,
        });
        drop(bound);
        self.added.notify_one();
        Ok(socket)
    }

    /// Closes `socket`, an outbound's: what it still holds goes with it.
    fn close_bound(&self, socket: &Arc<UdpSocket>) {
        if let Some(bound) = self.bound.get() {
            bound
                .lock()
                .expect("never poisoned: nothing panics while it is locked")
                .retain(|bound| !matches!(&bound.socket, Ok(open) if Arc::ptr_eq(open, socket)));
        }
    }

    /// Sends `payload` through `route`'s outbound: to the first of its
    /// addresses one of the outbound's sockets takes it for (binding that
    /// socket on first use, see [`bound_socket`](Self::bound_socket)), and
    /// returns how much it sent and where; the last error once none did. Only
    /// a failed bind or send moves on to the next address, never a missing
    /// reply. A kick stops it before any send. A socket whose send failed
    /// for good ([`DirectUdpOptions::is_stale`]) is closed, so that the
    /// outbound's next datagram of the family binds another.
    async fn send_bound(
        &self,
        route: &BoundRoute,
        payload: &[u8],
        cancel: &CancellationToken,
    ) -> std::io::Result<(usize, SocketAddr)> {
        let mut failed = None;
        for dest in route.dests.iter().flatten() {
            if cancel.is_cancelled() {
                return Err(std::io::Error::other("the tunnel was kicked"));
            }
            let socket = match self.bound_socket(&route.udp, dest.is_ipv6()) {
                Ok(socket) => socket,
                Err(e) => {
                    failed = Some(e);
                    continue;
                }
            };
            match socket.send_to(payload, *dest).await {
                Ok(sent) => return Ok((sent, *dest)),
                Err(e) => {
                    if route.udp.is_stale(&socket) {
                        log::debug!(error = %e, "UoT closing the socket of an outbound whose device is gone");
                        self.close_bound(&socket);
                    }
                    failed = Some(e);
                }
            }
        }
        Err(failed.unwrap_or_else(|| std::io::Error::other("no address")))
    }

    /// The next datagram from any socket, and its source.
    async fn recv_from(
        &self,
        buf: &mut [u8],
        turn: &mut usize,
    ) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            tokio::select! {
                biased;
                received = std::future::poll_fn(|cx| self.poll_recv_from(cx, buf, turn)) => {
                    return received;
                }
                // Added just now: wait on it too.
                () = self.added.notified() => {}
            }
        }
    }

    /// Takes a datagram from whichever socket has one, trying them in turn
    /// from `*turn` on so that a busy one starves none, and moving `*turn`
    /// past the one taken from. Pending (each socket's readiness registered)
    /// while none has one. A failed receive ends the tunnel, as before, but
    /// on an outbound's socket it closes that socket alone.
    fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
        turn: &mut usize,
    ) -> std::task::Poll<std::io::Result<(usize, SocketAddr)>> {
        use std::task::Poll;
        let mut bound = self.bound.get().map(|bound| {
            bound
                .lock()
                .expect("never poisoned: nothing panics while it is locked")
        });
        let count = 2 + bound.as_ref().map_or(0, |bound| bound.len());
        for step in 0..count {
            let at = (*turn + step) % count;
            let socket = match (at, &bound) {
                (0, _) => &self.v4,
                (1, _) => match self.v6.get() {
                    Some(v6) => v6,
                    None => continue,
                },
                (_, Some(bound)) => match &bound[at - 2].socket {
                    Ok(socket) => &**socket,
                    Err(_) => continue,
                },
                (_, None) => unreachable!("only 2 sockets without the bound set"),
            };
            let mut read = ReadBuf::new(buf);
            let received = match socket.poll_recv_from(cx, &mut read) {
                Poll::Pending => continue,
                Poll::Ready(received) => received.map(|from| (read.filled().len(), from)),
            };
            *turn = at + 1;
            return match (received, &mut bound) {
                (Err(e), Some(bound)) if at >= 2 => {
                    log::debug!(error = %e, "UoT closing the socket of an outbound that failed to receive");
                    bound.swap_remove(at - 2);
                    // The others are polled again at once.
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                (received, _) => Poll::Ready(received),
            };
        }
        Poll::Pending
    }
}

/// A socket `udp` binds, connected to the first of `dests` it can be: of
/// that address's family, then connected (no route to it fails here), and
/// that address; the last error once none could be. Never a plain socket.
async fn connect_bound(
    udp: &DirectUdpOptions,
    dests: &[Option<SocketAddr>; 2],
) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let mut failed = None;
    for dest in dests.iter().flatten() {
        let connected = async {
            let socket = UdpSocket::from_std(udp.bind(dest.is_ipv6())?)?;
            socket.connect(dest).await?;
            Ok::<_, std::io::Error>(socket)
        }
        .await;
        match connected {
            Ok(socket) => return Ok((socket, *dest)),
            Err(e) => failed = Some(e),
        }
    }
    Err(failed.unwrap_or_else(|| std::io::Error::other("no address")))
}

/// The UDP side of a tunnel.
enum UdpSide {
    /// Connect mode: a socket connected to the destination, and that
    /// destination.
    Connected(UdpSocket, SocketAddr),
    PerPacket(UdpSockets),
}

impl UdpSide {
    /// Per-packet mode's sockets; or, in connect mode (with the route of its
    /// target), a socket connected to the target: a plain one of the
    /// address's family, or one the route's outbound binds (to the first
    /// address its mode allows that one can be bound and connected for),
    /// picked now and kept.
    async fn open(connect_to: Option<&UdpRoute>) -> std::io::Result<Self> {
        let dest = match connect_to {
            None => return Ok(UdpSide::PerPacket(UdpSockets::bind().await?)),
            Some(UdpRoute::Bound(route)) => {
                let (socket, dest) = connect_bound(&route.udp, &route.dests).await?;
                return Ok(UdpSide::Connected(socket, dest));
            }
            Some(UdpRoute::Plain(dest)) => *dest,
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
    /// `turn` is per-packet mode's place among its sockets.
    async fn recv(&self, buf: &mut [u8], turn: &mut usize) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            UdpSide::Connected(socket, dest) => Ok((socket.recv(buf).await?, *dest)),
            UdpSide::PerPacket(sockets) => sockets.recv_from(buf, turn).await,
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
    let (is_connect, routed) = if version == UotVersion::V2 {
        let is_connect = stream.read_u8().await? != 0;
        let target = read_socks_addr(stream).await?;
        let routed = if is_connect {
            let route = route_target(server, &target)
                .await
                .map_err(|drop| anyhow!("UoT target {target} {}", drop.reason()))?;
            Some((target, route))
        } else {
            None
        };
        (is_connect, routed)
    } else {
        // V1: always per-packet addressing, no initial request.
        log::debug!(peer = %peer_addr, "UoT v1 connection");
        (false, None)
    };
    let udp = match UdpSide::open(routed.as_ref().map(|(_, route)| route)).await {
        Ok(udp) => udp,
        Err(e) => match routed {
            Some((target, _)) => return Err(anyhow!("UoT target {target}: {e}")),
            None => return Err(e.into()),
        },
    };
    let fixed = match (routed, &udp) {
        (Some((target, _)), UdpSide::Connected(_, dest)) => Some((target, *dest)),
        _ => None,
    };
    if version == UotVersion::V2 {
        log::debug!(
            peer = %peer_addr,
            is_connect,
            dest = ?fixed.as_ref().map(|(_, dest)| dest),
            "UoT v2 request"
        );
    }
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
    // `fixed` lives in this block alone: a local the function kept (one
    // borrowed, or moved out of in part) would stay in the tunnel's task for
    // as long as the tunnel runs.
    let (is_connect, udp_side) = {
        let (is_connect, fixed, udp_side) = opened?;
        if let Some((target, dest)) = &fixed {
            log.target_connected("udp", target, || Some(dest.ip()));
        }
        (is_connect, udp_side)
    };

    // The halves stay here, the relay borrowing them: a tunnel blocked as
    // BitTorrent goes on reading after the relay (see below), and the write
    // half is shut down once, at the very end. So does the buffer datagrams
    // are read into.
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let mut payloads = vec![0u8; 65535];
    // The relay proper, in a block of its own: what it borrows is let go,
    // and its sockets closed, when it ends, rather than held in the
    // tunnel's task while a tunnel blocked as BitTorrent drops datagrams.
    let blocked = {
        let udp_side = udp_side;
        let (h2_reader, h2_writer) = (&mut read_half, &mut write_half);
        let udp = &udp_side;
        let stats = &server.stats;
        let payload_buf = &mut payloads;
        // With BitTorrent blocked (read here, once per tunnel), a datagram
        // goes through `bittorrent::check_udp`: in connect mode the tunnel's
        // first, before it is sent (the target was routed, and the socket
        // opened, as the tunnel opened); in per-packet mode a target's first
        // (one `routes` does not keep: its first, or its first since its
        // entry expired or was evicted), before it is routed or sent.
        // BitTorrent sets `blocked` and ends the relay through `inner`, the
        // datagram unsent: the tunnel turns into a blackhole (below).
        let block_bittorrent = server.conn_config.block_bittorrent;
        let blocked = &AtomicBool::new(false);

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
            let mut targets = UdpTargetLog::default();
            let mut routes = UdpRoutes::default();
            let mut first = block_bittorrent;
            'read: loop {
                let next = async {
                    let target = if is_connect {
                        None // connected socket; dest is implicit
                    } else {
                        Some(read_addr_parser(h2_reader).await?)
                    };

                    let len = h2_reader.read_u16().await? as usize;
                    h2_reader.read_exact(&mut payload_buf[..len]).await?;
                    let payload = &payload_buf[..len];

                    // A kick that came while the datagram was read or routed
                    // stops it; the loop then ends on the kick.
                    let sockets = match udp {
                        UdpSide::Connected(socket, dest) => {
                            if cancel_a.is_cancelled() {
                                return Ok::<_, anyhow::Error>(());
                            }
                            if std::mem::take(&mut first)
                                && bittorrent::check_udp(dest.port(), payload)
                            {
                                log::debug!(peer = %peer_addr, target = %dest, "BitTorrent blocked");
                                return Err(anyhow::Error::new(crate::core::BitTorrentBlocked));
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
                    let checked = block_bittorrent.then_some(payload);
                    let route = match routes.route(server, &target, checked).await {
                        Ok(route) => route,
                        Err(UdpDrop::BitTorrent) => {
                            log::debug!(peer = %peer_addr, target = %target, "BitTorrent blocked");
                            return Err(anyhow::Error::new(crate::core::BitTorrentBlocked));
                        }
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
                    let sent = match &route {
                        UdpRoute::Plain(dest) => sockets
                            .send_to(payload, *dest)
                            .await
                            .map(|sent| (sent, *dest)),
                        UdpRoute::Bound(route) => {
                            sockets.send_bound(route, payload, &cancel_a).await
                        }
                    };
                    let (sent, dest) = match sent {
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
                            if e.is::<crate::core::BitTorrentBlocked>() {
                                blocked.store(true, Ordering::Relaxed);
                            } else {
                                log::debug!(peer = %peer_addr, error = %e, "UoT input ended");
                            }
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
            let mut turn = 0;
            'write: loop {
                let (n, from) = tokio::select! {
                    biased;
                    _ = cancel_b.cancelled() => { inner_b.cancel(); break 'write; }
                    _ = inner_b.cancelled() => break 'write,
                    result = udp.recv(&mut buf, &mut turn) => match result {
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
                // unless a kick comes meanwhile. The end is seen before the
                // write: a reply the client takes as the tunnel is found
                // sending BitTorrent is dropped all the same.
                let write = write_uot_packet(h2_writer, from, &buf[..n], is_connect);
                tokio::pin!(write);
                let written = tokio::select! {
                    biased;
                    _ = cancel_b.cancelled() => { inner_b.cancel(); break 'write; }
                    _ = inner_b.cancelled() => {
                        // Blocked as BitTorrent: no reply follows this one,
                        // and the tunnel stays (below), so it is not
                        // finished either.
                        if blocked.load(Ordering::Relaxed) {
                            break 'write;
                        }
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
                    written = &mut write => written,
                };
                if written.is_err() {
                    inner_b.cancel();
                    break 'write;
                }
                stats.record_download(user_id, n as u64);
                relayed();
            }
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
        blocked.load(Ordering::Relaxed)
    };

    if blocked && !cancel.is_cancelled() {
        // BitTorrent: the tunnel turns into a blackhole. Nothing more is
        // sent or delivered, and its sockets are closed at once, whichever
        // outbound they are of. But it stays, without a FIN, and its
        // datagrams are read and dropped (the stream stays framed, and the
        // client's upload goes on), until the client sends none for the
        // idle timeout, or its stream ends or fails, or a kick comes: a
        // client whose tunnel ended would open the next one at once, with
        // its next datagram. Dropped datagrams count as activity, not
        // traffic. Its sockets went with the relay.
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            () = drop_datagrams(
                &mut read_half,
                is_connect,
                server.conn_config.idle_timeout,
                &mut payloads,
            ) => {}
        }
    }

    // Always shut down the write half cleanly — gives the client a proper FIN
    // instead of an abrupt RST regardless of whether we exited due to cancel,
    // error, or natural EOF.
    let _ = tokio::time::timeout(UOT_SHUTDOWN_TIMEOUT, write_half.shutdown()).await;

    // However the blackhole ended (idle, the stream's end, a kick), the
    // tunnel ends as blocked.
    if blocked {
        return Err(anyhow::Error::new(crate::core::BitTorrentBlocked));
    }
    if cancel.is_cancelled() {
        log::debug!(peer = %peer_addr, "UoT connection kicked");
    }

    Ok(())
}

/// Reads the datagrams of a tunnel blocked as BitTorrent (see
/// `handle_uot_stream`) into `buf` and drops them, until the client sends
/// none for `idle` (each one starts the wait again), or its stream ends,
/// fails, or has a datagram that cannot be read past.
async fn drop_datagrams<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_connect: bool,
    idle: Duration,
    buf: &mut [u8],
) {
    let mut quiet = std::pin::pin!(tokio::time::sleep(idle));
    loop {
        let datagram = async {
            if !is_connect {
                // A name that is not UTF-8 is that datagram's error alone,
                // as when relaying.
                let _ = read_addr_parser(reader).await?;
            }
            let len = reader.read_u16().await? as usize;
            reader.read_exact(&mut buf[..len]).await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            biased;
            read = datagram => {
                if read.is_err() {
                    return;
                }
                quiet.as_mut().reset(Instant::now() + idle);
            }
            () = &mut quiet => return,
        }
    }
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
                block_bittorrent: true,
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
            Ok(UdpRoute::Plain("203.0.113.7:53".parse().unwrap()))
        );

        let server = test_server(
            Arc::new(FixedRouter(direct())),
            mock_dns(&[]),
            Arc::default(),
        );
        let mapped: std::net::Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();
        let dest = route_target(&server, &Address::IPv6(mapped.octets(), 53)).await;
        assert_eq!(dest, Ok(UdpRoute::Plain("192.0.2.1:53".parse().unwrap())));
        let name = Address::Domain("unresolved.test".into(), 53);
        assert_eq!(
            route_target(&server, &name).await,
            Err(UdpDrop::LookupFailed)
        );
    }

    /// A plain direct sends to the first IPv4 of a name's checked
    /// addresses, else to the first one, as hysteria's auto does: of the
    /// router's addresses, and of a lookup's when the router left the name
    /// unresolved (private-IP blocking off).
    #[tokio::test]
    async fn route_target_sends_to_the_first_ipv4() {
        let v4: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let v4b: std::net::IpAddr = "203.0.113.8".parse().unwrap();
        let v6: std::net::IpAddr = "2001:db8::7".parse().unwrap();
        let v6b: std::net::IpAddr = "2001:db8::8".parse().unwrap();
        let name = Address::Domain("dual.test".into(), 53);
        for (case, resolved, answers, want) in [
            ("resolved AAAA,A,A", vec![v6, v4, v4b], vec![], v4),
            ("resolved AAAA,AAAA", vec![v6, v6b], vec![], v6),
            ("looked up AAAA,A,A", vec![], vec![v6, v4, v4b], v4),
            ("looked up AAAA,AAAA", vec![], vec![v6, v6b], v6),
        ] {
            let resolver = dns_cache_rs::MockResolver::new();
            if !answers.is_empty() {
                resolver.set("dual.test", Ok(answers));
            }
            let dns = DnsCache::builder()
                .resolver_arc(Arc::new(resolver))
                .build()
                .expect("DnsCache build");
            let router = Arc::new(FixedRouter(OutboundType::Direct {
                resolved: (!resolved.is_empty()).then(|| Arc::from(resolved)),
                dialer: None,
            }));
            let server = test_server(router, dns, Arc::default());
            assert_eq!(
                route_target(&server, &name).await,
                Ok(UdpRoute::Plain(SocketAddr::new(want, 53))),
                "{case}"
            );
        }
    }

    /// Repeated targets are routed once per TTL, drops included, and a full
    /// cache evicts its oldest entry.
    #[tokio::test(start_paused = true)]
    async fn udp_routes_cache_targets_for_a_ttl_up_to_capacity() {
        let router = PortRouter::new(1, 2);
        let server = test_server(router.clone(), mock_dns(&[]), Arc::default());
        let mut routes = UdpRoutes::default();
        let target = |port| Address::IPv4([192, 0, 2, 1], port);
        let sent_to = |port| Ok(UdpRoute::Plain(SocketAddr::from(([192, 0, 2, 1], port))));

        for _ in 0..2 {
            assert_eq!(
                routes.route(&server, &target(1), None).await,
                Err(UdpDrop::Rejected)
            );
            assert_eq!(
                routes.route(&server, &target(2), None).await,
                Err(UdpDrop::Proxied)
            );
            assert_eq!(routes.route(&server, &target(53), None).await, sent_to(53));
        }
        assert_eq!(router.routed(), 3);

        tokio::time::advance(UDP_ROUTE_CACHE_TTL).await;
        assert_eq!(routes.route(&server, &target(53), None).await, sent_to(53));
        assert_eq!(router.routed(), 4);

        // Target 53 is now the oldest of a full cache.
        let capacity = UDP_ROUTE_CACHE_CAPACITY as u16;
        for port in 1000..1000 + capacity {
            tokio::time::advance(Duration::from_millis(1)).await;
            routes.route(&server, &target(port), None).await.unwrap();
        }
        assert_eq!(routes.entries.len(), UDP_ROUTE_CACHE_CAPACITY);
        assert_eq!(router.routed(), 4 + usize::from(capacity));
        routes.route(&server, &target(53), None).await.unwrap();
        assert_eq!(router.routed(), 5 + usize::from(capacity));
        // Evicting 1000 made room for 53; 1001 is still cached.
        routes.route(&server, &target(1001), None).await.unwrap();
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

    // ── Custom direct outbounds ──────────────────────────────────────────────

    use crate::acl::{DirectConfig, OutboundEntry, OutboundHandler};
    use std::net::{IpAddr, Ipv4Addr as V4, Ipv6Addr as V6};
    use std::sync::Mutex;

    /// Routes each target in `routes` as given, every other one plain
    /// direct; counts the routes.
    struct ScriptedRouter {
        routes: Vec<(Address, OutboundType)>,
        routed: AtomicUsize,
    }

    impl ScriptedRouter {
        fn new(routes: impl IntoIterator<Item = (Address, OutboundType)>) -> Arc<Self> {
            Arc::new(Self {
                routes: routes.into_iter().collect(),
                routed: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl OutboundRouter for ScriptedRouter {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, addr: &Address) -> OutboundType {
            self.routed.fetch_add(1, Ordering::SeqCst);
            self.routes
                .iter()
                .find(|(target, _)| target == addr)
                .map_or_else(direct, |(_, outbound)| outbound.clone())
        }
    }

    /// A `direct` outbound as the ACL builds it from `config`.
    fn custom_direct(config: DirectConfig) -> Arc<OutboundHandler> {
        let entry = OutboundEntry {
            name: "custom".into(),
            outbound_type: "direct".into(),
            socks5: None,
            http: None,
            direct: Some(config),
        };
        Arc::new(OutboundHandler::from_entry(&entry).unwrap())
    }

    /// The route of a target through `outbound`, with the router's checked
    /// addresses `resolved` (none: the target's own IP).
    fn through(outbound: &Arc<OutboundHandler>, resolved: &[IpAddr]) -> OutboundType {
        OutboundType::Direct {
            resolved: (!resolved.is_empty()).then(|| Arc::from(resolved)),
            dialer: Some(outbound.clone()),
        }
    }

    fn bind4(ip: V4) -> DirectConfig {
        DirectConfig {
            bind_ipv4: Some(ip.to_string()),
            ..DirectConfig::default()
        }
    }

    fn mode(mode: &str) -> DirectConfig {
        DirectConfig {
            mode: mode.into(),
            ..DirectConfig::default()
        }
    }

    /// An IPv4 address of this host other than loopback, if it has one.
    fn local_non_loopback_ipv4() -> Option<V4> {
        // Connecting a UDP socket sends nothing; it only picks a source.
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        probe.connect("192.0.2.1:9").ok()?;
        match probe.local_addr().ok()?.ip() {
            IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    }

    /// What echoes saw: (the echo's address, the datagram's source, its
    /// payload).
    type Seen = Arc<Mutex<Vec<(SocketAddr, SocketAddr, Vec<u8>)>>>;

    /// A UDP echo on `bind` that records where each datagram came from.
    async fn sourced_echo(bind: &str, seen: &Seen) -> SocketAddr {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                seen.lock().unwrap().push((addr, from, buf[..n].to_vec()));
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    /// Sourced echoes on 127.0.0.1 and [::1] with one port, which it
    /// returns; `None` without IPv6 loopback.
    async fn dual_echo(seen: &Seen) -> Option<u16> {
        for _ in 0..20 {
            let Ok(v6) = UdpSocket::bind("[::1]:0").await else {
                return None;
            };
            let port = v6.local_addr().unwrap().port();
            drop(v6);
            let (Ok(a), Ok(b)) = (
                UdpSocket::bind(("127.0.0.1", port)).await,
                UdpSocket::bind(("::1", port)).await,
            ) else {
                continue;
            };
            drop((a, b));
            sourced_echo(&format!("127.0.0.1:{port}"), seen).await;
            sourced_echo(&format!("[::1]:{port}"), seen).await;
            return Some(port);
        }
        None
    }

    /// Runs one tunnel of `version` for user 42 on `server` against
    /// `client`, bounded in time.
    async fn run_uot_version<T>(
        version: UotVersion,
        server: &Server,
        client: impl std::future::Future<Output = T>,
        stream: DuplexStream,
    ) -> (Result<()>, T) {
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let tunnel = handle_uot_stream(
            stream,
            version,
            server,
            42,
            PEER.parse().unwrap(),
            CancellationToken::new(),
            &log,
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(tunnel, client)
        })
        .await
        .expect("UoT tunnel did not end")
    }

    /// The three ways a client sends datagrams: v1 (per-packet), v2
    /// per-packet, v2 connect.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        V1,
        V2PerPacket,
        V2Connect,
    }

    const WAYS: [Way; 3] = [Way::V1, Way::V2PerPacket, Way::V2Connect];

    impl Way {
        fn version(self) -> UotVersion {
            match self {
                Way::V1 => UotVersion::V1,
                _ => UotVersion::V2,
            }
        }

        fn is_connect(self) -> bool {
            self == Way::V2Connect
        }

        /// The request (none for v1) and the datagrams to `target`.
        fn frames(self, target: &Address, payloads: &[&[u8]]) -> Vec<u8> {
            let to = (!self.is_connect()).then_some(target);
            let request = match self {
                Way::V1 => Vec::new(),
                _ => v2_request(self.is_connect(), target),
            };
            let datagrams = payloads.iter().map(|payload| datagram(to, payload));
            [request]
                .into_iter()
                .chain(datagrams)
                .collect::<Vec<_>>()
                .concat()
        }
    }

    /// Sends `frames`, reads `replies` replies, then closes its side and
    /// reads until the tunnel closes.
    async fn way_client(
        mut client: DuplexStream,
        frames: Vec<u8>,
        replies: usize,
        is_connect: bool,
    ) -> Vec<(Option<SocketAddr>, Vec<u8>)> {
        client.write_all(&frames).await.unwrap();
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

    /// A custom direct's `bindIPv4` applies to UoT datagrams, in every way
    /// a client sends them: the target sees that address as their source (a
    /// plain socket's would be 127.0.0.1), and its reply comes back.
    #[tokio::test]
    async fn uot_custom_direct_binds_the_source_of_its_datagrams() {
        let Some(local) = local_non_loopback_ipv4() else {
            println!("skipped: no non-loopback IPv4 on this host");
            return;
        };
        let outbound = custom_direct(bind4(local));
        for way in WAYS {
            let seen = Seen::default();
            let echo = sourced_echo("127.0.0.1:0", &seen).await;
            let router = ScriptedRouter::new([(address(echo), through(&outbound, &[]))]);
            let stats = Arc::new(Traffic::default());
            let server = test_server(router, DnsCache::new(), stats.clone());
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let frames = way.frames(&address(echo), &[b"ping"]);
            let (result, replies) = run_uot_version(
                way.version(),
                &server,
                way_client(client, frames, 1, way.is_connect()),
                stream,
            )
            .await;
            result.unwrap_or_else(|e| panic!("{way:?}: {e}"));
            let from = (!way.is_connect()).then_some(echo);
            assert_eq!(replies, [(from, b"ping".to_vec())], "{way:?}");
            let seen = seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 1, "{way:?}: {seen:?}");
            assert_eq!(
                seen[0].1.ip(),
                IpAddr::V4(local),
                "{way:?}: the datagram left unbound"
            );
            assert_eq!(stats.upload.load(Ordering::Relaxed), 4, "{way:?}");
            assert_eq!(stats.download.load(Ordering::Relaxed), 4, "{way:?}");
        }
    }

    /// A custom direct's mode picks the family of the checked addresses,
    /// whatever their order: 4 and 6 that family alone, 46 IPv4 first, 64
    /// IPv6 first. With no address of an allowed family nothing is sent: a
    /// connect-mode tunnel ends, a per-packet datagram is dropped alone.
    #[tokio::test]
    async fn uot_custom_direct_mode_picks_the_family() {
        let seen = Seen::default();
        let Some(port) = dual_echo(&seen).await else {
            println!("skipped: no IPv6 loopback on this host");
            return;
        };
        let plain_seen = Seen::default();
        let plain = sourced_echo("127.0.0.1:0", &plain_seen).await;
        let (v4, v6): (IpAddr, IpAddr) = (V4::LOCALHOST.into(), V6::LOCALHOST.into());
        let cases: &[(&str, &str, &[IpAddr], Option<IpAddr>)] = &[
            ("4 A", "4", &[v4], Some(v4)),
            ("4 AAAA,A", "4", &[v6, v4], Some(v4)),
            ("4 AAAA", "4", &[v6], None),
            ("6 AAAA", "6", &[v6], Some(v6)),
            ("6 A,AAAA", "6", &[v4, v6], Some(v6)),
            ("6 A", "6", &[v4], None),
            ("46 AAAA,A", "46", &[v6, v4], Some(v4)),
            ("46 A,AAAA", "46", &[v4, v6], Some(v4)),
            ("46 AAAA", "46", &[v6], Some(v6)),
            ("64 A,AAAA", "64", &[v4, v6], Some(v6)),
            ("64 AAAA,A", "64", &[v6, v4], Some(v6)),
            ("64 A", "64", &[v4], Some(v4)),
            ("prefer6 A,AAAA", "prefer6", &[v4, v6], Some(v6)),
            ("only4 AAAA,A", "only4", &[v6, v4], Some(v4)),
        ];
        let name = Address::Domain("dual.test".into(), port);
        for &(case, mode_name, resolved, family) in cases {
            for way in [Way::V2Connect, Way::V2PerPacket, Way::V1] {
                let what = format!("{case} {way:?}");
                seen.lock().unwrap().clear();
                let outbound = custom_direct(mode(mode_name));
                let router = ScriptedRouter::new([(name.clone(), through(&outbound, resolved))]);
                let server = test_server(router, mock_dns(&[]), Arc::default());
                let (client, stream) = tokio::io::duplex(64 * 1024);
                let reached = family.map(|ip| SocketAddr::new(ip, port));
                let (result, replies) = if way.is_connect() {
                    let frames = way.frames(&name, &[b"ping"]);
                    let replies = usize::from(reached.is_some());
                    run_uot_version(
                        way.version(),
                        &server,
                        way_client(client, frames, replies, true),
                        stream,
                    )
                    .await
                } else {
                    // A datagram to a plain echo after it: once its reply is
                    // back, the first datagram went out or was dropped.
                    let mut frames = way.frames(&name, &[b"ping"]);
                    frames.extend(datagram(Some(&address(plain)), b"tail"));
                    let replies = 1 + usize::from(reached.is_some());
                    run_uot_version(
                        way.version(),
                        &server,
                        way_client(client, frames, replies, false),
                        stream,
                    )
                    .await
                };
                match (way.is_connect(), reached) {
                    (true, None) => assert!(result.is_err(), "{what}: the tunnel opened"),
                    _ => result.unwrap_or_else(|e| panic!("{what}: {e}")),
                }
                let mut replies: Vec<_> = replies.into_iter().map(|(_, p)| p).collect();
                replies.sort();
                let mut want: Vec<Vec<u8>> =
                    reached.map(|_| b"ping".to_vec()).into_iter().collect();
                if !way.is_connect() {
                    want.push(b"tail".to_vec());
                }
                want.sort();
                assert_eq!(replies, want, "{what}");
                let got: Vec<IpAddr> = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(at, ..)| at.ip())
                    .collect();
                assert_eq!(
                    got,
                    family.into_iter().collect::<Vec<_>>(),
                    "{what}: wrong family"
                );
            }
        }
    }

    /// A plain direct sends a name's datagrams to its first IPv4 address
    /// when it has one, whatever the order, else to its first address, as
    /// hysteria's auto does: the router's addresses, or a lookup's (the
    /// router left the name unresolved), in connect mode and per packet.
    #[tokio::test]
    async fn uot_plain_direct_sends_to_ipv4_first() {
        let seen = Seen::default();
        let Some(port) = dual_echo(&seen).await else {
            println!("skipped: no IPv6 loopback on this host");
            return;
        };
        let (v4, v6): (IpAddr, IpAddr) = (V4::LOCALHOST.into(), V6::LOCALHOST.into());
        let cases: &[(&str, &[IpAddr], &[IpAddr], IpAddr)] = &[
            ("resolved AAAA,A", &[v6, v4], &[], v4),
            ("resolved AAAA", &[v6], &[], v6),
            ("looked up AAAA,A", &[], &[v6, v4], v4),
            ("looked up AAAA", &[], &[v6], v6),
        ];
        let name = Address::Domain("dual.test".into(), port);
        for &(case, resolved, answers, reached) in cases {
            for way in WAYS {
                let what = format!("{case} {way:?}");
                seen.lock().unwrap().clear();
                let resolver = dns_cache_rs::MockResolver::new();
                if !answers.is_empty() {
                    resolver.set("dual.test", Ok(answers.to_vec()));
                }
                let dns = DnsCache::builder()
                    .resolver_arc(Arc::new(resolver))
                    .build()
                    .unwrap();
                let router = Arc::new(FixedRouter(OutboundType::Direct {
                    resolved: (!resolved.is_empty()).then(|| Arc::from(resolved)),
                    dialer: None,
                }));
                let server = test_server(router, dns, Arc::default());
                let (client, stream) = tokio::io::duplex(64 * 1024);
                let frames = way.frames(&name, &[b"ping"]);
                let (result, replies) = run_uot_version(
                    way.version(),
                    &server,
                    way_client(client, frames, 1, way.is_connect()),
                    stream,
                )
                .await;
                result.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(replies[0].1, b"ping", "{what}");
                let got: Vec<IpAddr> = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(at, ..)| at.ip())
                    .collect();
                assert_eq!(got, [reached], "{what}: wrong family");
            }
        }
    }

    /// A `direct` outbound with these UDP options, as `from_entry` builds
    /// one, without its startup checks (they refuse an address the host
    /// lacks).
    fn udp_outbound(udp: DirectUdpOptions) -> Arc<OutboundHandler> {
        Arc::new(OutboundHandler::Direct {
            inner: Arc::new(crate::acl::Direct::new()),
            custom_dial: true,
            udp: Some(Arc::new(udp)),
        })
    }

    /// TEST-NET-1: no address of this host, so binding it fails.
    const UNBINDABLE_V4: V4 = V4::new(192, 0, 2, 1);

    fn unbindable() -> Option<Arc<OutboundHandler>> {
        if std::net::UdpSocket::bind((UNBINDABLE_V4, 0)).is_ok() {
            println!("skipped: this host binds {UNBINDABLE_V4}");
            return None;
        }
        Some(udp_outbound(DirectUdpOptions {
            bind_ipv4: Some(UNBINDABLE_V4),
            ..DirectUdpOptions::default()
        }))
    }

    /// An IPv6 address of this host other than loopback or link-local, if
    /// it has one.
    fn local_non_loopback_ipv6() -> Option<V6> {
        let probe = std::net::UdpSocket::bind("[::]:0").ok()?;
        probe.connect("[2001:db8::1]:9").ok()?;
        match probe.local_addr().ok()?.ip() {
            IpAddr::V6(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    }

    /// The source each payload reached its echo from.
    fn sources(seen: &Seen) -> Vec<(Vec<u8>, IpAddr)> {
        let mut got: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, from, payload)| (payload.clone(), from.ip()))
            .collect();
        got.sort();
        got
    }

    fn payloads(replies: Vec<(Option<SocketAddr>, Vec<u8>)>) -> Vec<(Option<SocketAddr>, Vec<u8>)> {
        let mut replies = replies;
        replies.sort_by(|a, b| a.1.cmp(&b.1));
        replies
    }

    /// A custom direct whose UDP side cannot be bound (its `bindIPv4` is no
    /// address of this host) sends nothing, and nothing leaves from a plain
    /// socket instead: a connect-mode tunnel ends before it sends; per
    /// packet, only its datagrams are dropped (uncounted), and the plain
    /// ones around them go on.
    #[tokio::test]
    async fn uot_custom_direct_that_cannot_bind_sends_nothing() {
        let Some(outbound) = unbindable() else {
            return;
        };
        for way in WAYS {
            let sink = udp_sink("127.0.0.1:0").await;
            let dest = address(sink.local_addr().unwrap());
            let echo = spawn_udp_echo("127.0.0.1:0").await;
            let router = ScriptedRouter::new([(dest.clone(), through(&outbound, &[]))]);
            let stats = Arc::new(Traffic::default());
            let server = test_server(router, DnsCache::new(), stats.clone());
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let mut frames = way.frames(&dest, &[b"lost"]);
            let replies = if way.is_connect() {
                0
            } else {
                frames.extend(datagram(Some(&address(echo)), b"ping"));
                1
            };
            let (result, replies) = run_uot_version(
                way.version(),
                &server,
                way_client(client, frames, replies, way.is_connect()),
                stream,
            )
            .await;
            if way.is_connect() {
                let error = result.expect_err("the tunnel opened").to_string();
                assert!(error.contains(&dest.to_string()), "{error}");
                assert!(replies.is_empty());
            } else {
                result.unwrap_or_else(|e| panic!("{way:?}: {e}"));
                assert_eq!(replies, [(Some(echo), b"ping".to_vec())], "{way:?}");
            }
            assert_untouched(&sink).await;
            let upload = stats.upload.load(Ordering::Relaxed);
            assert_eq!(upload, if way.is_connect() { 0 } else { 4 }, "{way:?}");
        }
    }

    /// Within its outbound, a datagram moves on to the other family the
    /// mode allows when binding (or sending to) the first fails, and only
    /// then: here `bindIPv4` cannot be bound, so a name with both families
    /// is reached over IPv6, unbound as the outbound has no `bindIPv6`; a
    /// name with IPv4 alone gets nothing. Connect mode picks the address
    /// once, when it opens.
    #[tokio::test]
    async fn uot_custom_direct_moves_on_to_the_other_family_on_failure() {
        if std::net::UdpSocket::bind((UNBINDABLE_V4, 0)).is_ok() {
            println!("skipped: this host binds {UNBINDABLE_V4}");
            return;
        }
        let seen = Seen::default();
        let Some(port) = dual_echo(&seen).await else {
            println!("skipped: no IPv6 loopback on this host");
            return;
        };
        let plain = spawn_udp_echo("127.0.0.1:0").await;
        let (v4, v6): (IpAddr, IpAddr) = (V4::LOCALHOST.into(), V6::LOCALHOST.into());
        let outbound = udp_outbound(DirectUdpOptions {
            mode: DirectMode::Prefer46,
            bind_ipv4: Some(UNBINDABLE_V4),
            ..DirectUdpOptions::default()
        });
        let both = Address::Domain("both.test".into(), port);
        let only4 = Address::Domain("only4.test".into(), port);
        for way in WAYS {
            seen.lock().unwrap().clear();
            let router = ScriptedRouter::new([
                (both.clone(), through(&outbound, &[v4, v6])),
                (only4.clone(), through(&outbound, &[v4])),
            ]);
            let server = test_server(router, mock_dns(&[]), Arc::default());
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let mut frames = way.frames(&both, &[b"1"]);
            let replies = if way.is_connect() {
                1
            } else {
                frames.extend(datagram(Some(&only4), b"4"));
                frames.extend(datagram(Some(&address(plain)), b"tail"));
                2
            };
            let (result, replies) = run_uot_version(
                way.version(),
                &server,
                way_client(client, frames, replies, way.is_connect()),
                stream,
            )
            .await;
            result.unwrap_or_else(|e| panic!("{way:?}: {e}"));
            let from = |echo: SocketAddr| (!way.is_connect()).then_some(echo);
            let mut want = vec![(from(SocketAddr::new(v6, port)), b"1".to_vec())];
            if !way.is_connect() {
                want.push((Some(plain), b"tail".to_vec()));
            }
            assert_eq!(payloads(replies), want, "{way:?}");
            let reached: Vec<_> = seen
                .lock()
                .unwrap()
                .iter()
                .map(|(at, from, _)| (at.ip(), from.ip()))
                .collect();
            assert_eq!(reached, [(v6, v6)], "{way:?}");
        }
        // A connect-mode name with no other family fails to open.
        let router = ScriptedRouter::new([(only4.clone(), through(&outbound, &[v4]))]);
        let server = test_server(router, mock_dns(&[]), Arc::default());
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let frames = Way::V2Connect.frames(&only4, &[b"4"]);
        let (result, _) = run_uot_version(
            UotVersion::V2,
            &server,
            way_client(client, frames, 0, true),
            stream,
        )
        .await;
        assert!(result.is_err(), "the tunnel opened");
    }

    /// One per-packet tunnel mixing outbounds: a custom direct, a plain
    /// direct, a rejected target and a custom direct that cannot bind. Each
    /// target keeps its own: the custom one's datagrams leave from its bound
    /// address, the plain one's from a plain socket, nothing reaches the
    /// other two, and the replies of both sockets come back.
    #[tokio::test]
    async fn uot_packet_mode_keeps_each_targets_outbound() {
        let (Some(local), Some(broken)) = (local_non_loopback_ipv4(), unbindable()) else {
            println!("skipped: no non-loopback IPv4, or 192.0.2.1 binds");
            return;
        };
        let warp = custom_direct(bind4(local));
        for way in [Way::V2PerPacket, Way::V1] {
            let seen = Seen::default();
            let warped = sourced_echo("127.0.0.1:0", &seen).await;
            let plain = sourced_echo("127.0.0.1:0", &seen).await;
            let rejected = udp_sink("127.0.0.1:0").await;
            let lost = udp_sink("127.0.0.1:0").await;
            let rejected_at = address(rejected.local_addr().unwrap());
            let lost_at = address(lost.local_addr().unwrap());
            let router = ScriptedRouter::new([
                (address(warped), through(&warp, &[])),
                (rejected_at.clone(), OutboundType::Reject),
                (lost_at.clone(), through(&broken, &[])),
            ]);
            let server = test_server(router, DnsCache::new(), Arc::default());
            let mut frames = Vec::new();
            for round in *b"12" {
                frames.extend(datagram(Some(&address(warped)), &[b'w', round]));
                frames.extend(datagram(Some(&rejected_at), &[b'r', round]));
                frames.extend(datagram(Some(&address(plain)), &[b'p', round]));
                frames.extend(datagram(Some(&lost_at), &[b'l', round]));
            }
            if way == Way::V2PerPacket {
                frames = [v2_request(false, &address(plain)), frames].concat();
            }
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let (result, replies) = run_uot_version(
                way.version(),
                &server,
                way_client(client, frames, 4, false),
                stream,
            )
            .await;
            result.unwrap_or_else(|e| panic!("{way:?}: {e}"));
            assert_eq!(
                payloads(replies),
                [
                    (Some(plain), b"p1".to_vec()),
                    (Some(plain), b"p2".to_vec()),
                    (Some(warped), b"w1".to_vec()),
                    (Some(warped), b"w2".to_vec()),
                ],
                "{way:?}"
            );
            let loopback = IpAddr::V4(V4::LOCALHOST);
            assert_eq!(
                sources(&seen),
                [
                    (b"p1".to_vec(), loopback),
                    (b"p2".to_vec(), loopback),
                    (b"w1".to_vec(), IpAddr::V4(local)),
                    (b"w2".to_vec(), IpAddr::V4(local)),
                ],
                "{way:?}"
            );
            assert_untouched(&rejected).await;
            assert_untouched(&lost).await;
        }
    }

    /// Two names on one address, routed to different outbounds, keep their
    /// own: the route is the name's, not the address's.
    #[tokio::test]
    async fn uot_one_address_behind_two_names_keeps_each_outbound() {
        let Some(local) = local_non_loopback_ipv4() else {
            println!("skipped: no non-loopback IPv4 on this host");
            return;
        };
        let seen = Seen::default();
        let echo = sourced_echo("127.0.0.1:0", &seen).await;
        let warp = custom_direct(bind4(local));
        let checked = [echo.ip()];
        let warp_name = Address::Domain("warp.test".into(), echo.port());
        let plain_name = Address::Domain("plain.test".into(), echo.port());
        let router = ScriptedRouter::new([
            (warp_name.clone(), through(&warp, &checked)),
            (
                plain_name.clone(),
                OutboundType::Direct {
                    resolved: Some(Arc::from(&checked[..])),
                    dialer: None,
                },
            ),
        ]);
        let server = test_server(router.clone(), mock_dns(&[]), Arc::default());
        let mut frames = v2_request(false, &warp_name);
        for round in *b"12" {
            frames.extend(datagram(Some(&warp_name), &[b'w', round]));
            frames.extend(datagram(Some(&plain_name), &[b'p', round]));
        }
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let (result, replies) = run_uot_version(
            UotVersion::V2,
            &server,
            way_client(client, frames, 4, false),
            stream,
        )
        .await;
        result.unwrap();
        assert!(replies.iter().all(|(from, _)| *from == Some(echo)));
        let loopback = IpAddr::V4(V4::LOCALHOST);
        assert_eq!(
            sources(&seen),
            [
                (b"p1".to_vec(), loopback),
                (b"p2".to_vec(), loopback),
                (b"w1".to_vec(), IpAddr::V4(local)),
                (b"w2".to_vec(), IpAddr::V4(local)),
            ]
        );
        assert_eq!(router.routed.load(Ordering::SeqCst), 2);
    }

    /// A bind address applies to its own family only: with `bindIPv4`
    /// alone an IPv6 datagram leaves unbound, and the other way round, as
    /// for TCP. One outbound sends each family from its own socket, whichever
    /// comes first.
    #[tokio::test]
    async fn uot_custom_direct_binds_each_family_apart() {
        let seen = Seen::default();
        let echo4 = sourced_echo("127.0.0.1:0", &seen).await;
        if UdpSocket::bind("[::1]:0").await.is_err() {
            println!("skipped: no IPv6 loopback on this host");
            return;
        }
        let echo6 = sourced_echo("[::1]:0", &seen).await;
        let local4 = local_non_loopback_ipv4();
        let local6 = local_non_loopback_ipv6();
        let (lo4, lo6) = (IpAddr::V4(V4::LOCALHOST), IpAddr::V6(V6::LOCALHOST));
        let mut cases = Vec::new();
        if let Some(ip) = local4 {
            let udp = DirectUdpOptions {
                bind_ipv4: Some(ip),
                ..DirectUdpOptions::default()
            };
            cases.push(("bindIPv4", udp, IpAddr::V4(ip), lo6));
        }
        if let Some(ip) = local6 {
            let udp = DirectUdpOptions {
                bind_ipv6: Some(ip),
                ..DirectUdpOptions::default()
            };
            cases.push(("bindIPv6", udp, lo4, IpAddr::V6(ip)));
        }
        if let (Some(ip4), Some(ip6)) = (local4, local6) {
            let udp = DirectUdpOptions {
                bind_ipv4: Some(ip4),
                bind_ipv6: Some(ip6),
                ..DirectUdpOptions::default()
            };
            cases.push(("both", udp, IpAddr::V4(ip4), IpAddr::V6(ip6)));
        }
        if cases.is_empty() {
            println!("skipped: no non-loopback address on this host");
            return;
        }
        for (case, udp, from4, from6) in cases {
            let outbound = udp_outbound(udp);
            for first_v6 in [false, true] {
                let what = format!("{case} first_v6={first_v6}");
                seen.lock().unwrap().clear();
                let router = ScriptedRouter::new([
                    (address(echo4), through(&outbound, &[])),
                    (address(echo6), through(&outbound, &[])),
                ]);
                let server = test_server(router, DnsCache::new(), Arc::default());
                let mut order = [(echo4, b"4"), (echo6, b"6")];
                if first_v6 {
                    order.reverse();
                }
                let mut frames = v2_request(false, &address(order[0].0));
                for (echo, payload) in order {
                    frames.extend(datagram(Some(&address(echo)), payload));
                }
                let (client, stream) = tokio::io::duplex(64 * 1024);
                let (result, replies) = run_uot_version(
                    UotVersion::V2,
                    &server,
                    way_client(client, frames, 2, false),
                    stream,
                )
                .await;
                result.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(
                    payloads(replies),
                    [(Some(echo4), b"4".to_vec()), (Some(echo6), b"6".to_vec())],
                    "{what}"
                );
                assert_eq!(
                    sources(&seen),
                    [(b"4".to_vec(), from4), (b"6".to_vec(), from6)],
                    "{what}"
                );
            }
        }
    }

    /// Through a custom direct, datagrams go only to checked addresses: the
    /// router's, never a second lookup; a name the router left unresolved
    /// (private-IP blocking off) is looked up once in the server's DNS
    /// cache, both families, and the mode picks among them; one that does
    /// not resolve is dropped.
    #[tokio::test]
    async fn uot_custom_direct_sends_to_checked_addresses_only() {
        let seen = Seen::default();
        let Some(port) = dual_echo(&seen).await else {
            println!("skipped: no IPv6 loopback on this host");
            return;
        };
        let plain = spawn_udp_echo("127.0.0.1:0").await;
        let (v4, v6): (IpAddr, IpAddr) = (V4::LOCALHOST.into(), V6::LOCALHOST.into());
        let prefer6 = custom_direct(mode("64"));
        let routed = Address::Domain("routed.test".into(), port);
        let looked_up = Address::Domain("lookup.test".into(), port);
        let unresolved = Address::Domain("unresolved.test".into(), port);
        let router = ScriptedRouter::new([
            (routed.clone(), through(&prefer6, &[v4])),
            (looked_up.clone(), through(&prefer6, &[])),
            (unresolved.clone(), through(&prefer6, &[])),
        ]);
        let resolver = Arc::new(dns_cache_rs::MockResolver::new());
        // What a lookup of the routed name would answer instead.
        resolver.set("routed.test", Ok(vec!["192.0.2.9".parse().unwrap()]));
        resolver.set("lookup.test", Ok(vec![v4, v6]));
        let dns = DnsCache::builder()
            .resolver_arc(Arc::clone(&resolver) as Arc<dyn dns_cache_rs::Resolver>)
            .build()
            .unwrap();
        let server = test_server(router, dns, Arc::default());
        let mut frames = v2_request(false, &routed);
        for (target, payload) in [
            (&routed, b"r1"),
            (&looked_up, b"l1"),
            (&unresolved, b"u1"),
            (&routed, b"r2"),
            (&looked_up, b"l2"),
            (&unresolved, b"u2"),
        ] {
            frames.extend(datagram(Some(target), payload));
        }
        frames.extend(datagram(Some(&address(plain)), b"tail"));
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let (result, replies) = run_uot_version(
            UotVersion::V2,
            &server,
            way_client(client, frames, 5, false),
            stream,
        )
        .await;
        result.unwrap();
        assert_eq!(replies.len(), 5);
        let reached: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(at, _, payload)| (payload.clone(), at.ip()))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            reached,
            [
                (b"l1".to_vec(), v6),
                (b"l2".to_vec(), v6),
                (b"r1".to_vec(), v4),
                (b"r2".to_vec(), v4),
            ]
        );
        // One lookup each for the two names the router did not resolve
        // (the route cache keeps them), none for the one it did.
        assert_eq!(resolver.total_calls(), 2);
    }

    /// The ACL's own outbounds, from YAML as deployed (`mode: 46` unquoted):
    /// a rule's custom direct applies to UoT, the rest stays plain; with
    /// private-IP blocking on, a private target is refused before anything
    /// is bound or sent.
    #[tokio::test]
    async fn uot_acl_custom_direct_applies_to_udp() {
        let Some(local) = local_non_loopback_ipv4() else {
            println!("skipped: no non-loopback IPv4 on this host");
            return;
        };
        let yaml = format!(
            "outbounds:\n  - name: direct\n    type: direct\n  - name: warp\n    type: direct\n    direct:\n      mode: 46\n      bindIPv4: {local}\n\nacl:\n  inline:\n    - warp(suffix:warp.test)\n    - direct(all)\n"
        );
        let config: crate::acl::AclConfig = serde_yaml::from_str(&yaml).unwrap();
        let seen = Seen::default();
        let echo = sourced_echo("127.0.0.1:0", &seen).await;
        let loopback = IpAddr::V4(V4::LOCALHOST);
        let names = [("www.warp.test", loopback), ("plain.test", loopback)];
        for block_private_ip in [false, true] {
            seen.lock().unwrap().clear();
            let engine = crate::acl::AclEngine::new(config.clone(), None, false)
                .await
                .unwrap();
            let dns = mock_dns(&names);
            let router = Arc::new(crate::acl::AclRouter::with_cache(
                engine,
                block_private_ip,
                dns.clone(),
            ));
            let server = test_server(router, dns, Arc::default());
            let warp = Address::Domain("www.warp.test".into(), echo.port());
            let plain = Address::Domain("plain.test".into(), echo.port());
            if block_private_ip {
                let (client, stream) = tokio::io::duplex(64 * 1024);
                let frames = Way::V2Connect.frames(&warp, &[b"w"]);
                let (result, _) = run_uot_version(
                    UotVersion::V2,
                    &server,
                    way_client(client, frames, 0, true),
                    stream,
                )
                .await;
                let error = result.expect_err("a private target opened").to_string();
                assert!(error.contains("rejected by the router"), "{error}");
                assert!(seen.lock().unwrap().is_empty());
                continue;
            }
            let mut frames = v2_request(false, &warp);
            frames.extend(datagram(Some(&warp), b"w"));
            frames.extend(datagram(Some(&plain), b"p"));
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let (result, replies) = run_uot_version(
                UotVersion::V2,
                &server,
                way_client(client, frames, 2, false),
                stream,
            )
            .await;
            result.unwrap();
            assert_eq!(replies.len(), 2);
            assert_eq!(
                sources(&seen),
                [
                    (b"p".to_vec(), loopback),
                    (b"w".to_vec(), IpAddr::V4(local))
                ]
            );
        }
    }

    /// Routes every target through `outbound`, kicking the tunnel while it
    /// routes `kick`.
    struct KickThrough {
        cancel: CancellationToken,
        kick: Address,
        outbound: Arc<OutboundHandler>,
    }

    #[async_trait::async_trait]
    impl OutboundRouter for KickThrough {
        async fn route(&self, addr: &Address) -> OutboundType {
            panic!("UoT routed {addr} as TCP");
        }

        async fn route_udp(&self, addr: &Address) -> OutboundType {
            if *addr == self.kick {
                self.cancel.cancel();
            }
            through(&self.outbound, &[])
        }
    }

    /// Through a custom direct as through a plain socket: a datagram routed
    /// as the kick lands is not sent (its socket warm from an echo round
    /// trip, so a send would complete at once); an idle tunnel ends; and
    /// once a tunnel ends, its outbound's sockets are closed.
    #[tokio::test]
    async fn uot_custom_direct_tunnel_lifecycle() {
        let Some(local) = local_non_loopback_ipv4() else {
            println!("skipped: no non-loopback IPv4 on this host");
            return;
        };
        let outbound = custom_direct(bind4(local));
        let seen = Seen::default();
        let echo = sourced_echo("127.0.0.1:0", &seen).await;
        let sink = udp_sink("127.0.0.1:0").await;
        let target = address(sink.local_addr().unwrap());

        let cancel = CancellationToken::new();
        let router = Arc::new(KickThrough {
            cancel: cancel.clone(),
            kick: target.clone(),
            outbound: outbound.clone(),
        });
        let server = test_server(router, DnsCache::new(), Arc::default());
        let (mut client, stream) = tokio::io::duplex(1024);
        let client = async move {
            let warm = datagram(Some(&address(echo)), b"warm");
            client
                .write_all(&[v2_request(false, &target), warm].concat())
                .await
                .unwrap();
            let reply = read_reply(&mut client, false).await;
            assert_eq!(reply, (Some(echo), b"warm".to_vec()));
            client
                .write_all(&datagram(Some(&target), b"late"))
                .await
                .unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            rest
        };
        let (result, rest) =
            run_cancellable(&server, cancel, client, stream, Duration::from_secs(5)).await;
        result.unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        assert_untouched(&sink).await;

        let idle = Duration::from_millis(300);
        for way in WAYS {
            seen.lock().unwrap().clear();
            let router = ScriptedRouter::new([(address(echo), through(&outbound, &[]))]);
            let mut server = test_server(router, DnsCache::new(), Arc::default());
            server.conn_config.idle_timeout = idle;
            let (mut client, stream) = tokio::io::duplex(64 * 1024);
            let frames = way.frames(&address(echo), &[b"x"]);
            let client = async move {
                client.write_all(&frames).await.unwrap();
                read_reply(&mut client, way.is_connect()).await;
                // Then silent, with the stream left open.
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                rest
            };
            let started = std::time::Instant::now();
            let (result, rest) = run_uot_version(way.version(), &server, client, stream).await;
            result.unwrap_or_else(|e| panic!("{way:?}: {e}"));
            assert!(rest.is_empty(), "{way:?}: {rest:?}");
            assert!(
                started.elapsed() < idle * 5,
                "{way:?}: {:?}",
                started.elapsed()
            );
            let from = seen.lock().unwrap()[0].1;
            assert_eq!(from.ip(), IpAddr::V4(local), "{way:?}");
            assert!(
                std::net::UdpSocket::bind(from).is_ok(),
                "{way:?}: the outbound's socket outlived its tunnel"
            );
        }
    }

    // ── The sockets of outbounds with UDP options ─────────────────────────────

    /// UDP options that bind anywhere: IPv4 only, nothing bound. Each call
    /// is another outbound.
    fn any_v4() -> Arc<DirectUdpOptions> {
        Arc::new(DirectUdpOptions {
            mode: DirectMode::Only4,
            ..DirectUdpOptions::default()
        })
    }

    fn open_outbounds(sockets: &UdpSockets) -> Vec<Arc<DirectUdpOptions>> {
        let bound = sockets.bound.get().unwrap().lock().unwrap();
        bound
            .iter()
            .filter(|socket| socket.socket.is_ok())
            .map(|socket| socket.udp.clone())
            .collect()
    }

    /// A tunnel holds at most `BOUND_SOCKETS_MAX` outbound sockets: one
    /// more closes the one used least recently. An outbound's socket is
    /// kept and used again; a closed one is bound anew.
    #[tokio::test(start_paused = true)]
    async fn bound_sockets_are_capped_and_rebound() {
        let sockets = UdpSockets::bind().await.unwrap();
        let outbounds: Vec<_> = (0..=BOUND_SOCKETS_MAX).map(|_| any_v4()).collect();
        let mut first = Vec::new();
        for udp in &outbounds[..BOUND_SOCKETS_MAX] {
            tokio::time::advance(Duration::from_millis(1)).await;
            first.push(sockets.bound_socket(udp, false).unwrap());
        }
        // The first outbound is used again: the second is now the oldest.
        tokio::time::advance(Duration::from_millis(1)).await;
        let again = sockets.bound_socket(&outbounds[0], false).unwrap();
        assert!(Arc::ptr_eq(&again, &first[0]));
        tokio::time::advance(Duration::from_millis(1)).await;
        sockets
            .bound_socket(&outbounds[BOUND_SOCKETS_MAX], false)
            .unwrap();
        let open = open_outbounds(&sockets);
        assert_eq!(open.len(), BOUND_SOCKETS_MAX);
        assert!(!open.iter().any(|udp| Arc::ptr_eq(udp, &outbounds[1])));
        assert!(open.iter().any(|udp| Arc::ptr_eq(udp, &outbounds[0])));

        // Closed (as a stale socket is), it is bound anew.
        sockets.close_bound(&first[0]);
        let anew = sockets.bound_socket(&outbounds[0], false).unwrap();
        assert!(!Arc::ptr_eq(&anew, &first[0]));
    }

    /// A failed bind is kept, apart from the sockets: it is not tried again
    /// for `BOUND_SOCKET_RETRY` and closes none of a full set of sockets,
    /// and failed binds are capped like sockets.
    #[tokio::test(start_paused = true)]
    async fn failed_bind_is_kept_apart_from_the_sockets() {
        if std::net::UdpSocket::bind((UNBINDABLE_V4, 0)).is_ok() {
            println!("skipped: this host binds {UNBINDABLE_V4}");
            return;
        }
        let sockets = UdpSockets::bind().await.unwrap();
        for _ in 0..BOUND_SOCKETS_MAX {
            sockets.bound_socket(&any_v4(), false).unwrap();
        }
        let broken = || {
            Arc::new(DirectUdpOptions {
                bind_ipv4: Some(UNBINDABLE_V4),
                ..DirectUdpOptions::default()
            })
        };
        let udp = broken();
        let bind_failed = sockets.bound_socket(&udp, false).unwrap_err();
        let kept = sockets.bound_socket(&udp, false).unwrap_err();
        assert_ne!(kept.to_string(), bind_failed.to_string());
        assert!(kept.to_string().contains("less than"), "{kept}");
        assert_eq!(open_outbounds(&sockets).len(), BOUND_SOCKETS_MAX);
        tokio::time::advance(BOUND_SOCKET_RETRY).await;
        let tried_again = sockets.bound_socket(&udp, false).unwrap_err();
        assert_eq!(tried_again.to_string(), bind_failed.to_string());

        for _ in 0..2 * BOUND_SOCKETS_MAX {
            tokio::time::advance(Duration::from_millis(1)).await;
            sockets.bound_socket(&broken(), false).unwrap_err();
        }
        let bound = sockets.bound.get().unwrap().lock().unwrap();
        let failed = bound.iter().filter(|socket| socket.socket.is_err()).count();
        assert_eq!(failed, BOUND_SOCKETS_MAX);
        assert_eq!(bound.len(), 2 * BOUND_SOCKETS_MAX);
    }

    /// Failed binds are evicted least recently used too: a failed outbound
    /// hit again (its datagrams dropped within the backoff) stays over one
    /// that is not, and the hit leaves its backoff where it was.
    #[tokio::test(start_paused = true)]
    async fn failed_binds_are_evicted_least_recently_used() {
        if std::net::UdpSocket::bind((UNBINDABLE_V4, 0)).is_ok() {
            println!("skipped: this host binds {UNBINDABLE_V4}");
            return;
        }
        let sockets = UdpSockets::bind().await.unwrap();
        let broken = || {
            Arc::new(DirectUdpOptions {
                bind_ipv4: Some(UNBINDABLE_V4),
                ..DirectUdpOptions::default()
            })
        };
        let failed: Vec<_> = (0..BOUND_SOCKETS_MAX).map(|_| broken()).collect();
        for udp in &failed {
            tokio::time::advance(Duration::from_millis(1)).await;
            sockets.bound_socket(udp, false).unwrap_err();
        }
        // The first one is hit again, within its backoff.
        tokio::time::advance(Duration::from_millis(1)).await;
        let kept = sockets.bound_socket(&failed[0], false).unwrap_err();
        assert!(kept.to_string().contains("less than"), "{kept}");
        tokio::time::advance(Duration::from_millis(1)).await;
        sockets.bound_socket(&broken(), false).unwrap_err();
        let held: Vec<_> = {
            let bound = sockets.bound.get().unwrap().lock().unwrap();
            bound.iter().map(|socket| socket.udp.clone()).collect()
        };
        assert_eq!(held.len(), BOUND_SOCKETS_MAX);
        assert!(held.iter().any(|udp| Arc::ptr_eq(udp, &failed[0])));
        assert!(!held.iter().any(|udp| Arc::ptr_eq(udp, &failed[1])));
        // Its backoff still runs from its failure, not from the hit.
        tokio::time::advance(
            BOUND_SOCKET_RETRY - Duration::from_millis(BOUND_SOCKETS_MAX as u64 + 1),
        )
        .await;
        let tried_again = sockets.bound_socket(&failed[0], false).unwrap_err();
        assert!(
            !tried_again.to_string().contains("less than"),
            "{tried_again}"
        );
    }

    /// A tunnel that only uses plain direct never makes the set of outbound
    /// sockets, so it never locks one.
    #[tokio::test]
    async fn plain_sockets_never_create_the_bound_set() {
        let echo4 = spawn_udp_echo("127.0.0.1:0").await;
        let echo6 = spawn_udp_echo("[::1]:0").await;
        let sockets = UdpSockets::bind().await.unwrap();
        let mut buf = [0u8; 64];
        let mut turn = 0;
        for echo in [echo4, echo6] {
            sockets.send_to(b"x", echo).await.unwrap();
            let (n, from) = tokio::time::timeout(
                Duration::from_secs(5),
                sockets.recv_from(&mut buf, &mut turn),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!((&buf[..n], from), (&b"x"[..], echo));
        }
        assert!(sockets.bound.get().is_none());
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

    // ── BitTorrent blocking ──────────────────────────────────────────────────

    /// A DHT ping (BEP 5), what a BitTorrent client sends the DHT nodes it
    /// knows of.
    const DHT_PING: &[u8] = b"d1:ad2:id20:\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11e1:q4:ping1:t2:aa1:y1:qe";

    /// A server routing through `router` that blocks BitTorrent or not,
    /// with the idle timeout `idle`.
    fn bt_server(
        block: bool,
        idle: Duration,
        router: Arc<dyn OutboundRouter>,
        stats: Arc<Traffic>,
    ) -> Server {
        Server::builder()
            .authenticator(Arc::new(NoAuth))
            .stats(stats)
            .router(router)
            .conn_config(ConnConfig {
                idle_timeout: idle,
                uplink_only_timeout: Duration::from_secs(1),
                downlink_only_timeout: Duration::from_secs(1),
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(5),
                tls_handshake_timeout: Duration::from_secs(10),
                buffer_size: 32 * 1024,
                tcp_backlog: 1024,
                tcp_nodelay: true,
                max_connections: 1024,
                block_bittorrent: block,
            })
            .dns_cache(DnsCache::new())
            .build()
    }

    /// The tunnel of `way` on `server`, with `cancel` as its kick; sets
    /// `ended` once it returns.
    async fn bt_tunnel(
        server: &Server,
        way: Way,
        cancel: CancellationToken,
        stream: DuplexStream,
        ended: &AtomicBool,
    ) -> Result<()> {
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let peer = PEER.parse().unwrap();
        let result = handle_uot_stream(stream, way.version(), server, 42, peer, cancel, &log).await;
        ended.store(true, Ordering::SeqCst);
        result
    }

    /// Whether the client reads the tunnel's end (or anything) within a
    /// moment.
    async fn reads_anything(client: &mut DuplexStream) -> bool {
        let mut buf = [0u8; 64];
        tokio::time::timeout(Duration::from_millis(50), client.read(&mut buf))
            .await
            .is_ok()
    }

    /// The datagram that is BitTorrent (connect mode: the tunnel's first;
    /// per-packet: the first to a target) is not sent, nor any after it, and
    /// the tunnel's sockets are closed at once (plain and an outbound's
    /// alike). The tunnel stays, without a FIN, reading what the client
    /// sends for as long as it sends it, past the idle timeout; once the
    /// client stops for that long it ends, and only then shuts down. The
    /// datagrams dropped are not traffic. In every way a client sends.
    #[tokio::test]
    async fn uot_bittorrent_turns_the_tunnel_into_a_blackhole() {
        let custom = custom_direct(mode("46"));
        let routers: [Arc<dyn OutboundRouter>; 2] = [
            Arc::new(DirectRouter::with_cache(false, DnsCache::new())),
            Arc::new(FixedRouter(through(&custom, &[]))),
        ];
        for way in WAYS {
            for (index, router) in routers.iter().enumerate() {
                let what = format!("{way:?}, router {index}");
                let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let to_target = address(target.local_addr().unwrap());
                let node = udp_sink("127.0.0.1:0").await;
                let to_node = address(node.local_addr().unwrap());
                let stats = Arc::new(Traffic::default());
                let idle = Duration::from_millis(800);
                let server = bt_server(true, idle, router.clone(), stats.clone());
                let (mut client, stream) = tokio::io::duplex(64 * 1024);
                let ended = AtomicBool::new(false);
                let to = (!way.is_connect()).then_some(&to_target);
                let client = async {
                    if way.is_connect() {
                        // The DHT ping comes first, to the tunnel's target.
                        let frames = way.frames(&to_node, &[DHT_PING, b"after"]);
                        client.write_all(&frames).await.unwrap();
                    } else {
                        // A datagram that is not goes first, and is answered;
                        // then the DHT ping, to a target new to the tunnel.
                        let frames = way.frames(&to_target, &[b"hello"]);
                        client.write_all(&frames).await.unwrap();
                        let mut buf = [0u8; 64];
                        let (n, relay) = target.recv_from(&mut buf).await.unwrap();
                        assert_eq!(&buf[..n], b"hello", "{what}");
                        target.send_to(b"answer", relay).await.unwrap();
                        let (_, reply) = read_reply(&mut client, false).await;
                        assert_eq!(reply, b"answer", "{what}");
                        let blocked = [datagram(Some(&to_node), DHT_PING), datagram(to, b"after")];
                        client.write_all(&blocked.concat()).await.unwrap();
                        // The socket is closed: its port can be had again.
                        tokio::time::timeout(Duration::from_secs(2), async {
                            while std::net::UdpSocket::bind(("0.0.0.0", relay.port())).is_err() {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        })
                        .await
                        .unwrap_or_else(|_| panic!("{what}: the tunnel kept its socket"));
                    }
                    assert_untouched(&node).await;
                    assert_untouched(&target).await;

                    // The client goes on sending for longer than the idle
                    // timeout: the tunnel reads it all, and stays.
                    let sending = tokio::time::Instant::now();
                    while sending.elapsed() < 2 * idle {
                        client.write_all(&datagram(to, b"more")).await.unwrap();
                        assert!(!reads_anything(&mut client).await, "{what}: a FIN or reply");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    assert!(!ended.load(Ordering::SeqCst), "{what}: ended while used");
                    assert_untouched(&target).await;
                    // Once it stops, the tunnel idles out, and shuts down.
                    let stopped = tokio::time::Instant::now();
                    let mut rest = Vec::new();
                    client.read_to_end(&mut rest).await.unwrap();
                    assert!(rest.is_empty(), "{what}: {rest:?}");
                    assert!(
                        stopped.elapsed() >= idle / 2,
                        "{what}: {:?}",
                        stopped.elapsed()
                    );
                };
                let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                    tokio::join!(
                        bt_tunnel(&server, way, CancellationToken::new(), stream, &ended),
                        client
                    )
                })
                .await
                .unwrap_or_else(|_| panic!("{what}: timed out"));
                // The tunnel ends as blocked, however the blackhole ended.
                assert!(result.unwrap_err().is::<crate::core::BitTorrentBlocked>());
                let moved = (
                    stats.upload.load(Ordering::Relaxed),
                    stats.download.load(Ordering::Relaxed),
                );
                let want = if way.is_connect() { (0, 0) } else { (5, 6) };
                assert_eq!(moved, want, "{what}");
            }
        }
    }

    /// A reply whose write to the client is blocked when the tunnel is
    /// found sending BitTorrent is dropped at once, without a FIN: the
    /// tunnel stays, reading, until a kick ends it at once.
    #[tokio::test]
    async fn uot_bittorrent_drops_a_blocked_reply_and_a_kick_ends_it() {
        let (flood, flooded) = spawn_udp_flood().await;
        let flood = address(flood);
        let node = udp_sink("127.0.0.1:0").await;
        let to_node = address(node.local_addr().unwrap());
        let router = Arc::new(DirectRouter::with_cache(false, DnsCache::new()));
        let server = bt_server(true, Duration::from_secs(60), router, Arc::default());
        let cancel = CancellationToken::new();
        let (mut client, stream) = tokio::io::duplex(256);
        let ended = AtomicBool::new(false);
        let kick = cancel.clone();
        let client = async {
            let request = [v2_request(false, &flood), datagram(Some(&flood), b"go")].concat();
            client.write_all(&request).await.unwrap();
            // The replies are out: the first one's write is now blocked.
            flooded.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            client
                .write_all(&datagram(Some(&to_node), DHT_PING))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!ended.load(Ordering::SeqCst), "the tunnel ended");
            assert_untouched(&node).await;
            // It reads on at once (the client's upload is not held up,
            // nor the connection's window): more datagrams go in, more
            // than the pipe holds.
            tokio::time::timeout(Duration::from_secs(1), async {
                for _ in 0..16 {
                    client
                        .write_all(&datagram(Some(&flood), &[7; 100]))
                        .await
                        .unwrap();
                }
            })
            .await
            .expect("the blocked tunnel stopped reading");

            let kicked = tokio::time::Instant::now();
            kick.cancel();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(
                kicked.elapsed() < Duration::from_secs(1),
                "{:?}",
                kicked.elapsed()
            );
            // What was queued of the blocked reply, if anything; no reply
            // after it.
            assert!(rest.len() <= 1 + 16 + 2 + 2 + 1000, "{}", rest.len());
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                bt_tunnel(&server, Way::V2PerPacket, cancel.clone(), stream, &ended),
                client
            )
        })
        .await
        .expect("timed out");
        // The tunnel ends as blocked, however the blackhole ended.
        assert!(result.unwrap_err().is::<crate::core::BitTorrentBlocked>());
    }

    /// A stream whose writes wait from the start, until it is read once
    /// `armed`: the read that brings a tunnel its BitTorrent lets the reply
    /// blocked on it go on at the very moment the tunnel finds it.
    struct ReadOpensWrite {
        inner: DuplexStream,
        armed: Arc<AtomicBool>,
        open: bool,
        writer: Option<std::task::Waker>,
        blocked: Arc<tokio::sync::Notify>,
    }

    impl AsyncRead for ReadOpensWrite {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let read = Pin::new(&mut self.inner).poll_read(cx, buf);
            if buf.filled().len() > before && self.armed.load(Ordering::SeqCst) && !self.open {
                self.open = true;
                if let Some(writer) = self.writer.take() {
                    writer.wake();
                }
            }
            read
        }
    }

    impl AsyncWrite for ReadOpensWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.open {
                self.writer = Some(cx.waker().clone());
                self.blocked.notify_one();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A reply blocked on its write is dropped even when the client takes
    /// it at the very moment the tunnel is found sending BitTorrent: none of
    /// it reaches the client, nor counts as traffic.
    #[tokio::test]
    async fn uot_bittorrent_drops_a_reply_the_client_takes_as_it_is_blocked() {
        let echo = address(spawn_udp_echo("127.0.0.1:0").await);
        let node = udp_sink("127.0.0.1:0").await;
        let to_node = address(node.local_addr().unwrap());
        let router = Arc::new(DirectRouter::with_cache(false, DnsCache::new()));
        let stats = Arc::new(Traffic::default());
        let server = bt_server(true, Duration::from_secs(60), router, stats.clone());
        let cancel = CancellationToken::new();
        let (mut client, inner) = tokio::io::duplex(4096);
        let armed = Arc::new(AtomicBool::new(false));
        let blocked = Arc::new(tokio::sync::Notify::new());
        let stream = ReadOpensWrite {
            inner,
            armed: armed.clone(),
            open: false,
            writer: None,
            blocked: blocked.clone(),
        };
        let kick = cancel.clone();
        let client = async {
            let request = [v2_request(false, &echo), datagram(Some(&echo), b"go")].concat();
            client.write_all(&request).await.unwrap();
            // The echo's reply is being written, and waits.
            blocked.notified().await;
            armed.store(true, Ordering::SeqCst);
            client
                .write_all(&datagram(Some(&to_node), DHT_PING))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_untouched(&node).await;
            kick.cancel();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "{rest:?}");
        };
        let log = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        let peer = PEER.parse().unwrap();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                handle_uot_stream(
                    stream,
                    UotVersion::V2,
                    &server,
                    42,
                    peer,
                    cancel.clone(),
                    &log
                ),
                client
            )
        })
        .await
        .expect("timed out");
        assert!(result.unwrap_err().is::<crate::core::BitTorrentBlocked>());
        assert_eq!(stats.download.load(Ordering::Relaxed), 0);
    }

    /// A target's datagram is checked when the tunnel's routes do not keep
    /// the target: its first, and its first again once its entry expired or
    /// was evicted; a target kept is not checked again, and one blocked is
    /// neither routed nor kept. Without a datagram (BitTorrent not blocked)
    /// nothing is checked.
    #[tokio::test(start_paused = true)]
    async fn udp_routes_check_bittorrent_on_a_miss_alone() {
        let router = PortRouter::new(1, 2);
        let server = test_server(router.clone(), mock_dns(&[]), Arc::default());
        let mut routes = UdpRoutes::default();
        let target = Address::IPv4([192, 0, 2, 1], 6881);
        let other = Address::IPv4([192, 0, 2, 2], 6881);
        let blocked = Err(UdpDrop::BitTorrent);

        assert!(routes.route(&server, &target, Some(b"hello")).await.is_ok());
        assert!(routes.route(&server, &target, Some(DHT_PING)).await.is_ok());
        assert_eq!(routes.route(&server, &other, Some(DHT_PING)).await, blocked);
        assert_eq!(routes.route(&server, &other, Some(DHT_PING)).await, blocked);
        assert!(routes.route(&server, &other, None).await.is_ok());
        assert_eq!(router.routed(), 2, "a blocked one was routed");

        tokio::time::advance(UDP_ROUTE_CACHE_TTL).await;
        assert_eq!(
            routes.route(&server, &target, Some(DHT_PING)).await,
            blocked
        );

        assert!(routes.route(&server, &target, Some(b"hello")).await.is_ok());
        for port in 1000..1000 + UDP_ROUTE_CACHE_CAPACITY as u16 {
            tokio::time::advance(Duration::from_millis(1)).await;
            routes
                .route(&server, &Address::IPv4([192, 0, 2, 3], port), None)
                .await
                .unwrap();
        }
        assert_eq!(
            routes.route(&server, &target, Some(DHT_PING)).await,
            blocked
        );
    }

    /// With BitTorrent not blocked, a DHT ping goes out like any datagram,
    /// in every way a client sends.
    #[tokio::test]
    async fn uot_bittorrent_is_relayed_when_not_blocked() {
        for way in WAYS {
            let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let to_node = address(node.local_addr().unwrap());
            let router = Arc::new(DirectRouter::with_cache(false, DnsCache::new()));
            let server = bt_server(false, Duration::from_secs(5), router, Arc::default());
            let (client, stream) = tokio::io::duplex(64 * 1024);
            let frames = way.frames(&to_node, &[DHT_PING]);
            let ended = AtomicBool::new(false);
            let client = async {
                let mut client = client;
                client.write_all(&frames).await.unwrap();
                let mut buf = [0u8; 256];
                let (n, _) = node.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], DHT_PING, "{way:?}");
                client.shutdown().await.unwrap();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    bt_tunnel(&server, way, CancellationToken::new(), stream, &ended),
                    client
                )
            })
            .await
            .unwrap_or_else(|_| panic!("{way:?}: timed out"));
            result.unwrap();
        }
    }
}
