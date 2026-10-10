//! Per-tunnel connection log context: admission before construction, no
//! fallback to tracing events, and no log handle at all when INFO is off.

use crate::core::{Address, UserId};
use crate::logging::{
    bound_domain_in_place, bounded_domain, ConnectionEvent, LogSink, UdpLogPolicy,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

/// What every connection event of one tunnel shares. Borrows the sink from
/// the `Server`, so a tunnel never clones the queue sender.
pub struct ConnectionLog<'a> {
    sink: Option<&'a LogSink>,
    user_id: UserId,
    conn_id: u64,
    /// Canonical: an IPv4-mapped client address is kept as IPv4.
    peer: SocketAddr,
    transport: &'static str,
}

impl<'a> ConnectionLog<'a> {
    /// `sink` is `None` when INFO logging is off; every method then returns
    /// at once without running its closure.
    pub fn new(
        sink: Option<&'a LogSink>,
        user_id: UserId,
        conn_id: u64,
        peer: SocketAddr,
        transport: &'static str,
    ) -> Self {
        Self {
            sink,
            user_id,
            conn_id,
            peer: canonical_peer(peer),
            transport,
        }
    }

    /// A sink is present and still admitting events.
    pub fn enabled(&self) -> bool {
        self.sink.is_some_and(LogSink::enabled)
    }

    /// UoT target dedup settings; the default when there is no sink.
    pub fn udp_policy(&self) -> UdpLogPolicy {
        self.sink
            .map_or_else(UdpLogPolicy::default, |sink| sink.udp_policy)
    }

    /// Logs a connected outbound target. `connected_ip` (possibly a
    /// `peer_addr` system call) runs only after the queue admitted the event;
    /// `None` from it means the target IP is not observable (proxy outbound,
    /// or no peer yet), and a literal IP request then logs the requested IP.
    pub fn target_connected(
        &self,
        protocol: &'static str,
        target: &Address,
        connected_ip: impl FnOnce() -> Option<IpAddr>,
    ) -> bool {
        let Some(sink) = self.sink else {
            return false;
        };
        sink.emit(|| {
            let at = SystemTime::now();
            let connected_ip = connected_ip();
            let (ip, domain) = match target {
                Address::Domain(name, _) => (
                    connected_ip,
                    Some(Arc::new(bounded_domain(name).to_owned())),
                ),
                Address::IPv4(ip, _) => (connected_ip.or(Some(Ipv4Addr::from(*ip).into())), None),
                Address::IPv6(ip, _) => (connected_ip.or(Some(Ipv6Addr::from(*ip).into())), None),
            };
            self.event(at, protocol, ip, domain, target.port())
        })
    }

    /// Logs a UoT target that was actually sent to. `build_domain` runs only
    /// after the queue admitted the event, so a full queue allocates nothing.
    pub fn emit_udp(
        &self,
        ip: IpAddr,
        port: u16,
        build_domain: impl FnOnce() -> Option<Arc<String>>,
    ) -> bool {
        let Some(sink) = self.sink else {
            return false;
        };
        sink.emit(|| self.event(SystemTime::now(), "udp", Some(ip), build_domain(), port))
    }

    fn event(
        &self,
        at: SystemTime,
        protocol: &'static str,
        ip: Option<IpAddr>,
        domain: Option<Arc<String>>,
        port: u16,
    ) -> ConnectionEvent {
        ConnectionEvent {
            at,
            user_id: self.user_id,
            conn_id: self.conn_id,
            peer: self.peer,
            transport: self.transport,
            protocol,
            ip,
            domain,
            port,
        }
    }
}

struct UdpEntry {
    dest: SocketAddr,
    domain: Option<Arc<String>>,
    /// When this target was last admitted to the queue.
    logged: Instant,
    /// When this target was last seen, for least-recently-used eviction.
    used: Instant,
}

/// Lazy, bounded per-tunnel history of logged UoT targets. A target is
/// `(sent-to address, requested domain)`; names are shared with queued events.
#[derive(Default)]
pub struct UdpTargetLog {
    entries: Vec<UdpEntry>,
}

impl UdpTargetLog {
    /// Logs a datagram target that was sent in full, unless it was logged
    /// within the policy window. With INFO off this reads no clock and
    /// allocates no history.
    pub fn record(&mut self, log: &ConnectionLog<'_>, target: Address, dest: SocketAddr) {
        if !log.enabled() {
            return;
        }
        self.record_at(log, target, dest, Instant::now());
    }

    fn record_at(
        &mut self,
        log: &ConnectionLog<'_>,
        target: Address,
        dest: SocketAddr,
        now: Instant,
    ) {
        let policy = log.udp_policy();
        // Compare the value that would be logged (bounded), without allocating.
        let domain = match &target {
            Address::Domain(name, _) => Some(bounded_domain(name)),
            Address::IPv4(..) | Address::IPv6(..) => None,
        };
        let matching = self.entries.iter().position(|entry| {
            entry.dest == dest && entry.domain.as_deref().map(String::as_str) == domain
        });
        if let Some(index) = matching {
            let entry = &mut self.entries[index];
            entry.used = now;
            if policy.window.is_zero() || now.duration_since(entry.logged) < policy.window {
                return;
            }
        }
        let mut saved_domain = None;
        let accepted = log.emit_udp(dest.ip(), dest.port(), || {
            let domain = match target {
                Address::Domain(mut name, _) => {
                    #[cfg(test)]
                    tests::DOMAINS_BUILT.with(|built| built.set(built.get() + 1));
                    bound_domain_in_place(&mut name);
                    Some(Arc::new(name))
                }
                Address::IPv4(..) | Address::IPv6(..) => None,
            };
            saved_domain = domain.clone(); // the event and the history share one name
            domain
        });
        if !accepted {
            return; // Full queue: change no entry, so a later datagram retries.
        }
        let entry = UdpEntry {
            dest,
            domain: saved_domain,
            logged: now,
            used: now,
        };
        if policy.window.is_zero() {
            self.entries.clear();
            self.entries.push(entry);
        } else if let Some(index) = matching {
            self.entries[index] = entry;
        } else if self.entries.len() < policy.capacity {
            self.entries.push(entry);
        } else if let Some(index) = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.used)
            .map(|(index, _)| index)
        {
            self.entries[index] = entry;
        }
    }
}

/// Dual-stack listeners report IPv4 clients as `::ffff:a.b.c.d`; log them as
/// IPv4. Only mapped addresses are rebuilt: `SocketAddr::new` would clear an
/// IPv6 address's scope id and flow info.
fn canonical_peer(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => peer,
        },
        SocketAddr::V4(_) => peer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::{start_log_worker, test_sink, MemoryOutput};
    use std::cell::Cell;
    use std::net::SocketAddrV6;
    use std::time::Duration;

    thread_local! {
        /// Domain names `UdpTargetLog` built for an event on this thread.
        pub(super) static DOMAINS_BUILT: Cell<usize> = const { Cell::new(0) };
    }

    /// Runs `log` against a real worker and returns every written line.
    fn logged_lines(log: impl FnOnce(&LogSink)) -> Vec<String> {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 64).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        log(&sink);
        drop(guard);
        output.text().lines().map(str::to_owned).collect()
    }

    fn tunnel(sink: &LogSink, peer: SocketAddr) -> ConnectionLog<'_> {
        ConnectionLog::new(Some(sink), 42, 7, peer, "h2")
    }

    const PEER: &str = "198.51.100.8:51000";

    #[test]
    fn mapped_ipv4_peer_is_logged_as_ipv4() {
        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 40000, 0, 3));
        let peers: [SocketAddr; 3] = [
            "[::ffff:203.0.113.5]:54321".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            scoped,
        ];
        let lines = logged_lines(|sink| {
            for peer in peers {
                let target = Address::Domain("example.com".into(), 443);
                assert!(tunnel(sink, peer).target_connected("tcp", &target, || None));
            }
        });
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[0].contains(" peer=203.0.113.5:54321 "),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains(" peer=[2001:db8::1]:443 "),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].contains(" peer=[fe80::1%3]:40000 "),
            "{}",
            lines[2]
        );
    }

    #[test]
    fn literal_ip_target_falls_back_to_requested_ip() {
        let ipv6: Ipv6Addr = "2001:db8::8".parse().unwrap();
        let lines = logged_lines(|sink| {
            let log = tunnel(sink, PEER.parse().unwrap());
            assert!(log.target_connected("tcp", &Address::IPv4([203, 0, 113, 8], 443), || None));
            assert!(log.target_connected("tcp", &Address::IPv6(ipv6.octets(), 443), || None));
            // IP text sent as a domain (an unbracketed IPv6 `:authority`)
            // stays a domain: it is not reparsed into an IP.
            let as_domain = Address::Domain("2001:db8::8".into(), 443);
            assert!(log.target_connected("tcp", &as_domain, || None));
        });
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[0].ends_with(" target_ip=203.0.113.8 target_domain=\"unknown\" target_port=443"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with(" target_ip=2001:db8::8 target_domain=\"unknown\" target_port=443"),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].ends_with(" target_ip=unknown target_domain=\"2001:db8::8\" target_port=443"),
            "{}",
            lines[2]
        );
    }

    #[test]
    fn domain_target_without_peer_is_unknown() {
        let lines = logged_lines(|sink| {
            let target = Address::Domain("example.org".into(), 8443);
            assert!(tunnel(sink, PEER.parse().unwrap()).target_connected("tcp", &target, || None));
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!(
            "client target connected user_id=42 conn_id=7 peer={PEER} transport=\"h2\" protocol=\"tcp\" target_ip=unknown target_domain=\"example.org\" target_port=8443"
        )), "{}", lines[0]);
    }

    #[test]
    fn long_domain_is_bounded() {
        let lines = logged_lines(|sink| {
            let target = Address::Domain("a".repeat(3000), 443);
            assert!(tunnel(sink, PEER.parse().unwrap()).target_connected("tcp", &target, || None));
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        let domain = lines[0]
            .split("target_domain=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert_eq!(domain, "a".repeat(crate::logging::MAX_LOGGED_DOMAIN_BYTES));
    }

    // ── UoT target history ───────────────────────────────────────────────────

    fn udp_tunnel(sink: &LogSink) -> ConnectionLog<'_> {
        tunnel(sink, PEER.parse().unwrap())
    }

    fn v4(last: u8) -> (Address, SocketAddr) {
        (
            Address::IPv4([192, 0, 2, last], 53),
            SocketAddr::from(([192, 0, 2, last], 53)),
        )
    }

    #[test]
    fn udp_alternating_targets_and_full_queue_retry() {
        let (sink, writer, mut queue) = test_sink(2);
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        for _ in 0..100 {
            for last in [1, 2] {
                let (target, dest) = v4(last);
                history.record(&log, target, dest);
            }
        }
        assert_eq!(queue.len(), 2);
        assert_eq!(writer.dropped_records(), 0);
        // C cannot enter the full queue, and must remain eligible for a retry.
        let (target, dest) = v4(3);
        history.record(&log, target, dest);
        assert_eq!(writer.dropped_records(), 1);
        assert!(queue.try_recv_event().is_some());
        let (target, dest) = v4(3);
        history.record(&log, target, dest);
        assert!(queue.try_recv_event().is_some());
        let retried = queue.try_recv_event().expect("C logged on retry");
        assert_eq!(retried.ip, Some(dest.ip()));
        assert_eq!(retried.protocol, "udp");
    }

    #[test]
    fn zero_window_restores_logging_each_target_change() {
        let (_, writer, mut queue) = test_sink(8);
        let sink = writer.connection_sink(
            true,
            UdpLogPolicy {
                window: Duration::ZERO,
                capacity: 16,
            },
        );
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        for last in [1, 1, 2, 1] {
            let (target, dest) = v4(last);
            history.record(&log, target, dest);
        }
        assert_eq!(history.entries.len(), 1);
        let ips: Vec<_> = std::iter::from_fn(|| queue.try_recv_event())
            .map(|event| event.ip.unwrap())
            .collect();
        assert_eq!(ips, [v4(1).1.ip(), v4(2).1.ip(), v4(1).1.ip()]);
    }

    /// The same IP sent as an IP type and as FQDN text is two targets: the
    /// requested domain is part of the key, compared as logged.
    #[test]
    fn udp_ip_and_fqdn_literal_are_distinct_targets() {
        let (sink, _writer, mut queue) = test_sink(8);
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        let dest: SocketAddr = "[::1]:53".parse().unwrap();
        for _ in 0..3 {
            history.record(&log, Address::IPv6(Ipv6Addr::LOCALHOST.octets(), 53), dest);
            history.record(&log, Address::Domain("::1".into(), 53), dest);
        }
        assert_eq!(queue.len(), 2);
        let as_ip = queue.try_recv_event().unwrap();
        let as_domain = queue.try_recv_event().unwrap();
        assert_eq!(as_ip.ip, Some(dest.ip()));
        assert!(as_ip.domain.is_none());
        assert_eq!(as_domain.ip, Some(dest.ip()));
        assert_eq!(as_domain.domain.as_deref().map(String::as_str), Some("::1"));
    }

    /// A due target that meets a full queue changes nothing but its LRU use:
    /// no new name, no new entry, `logged` kept, so a later datagram retries.
    #[test]
    fn udp_full_queue_does_not_build_domain() {
        let (sink, writer, mut queue) = test_sink(1);
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        let dest = SocketAddr::from(([192, 0, 2, 53], 53));
        let name = || Address::Domain("dns.example".into(), 53);
        let built = || DOMAINS_BUILT.with(Cell::get);
        let base = Instant::now();
        let before = built();
        history.record_at(&log, name(), dest, base);
        assert_eq!(built() - before, 1);
        assert!(queue.try_recv_event().is_some());
        let logged_name = Arc::as_ptr(history.entries[0].domain.as_ref().unwrap());
        // Another target takes the queue's only slot.
        let (other, other_dest) = v4(1);
        history.record_at(&log, other, other_dest, base);
        assert_eq!(queue.len(), 1);

        let expired = base + Duration::from_secs(31);
        let before = built();
        history.record_at(&log, name(), dest, expired);
        assert_eq!(built() - before, 0, "a domain was built for a full queue");
        assert_eq!(writer.dropped_records(), 1);
        assert_eq!(history.entries.len(), 2);
        let entry = &history.entries[0];
        assert_eq!(entry.dest, dest);
        assert_eq!(Arc::as_ptr(entry.domain.as_ref().unwrap()), logged_name);
        assert_eq!(Arc::strong_count(entry.domain.as_ref().unwrap()), 1);
        assert_eq!(entry.logged, base);
        assert_eq!(entry.used, expired);
        // A name the history has never seen meets the full queue the same way.
        let fresh = || Address::Domain("new.example".into(), 53);
        let fresh_dest = SocketAddr::from(([192, 0, 2, 54], 53));
        let before = built();
        history.record_at(&log, fresh(), fresh_dest, expired);
        assert_eq!(built() - before, 0, "a domain was built for a full queue");
        assert_eq!(writer.dropped_records(), 2);
        assert_eq!(history.entries.len(), 2);

        // With the slot free again, the same target is logged.
        assert!(queue.try_recv_event().is_some());
        let before = built();
        history.record_at(&log, name(), dest, expired);
        assert_eq!(built() - before, 1);
        let event = queue.try_recv_event().expect("logged on retry");
        assert_eq!(
            event.domain.as_deref().map(String::as_str),
            Some("dns.example")
        );
        assert_eq!(history.entries[0].logged, expired);
        let before = built();
        history.record_at(&log, fresh(), fresh_dest, expired);
        assert_eq!(built() - before, 1);
        let event = queue.try_recv_event().expect("logged on retry");
        assert_eq!(
            event.domain.as_deref().map(String::as_str),
            Some("new.example")
        );
        assert_eq!(history.entries.len(), 3);
    }

    #[test]
    fn test_udp_logs_destination_changes_without_cloning_names() {
        let (sink, _writer, mut queue) = test_sink(8);
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        let dest: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let name = String::from("example.com");
        let original_allocation = name.as_ptr();
        history.record(&log, Address::Domain(name, 443), dest);
        let saved = history.entries[0].domain.clone().unwrap();
        assert_eq!(saved.as_ptr(), original_allocation);
        let event = queue.try_recv_event().unwrap();
        assert!(Arc::ptr_eq(event.domain.as_ref().unwrap(), &saved));
        for _ in 0..10 {
            history.record(&log, Address::Domain("example.com".into(), 443), dest);
        }
        // Duplicates retain the original owned name instead of replacing it.
        assert_eq!(
            history.entries[0].domain.as_ref().unwrap().as_ptr(),
            original_allocation
        );
        assert_eq!(queue.len(), 0);
        // Same IP with a different requested domain is a different target.
        history.record(&log, Address::Domain("other.example".into(), 443), dest);
        // A port change is also a new target.
        let dest_53 = SocketAddr::new(dest.ip(), 53);
        history.record(&log, Address::Domain("other.example".into(), 53), dest_53);
        let events: Vec<_> = std::iter::from_fn(|| queue.try_recv_event()).collect();
        assert_eq!(events.len(), 2);
        for (event, port) in events.iter().zip([443, 53]) {
            assert_eq!(
                (event.protocol, event.ip, event.port),
                ("udp", Some(dest.ip()), port)
            );
            assert_eq!(
                event.domain.as_deref().map(String::as_str),
                Some("other.example")
            );
        }
    }

    #[test]
    fn udp_window_expires_and_history_evicts_least_recently_used() {
        let (sink, _writer, _queue) = test_sink(64);
        let log = udp_tunnel(&sink);
        let mut history = UdpTargetLog::default();
        let base = Instant::now();
        let (target, dest) = v4(1);
        history.record_at(&log, target.clone(), dest, base);
        history.record_at(&log, target.clone(), dest, base + Duration::from_secs(29));
        assert_eq!(
            history.entries[0].logged, base,
            "hits must not extend the suppression window"
        );
        let expired = base + Duration::from_secs(30);
        history.record_at(&log, target, dest, expired);
        assert_eq!(history.entries[0].logged, expired);

        let mut history = UdpTargetLog::default();
        for last in 1..=16 {
            let (target, dest) = v4(last);
            history.record_at(
                &log,
                target,
                dest,
                base + Duration::from_millis(u64::from(last)),
            );
        }
        let (target, dest) = v4(1);
        history.record_at(&log, target, dest, base + Duration::from_secs(1));
        let (target, newest) = v4(17);
        history.record_at(&log, target, newest, base + Duration::from_secs(2));
        assert_eq!(history.entries.len(), 16);
        assert!(history.entries.iter().any(|entry| entry.dest == dest));
        assert!(history.entries.iter().any(|entry| entry.dest == newest));
        assert!(!history.entries.iter().any(|entry| entry.dest == v4(2).1));
    }

    #[test]
    fn test_disabled_info_skips_udp_tracking() {
        let mut history = UdpTargetLog::default();
        let (target, dest) = v4(1);
        let off = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
        history.record(&off, target.clone(), dest);
        let (_, writer, queue) = test_sink(8);
        let disabled = writer.connection_sink(false, UdpLogPolicy::default());
        history.record(&udp_tunnel(&disabled), target, dest);
        assert!(history.entries.is_empty());
        assert_eq!(history.entries.capacity(), 0, "history allocated");
        assert_eq!(queue.len(), 0);
    }
}
