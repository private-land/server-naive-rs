//! Per-tunnel connection log context: admission before construction, no
//! fallback to tracing events, and no log handle at all when INFO is off.

use crate::core::{Address, UserId};
use crate::logging::{bounded_domain, ConnectionEvent, LogSink, UdpLogPolicy};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

/// What every connection event of one tunnel shares. Borrows the sink from
/// the `Server`, so a tunnel never clones the queue sender.
#[allow(dead_code)] // TEMP(connection-logs): wired in task 6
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
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 6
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
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 7
    pub fn enabled(&self) -> bool {
        self.sink.is_some_and(LogSink::enabled)
    }

    /// UoT target dedup settings; the default when there is no sink.
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 7
    pub fn udp_policy(&self) -> UdpLogPolicy {
        self.sink
            .map_or_else(UdpLogPolicy::default, |sink| sink.udp_policy)
    }

    /// Logs a connected outbound target. `connected_ip` (possibly a
    /// `peer_addr` system call) runs only after the queue admitted the event;
    /// `None` from it means the target IP is not observable (proxy outbound,
    /// or no peer yet), and a literal IP request then logs the requested IP.
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 6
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
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 7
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
    use crate::logging::start_log_worker;
    use std::io::{self, Write};
    use std::net::SocketAddrV6;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Runs `log` against a real worker and returns every written line.
    fn logged_lines(log: impl FnOnce(&LogSink)) -> Vec<String> {
        let output = Output::default();
        let (writer, guard) = start_log_worker(output.clone(), 64).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        log(&sink);
        drop(guard);
        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        text.lines().map(str::to_owned).collect()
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
}
