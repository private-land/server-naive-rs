//! Happy Eyeballs (RFC 8305) for plain direct TCP connects
//! (`handler::connect_direct`).
//!
//! A name's addresses are tried in an order that alternates the address
//! families, IPv4 first ([`dial_order`]), at most [`MAX_CONNECT_ATTEMPTS`] of
//! them: the first at once, each next one a delay after the last one
//! started, or at once when an attempt fails. The first attempt to connect
//! wins, and all of them share one deadline ([`connect_first`]). An address
//! that drops packets (an IPv4 path that is routed but broken, the first of
//! several A records) so holds a connect up for the delay, not for the whole
//! connect timeout.
//!
//! Only the addresses given are dialled: nothing is resolved here. The
//! attempts are futures polled in place, not tasks, so once the connect is
//! decided, or dropped, the others are dropped at once and their sockets
//! closed.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;

/// Most addresses one connect tries.
pub(crate) const MAX_CONNECT_ATTEMPTS: usize = 4;

/// `timeout` from now, or a time that never comes when that is past the
/// clock's range (as `tokio::time::timeout` takes a huge timeout).
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(86400 * 365 * 30))
}

/// Whether `addr` is reached over IPv4 (an IPv4-mapped IPv6 address is).
fn is_ipv4(addr: &SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv4()
}

/// Up to `max` of `addrs`, each with `port`, in the order to try them: the
/// first IPv4 address, then the first IPv6 one, and so on, alternating
/// while both families have addresses left (RFC 8305 §4, with a First
/// Address Family Count of 1), as hysteria's `auto` tries IPv4 first. Each
/// family's addresses keep the order they came in; an address given twice
/// is tried once.
pub(crate) fn dial_order(addrs: &[SocketAddr], port: u16, max: usize) -> Vec<SocketAddr> {
    let mut v4 = addrs.iter().filter(|addr| is_ipv4(addr));
    let mut v6 = addrs.iter().filter(|addr| !is_ipv4(addr));
    let mut take_v4 = true;
    let mut ordered = Vec::with_capacity(max.min(addrs.len()));
    while ordered.len() < max {
        let next = if take_v4 {
            v4.next().or_else(|| v6.next())
        } else {
            v6.next().or_else(|| v4.next())
        };
        let Some(&addr) = next else {
            break;
        };
        let mut addr = addr;
        addr.set_port(port);
        if !ordered.contains(&addr) {
            ordered.push(addr);
            take_v4 = !take_v4;
        }
    }
    ordered
}

/// Why [`connect_first`] connected to none of its addresses.
#[derive(Debug)]
pub(crate) struct DialError {
    /// The deadline passed first.
    pub timed_out: bool,
    /// The attempts that failed (before the deadline), in the order they
    /// failed.
    pub failures: Vec<(SocketAddr, io::Error)>,
}

impl DialError {
    /// The error to report: a timeout ("connect timeout") when the deadline
    /// passed, else the last failed attempt's error, or "no resolved
    /// addresses" when there was nothing to try.
    pub(crate) fn into_io_error(mut self) -> io::Error {
        if self.timed_out {
            return io::Error::new(io::ErrorKind::TimedOut, "connect timeout");
        }
        match self.failures.pop() {
            Some((_, error)) => error,
            None => io::Error::other("no resolved addresses"),
        }
    }
}

/// Connects to one of `addrs` (in [`dial_order`]) by `deadline`, through
/// `connect`, and returns the connection with its address. The first
/// attempt starts at once; each next one `delay` after the last one
/// started, or at once for each attempt that fails, while the others go
/// on. The first attempt to connect wins. None starts once the deadline
/// has passed.
///
/// When it returns, and when it is dropped, every attempt still running is
/// dropped there and then (a lost race's connection included).
pub(crate) async fn connect_first<T, F, C>(
    addrs: &[SocketAddr],
    delay: Duration,
    deadline: Instant,
    mut connect: C,
) -> Result<(T, SocketAddr), DialError>
where
    C: FnMut(SocketAddr) -> F,
    F: Future<Output = io::Result<T>>,
{
    // The next address to start, and the attempts running.
    let mut next = 0;
    let mut running: Vec<(SocketAddr, Pin<Box<F>>)> = Vec::with_capacity(addrs.len());
    let mut failures = Vec::new();
    // Attempts to start at once: the first, and one for each failure (two
    // that fail together start two); otherwise `stagger`, reset as each
    // attempt starts, times the next one.
    let mut starts_due = 1usize;
    let mut stagger = pin!(tokio::time::sleep_until(deadline));
    let mut timeout = pin!(tokio::time::sleep_until(deadline));
    std::future::poll_fn(|cx| {
        loop {
            let mut i = 0;
            while i < running.len() {
                match running[i].1.as_mut().poll(cx) {
                    Poll::Ready(Ok(conn)) => return Poll::Ready(Ok((conn, running[i].0))),
                    Poll::Ready(Err(error)) => {
                        let (addr, _) = running.remove(i);
                        failures.push((addr, error));
                        starts_due += 1;
                    }
                    Poll::Pending => i += 1,
                }
            }
            let more = next < addrs.len();
            if running.is_empty() && !more {
                return Poll::Ready(Err(DialError {
                    timed_out: false,
                    failures: std::mem::take(&mut failures),
                }));
            }
            if timeout.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(DialError {
                    timed_out: true,
                    failures: std::mem::take(&mut failures),
                }));
            }
            if more && (starts_due > 0 || stagger.as_mut().poll(cx).is_ready()) {
                let addr = addrs[next];
                next += 1;
                running.push((addr, Box::pin(connect(addr))));
                starts_due = starts_due.saturating_sub(1);
                // A delay past the clock's range: the next starts on a failure.
                stagger.as_mut().reset(deadline_after(delay));
                // Poll it at once: it registers its wakeup, or is done.
                continue;
            }
            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    const DELAY: Duration = Duration::from_millis(250);

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|s| addr(s)).collect()
    }

    /// How a fake attempt to an address goes.
    #[derive(Clone, Copy, Debug)]
    enum Fake {
        /// Connects after this many milliseconds.
        Answer(u64),
        /// Is refused after this many milliseconds, with an error naming
        /// the address.
        Refuse(u64),
        /// Never ends, like a connect whose SYNs are dropped.
        Hang,
    }

    /// What the fake attempts did.
    #[derive(Debug, Default)]
    struct Log {
        /// Each attempt's address and start, in ms since the net was made.
        started: Vec<(SocketAddr, u64)>,
        /// The attempts dropped before they ended.
        dropped: Vec<SocketAddr>,
    }

    /// A fake network: how an attempt to each address goes, on the paused
    /// clock.
    struct Net {
        plan: HashMap<SocketAddr, Fake>,
        t0: Instant,
        log: Arc<Mutex<Log>>,
    }

    /// Logs its attempt as dropped unless the attempt ended.
    struct Unfinished {
        addr: SocketAddr,
        log: Arc<Mutex<Log>>,
        ended: bool,
    }

    impl Unfinished {
        /// The attempt ended.
        fn end(mut self) {
            self.ended = true;
        }
    }

    impl Drop for Unfinished {
        fn drop(&mut self) {
            if !self.ended {
                self.log.lock().unwrap().dropped.push(self.addr);
            }
        }
    }

    impl Net {
        fn new(plan: &[(&str, Fake)]) -> Self {
            Self {
                plan: plan.iter().map(|(a, fake)| (addr(a), *fake)).collect(),
                t0: Instant::now(),
                log: Arc::default(),
            }
        }

        fn ms(&self) -> u64 {
            self.t0.elapsed().as_millis() as u64
        }

        /// An attempt to `addr`, as `connect_first` starts it.
        fn attempt(&self, addr: SocketAddr) -> impl Future<Output = io::Result<SocketAddr>> {
            let fake = self.plan[&addr];
            self.log.lock().unwrap().started.push((addr, self.ms()));
            let unfinished = Unfinished {
                addr,
                log: self.log.clone(),
                ended: false,
            };
            async move {
                let result = match fake {
                    Fake::Answer(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Ok(addr)
                    }
                    Fake::Refuse(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            addr.to_string(),
                        ))
                    }
                    Fake::Hang => std::future::pending().await,
                };
                unfinished.end();
                result
            }
        }

        /// Dials `addrs` (already in dial order) with a deadline
        /// `timeout_ms` away; the result, and when it came.
        async fn dial(
            &self,
            addrs: &[SocketAddr],
            timeout_ms: u64,
        ) -> (Result<(SocketAddr, SocketAddr), DialError>, u64) {
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let result = connect_first(addrs, DELAY, deadline, |a| self.attempt(a)).await;
            (result, self.ms())
        }

        fn started(&self) -> Vec<(SocketAddr, u64)> {
            self.log.lock().unwrap().started.clone()
        }

        fn dropped(&self) -> Vec<SocketAddr> {
            self.log.lock().unwrap().dropped.clone()
        }
    }

    fn failed(result: &Result<(SocketAddr, SocketAddr), DialError>) -> (bool, Vec<SocketAddr>) {
        let error = result.as_ref().expect_err("the dial connected");
        (
            error.timed_out,
            error.failures.iter().map(|(a, _)| *a).collect(),
        )
    }

    /// The families alternate from IPv4 whatever family the answers start
    /// with; once one runs out, the other's addresses follow.
    #[test]
    fn dial_order_alternates_the_families_from_ipv4() {
        let answers = addrs(&[
            "[2001:db8::1]:0",
            "[2001:db8::2]:0",
            "[2001:db8::3]:0",
            "192.0.2.1:0",
            "192.0.2.2:0",
        ]);
        assert_eq!(
            dial_order(&answers, 443, MAX_CONNECT_ATTEMPTS),
            addrs(&[
                "192.0.2.1:443",
                "[2001:db8::1]:443",
                "192.0.2.2:443",
                "[2001:db8::2]:443",
            ])
        );
        let answers = addrs(&["192.0.2.1:0", "192.0.2.2:0", "[2001:db8::1]:0"]);
        assert_eq!(
            dial_order(&answers, 80, MAX_CONNECT_ATTEMPTS),
            addrs(&["192.0.2.1:80", "[2001:db8::1]:80", "192.0.2.2:80"])
        );
    }

    #[test]
    fn dial_order_ipv4_first_starts_with_ipv4_when_there_is_one() {
        let answers = addrs(&[
            "[2001:db8::1]:0",
            "[2001:db8::2]:0",
            "192.0.2.1:0",
            "192.0.2.2:0",
        ]);
        assert_eq!(
            dial_order(&answers, 443, MAX_CONNECT_ATTEMPTS),
            addrs(&[
                "192.0.2.1:443",
                "[2001:db8::1]:443",
                "192.0.2.2:443",
                "[2001:db8::2]:443",
            ])
        );
        let v6_only = addrs(&["[2001:db8::2]:0", "[2001:db8::1]:0"]);
        assert_eq!(
            dial_order(&v6_only, 443, MAX_CONNECT_ATTEMPTS),
            addrs(&["[2001:db8::2]:443", "[2001:db8::1]:443"])
        );
    }

    /// Only the given addresses are dialled, each with the target's port,
    /// each once, at most `max` of them; an IPv4-mapped address counts as
    /// IPv4 and is dialled as given.
    #[test]
    fn dial_order_dials_only_the_given_addresses_with_the_port() {
        let answers = addrs(&[
            "192.0.2.1:0",
            "192.0.2.1:8080",
            "[::ffff:192.0.2.9]:0",
            "[2001:db8::1]:0",
        ]);
        assert_eq!(
            dial_order(&answers, 443, MAX_CONNECT_ATTEMPTS),
            addrs(&[
                "192.0.2.1:443",
                "[2001:db8::1]:443",
                "[::ffff:192.0.2.9]:443",
            ])
        );
        let many: Vec<SocketAddr> = (1..=10)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 0)))
            .collect();
        let ordered = dial_order(&many, 443, MAX_CONNECT_ATTEMPTS);
        assert_eq!(
            ordered,
            addrs(&[
                "192.0.2.1:443",
                "192.0.2.2:443",
                "192.0.2.3:443",
                "192.0.2.4:443",
            ])
        );
        assert!(dial_order(&[], 443, MAX_CONNECT_ATTEMPTS).is_empty());
    }

    /// The IPv4 path drops the SYNs: IPv6 starts 250 ms later and wins;
    /// the IPv4 attempt is dropped.
    #[tokio::test(start_paused = true)]
    async fn v4_blackhole_falls_back_to_v6_after_the_delay() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("[2001:db8::1]:443", Fake::Answer(10)),
        ]);
        let order = dial_order(
            &addrs(&["[2001:db8::1]:0", "192.0.2.1:0"]),
            443,
            MAX_CONNECT_ATTEMPTS,
        );
        let (result, at) = net.dial(&order, 5000).await;
        assert_eq!(result.unwrap().1, addr("[2001:db8::1]:443"));
        assert_eq!(at, 260);
        assert_eq!(
            net.started(),
            [(addr("192.0.2.1:443"), 0), (addr("[2001:db8::1]:443"), 250)]
        );
        assert_eq!(net.dropped(), [addr("192.0.2.1:443")]);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv4_first_never_touches_a_v6_blackhole_when_v4_answers() {
        let net = Net::new(&[
            ("[2001:db8::1]:443", Fake::Hang),
            ("192.0.2.1:443", Fake::Answer(10)),
        ]);
        let order = dial_order(
            &addrs(&["[2001:db8::1]:0", "192.0.2.1:0"]),
            443,
            MAX_CONNECT_ATTEMPTS,
        );
        let (result, at) = net.dial(&order, 5000).await;
        assert_eq!(result.unwrap().1, addr("192.0.2.1:443"));
        assert_eq!(at, 10);
        assert_eq!(net.started(), [(addr("192.0.2.1:443"), 0)]);
        assert!(net.dropped().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn first_a_blackholed_second_a_answers() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("192.0.2.2:443", Fake::Answer(10)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["192.0.2.1:443", "192.0.2.2:443"]), 5000)
            .await;
        assert_eq!(result.unwrap().1, addr("192.0.2.2:443"));
        assert_eq!(at, 260);
        assert_eq!(net.dropped(), [addr("192.0.2.1:443")]);
    }

    /// Each failure starts the next address at once (RFC 8305 §5): two
    /// that fail together start two more, here the one that answers before
    /// the deadline (one start for both left it 250 ms later, past the
    /// deadline). With fewer addresses left than failures, the rest start.
    #[tokio::test(start_paused = true)]
    async fn simultaneous_failures_each_start_the_next_at_once() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Refuse(300)),
            ("192.0.2.2:443", Fake::Refuse(50)),
            ("192.0.2.3:443", Fake::Hang),
            ("192.0.2.4:443", Fake::Answer(10)),
        ]);
        let all = addrs(&[
            "192.0.2.1:443",
            "192.0.2.2:443",
            "192.0.2.3:443",
            "192.0.2.4:443",
        ]);
        let (result, at) = net.dial(&all, 500).await;
        assert_eq!(result.unwrap().1, addr("192.0.2.4:443"));
        assert_eq!(at, 310);
        assert_eq!(
            net.started(),
            [
                (addr("192.0.2.1:443"), 0),
                (addr("192.0.2.2:443"), 250),
                (addr("192.0.2.3:443"), 300),
                (addr("192.0.2.4:443"), 300),
            ]
        );
        assert_eq!(net.dropped(), [addr("192.0.2.3:443")]);

        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Refuse(300)),
            ("192.0.2.2:443", Fake::Refuse(50)),
            ("192.0.2.3:443", Fake::Answer(10)),
        ]);
        let (result, at) = net.dial(&all[..3], 500).await;
        assert_eq!(result.unwrap().1, addr("192.0.2.3:443"));
        assert_eq!(at, 310);
        assert_eq!(net.started().len(), 3);
    }

    /// Attempts that fail just as the deadline comes start nothing, even
    /// with addresses left: the connect times out with their failures.
    #[tokio::test(start_paused = true)]
    async fn failures_at_the_deadline_start_nothing() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Refuse(300)),
            ("192.0.2.2:443", Fake::Refuse(50)),
            ("192.0.2.3:443", Fake::Answer(1)),
            ("192.0.2.4:443", Fake::Answer(1)),
        ]);
        let all = addrs(&[
            "192.0.2.1:443",
            "192.0.2.2:443",
            "192.0.2.3:443",
            "192.0.2.4:443",
        ]);
        let (result, at) = net.dial(&all, 300).await;
        assert_eq!(failed(&result), (true, all[..2].to_vec()));
        assert_eq!(at, 300);
        assert_eq!(
            net.started(),
            [(addr("192.0.2.1:443"), 0), (addr("192.0.2.2:443"), 250)]
        );
    }

    /// Nor does the delay that comes due just as the deadline does.
    #[tokio::test(start_paused = true)]
    async fn delay_due_at_the_deadline_starts_nothing() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("192.0.2.2:443", Fake::Answer(1)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["192.0.2.1:443", "192.0.2.2:443"]), 250)
            .await;
        assert_eq!(failed(&result), (true, vec![]));
        assert_eq!(at, 250);
        assert_eq!(net.started(), [(addr("192.0.2.1:443"), 0)]);
        assert_eq!(net.dropped(), [addr("192.0.2.1:443")]);
    }

    #[tokio::test(start_paused = true)]
    async fn refused_attempt_starts_the_next_at_once() {
        let net = Net::new(&[
            ("[2001:db8::1]:443", Fake::Refuse(20)),
            ("192.0.2.1:443", Fake::Answer(10)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]), 5000)
            .await;
        assert_eq!(result.unwrap().1, addr("192.0.2.1:443"));
        assert_eq!(at, 30);
        assert_eq!(
            net.started(),
            [(addr("[2001:db8::1]:443"), 0), (addr("192.0.2.1:443"), 20)]
        );
        assert!(net.dropped().is_empty());
    }

    /// Every failure is kept, in the order they came; the last one is the
    /// error reported. No timeout is waited for once all have failed.
    #[tokio::test(start_paused = true)]
    async fn all_refused_reports_every_failure() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Refuse(400)),
            ("192.0.2.2:443", Fake::Refuse(10)),
            ("192.0.2.3:443", Fake::Refuse(10)),
        ]);
        let (result, at) = net
            .dial(
                &addrs(&["192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443"]),
                5000,
            )
            .await;
        // .1 at 0, .2 at 250 (refused at 260), .3 at once (refused at 270),
        // then .1 is refused at 400.
        assert_eq!(
            failed(&result),
            (
                false,
                addrs(&["192.0.2.2:443", "192.0.2.3:443", "192.0.2.1:443"])
            )
        );
        assert_eq!(at, 400);
        let error = result.unwrap_err().into_io_error();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "192.0.2.1:443");
        assert!(net.dropped().is_empty());
    }

    /// Four addresses at most (the fifth is never tried), 250 ms apart;
    /// at the deadline the connect gives up and drops every attempt.
    #[tokio::test(start_paused = true)]
    async fn all_blackholed_times_out_and_drops_every_attempt() {
        let all = [
            "[2001:db8::1]:443",
            "[2001:db8::2]:443",
            "[2001:db8::3]:443",
            "192.0.2.1:443",
            "192.0.2.2:443",
        ];
        let plan: Vec<(&str, Fake)> = all.iter().map(|a| (*a, Fake::Hang)).collect();
        let net = Net::new(&plan);
        let order = dial_order(&addrs(&all), 443, MAX_CONNECT_ATTEMPTS);
        let (result, at) = net.dial(&order, 5000).await;
        assert_eq!(failed(&result), (true, vec![]));
        assert_eq!(at, 5000);
        assert_eq!(
            net.started(),
            [
                (addr("192.0.2.1:443"), 0),
                (addr("[2001:db8::1]:443"), 250),
                (addr("192.0.2.2:443"), 500),
                (addr("[2001:db8::2]:443"), 750),
            ]
        );
        assert_eq!(net.dropped().len(), 4);
        let error = result.unwrap_err().into_io_error();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "connect timeout");
    }

    /// A timeout keeps the failures that came before it.
    #[tokio::test(start_paused = true)]
    async fn timeout_keeps_the_failures_before_it() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("192.0.2.2:443", Fake::Refuse(10)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["192.0.2.1:443", "192.0.2.2:443"]), 1000)
            .await;
        assert_eq!(failed(&result), (true, addrs(&["192.0.2.2:443"])));
        assert_eq!(at, 1000);
        assert_eq!(net.dropped(), [addr("192.0.2.1:443")]);
    }

    /// No attempt starts once the deadline has passed, even when its
    /// delay would have come later.
    #[tokio::test(start_paused = true)]
    async fn no_attempt_starts_after_the_deadline() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("192.0.2.2:443", Fake::Answer(1)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["192.0.2.1:443", "192.0.2.2:443"]), 100)
            .await;
        assert_eq!(failed(&result), (true, vec![]));
        assert_eq!(at, 100);
        assert_eq!(net.started(), [(addr("192.0.2.1:443"), 0)]);
    }

    /// The first attempt to connect wins, even when a later one started
    /// meanwhile; that one is dropped.
    #[tokio::test(start_paused = true)]
    async fn slow_first_attempt_still_wins_if_it_answers_first() {
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Answer(300)),
            ("192.0.2.2:443", Fake::Answer(100)),
        ]);
        let (result, at) = net
            .dial(&addrs(&["192.0.2.1:443", "192.0.2.2:443"]), 5000)
            .await;
        assert_eq!(result.unwrap().1, addr("192.0.2.1:443"));
        assert_eq!(at, 300);
        assert_eq!(net.dropped(), [addr("192.0.2.2:443")]);
    }

    /// Dropping the dial (the stream cancelled, an outer timeout) drops
    /// every attempt it started.
    #[tokio::test(start_paused = true)]
    async fn dropping_the_dial_drops_every_attempt() {
        let all = [
            "192.0.2.1:443",
            "192.0.2.2:443",
            "192.0.2.3:443",
            "192.0.2.4:443",
        ];
        let plan: Vec<(&str, Fake)> = all.iter().map(|a| (*a, Fake::Hang)).collect();
        let net = Net::new(&plan);
        let all = addrs(&all);
        let dial = net.dial(&all, 5000);
        assert!(tokio::time::timeout(Duration::from_millis(600), dial)
            .await
            .is_err());
        assert_eq!(net.started().len(), 3);
        assert_eq!(net.dropped(), all[..3]);
    }

    /// A delay past the clock's range starts the next attempt only when
    /// one fails, as a timeout past it never comes (`deadline_after`): at
    /// once after a refusal, never while the first attempt hangs.
    #[tokio::test(start_paused = true)]
    async fn a_delay_past_the_clock_starts_the_next_only_on_a_failure() {
        let all = addrs(&["192.0.2.1:443", "192.0.2.2:443"]);
        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Refuse(20)),
            ("192.0.2.2:443", Fake::Answer(10)),
        ]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = connect_first(&all, Duration::MAX, deadline, |a| net.attempt(a)).await;
        assert_eq!(result.unwrap().1, addr("192.0.2.2:443"));
        assert_eq!(net.ms(), 30);
        assert_eq!(net.started(), [(all[0], 0), (all[1], 20)]);

        let net = Net::new(&[
            ("192.0.2.1:443", Fake::Hang),
            ("192.0.2.2:443", Fake::Answer(10)),
        ]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = connect_first(&all, Duration::MAX, deadline, |a| net.attempt(a)).await;
        assert_eq!(failed(&result), (true, vec![]));
        assert_eq!(net.started(), [(all[0], 0)]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_addresses_is_an_error() {
        let net = Net::new(&[]);
        let (result, at) = net.dial(&[], 5000).await;
        assert_eq!(failed(&result), (false, vec![]));
        assert_eq!(at, 0);
        assert_eq!(
            result.unwrap_err().into_io_error().to_string(),
            "no resolved addresses"
        );
    }
}
