//! Benchmark: connection log admission, rejection and UoT dedup paths.
//!
//! What a tunnel pays per connection event, as a regression baseline (no
//! thresholds): logging off, an event admitted to the queue, an event
//! rejected by a full queue, a repeated UoT target within its window, and
//! a new UoT target each time.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use server_naive_rs::connection_log::{ConnectionLog, UdpTargetLog};
use server_naive_rs::core::Address;
use server_naive_rs::logging::{start_log_worker, UdpLogPolicy, LOG_QUEUE_CAPACITY};
use std::cell::Cell;
use std::hint::black_box;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const PEER: &str = "198.51.100.8:51000";
/// Calls per timed batch, far below the queue's 8192 records.
const BATCH: u64 = 1024;

/// Discards output (`io::sink`) and counts the lines written.
#[derive(Clone, Default)]
struct LineCounter(Arc<AtomicU64>);

impl Write for LineCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let lines = buf.iter().filter(|&&byte| byte == b'\n').count() as u64;
        self.0.fetch_add(lines, Ordering::Relaxed);
        io::sink().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LineCounter {
    /// Waits (bounded) until `lines` lines in total have been written.
    fn wait_for(&self, lines: u64) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.0.load(Ordering::Relaxed) < lines {
            assert!(Instant::now() < deadline, "log worker fell behind");
            std::thread::yield_now();
        }
    }
}

/// Blocks its first write until released, announcing that it entered it.
struct GatedWriter {
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
}

impl Write for GatedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
            let _ = self.release.recv();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Times exactly `iters` calls of `call` in batches of at most `BATCH`. Between
/// batches, outside the timing, waits until the worker has written every
/// event so far, so no batch ever meets a full queue.
fn timed_in_batches(
    counter: &LineCounter,
    written: &mut u64,
    iters: u64,
    mut call: impl FnMut(),
) -> Duration {
    let mut elapsed = Duration::ZERO;
    let mut remaining = iters;
    while remaining > 0 {
        let batch = remaining.min(BATCH);
        let start = Instant::now();
        for _ in 0..batch {
            call();
        }
        elapsed += start.elapsed();
        remaining -= batch;
        *written += batch;
        counter.wait_for(*written);
    }
    elapsed
}

fn bench_tcp_events(c: &mut Criterion) {
    let target = Address::Domain("example.com".into(), 443);
    let ip: IpAddr = "192.0.2.5".parse().unwrap();

    let off = ConnectionLog::new(None, 42, 7, PEER.parse().unwrap(), "h2");
    c.bench_function("connection_log/no_sink", |b| {
        // The receiver too: only a sink decided at run time keeps the check
        // from being folded out of the loop.
        b.iter(|| black_box(&off).target_connected("tcp", black_box(&target), || Some(ip)))
    });

    let counter = LineCounter::default();
    let (writer, guard) = start_log_worker(counter.clone(), LOG_QUEUE_CAPACITY).unwrap();
    let sink = writer.connection_sink(true, UdpLogPolicy::default());
    let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
    let mut written = 0;
    c.bench_function("connection_log/admitted", |b| {
        b.iter_custom(|iters| {
            timed_in_batches(&counter, &mut written, iters, || {
                assert!(log.target_connected("tcp", black_box(&target), || Some(ip)));
            })
        })
    });
    assert_eq!(writer.dropped_records(), 0);
    drop(guard);
}

fn bench_full_queue_reject(c: &mut Criterion) {
    let target = Address::Domain("example.com".into(), 443);
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let gated = GatedWriter {
        entered: Some(entered_tx),
        release: release_rx,
    };
    let (writer, guard) = start_log_worker(gated, 1).unwrap();
    let sink = writer.connection_sink(true, UdpLogPolicy::default());
    let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");
    // The worker takes the first event and blocks writing it; the second
    // fills the only slot.
    assert!(log.target_connected("tcp", &target, || None));
    entered
        .recv_timeout(Duration::from_secs(10))
        .expect("worker never wrote");
    assert!(log.target_connected("tcp", &target, || None));

    let dropped_before = writer.dropped_records();
    let (calls, built) = (Cell::new(0u64), Cell::new(0u64));
    c.bench_function("connection_log/full_queue_reject", |b| {
        b.iter(|| {
            calls.set(calls.get() + 1);
            log.target_connected("tcp", black_box(&target), || {
                built.set(built.get() + 1);
                None
            })
        })
    });
    assert_eq!(built.get(), 0, "a rejected event was built");
    assert_eq!(writer.dropped_records() - dropped_before, calls.get());
    release.send(()).unwrap();
    drop(guard);
}

fn bench_udp(c: &mut Criterion) {
    let counter = LineCounter::default();
    let (writer, guard) = start_log_worker(counter.clone(), LOG_QUEUE_CAPACITY).unwrap();
    // A window longer than the run, so every repeat is a hit.
    let long_window = UdpLogPolicy {
        window: Duration::from_secs(3600),
        capacity: 16,
    };
    let sink = writer.connection_sink(true, long_window);
    let log = ConnectionLog::new(Some(&sink), 42, 7, PEER.parse().unwrap(), "h2");

    let dest: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
    let mut history = UdpTargetLog::default();
    history.record(&log, Address::Domain("dns.example".into(), 53), dest);
    c.bench_function("connection_log/udp_dedup_hit", |b| {
        b.iter_batched(
            || Address::Domain("dns.example".into(), 53),
            |target| history.record(&log, target, black_box(dest)),
            BatchSize::SmallInput,
        )
    });
    counter.wait_for(1);

    let mut history = UdpTargetLog::default();
    let mut next = 0u32;
    let mut written = 1;
    c.bench_function("connection_log/udp_first_target", |b| {
        b.iter_custom(|iters| {
            timed_in_batches(&counter, &mut written, iters, || {
                // 2^24 distinct targets; one 16 records old has been evicted.
                let [_, x, y, z] = next.to_be_bytes();
                next = next.wrapping_add(1) & 0x00ff_ffff;
                let target = Address::IPv4([10, x, y, z], 53);
                let dest = SocketAddr::from(([10, x, y, z], 53));
                history.record(&log, target, black_box(dest));
            })
        })
    });
    assert_eq!(writer.dropped_records(), 0);
    drop(guard);
}

criterion_group!(
    benches,
    bench_tcp_events,
    bench_full_queue_reject,
    bench_udp
);
criterion_main!(benches);
