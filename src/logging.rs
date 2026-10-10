//! Bounded logging with admission before event construction and isolated output.

use std::cell::RefCell;
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc::{Receiver, Sender};
use tracing_subscriber::fmt::{format::Writer, time::FormatTime};

pub const LOG_QUEUE_CAPACITY: usize = 8192;
/// Longest ordinary record kept, so every record fits the 64 KiB output buffer.
const MAX_TEXT_BYTES: usize = 8 * 1024;
/// Longest target domain kept in a connection event. `:authority` has no
/// length limit of its own, and escaping can grow a name about 6x; this keeps
/// every connection line far below the 64 KiB output buffer.
pub(crate) const MAX_LOGGED_DOMAIN_BYTES: usize = 2048;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
/// Minimum interval between two loss reports.
const REPORT_INTERVAL: Duration = Duration::from_secs(30);
const LOG_TIME_FORMAT: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
    "[year repr:last_two]-[month]-[day] [hour]:[minute]:[second]"
);
/// Same target as the tracing lines of this crate: `server_naive_agent` in
/// the production binary, `server_naive_rs` in lib builds (tests, benches).
const EVENT_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::connection_log");
const LOGGING_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::logging");

/// Bounded per-stream UDP target history; zero window restores change-only logs.
#[derive(Debug, Clone, Copy)]
pub struct UdpLogPolicy {
    pub window: Duration,
    pub capacity: usize,
}

impl Default for UdpLogPolicy {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(30),
            capacity: 16,
        }
    }
}

/// One successful tunnel target, with raw values only: the worker formats it.
#[derive(Debug)]
pub(crate) struct ConnectionEvent {
    pub at: SystemTime,
    pub user_id: i64,
    pub conn_id: u64,
    /// Already canonical: IPv4-mapped addresses are logged as IPv4.
    pub peer: SocketAddr,
    /// `"h2"` or `"h3"`.
    pub transport: &'static str,
    /// `"tcp"` or `"udp"`.
    pub protocol: &'static str,
    /// `None` is logged as `unknown`.
    pub ip: Option<IpAddr>,
    /// `None` is logged as `"unknown"`; at most `MAX_LOGGED_DOMAIN_BYTES`.
    pub domain: Option<Arc<String>>,
    pub port: u16,
}

#[derive(Debug)]
enum Record {
    Connection(ConnectionEvent),
    Text(Vec<u8>),
    Wake,
}

#[derive(Debug, Default)]
struct Counters {
    dropped: AtomicU64,
    io_errors: AtomicU64,
}

/// A writer for ordinary tracing diagnostics. Connection events use LogSink.
#[derive(Debug, Clone)]
pub struct LogWriter {
    sender: Sender<Record>,
    stopping: Arc<AtomicBool>,
    counters: Arc<Counters>,
}

impl LogWriter {
    pub fn connection_sink(&self, enabled: bool, udp_policy: UdpLogPolicy) -> LogSink {
        LogSink {
            writer: self.clone(),
            enabled,
            udp_policy: UdpLogPolicy {
                capacity: udp_policy.capacity.clamp(1, 256),
                ..udp_policy
            },
        }
    }

    #[cfg_attr(not(test), allow(dead_code))] // bin compiles this module privately; used by tests/benches
    pub fn dropped_records(&self) -> u64 {
        self.counters.dropped.load(Ordering::Relaxed)
    }
    #[cfg_attr(not(test), allow(dead_code))] // bin compiles this module privately; used by tests/benches
    pub fn io_errors(&self) -> u64 {
        self.counters.io_errors.load(Ordering::Relaxed)
    }

    fn enqueue(&self, build: impl FnOnce() -> Record) -> bool {
        if self.stopping.load(Ordering::Acquire) {
            return false;
        }
        match self.sender.try_reserve() {
            Ok(permit) => {
                permit.send(build());
                true
            }
            Err(_) => {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

impl Write for &LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !bytes.is_empty() {
            self.enqueue(|| Record::Text(bounded_text(bytes)));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (&*self).write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Borrow per event: cloning would touch the shared sender counters each time.
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = &'a LogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

const TRUNCATED: &[u8] = b"... [truncated]\n";

/// Length of the kept prefix, cut at a UTF-8 boundary, or `None` if it fits.
fn truncation_point(bytes: &[u8]) -> Option<usize> {
    if bytes.len() <= MAX_TEXT_BYTES {
        return None;
    }
    let mut cut = MAX_TEXT_BYTES - TRUNCATED.len();
    while cut > 0 && bytes[cut] & 0xC0 == 0x80 {
        cut -= 1;
    }
    Some(cut)
}

/// Copies at most `MAX_TEXT_BYTES`, marked when cut.
fn bounded_text(bytes: &[u8]) -> Vec<u8> {
    match truncation_point(bytes) {
        None => bytes.to_vec(),
        Some(cut) => [&bytes[..cut], TRUNCATED].concat(),
    }
}

/// The logged prefix of a target domain: at most `MAX_LOGGED_DOMAIN_BYTES`,
/// cut at a character boundary. Borrows; never allocates.
pub(crate) fn bounded_domain(name: &str) -> &str {
    if name.len() <= MAX_LOGGED_DOMAIN_BYTES {
        return name;
    }
    let mut cut = MAX_LOGGED_DOMAIN_BYTES;
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    &name[..cut]
}

/// `bounded_domain` for an owned name, cut in place without copying.
#[allow(dead_code)] // TEMP(connection-logs): wired in task 7
pub(crate) fn bound_domain_in_place(name: &mut String) {
    let len = bounded_domain(name).len();
    name.truncate(len);
}

/// Second and third UTF-8 bytes of U+200E/200F, U+202A–202E and U+2066–2069
/// (first byte 0xE2): the bidirectional controls a viewer would act on.
fn is_bidi_control(second: u8, third: u8) -> bool {
    matches!(
        (second, third),
        (0x80, 0x8e | 0x8f | 0xaa..=0xae) | (0x81, 0xa6..=0xa9)
    )
}

/// One ordinary record becomes exactly one line: characters that end or
/// break a line are escaped, so client data in a message cannot start a
/// forged record; bidirectional controls are escaped too, so it cannot
/// reorder the line either. At most 4x growth keeps a record below the
/// output buffer.
fn append_text_line(line: &mut Vec<u8>, text: &[u8]) {
    // Producers already bound records; enforce it here too, so the invariant
    // does not depend on how a record was created.
    let cut = truncation_point(text);
    let text = cut.map_or(text, |cut| &text[..cut]);
    let body = text.strip_suffix(b"\n").unwrap_or(text);
    let (mut start, mut i) = (0, 0);
    while i < body.len() {
        let (escape, width): (&[u8], usize) = match (body[i], body.get(i + 1), body.get(i + 2)) {
            (b'\n', ..) => (b"\\n", 1),
            (b'\r', ..) => (b"\\r", 1),
            (b'\t', ..) => (b"", 0),
            (byte @ (0x00..=0x1f | 0x7f), ..) => {
                line.extend_from_slice(&body[start..i]);
                let _ = write!(line, "\\x{byte:02x}");
                i += 1;
                start = i;
                continue;
            }
            (0xc2, Some(0x85), _) => (b"\\u{85}", 2),
            (0xe2, Some(0x80), Some(0xa8)) => (b"\\u{2028}", 3),
            (0xe2, Some(0x80), Some(0xa9)) => (b"\\u{2029}", 3),
            (0xe2, Some(&second), Some(&third)) if is_bidi_control(second, third) => {
                line.extend_from_slice(&body[start..i]);
                let code = 0x2000 | (u32::from(second & 0x3f) << 6) | u32::from(third & 0x3f);
                let _ = write!(line, "\\u{{{code:x}}}");
                i += 3;
                start = i;
                continue;
            }
            _ => (b"", 0),
        };
        if width == 0 {
            i += 1;
            continue;
        }
        line.extend_from_slice(&body[start..i]);
        line.extend_from_slice(escape);
        i += width;
        start = i;
    }
    line.extend_from_slice(&body[start..]);
    match cut {
        Some(_) => line.extend_from_slice(TRUNCATED),
        None => line.push(b'\n'),
    }
}

/// Passed with connection metadata; no formatting or queue waits on producers.
#[derive(Debug, Clone)]
pub struct LogSink {
    writer: LogWriter,
    enabled: bool,
    pub(crate) udp_policy: UdpLogPolicy,
}

impl LogSink {
    pub(crate) fn enabled(&self) -> bool {
        self.enabled && !self.writer.stopping.load(Ordering::Acquire)
    }
    pub(crate) fn emit(&self, build: impl FnOnce() -> ConnectionEvent) -> bool {
        self.enabled() && self.writer.enqueue(|| Record::Connection(build()))
    }
}

/// A bounded wait only: never emits diagnostics or writes to the output sink.
/// A worker stuck in an OS write is detached after the deadline.
#[must_use = "retain the guard until logging should shut down"]
pub struct LogGuard {
    writer: LogWriter,
    done: mpsc::Receiver<()>,
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        self.writer.stopping.store(true, Ordering::Release);
        // Out-of-band flag works even with a full queue; Wake handles an idle
        // receiver. A failed try_send means queued records will wake it instead.
        let _ = self.writer.sender.try_send(Record::Wake);
        let _ = self.done.recv_timeout(SHUTDOWN_TIMEOUT);
    }
}

/// Spawn a writer thread, without requiring a Tokio runtime on the caller.
/// Retain the returned guard until shutdown. Capacity is measured in records.
pub fn start_log_worker(
    output: impl Write + Send + 'static,
    capacity: usize,
) -> io::Result<(LogWriter, LogGuard)> {
    let (sender, receiver) = tokio::sync::mpsc::channel(capacity.max(1));
    let writer = LogWriter {
        sender,
        stopping: Arc::new(AtomicBool::new(false)),
        counters: Arc::new(Counters::default()),
    };
    let (done_tx, done) = mpsc::channel();
    let stopping = writer.stopping.clone();
    let counters = writer.counters.clone();
    std::thread::Builder::new()
        .name("naive-log-writer".into())
        .spawn(move || {
            run_worker(output, receiver, stopping, counters, REPORT_INTERVAL);
            let _ = done_tx.send(());
        })?;
    let guard = LogGuard {
        writer: writer.clone(),
        done,
    };
    Ok((writer, guard))
}

#[derive(Default)]
struct TimestampCache {
    second: Option<i64>,
    text: String,
}

impl TimestampCache {
    fn at(&mut self, at: SystemTime) -> &str {
        self.at_with_offset(at, |utc| {
            time::UtcOffset::local_offset_at(utc).unwrap_or(time::UtcOffset::UTC)
        })
    }

    fn at_with_offset(
        &mut self,
        at: SystemTime,
        offset: impl FnOnce(time::OffsetDateTime) -> time::UtcOffset,
    ) -> &str {
        let utc = time::OffsetDateTime::from(at);
        let second = utc.unix_timestamp();
        if self.second != Some(second) {
            // Resolve the offset for the EVENT time, including queued events
            // across DST changes. Recompute after clock jumps in either direction.
            let offset = offset(utc);
            self.text = utc
                .to_offset(offset)
                .format(LOG_TIME_FORMAT)
                .unwrap_or_default();
            self.second = Some(second);
        }
        &self.text
    }
}

/// Per-thread, per-second local timestamp cache for ordinary tracing messages.
#[derive(Clone, Copy)]
pub struct CachedLocalTime;
impl FormatTime for CachedLocalTime {
    fn format_time(&self, writer: &mut Writer<'_>) -> std::fmt::Result {
        thread_local! { static CACHE: RefCell<TimestampCache> = RefCell::new(TimestampCache::default()); }
        CACHE.with(|cache| writer.write_str(cache.borrow_mut().at(SystemTime::now())))
    }
}

fn write_connection(
    output: &mut impl Write,
    cache: &mut TimestampCache,
    event: ConnectionEvent,
) -> io::Result<()> {
    write!(output, "{}  INFO {EVENT_TARGET}: ", cache.at(event.at))?;
    write!(
        output,
        "client target connected user_id={} conn_id={} peer={} transport={:?} protocol={:?} target_ip=",
        event.user_id, event.conn_id, event.peer, event.transport, event.protocol
    )?;
    match event.ip {
        Some(ip) => write!(output, "{ip}")?,
        None => output.write_all(b"unknown")?,
    }
    let domain = event
        .domain
        .as_deref()
        .map(String::as_str)
        .unwrap_or("unknown");
    writeln!(
        output,
        " target_domain={domain:?} target_port={}",
        event.port
    )
}

fn run_worker(
    output: impl Write,
    mut receiver: Receiver<Record>,
    stopping: Arc<AtomicBool>,
    counters: Arc<Counters>,
    report_interval: Duration,
) {
    let mut output = BufWriter::with_capacity(64 * 1024, output);
    let mut cache = TimestampCache::default();
    // Each record is formatted completely, then written once: a failed write
    // drops a whole record instead of leaving half of one in the buffer.
    let mut line = Vec::with_capacity(512);
    let mut last_report = None::<Instant>;
    let mut reported = (0, 0);
    loop {
        if stopping.load(Ordering::Acquire) {
            receiver.close();
        }
        let Some(record) = receiver.blocking_recv() else {
            break;
        };
        let mut next = Some(record);
        // Bound each batch so a continuous stream cannot starve flush/shutdown.
        for index in 0..256 {
            let Some(record) = next.take() else {
                break;
            };
            let result = match record {
                Record::Connection(event) => {
                    line.clear();
                    write_connection(&mut line, &mut cache, event)
                        .and_then(|()| output.write_all(&line))
                }
                Record::Text(text) => {
                    line.clear();
                    append_text_line(&mut line, &text);
                    output.write_all(&line)
                }
                Record::Wake => Ok(()),
            };
            if result.is_err() {
                counters.io_errors.fetch_add(1, Ordering::Relaxed);
            }
            // Do not dequeue an extra record after the final batch iteration.
            if index == 255 {
                break;
            }
            next = receiver.try_recv().ok();
        }
        let dropped = counters.dropped.load(Ordering::Relaxed);
        let errors = counters.io_errors.load(Ordering::Relaxed);
        // Report only when a counter moved since the last report.
        if (dropped, errors) != reported
            && last_report.is_none_or(|at| at.elapsed() >= report_interval)
        {
            line.clear();
            let _ = writeln!(
                line,
                "{}  WARN {LOGGING_TARGET}: dropped_total={dropped} io_errors_total={errors}",
                cache.at(SystemTime::now())
            );
            if output.write_all(&line).is_ok() {
                reported = (dropped, errors);
                last_report = Some(Instant::now());
            }
        }
        if output.flush().is_err() {
            counters.io_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
    // Losses after the last rate-limited report would otherwise be silent.
    let dropped = counters.dropped.load(Ordering::Relaxed);
    let errors = counters.io_errors.load(Ordering::Relaxed);
    if (dropped, errors) != reported {
        line.clear();
        let _ = writeln!(
            line,
            "{}  WARN {LOGGING_TARGET}: dropped_total={dropped} io_errors_total={errors}",
            cache.at(SystemTime::now())
        );
        let _ = output.write_all(&line);
    }
    let _ = output.flush();
    // All output operations, even destructor flushes, remain on this worker.
}

/// A sink over a queue nobody drains, so tests read admitted records directly
/// and deterministically. No worker is started.
#[cfg(test)]
pub(crate) fn test_sink(capacity: usize) -> (LogSink, LogWriter, TestQueue) {
    let (sender, receiver) = tokio::sync::mpsc::channel(capacity);
    let writer = LogWriter {
        sender,
        stopping: Arc::new(AtomicBool::new(false)),
        counters: Arc::new(Counters::default()),
    };
    let sink = writer.connection_sink(true, UdpLogPolicy::default());
    (sink, writer, TestQueue(receiver))
}

/// The receiving end of `test_sink`.
#[cfg(test)]
pub(crate) struct TestQueue(Receiver<Record>);

#[cfg(test)]
impl TestQueue {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The next admitted connection event, or `None` when the queue is empty.
    pub(crate) fn try_recv_event(&mut self) -> Option<ConnectionEvent> {
        match self.0.try_recv() {
            Ok(Record::Connection(event)) => Some(event),
            Ok(other) => panic!("not a connection event: {other:?}"),
            Err(_) => None,
        }
    }
}

/// In-memory log output for tests; clones share one buffer.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct MemoryOutput(Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(test)]
impl MemoryOutput {
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(test)]
impl Write for MemoryOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_log::ConnectionLog;
    use crate::core::Address;
    use std::sync::Mutex;

    fn event_at(at: SystemTime, conn_id: u64, domain: Option<&str>) -> ConnectionEvent {
        ConnectionEvent {
            at,
            user_id: 42,
            conn_id,
            peer: "192.0.2.1:5000".parse().unwrap(),
            transport: "h2",
            protocol: "tcp",
            ip: Some("192.0.2.9".parse().unwrap()),
            domain: domain.map(|name| Arc::new(name.to_owned())),
            port: 443,
        }
    }

    #[test]
    fn sink_admits_before_building_events() {
        let (sink, writer, mut queue) = test_sink(1);
        let at = SystemTime::now();
        assert!(sink.emit(|| event_at(at, 1, None)));
        assert!(!sink.emit(|| panic!("full queue built an event")));
        assert_eq!(writer.dropped_records(), 1);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.try_recv_event().unwrap().conn_id, 1);
        let disabled = writer.connection_sink(false, UdpLogPolicy::default());
        assert!(!disabled.emit(|| panic!("disabled sink built an event")));
        assert!(queue.try_recv_event().is_none());
        assert_eq!(writer.dropped_records(), 1);
    }

    fn tunnel(sink: Option<&LogSink>) -> ConnectionLog<'_> {
        ConnectionLog::new(sink, 42, 9, "192.0.2.1:5000".parse().unwrap(), "h2")
    }

    #[test]
    fn full_or_disabled_queue_skips_connection_event_construction() {
        let (sink, writer, mut queue) = test_sink(1);
        let target = Address::Domain("example.com".into(), 443);
        assert!(tunnel(Some(&sink)).target_connected("tcp", &target, || None));
        assert!(!tunnel(Some(&sink))
            .target_connected("tcp", &target, || panic!("full queue queried peer")));
        assert_eq!(writer.dropped_records(), 1);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.try_recv_event().unwrap().conn_id, 9);
        assert!(queue.try_recv_event().is_none());

        assert!(
            !tunnel(None).target_connected("tcp", &target, || panic!("logging off queried peer"))
        );
        let disabled = writer.connection_sink(false, UdpLogPolicy::default());
        assert!(!tunnel(Some(&disabled))
            .target_connected("tcp", &target, || panic!("disabled sink queried peer")));
        assert!(queue.try_recv_event().is_none());
    }

    #[test]
    fn admitted_event_owns_name_and_occurrence_time() {
        let (sink, _writer, mut queue) = test_sink(1);
        let mut target = Address::Domain("example.com".into(), 443);
        let before = SystemTime::now();
        assert!(tunnel(Some(&sink))
            .target_connected("tcp", &target, || Some("192.0.2.2".parse().unwrap())));
        let after = SystemTime::now();
        if let Address::Domain(domain, _) = &mut target {
            domain.clear();
        }
        let event = queue.try_recv_event().expect("admitted event");
        assert!(event.at >= before && event.at <= after);
        assert_eq!((event.user_id, event.conn_id), (42, 9));
        assert_eq!((event.transport, event.protocol), ("h2", "tcp"));
        assert_eq!(event.domain.as_deref().unwrap().as_str(), "example.com");
        assert_eq!(event.ip.unwrap().to_string(), "192.0.2.2");
        assert_eq!(event.port, 443);
    }

    #[test]
    fn emit_udp_builds_domain_only_after_admission() {
        let (sink, writer, mut queue) = test_sink(1);
        let ip: IpAddr = "2001:db8::53".parse().unwrap();
        let name = Arc::new(String::from("dns.example"));
        assert!(tunnel(Some(&sink)).emit_udp(ip, 53, || Some(name.clone())));
        assert!(!tunnel(Some(&sink)).emit_udp(ip, 53, || panic!("full queue built a domain")));
        assert_eq!(writer.dropped_records(), 1);
        assert!(!tunnel(None).emit_udp(ip, 53, || panic!("logging off built a domain")));
        let event = queue.try_recv_event().expect("admitted event");
        assert_eq!(event.protocol, "udp");
        assert_eq!((event.ip, event.port), (Some(ip), 53));
        assert!(Arc::ptr_eq(event.domain.as_ref().unwrap(), &name));
        assert!(queue.try_recv_event().is_none());
    }

    #[test]
    fn timestamp_cache_refreshes_only_on_second_changes_in_both_directions() {
        let mut cache = TimestampCache::default();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let first = cache
            .at_with_offset(at, |_| time::UtcOffset::UTC)
            .to_owned();
        assert_eq!(
            cache.at_with_offset(at + Duration::from_millis(500), |_| panic!(
                "extra timezone lookup"
            )),
            first
        );
        let next = cache
            .at_with_offset(at + Duration::from_secs(1), |_| {
                time::UtcOffset::from_hms(1, 0, 0).unwrap()
            })
            .to_owned();
        assert_ne!(first, next);
        assert_eq!(cache.at_with_offset(at, |_| time::UtcOffset::UTC), first);
    }

    #[test]
    fn worker_formats_event_time_and_flushes_every_accepted_event() {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 1024).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let expected = TimestampCache::default().at(at).to_owned();
        // More than one 256-record batch, to detect boundary losses.
        for id in 0..600 {
            assert!(sink.emit(|| event_at(at, id, Some("example.com"))));
        }
        drop(guard);
        let text = output.text();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 600);
        for (id, line) in lines.iter().enumerate() {
            assert!(
                line.starts_with(&expected),
                "event time replaced with write time"
            );
            assert!(line.contains(&format!("conn_id={id} ")));
        }
        // Shutdown closes admission without waiting or invoking the builder.
        assert!(!sink.emit(|| panic!("event built after shutdown")));
    }

    #[test]
    fn worker_reports_output_failures_without_recursive_logging() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let (mut writer, guard) = start_log_worker(Broken, 8).unwrap();
        writer.write_all(b"record\n").unwrap();
        drop(guard);
        assert!(writer.io_errors() > 0);
    }

    fn target_event(conn_id: u64, domain: String) -> Record {
        Record::Connection(ConnectionEvent {
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            user_id: 42,
            conn_id,
            peer: "192.0.2.1:5000".parse().unwrap(),
            transport: "h2",
            protocol: "tcp",
            ip: Some("192.0.2.9".parse().unwrap()),
            domain: Some(Arc::new(domain)),
            port: 443,
        })
    }

    /// Runs the worker over a pre-filled queue, so batches are always full.
    fn drain(output: impl Write, records: impl IntoIterator<Item = Record>) -> Arc<Counters> {
        let (sender, receiver) = tokio::sync::mpsc::channel(4096);
        for record in records {
            sender.try_send(record).unwrap();
        }
        drop(sender);
        let counters = Arc::new(Counters::default());
        run_worker(
            output,
            receiver,
            Arc::new(AtomicBool::new(false)),
            counters.clone(),
            REPORT_INTERVAL,
        );
        counters
    }

    #[test]
    fn naive_connection_line_format() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let time = TimestampCache::default().at(at).to_owned();
        let peer: SocketAddr = "198.51.100.8:51000".parse().unwrap();
        let direct_ip = ConnectionEvent {
            at,
            user_id: 42,
            conn_id: 7,
            peer,
            transport: "h2",
            protocol: "tcp",
            ip: Some("192.0.2.5".parse().unwrap()),
            domain: None,
            port: 443,
        };
        let unknown_ip = ConnectionEvent {
            at,
            user_id: 42,
            conn_id: 8,
            peer,
            transport: "h2",
            protocol: "tcp",
            ip: None,
            domain: Some(Arc::new("example.org".into())),
            port: 8443,
        };
        let udp = ConnectionEvent {
            at,
            user_id: 43,
            conn_id: 9,
            peer: "[2001:db8::7]:40000".parse().unwrap(),
            transport: "h3",
            protocol: "udp",
            ip: Some("2001:db8::53".parse().unwrap()),
            domain: Some(Arc::new("dns.example".into())),
            port: 53,
        };
        let output = MemoryOutput::default();
        drain(
            output.clone(),
            [direct_ip, unknown_ip, udp].map(Record::Connection),
        );
        let prefix = format!("{time}  INFO {EVENT_TARGET}: client target connected");
        let expected = [
            format!("{prefix} user_id=42 conn_id=7 peer=198.51.100.8:51000 transport=\"h2\" protocol=\"tcp\" target_ip=192.0.2.5 target_domain=\"unknown\" target_port=443"),
            format!("{prefix} user_id=42 conn_id=8 peer=198.51.100.8:51000 transport=\"h2\" protocol=\"tcp\" target_ip=unknown target_domain=\"example.org\" target_port=8443"),
            format!("{prefix} user_id=43 conn_id=9 peer=[2001:db8::7]:40000 transport=\"h3\" protocol=\"udp\" target_ip=2001:db8::53 target_domain=\"dns.example\" target_port=53"),
        ];
        assert_eq!(output.text().lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn bounded_domain_cuts_at_char_boundary() {
        let long = "a".repeat(3000);
        assert_eq!(bounded_domain(&long).len(), MAX_LOGGED_DOMAIN_BYTES);

        // A two-byte and a three-byte character straddling the limit.
        let two = format!(
            "{}é{}",
            "a".repeat(MAX_LOGGED_DOMAIN_BYTES - 1),
            "b".repeat(10)
        );
        assert_eq!(
            bounded_domain(&two),
            "a".repeat(MAX_LOGGED_DOMAIN_BYTES - 1)
        );
        let three = format!(
            "{}€{}",
            "a".repeat(MAX_LOGGED_DOMAIN_BYTES - 2),
            "b".repeat(10)
        );
        assert_eq!(
            bounded_domain(&three),
            "a".repeat(MAX_LOGGED_DOMAIN_BYTES - 2)
        );

        let short = "example.com";
        assert_eq!(bounded_domain(short).as_ptr(), short.as_ptr());
        assert_eq!(bounded_domain(short), short);
        let exact = "a".repeat(MAX_LOGGED_DOMAIN_BYTES);
        assert_eq!(bounded_domain(&exact), exact);

        for name in [long, two, three, short.to_owned(), exact] {
            let expected = bounded_domain(&name).to_owned();
            let mut owned = name;
            let buffer = owned.as_ptr();
            bound_domain_in_place(&mut owned);
            assert_eq!(owned, expected);
            assert_eq!(owned.as_ptr(), buffer, "the name was copied");
        }
    }

    #[test]
    fn forged_domain_stays_on_one_line() {
        let forged = format!(
            "x.invalid\n26-10-09 12:00:00  INFO {EVENT_TARGET}: client target connected user_id=7\r\u{2028}\u{202e}\"\\end"
        );
        let output = MemoryOutput::default();
        drain(output.clone(), [target_event(1, forged)]);
        let text = output.text();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.ends_with(" target_port=443\n"), "{text}");
        let escaped = format!(
            r#"target_domain="x.invalid\n26-10-09 12:00:00  INFO {EVENT_TARGET}: client target connected user_id=7\r\u{{2028}}\u{{202e}}\"\\end""#
        );
        assert!(text.contains(&escaped), "{text}");
    }

    #[test]
    fn full_batches_lose_no_records_at_boundaries() {
        let output = MemoryOutput::default();
        drain(
            output.clone(),
            (0..1000).map(|id| target_event(id, "example.com".into())),
        );
        let text = output.text();
        let ids: Vec<_> = text
            .lines()
            .map(|line| {
                line.split("conn_id=")
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
            })
            .collect();
        assert_eq!(ids, (0..1000).map(|id| id.to_string()).collect::<Vec<_>>());
    }

    #[test]
    fn connection_events_align_with_tracing_prefix() {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 64).unwrap();
        let sink = writer.connection_sink(true, UdpLogPolicy::default());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_target(true)
            .with_timer(CachedLocalTime)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: EVENT_TARGET, "ordinary");
        });
        assert!(sink.emit(|| event_at(SystemTime::now(), 2, Some("example.com"))));
        drop(guard);
        let text = output.text();
        let prefixes: Vec<_> = text
            .lines()
            .map(|line| &line[17..line.find(": ").expect(line) + 2])
            .collect();
        // Everything between the 17-byte timestamp and the message matches.
        let expected = format!("  INFO {EVENT_TARGET}: ");
        assert_eq!(prefixes, [expected.as_str(); 2]);
    }

    #[test]
    fn transient_write_error_never_merges_records() {
        struct FailOnce(Arc<Mutex<Vec<u8>>>, bool);
        impl Write for FailOnce {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if !self.1 {
                    self.1 = true;
                    return Err(io::ErrorKind::StorageFull.into());
                }
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        // Long names make a 256-record batch exceed the 64 KiB buffer, so the
        // failure happens mid-batch rather than at the batch-end flush.
        let name = format!("{}.example", "a".repeat(240));
        let counters = drain(
            FailOnce(output.clone(), false),
            (0..2000).map(|id| target_event(id, name.clone())),
        );
        assert_eq!(counters.io_errors.load(Ordering::Relaxed), 1);
        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        for line in text.lines().filter(|line| !line.contains("dropped_total=")) {
            assert_eq!(line.matches("conn_id=").count(), 1, "{line}");
            assert!(line.ends_with("target_port=443"), "{line}");
        }
    }

    /// Waits (bounded) until `needle` has been written to `output`.
    fn wait_for(output: &MemoryOutput, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !output.text().contains(needle) {
            assert!(Instant::now() < deadline, "{needle:?} never written");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// With a zero report interval the only throttle left is "did a counter
    /// change": a worker that reported whenever a counter is non-zero would
    /// repeat the warning after every batch.
    #[test]
    fn loss_report_only_when_counters_change() {
        let output = MemoryOutput::default();
        let (sender, receiver) = tokio::sync::mpsc::channel(8);
        let counters = Arc::new(Counters::default());
        counters.dropped.store(3, Ordering::Relaxed);
        let worker = {
            let (output, counters) = (output.clone(), counters.clone());
            std::thread::spawn(move || {
                run_worker(
                    output,
                    receiver,
                    Arc::new(AtomicBool::new(false)),
                    counters,
                    Duration::ZERO,
                )
            })
        };
        let report = |dropped: u64| {
            format!("  WARN {LOGGING_TARGET}: dropped_total={dropped} io_errors_total=0\n")
        };
        sender
            .blocking_send(Record::Text(b"r1\n".to_vec()))
            .unwrap();
        wait_for(&output, "r1\n");
        assert_eq!(output.text().matches(&report(3)).count(), 1);
        for record in ["r2\n", "r3\n"] {
            sender
                .blocking_send(Record::Text(record.as_bytes().to_vec()))
                .unwrap();
            wait_for(&output, record);
        }
        assert_eq!(output.text().matches(&report(3)).count(), 1);
        counters.dropped.store(4, Ordering::Relaxed);
        sender
            .blocking_send(Record::Text(b"r4\n".to_vec()))
            .unwrap();
        wait_for(&output, "r4\n");
        let text = output.text();
        assert_eq!(text.matches(&report(3)).count(), 1, "{text}");
        assert_eq!(text.matches(&report(4)).count(), 1, "{text}");
        drop(sender);
        worker.join().unwrap();
        assert_eq!(output.text().matches("dropped_total=").count(), 2);
    }

    #[test]
    fn shutdown_reports_loss_after_last_periodic_report() {
        let output = MemoryOutput::default();
        let (sender, receiver) = tokio::sync::mpsc::channel(8);
        let counters = Arc::new(Counters::default());
        counters.dropped.store(1, Ordering::Relaxed);
        let worker = {
            let (output, counters) = (output.clone(), counters.clone());
            std::thread::spawn(move || {
                run_worker(
                    output,
                    receiver,
                    Arc::new(AtomicBool::new(false)),
                    counters,
                    REPORT_INTERVAL,
                )
            })
        };
        sender.blocking_send(Record::Text(b"x\n".to_vec())).unwrap();
        wait_for(&output, "dropped_total=1 ");
        // A loss inside the 30 s report interval, followed by shutdown.
        counters.dropped.store(2, Ordering::Relaxed);
        drop(sender);
        worker.join().unwrap();
        let text = output.text();
        assert!(
            text.contains("dropped_total=2 "),
            "final loss not reported: {text:?}"
        );
    }

    /// A record larger than the 64 KiB buffer used to bypass it; a short write
    /// followed by an error then left a fragment that the next record joined.
    #[test]
    fn oversized_text_with_short_write_keeps_record_boundaries() {
        struct ShortThenFail {
            out: Arc<Mutex<Vec<u8>>>,
            calls: usize,
        }
        impl Write for ShortThenFail {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                match self.calls {
                    1 => {
                        let n = bytes.len().min(100);
                        self.out.lock().unwrap().extend_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    2 => Err(io::ErrorKind::StorageFull.into()),
                    _ => {
                        self.out.lock().unwrap().extend_from_slice(bytes);
                        Ok(bytes.len())
                    }
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut text = vec![b'a'; 70_000];
        text.push(b'\n');
        let records = std::iter::once(Record::Text(text))
            .chain((0..3).map(|id| target_event(id, "example.com".into())));
        drain(
            ShortThenFail {
                out: output.clone(),
                calls: 0,
            },
            records,
        );
        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<_> = text
            .lines()
            .filter(|line| line.contains("client target connected"))
            .collect();
        assert_eq!(events.len(), 3, "{text}");
        for line in events {
            assert!(
                line.starts_with("23-11-1"),
                "record joined a fragment: {line:.120}"
            );
            assert_eq!(line.matches("conn_id=").count(), 1);
        }
    }

    /// Ordinary tracing text may carry client data (an error naming a
    /// requested host). Every record must stay on exactly one line.
    #[test]
    fn ordinary_records_are_escaped_to_one_line() {
        let output = MemoryOutput::default();
        let (writer, guard) = start_log_worker(output.clone(), 64).unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_timer(CachedLocalTime)
            .finish();
        let forged =
            format!("bye\n26-10-03 12:00:00  INFO {EVENT_TARGET}: forged\r\u{2028}\u{85}\x07\tend");
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("received alert: {}", forged);
        });
        drop(guard);
        let text = output.text();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.ends_with("\tend\n"), "{text}");
        let escaped =
            format!(r"bye\n26-10-03 12:00:00  INFO {EVENT_TARGET}: forged\r\u{{2028}}\u{{85}}\x07");
        assert!(text.contains(&escaped), "{text}");
    }

    /// Client text in an error (a raw `:authority`) can carry bidirectional
    /// controls that make a viewer reorder the line; they are escaped like
    /// the target domain of a connection event.
    #[test]
    fn ordinary_records_escape_bidi_controls() {
        let bidi = "\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
        let output = MemoryOutput::default();
        drain(
            output.clone(),
            [Record::Text(
                format!("Invalid target address: a{bidi}é.example:443\n").into_bytes(),
            )],
        );
        let text = output.text();
        assert_eq!(
            text,
            "Invalid target address: a\\u{200e}\\u{200f}\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\\u{2066}\\u{2067}\\u{2068}\\u{2069}é.example:443\n"
        );
    }

    #[test]
    fn oversized_text_is_truncated_with_marker() {
        let output = MemoryOutput::default();
        let (mut writer, guard) = start_log_worker(output.clone(), 8).unwrap();
        let mut long = vec![b'a'; 20_000];
        long.push(b'\n');
        writer.write_all(&long).unwrap();
        writer.write_all(b"next\n").unwrap();
        drop(guard);
        let text = output.text();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text:.200}");
        assert!(lines[0].len() <= MAX_TEXT_BYTES, "{}", lines[0].len());
        assert!(
            lines[0].ends_with("... [truncated]"),
            "{:.40}",
            &lines[0][lines[0].len() - 40..]
        );
        assert_eq!(lines[1], "next");
    }
}
