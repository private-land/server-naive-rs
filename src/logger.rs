use crate::logging::{self, CachedLocalTime, LogGuard, LogSink, LogWriter, UdpLogPolicy};
use std::io;
use std::str::FromStr;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl FromStr for LogLevel {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "trace" => Ok(LogLevel::Trace),
            "debug" => Ok(LogLevel::Debug),
            "info" => Ok(LogLevel::Info),
            "warn" => Ok(LogLevel::Warn),
            "error" => Ok(LogLevel::Error),
            _ => Err(()),
        }
    }
}

impl LogLevel {
    pub fn to_level_filter(self) -> LevelFilter {
        match self {
            LogLevel::Trace => LevelFilter::TRACE,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Error => LevelFilter::ERROR,
        }
    }
}

/// Keeps the log worker alive. Retain it until `main` returns: dropping it
/// stops admission and waits (at most one second) for queued records.
pub struct LoggerGuard {
    _worker: LogGuard,
    connection_sink: Option<LogSink>,
}

impl LoggerGuard {
    /// `None` when INFO is disabled, so tunnels carry no log handle at all.
    #[allow(dead_code)] // TEMP(connection-logs): wired in task 4
    pub fn connection_sink(&self) -> Option<LogSink> {
        self.connection_sink.clone()
    }
}

fn connection_sink_for(
    level: LogLevel,
    writer: &LogWriter,
    udp_policy: UdpLogPolicy,
) -> Option<LogSink> {
    (level.to_level_filter() >= LevelFilter::INFO).then(|| writer.connection_sink(true, udp_policy))
}

pub fn init_logger(log_level_str: &str, udp_policy: UdpLogPolicy) -> io::Result<LoggerGuard> {
    let level = LogLevel::from_str(log_level_str).unwrap_or_default();
    let (writer, worker) =
        logging::start_log_worker(std::io::stdout(), logging::LOG_QUEUE_CAPACITY)?;
    let connection_sink = connection_sink_for(level, &writer, udp_policy);
    // `Targets` matches by prefix: "server" also covers the production
    // binary's own targets (`server_naive_agent::*`). Every other target
    // (dependencies: pingora, quiche, panel_core, acl-engine, ...) follows
    // log_mode too, but never below info: their debug output would crowd
    // this crate's lines out of the bounded log queue.
    let filter = tracing_subscriber::filter::Targets::new()
        .with_targets(vec![
            ("server_naive_rs", level.to_level_filter()),
            ("server", level.to_level_filter()),
        ])
        .with_default(level.to_level_filter().min(LevelFilter::INFO));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .with_timer(CachedLocalTime),
        )
        .init();
    Ok(LoggerGuard {
        _worker: worker,
        connection_sink,
    })
}

pub mod log {
    pub use tracing::{debug, error, info, warn};

    pub fn connection(addr: std::net::SocketAddr, event: &str) {
        debug!(peer = %addr, event = event, "Connection");
    }

    pub fn authentication(addr: std::net::SocketAddr, success: bool) {
        if success {
            debug!(peer = %addr, "Authentication successful");
        } else {
            debug!(peer = %addr, "Authentication failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    fn background_writer(
        writer: impl Write + Send + 'static,
        capacity: usize,
    ) -> (LogWriter, LogGuard) {
        logging::start_log_worker(writer, capacity).unwrap()
    }

    struct GatedWriter {
        output: Arc<Mutex<Vec<u8>>>,
        entered: mpsc::Sender<std::thread::ThreadId>,
        release: Option<mpsc::Receiver<()>>,
    }

    impl Write for GatedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(release) = self.release.take() {
                self.entered.send(std::thread::current().id()).unwrap();
                release.recv().unwrap();
            }
            self.output.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_stalled_log_output_does_not_block_producers() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (mut writer, guard) = background_writer(
            GatedWriter {
                output: output.clone(),
                entered: entered_tx,
                release: Some(release_rx),
            },
            2,
        );
        writer.write_all(b"first\n").unwrap();
        let worker_id = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_ne!(worker_id, std::thread::current().id());
        let dropped = writer.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let producer = std::thread::spawn(move || {
            for _ in 0..10_002 {
                writer.write_all(b"burst\n").unwrap();
            }
            done_tx.send(()).unwrap();
        });
        // The sink is still blocked. A blocking queue would never finish here.
        let result = done_rx.recv_timeout(Duration::from_secs(3));
        let dropped_while_blocked = dropped.dropped_records();
        // Always release before asserting, so regressions cannot strand threads.
        release_tx.send(()).unwrap();
        producer.join().unwrap();
        drop(guard);
        assert!(result.is_ok(), "log producers waited for the output sink");
        assert_eq!(dropped_while_blocked, 10_000);
        assert!(output.lock().unwrap().starts_with(b"first\nburst\nburst\n"));
    }

    #[test]
    fn test_background_writer_flushes_accepted_records_on_shutdown() {
        #[derive(Clone)]
        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        let (mut writer, guard) = background_writer(SharedWriter(output.clone()), 128);
        for _ in 0..100 {
            writer.write_all(b"record\n").unwrap();
        }
        assert_eq!(writer.dropped_records(), 0);
        drop(guard);
        assert_eq!(*output.lock().unwrap(), b"record\n".repeat(100));
    }

    /// The parent never reads the child's stdout pipe: the child fills it,
    /// queues more, and must still get through shutdown within the deadline.
    #[test]
    fn test_shutdown_returns_with_unread_stdout() {
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logger::tests::stalled_stdout_child",
                "--ignored",
                "--nocapture",
            ])
            .env("NAIVE_LOG_SHUTDOWN_PROBE", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("shutdown hung while stdout remained unread");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[ignore = "subprocess fixture for unread stdout shutdown"]
    fn stalled_stdout_child() {
        if std::env::var_os("NAIVE_LOG_SHUTDOWN_PROBE").is_none() {
            return;
        }
        let (mut writer, guard) = background_writer(std::io::stdout(), 8192);
        for _ in 0..1024 {
            writer.write_all(&[b'x'; 1024]).unwrap();
        }
        std::thread::sleep(Duration::from_millis(200));
        for _ in 0..16384 {
            writer.write_all(b"queued\n").unwrap();
        }
        assert!(writer.dropped_records() > 0);
        drop(guard);
        // Avoid the test harness itself writing to the deliberately stalled pipe.
        std::process::exit(0);
    }

    /// One event per probe in `log_filter_child`, in its order.
    const FILTER_PROBES: [&str; 10] = [
        "dependency error",
        "dependency warn",
        "dependency info",
        "dependency debug",
        "lib crate error",
        "lib crate info",
        "lib crate debug",
        "bin crate error",
        "bin crate info",
        "bin crate debug",
    ];

    /// Dependency targets (pingora, quiche, panel_core, acl-engine, ...)
    /// follow log_mode instead of staying at INFO, so `error` silences their
    /// info lines; above info they stay at info. This crate's targets follow
    /// log_mode under both names: `server_naive_rs` (lib builds) and
    /// `server_naive_agent` (the production binary).
    #[test]
    fn test_dependency_targets_follow_log_mode() {
        use std::io::Read;
        use std::process::{Command, Stdio};
        const DEPENDENCY_UP_TO_INFO: [&str; 3] =
            ["dependency error", "dependency warn", "dependency info"];
        for (mode, expected) in [
            (
                "error",
                &["dependency error", "lib crate error", "bin crate error"][..],
            ),
            (
                "warn",
                &[
                    "dependency error",
                    "dependency warn",
                    "lib crate error",
                    "bin crate error",
                ],
            ),
            (
                "info",
                &[
                    DEPENDENCY_UP_TO_INFO[0],
                    DEPENDENCY_UP_TO_INFO[1],
                    DEPENDENCY_UP_TO_INFO[2],
                    "lib crate error",
                    "lib crate info",
                    "bin crate error",
                    "bin crate info",
                ],
            ),
            (
                "debug",
                &[
                    DEPENDENCY_UP_TO_INFO[0],
                    DEPENDENCY_UP_TO_INFO[1],
                    DEPENDENCY_UP_TO_INFO[2],
                    "lib crate error",
                    "lib crate info",
                    "lib crate debug",
                    "bin crate error",
                    "bin crate info",
                    "bin crate debug",
                ],
            ),
        ] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "logger::tests::log_filter_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NAIVE_LOG_FILTER_PROBE", mode)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("log_mode={mode}: the probe did not exit");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(status.success(), "log_mode={mode}: {status}");
            let mut output = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            let logged: Vec<&str> = FILTER_PROBES
                .into_iter()
                .filter(|probe| output.contains(&format!("probe: {probe}\n")))
                .collect();
            assert_eq!(logged, expected, "log_mode={mode}:\n{output}");
        }
    }

    #[test]
    #[ignore = "subprocess fixture for the log filter"]
    fn log_filter_child() {
        let Some(mode) = std::env::var_os("NAIVE_LOG_FILTER_PROBE") else {
            return;
        };
        let guard = init_logger(mode.to_str().unwrap(), UdpLogPolicy::default()).unwrap();
        tracing::error!(target: "panel_core::tasks", "probe: dependency error");
        tracing::warn!(target: "quinn_proto::connection", "probe: dependency warn");
        tracing::info!(target: "acl_engine_rs", "probe: dependency info");
        tracing::debug!(target: "h3::client", "probe: dependency debug");
        tracing::error!(target: "server_naive_rs::handler", "probe: lib crate error");
        tracing::info!(target: "server_naive_rs::handler", "probe: lib crate info");
        tracing::debug!(target: "server_naive_rs::handler", "probe: lib crate debug");
        tracing::error!(target: "server_naive_agent::handler", "probe: bin crate error");
        tracing::info!(target: "server_naive_agent::handler", "probe: bin crate info");
        tracing::debug!(target: "server_naive_agent::handler", "probe: bin crate debug");
        drop(guard);
        std::process::exit(0);
    }

    #[test]
    fn test_connection_sink_only_when_info_enabled() {
        let (writer, _guard) = background_writer(std::io::sink(), 8);
        for (level, enabled) in [
            (LogLevel::Error, false),
            (LogLevel::Warn, false),
            (LogLevel::Info, true),
            (LogLevel::Debug, true),
            (LogLevel::Trace, true),
        ] {
            let sink = connection_sink_for(level, &writer, UdpLogPolicy::default());
            assert_eq!(sink.is_some(), enabled, "{level:?}");
        }
    }

    #[test]
    fn test_log_level_from_str_valid() {
        assert_eq!(LogLevel::from_str("trace"), Ok(LogLevel::Trace));
        assert_eq!(LogLevel::from_str("debug"), Ok(LogLevel::Debug));
        assert_eq!(LogLevel::from_str("info"), Ok(LogLevel::Info));
        assert_eq!(LogLevel::from_str("warn"), Ok(LogLevel::Warn));
        assert_eq!(LogLevel::from_str("error"), Ok(LogLevel::Error));
    }

    #[test]
    fn test_log_level_from_str_case_insensitive() {
        assert_eq!(LogLevel::from_str("TRACE"), Ok(LogLevel::Trace));
        assert_eq!(LogLevel::from_str("DEBUG"), Ok(LogLevel::Debug));
        assert_eq!(LogLevel::from_str("INFO"), Ok(LogLevel::Info));
    }

    #[test]
    fn test_log_level_from_str_invalid() {
        assert!(LogLevel::from_str("invalid").is_err());
        assert!(LogLevel::from_str("").is_err());
    }

    #[test]
    fn test_log_level_default() {
        assert_eq!(LogLevel::default(), LogLevel::Info);
    }
}
