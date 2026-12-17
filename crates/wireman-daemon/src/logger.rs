//! Tiny `log` backend: writes to stderr (captured by journald / launchd /
//! the Windows service log file) and keeps the last lines in memory for
//! `Request::Logs { id: None }`.

use std::io::Write;
use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::util::{Ring, fmt_utc, now_unix};

const DAEMON_LOG_LINES: usize = 500;

static RING: Mutex<Option<Ring>> = Mutex::new(None);

struct Logger;

static LOGGER: Logger = Logger;

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        // Third-party crates are chatty at debug level; keep them at info
        // unless trace is requested.
        let ours = record.target().starts_with("wireman");
        if !ours && record.level() > Level::Info && log::max_level() < LevelFilter::Trace {
            return;
        }
        let line = format!("{} {:<5} {}: {}", fmt_utc(now_unix()), record.level(), record.target(), record.args());
        let _ = writeln!(std::io::stderr().lock(), "{line}");
        if let Ok(mut g) = RING.lock() {
            g.get_or_insert_with(|| Ring::new(DAEMON_LOG_LINES)).push(line);
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

/// Install the logger (idempotent).
pub fn init(level: &str) {
    let _ = log::set_logger(&LOGGER);
    set_level(level);
}

pub fn parse_level(level: &str) -> LevelFilter {
    match level.trim().to_ascii_lowercase().as_str() {
        "off" => LevelFilter::Off,
        "error" => LevelFilter::Error,
        "warn" | "warning" => LevelFilter::Warn,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Info,
    }
}

pub fn set_level(level: &str) {
    log::set_max_level(parse_level(level));
}

/// Last `max` daemon log lines.
pub fn tail(max: usize) -> Vec<String> {
    RING.lock().ok().and_then(|g| g.as_ref().map(|r| r.tail(max))).unwrap_or_default()
}
