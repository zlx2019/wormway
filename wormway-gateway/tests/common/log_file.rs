//! An access log in a file, with a line of JSON for each request, connection or flow.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use wormway_core::config::{AccessLogFormat, AccessLogSettings};
use wormway_core::time::LogTime;
use wormway_runtime::AccessLog;

/// How long lines may take to come.
const LIMIT: Duration = Duration::from_secs(10);

/// An access log and the file that it goes to.
pub struct LogFile {
    /// The log.
    pub log: AccessLog,
    /// The file.
    path: PathBuf,
}

impl LogFile {
    /// Opens a log in `dir`.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("access.log");
        let settings = AccessLogSettings {
            format: AccessLogFormat::Json,
            path: Some(path.clone()),
            ..AccessLogSettings::default()
        };
        let log = AccessLog::open(&settings, LogTime::default(), dir).expect("open the log");
        Self { log, path }
    }

    /// Waits until there are `count` lines, and returns them all.
    pub async fn lines(&self, count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + LIMIT;
        loop {
            self.log.close();
            let text = std::fs::read_to_string(&self.path).unwrap_or_default();
            if text.lines().count() >= count {
                let parse = |line| serde_json::from_str(line).expect("JSON");
                return text.lines().map(parse).collect();
            }
            assert!(tokio::time::Instant::now() < deadline, "{text}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
