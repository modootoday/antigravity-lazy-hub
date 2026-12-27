use agy_lazy_contracts::{AgyLazyError, ErrorCode, TelemetryEvent, TelemetrySinkPort};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LOCK_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_STALE_AGE: Duration = Duration::from_secs(30);

struct TelemetryFileLock {
    lock_path: PathBuf,
}

impl Drop for TelemetryFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn acquire_file_lock(lock_path: &Path) -> Result<TelemetryFileLock, AgyLazyError> {
    let start = Instant::now();
    let mut backoff = Duration::from_millis(2);
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(TelemetryFileLock {
                    lock_path: lock_path.to_path_buf(),
                });
            }
            Err(err)
                if err.kind() == ErrorKind::AlreadyExists
                    || (cfg!(windows) && err.kind() == ErrorKind::PermissionDenied) =>
            {
                if err.kind() == ErrorKind::AlreadyExists {
                    if let Ok(meta) = fs::metadata(lock_path) {
                        if let Ok(modified) = meta.modified() {
                            if let Ok(age) = modified.elapsed() {
                                if age > LOCK_STALE_AGE {
                                    let _ = fs::remove_file(lock_path);
                                    continue;
                                }
                            }
                        }
                    }
                }
                if start.elapsed() >= LOCK_RETRY_TIMEOUT {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "timed out waiting for telemetry advisory lock `{}`: {err}",
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to acquire telemetry advisory lock `{}`: {err}",
                        lock_path.display()
                    ),
                ));
            }
        }
    }
}

/// Thread-safe JSONL append reporter implementing [`TelemetrySinkPort`].
pub struct JsonlTelemetrySink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlTelemetrySink {
    /// Creates a sink targeting `path` (parent directories are created lazily on write).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    /// Returns the backing JSONL file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(".telemetry.lock"),
            _ => PathBuf::from(".telemetry.lock"),
        }
    }
}

impl TelemetrySinkPort for JsonlTelemetrySink {
    fn record_event(&self, event: &TelemetryEvent) -> Result<(), AgyLazyError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                "telemetry JSONL writer mutex poisoned",
            )
        })?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to create telemetry directory `{}`: {err}",
                            parent.display()
                        ),
                    )
                })?;
            }
        }

        let mut line = serde_json::to_string(event).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("failed to serialize telemetry event: {err}"),
            )
        })?;
        line.push('\n');

        let _file_lock = acquire_file_lock(&self.lock_path())?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to open telemetry log `{}`: {err}",
                        self.path.display()
                    ),
                )
            })?;

        file.write_all(line.as_bytes()).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to append telemetry event to `{}`: {err}",
                    self.path.display()
                ),
            )
        })?;
        file.flush().map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to flush telemetry log `{}`: {err}",
                    self.path.display()
                ),
            )
        })?;

        Ok(())
    }

    fn load_events(&self) -> Result<Vec<TelemetryEvent>, AgyLazyError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                "telemetry JSONL reader mutex poisoned",
            )
        })?;

        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to open telemetry log `{}`: {err}",
                        self.path.display()
                    ),
                ));
            }
        };

        let reader = BufReader::new(file);
        let mut events = Vec::new();
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read telemetry log `{}` line {}: {err}",
                        self.path.display(),
                        line_idx + 1
                    ),
                )
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: TelemetryEvent = serde_json::from_str(trimmed).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::SchemaInvalid,
                    format!(
                        "invalid telemetry JSONL entry in `{}` line {}: {err}",
                        self.path.display(),
                        line_idx + 1
                    ),
                )
            })?;
            events.push(event);
        }

        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::time::SystemTime;
    use tempfile::tempdir;

    #[test]
    fn concurrent_sinks_serialize_appends_without_corruption_and_release_lock() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");

        std::thread::scope(|scope| {
            for worker in 0..4 {
                let path = log_path.clone();
                scope.spawn(move || {
                    let sink = JsonlTelemetrySink::new(path);
                    for i in 0..10 {
                        let ev = TelemetryEvent::Inspect {
                            timestamp: Utc::now(),
                            id: format!("tool:{worker}:{i}"),
                            estimated_tokens: 42,
                        };
                        sink.record_event(&ev).unwrap();
                    }
                });
            }
        });

        assert!(!dir.path().join(".telemetry.lock").exists());
        let reader_sink = JsonlTelemetrySink::new(&log_path);
        let events = reader_sink.load_events().unwrap();
        assert_eq!(events.len(), 40);
    }

    #[test]
    fn stale_advisory_lock_is_reclaimed_automatically() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let lock_path = dir.path().join(".telemetry.lock");

        let lock_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        lock_file
            .set_modified(SystemTime::now() - Duration::from_secs(60))
            .unwrap();
        drop(lock_file);

        let sink = JsonlTelemetrySink::new(&log_path);
        let ev = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: "tool:stale-check".to_string(),
            estimated_tokens: 10,
        };
        sink.record_event(&ev).unwrap();

        assert!(!lock_path.exists());
        let events = sink.load_events().unwrap();
        assert_eq!(events.len(), 1);
    }
}
