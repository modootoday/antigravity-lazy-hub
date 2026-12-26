use agy_lazy_contracts::{AgyLazyError, ErrorCode, TelemetryEvent, TelemetrySinkPort};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
