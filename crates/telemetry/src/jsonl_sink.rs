use agy_lazy_contracts::{AgyLazyError, ErrorCode, TelemetryEvent, TelemetrySinkPort};
use chrono::{DateTime, Utc};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LOCK_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LINE_BYTES: usize = 1024 * 1024; // 1 MiB per JSONL line cap
static LOCK_SEQ: AtomicU64 = AtomicU64::new(0);
static COMPACT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exclusive RAII OS advisory lockfile guard for `<telemetry_dir>/.telemetry.lock`.
///
/// Uses `std::fs::File::try_lock()` (`flock` / `LockFileEx`) with symlink/reparse-point
/// verification before and after opening. The kernel releases the lock automatically on
/// process crash or `Drop`, eliminating stale-lock theft races.
struct TelemetryFileLock {
    file: File,
}

impl Drop for TelemetryFileLock {
    fn drop(&mut self) {
        // Never unlink the lockfile on Drop so concurrent waiters cannot race on inodes;
        // unlocking + closing the handle atomically releases the kernel lock.
        let _ = self.file.unlock();
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn verify_regular_file_target(
    path: &Path,
    label: &str,
) -> Result<Option<fs::Metadata>, AgyLazyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "refusing to use symlink, reparse-point, or non-file {label} `{}`",
                        path.display()
                    ),
                ));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to inspect {label} `{}`: {err}", path.display()),
        )),
    }
}

#[cfg(unix)]
fn unix_no_follow_flags(_read_only: bool) -> Option<i32> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        const O_NOFOLLOW: i32 = 0x0002_0000;
        const O_NONBLOCK: i32 = 0x0000_0800;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        const O_NOFOLLOW: i32 = 0x0000_8000;
        const O_NONBLOCK: i32 = 0x0000_0800;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        const O_NOFOLLOW: i32 = 0x0100;
        const O_NONBLOCK: i32 = 0x0004;
        Some(O_NOFOLLOW | O_NONBLOCK)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        ),
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        None
    }
}

fn open_regular_no_follow(
    path: &Path,
    opts: &mut OpenOptions,
    read_only: bool,
    label: &str,
) -> std::io::Result<(File, fs::Metadata)> {
    #[cfg(unix)]
    let pre_meta = {
        use std::os::unix::fs::OpenOptionsExt;
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => {
                if is_reparse_or_symlink(&m) || !m.file_type().is_file() {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to use symlink, reparse-point, or non-file {label} `{}`",
                            path.display()
                        ),
                    ));
                }
                Some(m)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        if let Some(flags) = unix_no_follow_flags(read_only) {
            opts.custom_flags(flags);
        }
        meta
    };

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let _ = read_only;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    #[cfg(not(any(unix, windows)))]
    let _ = read_only;

    let file = opts.open(path)?;
    let handle_meta = file.metadata()?;
    if is_reparse_or_symlink(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to use symlink, reparse-point, or non-file {label} `{}`",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(ref pre) = pre_meta {
            if handle_meta.dev() != pre.dev() || handle_meta.ino() != pre.ino() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing {label} `{}` whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        } else if unix_no_follow_flags(read_only).is_none() {
            let post_meta = fs::symlink_metadata(path)?;
            if is_reparse_or_symlink(&post_meta)
                || !post_meta.file_type().is_file()
                || handle_meta.dev() != post_meta.dev()
                || handle_meta.ino() != post_meta.ino()
            {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing {label} `{}` whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        }
    }

    Ok((file, handle_meta))
}

fn acquire_file_lock(lock_path: &Path) -> Result<TelemetryFileLock, AgyLazyError> {
    let start = Instant::now();
    let mut backoff_ms = 2u64;

    loop {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let (mut file, _handle_meta) =
            open_regular_no_follow(lock_path, &mut opts, false, "telemetry lockfile").map_err(
                |err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to open telemetry advisory lock `{}`: {err}",
                            lock_path.display()
                        ),
                    )
                },
            )?;

        match file.try_lock() {
            Ok(()) => {
                let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
                let marker = format!("pid={}\nseq={seq}\n", std::process::id());
                if let Err(err) = file
                    .set_len(0)
                    .and_then(|()| file.seek(SeekFrom::Start(0)))
                    .and_then(|_| file.write_all(marker.as_bytes()))
                    .and_then(|()| file.flush())
                {
                    let _ = file.unlock();
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to write telemetry lockfile `{}`: {err}",
                            lock_path.display()
                        ),
                    ));
                }
                return Ok(TelemetryFileLock { file });
            }
            Err(TryLockError::WouldBlock) => {
                if start.elapsed() >= LOCK_RETRY_TIMEOUT {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "timed out waiting for telemetry advisory lock `{}`: would block",
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(TryLockError::Error(err)) => {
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

    /// Loads telemetry events leniently, skipping malformed or truncated JSONL lines with
    /// `tracing::warn!` and returning `(events, skipped_corrupt_lines)`.
    pub fn load_events_lenient(&self) -> Result<(Vec<TelemetryEvent>, usize), AgyLazyError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                "telemetry JSONL reader mutex poisoned",
            )
        })?;

        if verify_regular_file_target(&self.path, "telemetry log")?.is_none() {
            return Ok((Vec::new(), 0));
        }

        let _file_lock = acquire_file_lock(&self.lock_path())?;
        if verify_regular_file_target(&self.path, "telemetry log")?.is_none() {
            return Ok((Vec::new(), 0));
        }
        read_events_lenient(&self.path)
    }

    /// Compacts the JSONL file atomically under the OS advisory lock when its size exceeds
    /// `max_bytes`.
    ///
    /// Retains the oldest event by timestamp (preserving the `demotion_guard_open` history span)
    /// plus the newest half of remaining events (or as many newest events as fit under `max_bytes`).
    /// Returns `Ok(true)` if compaction was performed, `Ok(false)` otherwise.
    pub fn compact_if_oversized(&self, max_bytes: u64) -> Result<bool, AgyLazyError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                "telemetry JSONL compaction mutex poisoned",
            )
        })?;

        let Some(pre_meta) = verify_regular_file_target(&self.path, "telemetry log")? else {
            return Ok(false);
        };
        if pre_meta.len() <= max_bytes {
            return Ok(false);
        }

        let _file_lock = acquire_file_lock(&self.lock_path())?;

        let mut opts = OpenOptions::new();
        opts.read(true);
        let (file, meta) =
            match open_regular_no_follow(&self.path, &mut opts, true, "telemetry log") {
                Ok(pair) => pair,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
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
        if meta.len() <= max_bytes {
            return Ok(false);
        }

        let (events, _) = read_events_from_file(file, &self.path)?;
        let Some(lines) = build_compacted_lines(&events, max_bytes)? else {
            return Ok(false);
        };
        let compacted_bytes: u64 = lines.iter().map(|l| l.len() as u64).sum();
        if compacted_bytes >= meta.len() {
            return Ok(false);
        }

        let parent = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("telemetry.jsonl");
        let seq = COMPACT_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{base_name}.{}.{seq}.tmp", std::process::id()));

        let write_result = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut tmp_file = opts.open(&tmp_path)?;
            for line in &lines {
                tmp_file.write_all(line.as_bytes())?;
            }
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            drop(tmp_file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to atomically compact telemetry log `{}`: {err}",
                    self.path.display()
                ),
            ));
        }

        Ok(true)
    }
}

fn read_events_lenient(path: &Path) -> Result<(Vec<TelemetryEvent>, usize), AgyLazyError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let (file, _meta) = match open_regular_no_follow(path, &mut opts, true, "telemetry log") {
        Ok(pair) => pair,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(err) => {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to open telemetry log `{}`: {err}", path.display()),
            ));
        }
    };
    read_events_from_file(file, path)
}

fn read_events_from_file(
    file: File,
    path: &Path,
) -> Result<(Vec<TelemetryEvent>, usize), AgyLazyError> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut events = Vec::new();
    let mut skipped = 0usize;
    let mut line_num = 0usize;

    loop {
        buf.clear();
        let bytes_read = reader
            .by_ref()
            .take((MAX_LINE_BYTES as u64) + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read telemetry log `{}` line {}: {err}",
                        path.display(),
                        line_num + 1
                    ),
                )
            })?;
        if bytes_read == 0 {
            break;
        }
        line_num += 1;

        if buf.len() > MAX_LINE_BYTES {
            // Drain any remaining bytes of the oversized line without unbounded buffering.
            if !buf.ends_with(b"\n") {
                loop {
                    let avail = match reader.fill_buf() {
                        Ok(b) => b,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => {
                            return Err(AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to discard oversized telemetry line {} in `{}`: {err}",
                                    line_num,
                                    path.display()
                                ),
                            ));
                        }
                    };
                    if avail.is_empty() {
                        break;
                    }
                    if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
                        reader.consume(nl_pos + 1);
                        break;
                    }
                    let consume = avail.len();
                    reader.consume(consume);
                }
            }
            skipped += 1;
            tracing::warn!(
                path = %path.display(),
                line = line_num,
                max_bytes = MAX_LINE_BYTES,
                "skipping oversized telemetry JSONL line"
            );
            continue;
        }

        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(err) => {
                skipped += 1;
                tracing::warn!(
                    path = %path.display(),
                    line = line_num,
                    error = %err,
                    "skipping non-UTF-8 telemetry JSONL line"
                );
                continue;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match serde_json::from_str::<TelemetryEvent>(trimmed) {
            Ok(event) => events.push(event),
            Err(err) => {
                skipped += 1;
                tracing::warn!(
                    path = %path.display(),
                    line = line_num,
                    error = %err,
                    "skipping malformed telemetry JSONL line"
                );
            }
        }
    }

    Ok((events, skipped))
}

fn build_compacted_lines(
    events: &[TelemetryEvent],
    max_bytes: u64,
) -> Result<Option<Vec<String>>, AgyLazyError> {
    if events.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let mut oldest_idx = 0usize;
    let mut oldest_ts = event_timestamp(&events[0]);
    for (idx, ev) in events.iter().enumerate().skip(1) {
        let ts = event_timestamp(ev);
        if ts < oldest_ts {
            oldest_ts = ts;
            oldest_idx = idx;
        }
    }

    let oldest_line = serialize_jsonl_line(&events[oldest_idx])?;
    let mut used_bytes = oldest_line.len() as u64;

    // Avoid infinite rewrite loops or wiping newer events when the single oldest line exceeds max_bytes.
    if used_bytes > max_bytes {
        return Ok(None);
    }

    if events.len() == 1 {
        return Ok(Some(vec![oldest_line]));
    }

    let mut remaining: Vec<(DateTime<Utc>, usize, &TelemetryEvent)> = events
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != oldest_idx)
        .map(|(idx, ev)| (event_timestamp(ev), idx, ev))
        .collect();
    remaining.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let target_newest = remaining.len().div_ceil(2);
    let mut newest_rev = Vec::with_capacity(target_newest);
    for (_, _, ev) in remaining.iter().rev().take(target_newest) {
        let line = serialize_jsonl_line(ev)?;
        let line_len = line.len() as u64;
        if used_bytes.saturating_add(line_len) > max_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(line_len);
        newest_rev.push(line);
    }

    let mut out = Vec::with_capacity(1 + newest_rev.len());
    out.push(oldest_line);
    out.extend(newest_rev.into_iter().rev());
    Ok(Some(out))
}

fn serialize_jsonl_line(event: &TelemetryEvent) -> Result<String, AgyLazyError> {
    let mut line = serde_json::to_string(event).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to serialize telemetry event: {err}"),
        )
    })?;
    line.push('\n');
    Ok(line)
}

fn event_timestamp(event: &TelemetryEvent) -> DateTime<Utc> {
    match event {
        TelemetryEvent::Find { timestamp, .. }
        | TelemetryEvent::Inspect { timestamp, .. }
        | TelemetryEvent::Call { timestamp, .. } => *timestamp,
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

        let line = serialize_jsonl_line(event)?;
        let _file_lock = acquire_file_lock(&self.lock_path())?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let (mut file, _meta) =
            open_regular_no_follow(&self.path, &mut opts, false, "telemetry log").map_err(
                |err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to open telemetry log `{}`: {err}",
                            self.path.display()
                        ),
                    )
                },
            )?;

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
        self.load_events_lenient().map(|(events, _)| events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use tempfile::tempdir;

    #[test]
    fn concurrent_sinks_serialize_appends_without_corruption_and_keep_lockfile() {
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

        assert!(dir.path().join(".telemetry.lock").exists());
        let reader_sink = JsonlTelemetrySink::new(&log_path);
        let events = reader_sink.load_events().unwrap();
        assert_eq!(events.len(), 40);
    }

    #[test]
    fn existing_unlocked_lockfile_from_crashed_process_does_not_block_writes() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let lock_path = dir.path().join(".telemetry.lock");

        // Simulate a crashed process that left `.telemetry.lock` on disk without holding OS lock.
        fs::write(&lock_path, "pid=999999\nseq=0\n").unwrap();

        let sink = JsonlTelemetrySink::new(&log_path);
        let ev = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: "tool:os-lock-check".to_string(),
            estimated_tokens: 10,
        };
        sink.record_event(&ev).unwrap();

        let events = sink.load_events().unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn advisory_lock_rejects_non_file_and_symlink_targets() {
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join(".telemetry.lock");

        fs::create_dir_all(&lock_path).unwrap();
        let err = acquire_file_lock(&lock_path)
            .err()
            .expect("directory at lock path must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterIoError);
        fs::remove_dir(&lock_path).unwrap();

        let target = dir.path().join("real-target.txt");
        fs::write(&target, b"x").unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &lock_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &lock_path).is_ok();
        if linked {
            let sym_err = acquire_file_lock(&lock_path)
                .err()
                .expect("symlink at lock path must fail closed");
            assert_eq!(sym_err.code, ErrorCode::AdapterIoError);
        }
    }

    #[test]
    fn load_events_lenient_skips_corrupt_and_non_utf8_lines() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);

        assert_eq!(sink.load_events_lenient().unwrap(), (Vec::new(), 0));

        let ts = Utc::now();
        let ev1 = TelemetryEvent::Inspect {
            timestamp: ts,
            id: "tool:one".to_string(),
            estimated_tokens: 10,
        };
        let ev2 = TelemetryEvent::Call {
            timestamp: ts + ChronoDuration::seconds(1),
            id: "tool:two".to_string(),
            latency_ms: 5,
            spawned_cold: false,
            ok: true,
        };

        let mut raw = Vec::new();
        raw.extend_from_slice(serde_json::to_string(&ev1).unwrap().as_bytes());
        raw.extend_from_slice(b"\n{corrupt_truncated\n");
        raw.extend_from_slice(&[0xff, 0xfe, b'\n']);
        raw.extend_from_slice(b"\n   \n");
        raw.extend_from_slice(serde_json::to_string(&ev2).unwrap().as_bytes());
        raw.push(b'\n');
        fs::write(&log_path, &raw).unwrap();

        let (loaded, skipped) = sink.load_events_lenient().unwrap();
        assert_eq!(loaded, vec![ev1.clone(), ev2.clone()]);
        assert_eq!(skipped, 2);
        assert_eq!(sink.load_events().unwrap(), vec![ev1, ev2]);
    }

    #[test]
    fn compact_if_oversized_preserves_oldest_and_newest_half_under_budget() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);

        // Missing or under threshold -> false.
        assert!(!sink.compact_if_oversized(1024).unwrap());

        let base = Utc::now() - ChronoDuration::days(20);
        // Write out-of-order so timestamp selection (not line 1) is verified.
        let oldest = TelemetryEvent::Call {
            timestamp: base,
            id: "tool:oldest".to_string(),
            latency_ms: 1,
            spawned_cold: false,
            ok: true,
        };
        let mut events = Vec::new();
        for i in 1..=9 {
            events.push(TelemetryEvent::Call {
                timestamp: base + ChronoDuration::days(i),
                id: format!("tool:mid-{i}"),
                latency_ms: 1,
                spawned_cold: false,
                ok: true,
            });
        }
        sink.record_event(&events[0]).unwrap();
        sink.record_event(&oldest).unwrap();
        for ev in &events[1..] {
            sink.record_event(ev).unwrap();
        }

        let size_before = fs::metadata(&log_path).unwrap().len();
        assert!(!sink.compact_if_oversized(size_before).unwrap());

        // Set max_bytes large enough for oldest + newest half (5 of 9 remaining) < size_before.
        let line_len = serialize_jsonl_line(&oldest).unwrap().len() as u64;
        let max_bytes = (line_len * 6) + 64;
        assert!(size_before > max_bytes);

        assert!(sink.compact_if_oversized(max_bytes).unwrap());
        let size_after = fs::metadata(&log_path).unwrap().len();
        assert!(size_after <= max_bytes);

        let (kept, skipped) = sink.load_events_lenient().unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(kept.len(), 6);
        assert_eq!(kept[0], oldest);
        assert_eq!(kept[1..], events[4..9]);

        // Even tighter cap: oldest + as many newest events as fit under max_bytes.
        let tight_max = (line_len * 3) + 10;
        assert!(sink.compact_if_oversized(tight_max).unwrap());
        assert!(fs::metadata(&log_path).unwrap().len() <= tight_max);
        let (tight_kept, _) = sink.load_events_lenient().unwrap();
        assert_eq!(tight_kept[0], oldest);
        assert_eq!(tight_kept.len(), 3);
        assert_eq!(tight_kept[1..], events[7..9]);
    }

    #[test]
    fn telemetry_log_rejects_non_file_and_symlink_targets() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);

        // Directory at telemetry.jsonl must be rejected by both read and compaction.
        fs::create_dir_all(&log_path).unwrap();
        assert_eq!(
            sink.load_events_lenient().unwrap_err().code,
            ErrorCode::AdapterIoError
        );
        assert_eq!(
            sink.compact_if_oversized(0).unwrap_err().code,
            ErrorCode::AdapterIoError
        );
        fs::remove_dir(&log_path).unwrap();

        // Symlink at telemetry.jsonl must be rejected without following it.
        let target = dir.path().join("real-telemetry.jsonl");
        let ev = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: "tool:target".to_string(),
            estimated_tokens: 10,
        };
        fs::write(&target, serialize_jsonl_line(&ev).unwrap()).unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &log_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &log_path).is_ok();
        if linked {
            assert_eq!(
                sink.load_events_lenient().unwrap_err().code,
                ErrorCode::AdapterIoError
            );
            assert_eq!(
                sink.compact_if_oversized(0).unwrap_err().code,
                ErrorCode::AdapterIoError
            );
        }
    }

    #[test]
    fn record_event_rejects_non_file_and_symlink_targets() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);
        let ev = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: "tool:x".to_string(),
            estimated_tokens: 1,
        };

        fs::create_dir_all(&log_path).unwrap();
        assert_eq!(
            sink.record_event(&ev).unwrap_err().code,
            ErrorCode::AdapterIoError
        );
        fs::remove_dir(&log_path).unwrap();

        let target = dir.path().join("real-target.jsonl");
        fs::write(&target, b"").unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &log_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &log_path).is_ok();
        if linked {
            assert_eq!(
                sink.record_event(&ev).unwrap_err().code,
                ErrorCode::AdapterIoError
            );
            assert!(fs::read(&target).unwrap().is_empty());
        }
    }

    #[test]
    fn read_events_lenient_caps_oversized_lines_and_continues() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);

        let ev = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: "tool:after-huge".to_string(),
            estimated_tokens: 7,
        };
        let mut raw = vec![b'x'; MAX_LINE_BYTES + 2048];
        raw.push(b'\n');
        raw.extend_from_slice(serialize_jsonl_line(&ev).unwrap().as_bytes());
        fs::write(&log_path, &raw).unwrap();

        let (loaded, skipped) = sink.load_events_lenient().unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(loaded, vec![ev]);
    }

    #[test]
    fn compact_if_oversized_does_not_loop_or_wipe_when_oldest_exceeds_max_bytes() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("telemetry.jsonl");
        let sink = JsonlTelemetrySink::new(&log_path);

        let base = Utc::now() - ChronoDuration::days(10);
        let huge_oldest = TelemetryEvent::Inspect {
            timestamp: base,
            id: format!("tool:{}", "a".repeat(300)),
            estimated_tokens: 1,
        };
        let newer = TelemetryEvent::Inspect {
            timestamp: base + ChronoDuration::days(1),
            id: "tool:newer".to_string(),
            estimated_tokens: 2,
        };
        sink.record_event(&huge_oldest).unwrap();
        sink.record_event(&newer).unwrap();

        let oldest_len = serialize_jsonl_line(&huge_oldest).unwrap().len() as u64;
        assert!(oldest_len > 100);
        assert!(!sink.compact_if_oversized(100).unwrap());

        let (kept, skipped) = sink.load_events_lenient().unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(kept, vec![huge_oldest, newer]);
    }
}
