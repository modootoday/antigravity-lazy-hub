use agy_lazy_contracts::{AgyLazyError, ErrorCode};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_LOCK_FILENAME: &str = ".snapshot.lock";
static LOCK_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn unix_no_follow_flags() -> Option<i32> {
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

#[cfg(unix)]
fn is_eloop(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        err.raw_os_error() == Some(ELOOP)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = err;
        false
    }
}

/// Exclusive RAII OS advisory lockfile guard for `<snapshot_dir>/.snapshot.lock`.
///
/// Uses `std::fs::File::try_lock()` (`flock` / `LockFileEx`) with symlink/reparse-point
/// verification before and after opening. The kernel automatically releases the lock on
/// process crash or `Drop`, eliminating stale-lock theft races.
pub struct SnapshotFileLock {
    file: File,
}

impl SnapshotFileLock {
    /// Acquires an exclusive advisory lock on `snapshot_dir/.snapshot.lock`, waiting up to `timeout`.
    pub fn acquire(snapshot_dir: &Path, timeout: Duration) -> Result<Self, AgyLazyError> {
        verify_snapshot_dir_not_symlink(snapshot_dir)?;
        fs::create_dir_all(snapshot_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create snapshot directory '{}' for locking: {err}",
                    snapshot_dir.display()
                ),
            )
        })?;
        verify_snapshot_dir_not_symlink(snapshot_dir)?;

        let lock_path = snapshot_dir.join(SNAPSHOT_LOCK_FILENAME);
        let start = Instant::now();
        let mut backoff_ms = 5u64;

        loop {
            verify_lock_target(&lock_path)?;

            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                if let Some(flags) = unix_no_follow_flags() {
                    opts.custom_flags(flags);
                }
            }
            let mut file = opts.open(&lock_path).map_err(|err| {
                #[cfg(unix)]
                if is_eloop(&err) {
                    return AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "refusing to follow symlink snapshot lockfile '{}'",
                            lock_path.display()
                        ),
                    );
                }
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to open snapshot lockfile '{}': {err}",
                        lock_path.display()
                    ),
                )
            })?;

            let post_meta = verify_lock_target(&lock_path)?.ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "snapshot lockfile '{}' disappeared after open",
                        lock_path.display()
                    ),
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let handle_meta = file.metadata().map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to stat opened snapshot lockfile '{}': {err}",
                            lock_path.display()
                        ),
                    )
                })?;
                if handle_meta.dev() != post_meta.dev() || handle_meta.ino() != post_meta.ino() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "refusing snapshot lockfile '{}' whose identity changed during open",
                            lock_path.display()
                        ),
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = post_meta;

            match file.try_lock() {
                Ok(()) => {
                    let now_ms = current_unix_ms();
                    let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
                    let marker = format!(
                        "pid={}\ntimestamp_ms={now_ms}\nseq={seq}\n",
                        std::process::id()
                    );
                    if let Err(err) = file
                        .set_len(0)
                        .and_then(|()| file.seek(SeekFrom::Start(0)))
                        .and_then(|_| file.write_all(marker.as_bytes()))
                        .and_then(|()| file.sync_all())
                    {
                        let _ = file.unlock();
                        return Err(AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed to write snapshot lockfile '{}': {err}",
                                lock_path.display()
                            ),
                        ));
                    }
                    return Ok(Self { file });
                }
                Err(TryLockError::WouldBlock) => {
                    if start.elapsed() >= timeout {
                        return Err(AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "timed out acquiring snapshot lock '{}': would block",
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
                            "failed to acquire snapshot lock '{}': {err}",
                            lock_path.display()
                        ),
                    ));
                }
            }
        }
    }
}

impl Drop for SnapshotFileLock {
    fn drop(&mut self) {
        // Never unlink the lockfile on Drop so concurrent waiters cannot race on inodes;
        // unlocking + closing the handle atomically releases the kernel lock.
        let _ = self.file.unlock();
    }
}

fn current_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub(crate) fn verify_snapshot_dir_not_symlink(snapshot_dir: &Path) -> Result<(), AgyLazyError> {
    match fs::symlink_metadata(snapshot_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "refusing to use symlink, reparse-point, or non-directory snapshot_dir '{}'",
                        snapshot_dir.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect snapshot_dir '{}': {err}",
                snapshot_dir.display()
            ),
        )),
    }
}

fn verify_lock_target(lock_path: &Path) -> Result<Option<fs::Metadata>, AgyLazyError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "refusing to use symlink, reparse-point, or non-file lockfile '{}'",
                        lock_path.display()
                    ),
                ));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to inspect lockfile '{}': {err}",
                lock_path.display()
            ),
        )),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn snapshot_file_lock_rejects_non_file_and_symlink_targets() {
        let dir = TempDir::new().unwrap();
        let snap_dir = dir.path().join("snap");
        fs::create_dir_all(&snap_dir).unwrap();

        let dir_lock = snap_dir.join(SNAPSHOT_LOCK_FILENAME);
        fs::create_dir_all(&dir_lock).unwrap();
        let err = SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(50))
            .err()
            .expect("directory at lock path must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        fs::remove_dir(&dir_lock).unwrap();

        let target = dir.path().join("real-target.txt");
        fs::write(&target, b"x").unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &dir_lock).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &dir_lock).is_ok();
        if linked {
            let sym_err = SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(50))
                .err()
                .expect("symlink at lock path must fail closed");
            assert_eq!(sym_err.code, ErrorCode::AdapterSnapshotInvalid);
        }
    }

    #[test]
    fn snapshot_file_lock_rejects_symlink_or_non_dir_snapshot_dir() {
        let dir = TempDir::new().unwrap();
        let file_as_dir = dir.path().join("not-a-dir");
        fs::write(&file_as_dir, b"x").unwrap();
        let err = SnapshotFileLock::acquire(&file_as_dir, Duration::from_millis(50))
            .err()
            .expect("file as snapshot_dir must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);

        let real_dir = dir.path().join("real-snap");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = dir.path().join("sym-snap");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&real_dir, &sym_dir).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&real_dir, &sym_dir).is_ok();
        if linked {
            let sym_err = SnapshotFileLock::acquire(&sym_dir, Duration::from_millis(50))
                .err()
                .expect("symlink snapshot_dir must fail closed");
            assert_eq!(sym_err.code, ErrorCode::AdapterSnapshotInvalid);
        }
    }
}
