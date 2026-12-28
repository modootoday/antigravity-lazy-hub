use agy_lazy_contracts::{
    validate_snapshot_id, AgyLazyError, ErrorCode, SnapshotEntry, SnapshotManifest, VaultLinkEntry,
    VaultSnapshotEntry,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_HISTORY_DIR: &str = "history";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates a collision-free UTC timestamp snapshot ID (`YYYYMMDDTHHMMSSmmmZ[-NN]`)
/// safe for Windows and POSIX filenames.
pub(crate) fn generate_snapshot_id(snapshot_dir: &Path, now: DateTime<Utc>) -> String {
    let base = now.format("%Y%m%dT%H%M%S%3fZ").to_string();
    let history_dir = snapshot_dir.join(SNAPSHOT_HISTORY_DIR);
    if !history_dir.join(format!("{base}.snapshot.json")).exists() {
        return base;
    }
    for seq in 1..=9999u32 {
        let candidate = format!("{base}-{seq:02}");
        if !history_dir
            .join(format!("{candidate}.snapshot.json"))
            .exists()
        {
            return candidate;
        }
    }
    format!("{base}-9999")
}

/// Computes lowercase 64-character hex SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Returns a platform-appropriate dedup/lookup key for relative paths.
/// Case-insensitive on Windows and macOS; case-preserving on Linux.
pub(crate) fn path_map_key(path: &str) -> String {
    let norm = path.replace('\\', "/");
    #[cfg(any(windows, target_os = "macos"))]
    {
        norm.to_ascii_lowercase()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        norm
    }
}

/// Verifies that no existing ancestor component or leaf under `base_dir` along
/// `relative_path` is a symlink or (on Windows) an NTFS reparse point.
pub(crate) fn verify_no_symlink_ancestors(
    base_dir: &Path,
    relative_path: &str,
) -> Result<(), AgyLazyError> {
    validate_safe_relative_path(relative_path, "relative_path")?;
    let mut cur = base_dir.to_path_buf();
    for segment in relative_path.split(['/', '\\']) {
        cur.push(segment);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                #[cfg(windows)]
                let is_link = {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    meta.file_type().is_symlink()
                        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                };
                #[cfg(not(windows))]
                let is_link = meta.file_type().is_symlink();
                if is_link {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "refusing to traverse symlink or reparse point '{}'",
                            cur.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to inspect path '{}': {err}", cur.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a `SnapshotManifest` including Windows ADS safety (`:`), NUL bytes (`\0`),
/// traversal (`..`), absolute paths, duplicate entries, and vault/link prefix collisions.
pub(crate) fn validate_manifest_strict(manifest: &SnapshotManifest) -> Result<(), AgyLazyError> {
    manifest.validate()?;
    validate_snapshot_id(&manifest.snapshot_id)?;

    let mut seen_rel: HashSet<String> = HashSet::new();
    let mut seen_backups: HashSet<String> = HashSet::new();

    for entry in &manifest.entries {
        validate_safe_relative_path(&entry.relative_path, "relative_path")?;

        let norm_rel = path_map_key(&entry.relative_path);
        if !seen_rel.insert(norm_rel) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "duplicate relative_path in snapshot manifest: '{}'",
                    entry.relative_path
                ),
            ));
        }

        if let Some(backup) = entry.backup_file.as_deref() {
            validate_safe_backup_filename(backup)?;
            let norm_backup = path_map_key(backup);
            if !seen_backups.insert(norm_backup) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate backup_file in snapshot manifest: '{backup}'"),
                ));
            }
        }
    }

    let mut seen_vault_rel: HashSet<String> = HashSet::new();
    for vault_entry in &manifest.vault_entries {
        validate_safe_relative_path(&vault_entry.relative_path, "vault_entries.relative_path")?;
        validate_safe_relative_path(&vault_entry.vault_rel_path, "vault_entries.vault_rel_path")?;

        let norm_src = path_map_key(&vault_entry.relative_path);
        if !seen_vault_rel.insert(norm_src) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "duplicate vault_entries.relative_path in snapshot manifest: '{}'",
                    vault_entry.relative_path
                ),
            ));
        }

        let expected_vault_rel = format!("vault/blobs/{}", vault_entry.sha256);
        if vault_entry.vault_rel_path != expected_vault_rel {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "vault_entries.vault_rel_path '{}' must match content-addressed path '{expected_vault_rel}'",
                    vault_entry.vault_rel_path
                ),
            ));
        }
    }

    let mut seen_vault_links: HashSet<String> = HashSet::new();
    for link in &manifest.vault_links {
        link.validate()?;
        reject_normalized_device_prefix(&link.relative_path, "vault_links.relative_path")?;
        reject_normalized_device_prefix(&link.target_path, "vault_links.target_path")?;
        let norm_link = path_map_key(&link.relative_path);
        if !seen_vault_links.insert(norm_link) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "duplicate vault_links.relative_path in snapshot manifest: '{}'",
                    link.relative_path
                ),
            ));
        }
    }

    validate_no_cross_collection_collisions(
        &manifest.entries,
        &manifest.vault_entries,
        &manifest.vault_links,
    )?;

    Ok(())
}

fn paths_collide(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let a_prefix = format!("{a}/");
    let b_prefix = format!("{b}/");
    b.starts_with(&a_prefix) || a.starts_with(&b_prefix)
}

/// Rejects equal or ancestor/descendant prefix collisions within `vault_links` and across
/// `entries`, `vault_entries`, and `vault_links` (used both during strict manifest validation
/// and on merged history+active restore plans).
pub(crate) fn validate_no_cross_collection_collisions(
    entries: &[SnapshotEntry],
    vault_entries: &[VaultSnapshotEntry],
    vault_links: &[VaultLinkEntry],
) -> Result<(), AgyLazyError> {
    let entry_keys: Vec<(String, &str)> = entries
        .iter()
        .map(|e| (path_map_key(&e.relative_path), e.relative_path.as_str()))
        .collect();
    let vault_keys: Vec<(String, &str)> = vault_entries
        .iter()
        .map(|v| (path_map_key(&v.relative_path), v.relative_path.as_str()))
        .collect();
    let link_keys: Vec<(String, &str)> = vault_links
        .iter()
        .map(|l| (path_map_key(&l.relative_path), l.relative_path.as_str()))
        .collect();

    // `vault_links` vs `vault_links` prefix/equality collisions.
    for i in 0..link_keys.len() {
        for j in (i + 1)..link_keys.len() {
            if paths_collide(&link_keys[i].0, &link_keys[j].0) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "vault_links.relative_path '{}' collides with vault_links.relative_path '{}'",
                        link_keys[i].1, link_keys[j].1
                    ),
                ));
            }
        }
    }

    // `vault_links` vs `vault_entries` (both directions).
    for (lk, lraw) in &link_keys {
        for (vk, vraw) in &vault_keys {
            if paths_collide(lk, vk) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "vault_links.relative_path '{lraw}' collides with vault_entries.relative_path '{vraw}'"
                    ),
                ));
            }
        }
    }

    // `entries` vs `vault_entries`.
    for (ek, eraw) in &entry_keys {
        for (vk, vraw) in &vault_keys {
            if paths_collide(ek, vk) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "entries.relative_path '{eraw}' collides with vault_entries.relative_path '{vraw}'"
                    ),
                ));
            }
        }
    }

    // `entries` vs `vault_links`.
    for (ek, eraw) in &entry_keys {
        for (lk, lraw) in &link_keys {
            if paths_collide(ek, lk) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "entries.relative_path '{eraw}' collides with vault_links.relative_path '{lraw}'"
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Rejects Win32 device (`\\?\`, `\\.\`) and NT object manager (`\??\`) prefixes after
/// normalizing `/` to `\`, catching mixed-slash variants (e.g. `\/?\`, `\\?/`, `/\?\`, `/??/`).
pub(crate) fn reject_normalized_device_prefix(raw: &str, field: &str) -> Result<(), AgyLazyError> {
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\??\")
        || norm.starts_with(r"\\?\")
        || norm.starts_with(r"\\.\")
        || norm.starts_with(r"\\??\")
        || norm == r"\??"
        || norm == r"\\?"
        || norm == r"\\."
    {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden device or NT object prefix: '{raw}'"),
        ));
    }
    Ok(())
}

/// Strictly validates a target relative path, rejecting traversal, absolute paths,
/// Windows drive prefixes, Alternate Data Streams (`:`), and NUL bytes (`\0`).
pub(crate) fn validate_safe_relative_path(path: &str, field: &str) -> Result<(), AgyLazyError> {
    if path.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must not be empty"),
        ));
    }
    if path.contains('\0') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden NUL byte"),
        ));
    }
    if path.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden ':' character (drive/ADS rejected): '{path}'"),
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must be relative: '{path}'"),
        ));
    }
    if path
        .split(['/', '\\'])
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden path segment or traversal: '{path}'"),
        ));
    }
    Ok(())
}

/// Strictly validates a flat backup filename inside `snapshot_dir`.
pub(crate) fn validate_safe_backup_filename(name: &str) -> Result<(), AgyLazyError> {
    if name.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            "backup_file must not be empty",
        ));
    }
    if name.contains('\0') || name.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("backup_file contains forbidden character (':' or NUL): '{name}'"),
        ));
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("backup_file must be a plain filename inside snapshot_dir: '{name}'"),
        ));
    }
    Ok(())
}

/// Resolves a validated relative path strictly contained within `base_dir`.
pub(crate) fn resolve_contained_path(
    base_dir: &Path,
    relative_path: &str,
) -> Result<PathBuf, AgyLazyError> {
    validate_safe_relative_path(relative_path, "relative_path")?;

    let mut out = base_dir.to_path_buf();
    for segment in relative_path.split(['/', '\\']) {
        let comp_path = Path::new(segment);
        let mut comps = comp_path.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(part)), None) => out.push(part),
            _ => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("unsafe path component in '{relative_path}'"),
                ));
            }
        }
    }
    Ok(out)
}

/// Builds a collision-free, flat, timestamped, cross-OS-safe backup filename for a snapshot entry.
pub(crate) fn make_backup_filename(snapshot_id: &str, index: usize, relative_path: &str) -> String {
    let mut sanitized = String::with_capacity(relative_path.len());
    for ch in relative_path.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    format!("{snapshot_id}__{index:03}_{sanitized}.bak")
}

/// Generates a 128-bit unpredictable hex suffix seeded from the OS CSPRNG via `RandomState`.
fn csprng_hex_suffix(seq: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    h1.write_u32(std::process::id());
    h1.write_u128(nanos);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h2.write_u128(nanos.rotate_left(37));
    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

/// Captures the Unix permission bits (`mode & 0o777`) from file metadata.
#[cfg(unix)]
pub(crate) fn capture_unix_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

/// Returns `None` on non-Unix platforms where POSIX permission bits are not recorded.
#[cfg(not(unix))]
pub(crate) fn capture_unix_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Atomically writes `bytes` to `target` via a sibling `create_new` temp file with an
/// unpredictable CSPRNG suffix, owner-only permissions (`0o600` on Unix), `sync_all`, and `rename`.
pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), AgyLazyError> {
    atomic_write_bytes_with_mode(target, bytes, None)
}

/// Atomically writes `bytes` to `target` via a sibling `create_new` temp file with an
/// unpredictable CSPRNG suffix, explicit Unix mode (`mode & 0o777`, defaulting to `0o600`
/// when `None`), `sync_all`, and `rename`.
pub(crate) fn atomic_write_bytes_with_mode(
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), AgyLazyError> {
    let parent = target.parent().ok_or_else(|| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "target path has no parent directory: '{}'",
                target.display()
            ),
        )
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to create directory '{}': {err}", parent.display()),
        )
    })?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");

    #[cfg(unix)]
    let mode = unix_mode.map_or(0o600, |m| m & 0o777);
    #[cfg(not(unix))]
    let _ = unix_mode;

    let mut last_err = None;
    for _attempt in 0..8 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = csprng_hex_suffix(seq);
        let tmp_name = format!(".agy-lazy-tmp-{}-{nonce}-{file_name}", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }

        let mut file = match opts.open(&tmp_path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("atomic write failed for '{}': {err}", target.display()),
                ));
            }
        };

        let write_res = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, target)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("atomic write failed for '{}': {err}", target.display()),
            ));
        }
        return Ok(());
    }

    let err = last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted temp file nonce retries",
        )
    });
    Err(AgyLazyError::new(
        ErrorCode::AdapterIoError,
        format!("atomic write failed for '{}': {err}", target.display()),
    ))
}
