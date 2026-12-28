use agy_lazy_contracts::{AgyLazyError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

pub const TRUST_FILE_ENV: &str = "AGY_LAZY_TRUST_FILE";
const TRUST_FILENAME: &str = "trusted-workspaces.json";
const TRUST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustStore {
    schema_version: u32,
    workspaces: BTreeSet<String>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            schema_version: TRUST_SCHEMA_VERSION,
            workspaces: BTreeSet::new(),
        }
    }
}

/// Summary JSON returned by `agy-lazy trust`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustCommandReport {
    pub action: String,
    pub trust_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub trusted_workspaces: Vec<String>,
}

/// Resolves the canonical trust store file path.
/// Honors `AGY_LAZY_TRUST_FILE` for hermetic test isolation; otherwise anchors to
/// `~/.gemini/config/.agy-lazy/trusted-workspaces.json`.
pub fn resolve_trust_file_path(fallback_workspace: &Path) -> PathBuf {
    if let Some(raw) = std::env::var_os(TRUST_FILE_ENV) {
        let s = raw.to_string_lossy();
        if !s.trim().is_empty() {
            return PathBuf::from(raw);
        }
    }
    crate::runtime::default_global_config_dir()
        .map(|dir| dir.join(".agy-lazy").join(TRUST_FILENAME))
        .unwrap_or_else(|| fallback_workspace.join(".agy-lazy").join(TRUST_FILENAME))
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400 != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn normalize_path_key(resolved: &Path) -> String {
    let raw = resolved.to_string_lossy();
    #[cfg(windows)]
    let s = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    #[cfg(not(windows))]
    let s = raw.into_owned();
    let normalized = s.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    if cfg!(any(windows, target_os = "macos")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Canonicalizes a path for case-consistent platform comparisons without Windows `\\?\` prefixes.
pub fn canonical_trust_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    normalize_path_key(&resolved)
}

/// Returns `true` when `workspace` is implicitly trusted (user home or global config dir)
/// or explicitly listed in the trust store file.
pub fn is_workspace_trusted(workspace: &Path, trust_file: &Path) -> bool {
    let key = canonical_trust_key(workspace);

    if let Some(home_path) = agy_lazy_discovery::resolve_home_dir() {
        if canonical_trust_key(&home_path) == key {
            return true;
        }
    }

    if let Some(global_dir) = crate::runtime::default_global_config_dir() {
        if canonical_trust_key(&global_dir) == key {
            return true;
        }
    }

    load_store(trust_file)
        .map(|store| store.workspaces.contains(&key))
        .unwrap_or(false)
}

/// Records `workspace` as trusted in `trust_file`.
pub fn trust_workspace(workspace: &Path, trust_file: &Path) -> Result<Vec<String>, AgyLazyError> {
    with_trust_lock(trust_file, || {
        let mut store = load_store(trust_file)?;
        store.workspaces.insert(canonical_trust_key(workspace));
        save_store(trust_file, &store)?;
        Ok(store.workspaces.into_iter().collect())
    })
}

/// Removes `workspace` from `trust_file`.
pub fn revoke_workspace(workspace: &Path, trust_file: &Path) -> Result<Vec<String>, AgyLazyError> {
    with_trust_lock(trust_file, || {
        let mut store = load_store(trust_file)?;
        store.workspaces.remove(&canonical_trust_key(workspace));
        save_store(trust_file, &store)?;
        Ok(store.workspaces.into_iter().collect())
    })
}

fn trust_lock_path(trust_file: &Path) -> PathBuf {
    let mut name = trust_file
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from(TRUST_FILENAME));
    name.push(".lock");
    trust_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(name)
}

fn with_trust_lock<T>(
    trust_file: &Path,
    f: impl FnOnce() -> Result<T, AgyLazyError>,
) -> Result<T, AgyLazyError> {
    if let Some(parent) = trust_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create trust store directory '{}': {err}",
                    parent.display()
                ),
            )
        })?;
    }
    let lock_path = trust_lock_path(trust_file);
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "trust store lock '{}' is a symlink, reparse point, or non-file",
                    lock_path.display()
                ),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts.open(&lock_path).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to open trust store lock '{}': {err}",
                lock_path.display()
            ),
        )
    })?;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match lock_file.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "timed out acquiring trust store lock '{}'",
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed acquiring trust store lock '{}': {err}",
                        lock_path.display()
                    ),
                ));
            }
        }
    }

    let result = f();
    let _ = lock_file.unlock();
    result
}

/// Lists all explicitly trusted workspace keys from `trust_file`.
pub fn list_trusted_workspaces(trust_file: &Path) -> Result<Vec<String>, AgyLazyError> {
    Ok(load_store(trust_file)?.workspaces.into_iter().collect())
}

fn clean_abs_without_parent_dir(path: &Path) -> Option<PathBuf> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let joined = if path.is_relative() {
        std::env::current_dir().ok()?.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => return None,
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

fn check_no_symlinks_under(base: &Path, descendant: &Path) -> bool {
    let Ok(rel) = descendant.strip_prefix(base) else {
        return true;
    };
    let mut probe = base.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            probe.push(seg);
            let Ok(meta) = fs::symlink_metadata(&probe) else {
                return false;
            };
            if is_symlink_or_reparse(&meta) {
                return false;
            }
        }
    }
    true
}

fn resolve_for_confinement(clean_path: &Path, check_under: Option<&Path>) -> Option<String> {
    let mut cur = clean_path.to_path_buf();
    let mut tail: Vec<String> = Vec::new();
    let ancestor_meta = loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => break meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let name = cur.file_name()?.to_string_lossy().into_owned();
                tail.push(name);
                if !cur.pop() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    if is_symlink_or_reparse(&ancestor_meta) {
        return None;
    }
    if !tail.is_empty() && !ancestor_meta.file_type().is_dir() {
        return None;
    }
    if let Some(base_dir) = check_under {
        if !check_no_symlinks_under(base_dir, &cur) {
            return None;
        }
    }
    let canon_ancestor = fs::canonicalize(&cur).ok()?;
    let mut norm = normalize_path_key(&canon_ancestor);
    tail.reverse();
    for seg in tail {
        let seg_norm = if cfg!(any(windows, target_os = "macos")) {
            seg.to_ascii_lowercase()
        } else {
            seg
        };
        if !norm.ends_with('/') {
            norm.push('/');
        }
        norm.push_str(&seg_norm);
    }
    Some(norm)
}

/// Checks whether `candidate` resolves inside `base` without `..` traversal, symlink/reparse
/// escapes (including non-existent descendants under symlinks/junctions), or prefix escapes.
pub fn is_confined_to_dir(candidate: &Path, base: &Path) -> bool {
    let Some(clean_candidate) = clean_abs_without_parent_dir(candidate) else {
        return false;
    };
    let Some(clean_base) = clean_abs_without_parent_dir(base) else {
        return false;
    };
    let Some(norm_base) = resolve_for_confinement(&clean_base, None) else {
        return false;
    };
    let Some(norm_candidate) = resolve_for_confinement(&clean_candidate, Some(&clean_base)) else {
        return false;
    };
    if norm_candidate == norm_base {
        return true;
    }
    let prefix = if norm_base.ends_with('/') {
        norm_base
    } else {
        format!("{norm_base}/")
    };
    norm_candidate.starts_with(&prefix)
}

fn load_store(trust_file: &Path) -> Result<TrustStore, AgyLazyError> {
    if !trust_file.is_file() {
        return Ok(TrustStore::default());
    }
    let raw = fs::read_to_string(trust_file).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to read trust store '{}': {err}",
                trust_file.display()
            ),
        )
    })?;
    let store: TrustStore = serde_json::from_str(&raw).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "failed to parse trust store '{}': {err}",
                trust_file.display()
            ),
        )
    })?;
    if store.schema_version != TRUST_SCHEMA_VERSION {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "unsupported trust store schema_version {} (expected {TRUST_SCHEMA_VERSION})",
                store.schema_version
            ),
        ));
    }
    Ok(store)
}

fn save_store(trust_file: &Path, store: &TrustStore) -> Result<(), AgyLazyError> {
    if let Some(parent) = trust_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create trust store directory '{}': {err}",
                    parent.display()
                ),
            )
        })?;
    }
    let bytes = serde_json::to_vec_pretty(store).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to serialize trust store: {err}"),
        )
    })?;

    let parent_dir = trust_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = trust_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            AgyLazyError::new(ErrorCode::ConfigInvalid, "invalid trust store filename")
        })?;

    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to generate random suffix for trust store: {err}"),
        )
    })?;
    let mut suffix = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp = parent_dir.join(format!(".{file_name}.tmp-{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to create temp trust store '{}': {err}",
                tmp.display()
            ),
        )
    })?;
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to write temp trust store '{}': {err}",
                tmp.display()
            ),
        ));
    }
    drop(file);

    rename_with_retry(&tmp, trust_file).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to atomically replace trust store '{}': {err}",
                trust_file.display()
            ),
        )
    })
}

fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..5 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt < 4
                        && (err.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    last_err = Some(err);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "rename failed")
        }))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_dir_link(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn cmd mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("create symlink");
        }
    }

    #[test]
    fn is_confined_to_dir_rejects_traversal_sibling_and_nonexistent_under_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let base = ws.join(".agy-lazy");
        let outside = tmp.path().join("outside");
        let outside_existing = outside.join("existing");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside_existing).unwrap();

        // Valid existing and non-existent paths under base.
        assert!(is_confined_to_dir(&base, &base));
        assert!(is_confined_to_dir(&base.join("offload"), &base));
        assert!(is_confined_to_dir(
            &base.join("nested").join("deep").join("telemetry.jsonl"),
            &base
        ));

        // ParentDir traversal & sibling prefix attacks.
        assert!(!is_confined_to_dir(&base.join("..").join("outside"), &base));
        assert!(!is_confined_to_dir(
            &ws.join(".agy-lazy-evil").join("x"),
            &base
        ));
        assert!(!is_confined_to_dir(&outside.join("x"), &base));

        // Symlink / junction escape for both existing and non-existent descendants.
        let link = base.join("escape-link");
        create_dir_link(&link, &outside);

        assert!(!is_confined_to_dir(&link, &base));
        assert!(!is_confined_to_dir(&link.join("nonexistent.jsonl"), &base));
        assert!(!is_confined_to_dir(
            &link.join("nonexistent-dir").join("file.jsonl"),
            &base
        ));
        assert!(!is_confined_to_dir(
            &link.join("existing").join("nonexistent.jsonl"),
            &base
        ));
    }

    #[test]
    fn save_store_creates_atomically_and_preserves_original_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let trust_file = tmp.path().join("nested").join("trusted-workspaces.json");
        let ws1 = tmp.path().join("ws1");
        let ws2 = tmp.path().join("ws2");
        fs::create_dir_all(&ws1).unwrap();
        fs::create_dir_all(&ws2).unwrap();

        let list1 = trust_workspace(&ws1, &trust_file).unwrap();
        assert_eq!(list1.len(), 1);
        assert!(is_workspace_trusted(&ws1, &trust_file));

        let list2 = trust_workspace(&ws2, &trust_file).unwrap();
        assert_eq!(list2.len(), 2);
        assert!(is_workspace_trusted(&ws2, &trust_file));

        // No leftover temp files in parent dir.
        let leftovers: Vec<_> = fs::read_dir(trust_file.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");

        // Revoke ws1 and verify ws2 stays intact.
        let list3 = revoke_workspace(&ws1, &trust_file).unwrap();
        assert_eq!(list3.len(), 1);
        assert!(!is_workspace_trusted(&ws1, &trust_file));
        assert!(is_workspace_trusted(&ws2, &trust_file));
    }

    #[test]
    fn trust_workspace_uses_advisory_lock_for_concurrent_updates_and_contention() {
        let tmp = tempfile::tempdir().unwrap();
        let trust_file = tmp.path().join("trusted-workspaces.json");
        let ws_a = tmp.path().join("ws-a");
        let ws_b = tmp.path().join("ws-b");
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();

        // Concurrent trust operations must not drop either workspace.
        let tf1 = trust_file.clone();
        let tf2 = trust_file.clone();
        let a = ws_a.clone();
        let b = ws_b.clone();
        let t1 = std::thread::spawn(move || trust_workspace(&a, &tf1).unwrap());
        let t2 = std::thread::spawn(move || trust_workspace(&b, &tf2).unwrap());
        t1.join().unwrap();
        t2.join().unwrap();
        assert!(is_workspace_trusted(&ws_a, &trust_file));
        assert!(is_workspace_trusted(&ws_b, &trust_file));

        // External advisory lock must cause contention error instead of racing.
        let lock_path = trust_lock_path(&trust_file);
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        held.try_lock().unwrap();
        let ws_c = tmp.path().join("ws-c");
        fs::create_dir_all(&ws_c).unwrap();
        let err = trust_workspace(&ws_c, &trust_file).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdapterIoError);
        assert!(err.message.contains("timed out acquiring trust store lock"));
        held.unlock().unwrap();
    }
}
