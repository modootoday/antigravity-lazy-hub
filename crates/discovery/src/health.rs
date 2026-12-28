use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, ServerHealthEntry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Secret-free indexing health state persisted inside each `SchemaCache` directory.
pub const SERVER_HEALTH_FILENAME: &str = ".server-health.json";
const SERVER_HEALTH_LOCK_FILENAME: &str = ".server-health.lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(1);

const MAX_ERROR_CHARS: usize = 240;
static LOCK_SEQ: AtomicU64 = AtomicU64::new(0);
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct HealthFileLock {
    file: File,
}

impl HealthFileLock {
    fn acquire(lock_path: &Path) -> Result<Self, AgyLazyError> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    parse_err(format!(
                        "failed to create server health dir '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }
        let start = Instant::now();
        let mut backoff_ms = 5u64;
        loop {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let (mut file, _handle_meta) =
                open_regular_no_follow(lock_path, &mut opts, false, "server health lockfile")
                    .map_err(|err| {
                        parse_err(format!(
                            "failed to open server health lock '{}': {err}",
                            lock_path.display()
                        ))
                    })?;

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
                        return Err(parse_err(format!(
                            "failed to write server health lock '{}': {err}",
                            lock_path.display()
                        )));
                    }
                    return Ok(Self { file });
                }
                Err(TryLockError::WouldBlock) => {
                    if start.elapsed() >= LOCK_TIMEOUT {
                        return Err(parse_err(format!(
                            "timed out acquiring server health lock '{}': would block",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(50);
                }
                Err(TryLockError::Error(err)) => {
                    return Err(parse_err(format!(
                        "failed to acquire server health lock '{}': {err}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for HealthFileLock {
    fn drop(&mut self) {
        // Never unlink the lockfile on Drop so concurrent waiters cannot race on inodes;
        // unlocking + closing the handle atomically releases the kernel lock.
        let _ = self.file.unlock();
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
                if crate::capabilities::is_symlink_or_reparse_point(&m) || !m.file_type().is_file()
                {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to use symlink, reparse-point, or non-file {label} '{}'",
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
    if crate::capabilities::is_symlink_or_reparse_point(&handle_meta)
        || !handle_meta.file_type().is_file()
    {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to use symlink, reparse-point, or non-file {label} '{}'",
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
                        "refusing {label} '{}' whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        } else if unix_no_follow_flags(read_only).is_none() {
            let post_meta = fs::symlink_metadata(path)?;
            if crate::capabilities::is_symlink_or_reparse_point(&post_meta)
                || !post_meta.file_type().is_file()
                || handle_meta.dev() != post_meta.dev()
                || handle_meta.ino() != post_meta.ino()
            {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing {label} '{}' whose identity changed during open",
                        path.display()
                    ),
                ));
            }
        }
    }

    Ok((file, handle_meta))
}

fn verify_regular_file_target(
    path: &Path,
    label: &str,
) -> Result<Option<fs::Metadata>, AgyLazyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if crate::capabilities::is_symlink_or_reparse_point(&meta)
                || !meta.file_type().is_file()
            {
                return Err(parse_err(format!(
                    "refusing to use symlink, reparse-point, or non-file {label} '{}'",
                    path.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(parse_err(format!(
            "failed to inspect {label} '{}': {err}",
            path.display()
        ))),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HealthFile {
    #[serde(default)]
    servers: BTreeMap<String, StoredServerHealth>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredServerHealth {
    consecutive_failures: u32,
    last_failure_unix_ms: u64,
    #[serde(default)]
    open_until_unix_ms: Option<u64>,
    last_error: String,
}

/// Persistent indexing circuit-breaker store backing `agy-lazy index` and `agy-lazy audit`.
#[derive(Debug, Clone)]
pub struct ServerHealthStore {
    path: PathBuf,
}

impl ServerHealthStore {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            path: cache_dir.join(SERVER_HEALTH_FILENAME),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn acquire_lock(&self) -> Result<HealthFileLock, AgyLazyError> {
        let lock_path = self.path.with_file_name(SERVER_HEALTH_LOCK_FILENAME);
        HealthFileLock::acquire(&lock_path)
    }

    fn load_file(&self) -> Result<HealthFile, AgyLazyError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        let (mut file, _meta) =
            match open_regular_no_follow(&self.path, &mut opts, true, "server health file") {
                Ok(pair) => pair,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Ok(HealthFile::default());
                }
                Err(err) => {
                    return Err(parse_err(format!(
                        "failed to read server health '{}': {err}",
                        self.path.display()
                    )));
                }
            };
        let mut raw = String::new();
        if let Err(err) = file.read_to_string(&mut raw) {
            return Err(parse_err(format!(
                "failed to read server health '{}': {err}",
                self.path.display()
            )));
        }
        match serde_json::from_str::<HealthFile>(&raw) {
            Ok(parsed) => Ok(parsed),
            Err(err) => {
                eprintln!(
                    "agy-lazy: warning: resetting corrupt server health '{}': {err}",
                    self.path.display()
                );
                Ok(HealthFile::default())
            }
        }
    }

    fn save_file(&self, file: &HealthFile) -> Result<(), AgyLazyError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    parse_err(format!(
                        "failed to create server health dir '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }
        verify_regular_file_target(&self.path, "server health file")?;
        let bytes = serde_json::to_vec_pretty(file)
            .map_err(|err| parse_err(format!("failed to serialize server health: {err}")))?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(SERVER_HEALTH_FILENAME);
        let tmp_path = self
            .path
            .with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        let write_res = (|| -> Result<(), std::io::Error> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(parse_err(format!(
                "failed to write temp server health '{}': {err}",
                tmp_path.display()
            )));
        }
        fs::rename(&tmp_path, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            parse_err(format!(
                "failed to finalize server health '{}': {err}",
                self.path.display()
            ))
        })
    }

    /// Returns `Some(entry)` when `server_name` currently has an open circuit at `now_ms`.
    pub fn is_circuit_open(&self, server_name: &str, now_ms: u64) -> Option<ServerHealthEntry> {
        let file = match self.load_file() {
            Ok(file) => file,
            Err(err) => {
                eprintln!("agy-lazy: warning: {}", err.message);
                return None;
            }
        };
        let stored = file.servers.get(server_name)?;
        let until = stored.open_until_unix_ms?;
        // Guard against clock rollback locking a circuit open indefinitely.
        if now_ms < stored.last_failure_unix_ms {
            return None;
        }
        if now_ms < until {
            Some(ServerHealthEntry {
                server_name: server_name.to_string(),
                consecutive_failures: stored.consecutive_failures,
                circuit_open: true,
                open_until_unix_ms: Some(until),
                last_error: stored.last_error.clone(),
                last_failure_unix_ms: stored.last_failure_unix_ms,
            })
        } else {
            None
        }
    }

    /// Clears failure history for `server_name` after a successful probe.
    pub fn record_success(&self, server_name: &str) -> Result<(), AgyLazyError> {
        let _lock = self.acquire_lock()?;
        let mut file = self.load_file()?;
        if file.servers.remove(server_name).is_some() {
            self.save_file(&file)?;
        }
        Ok(())
    }

    /// Increments the failure counter for `server_name` and opens the circuit when
    /// `threshold > 0 && consecutive_failures >= threshold && cooldown_sec > 0`.
    pub fn record_failure(
        &self,
        server_name: &str,
        error_summary: &str,
        now_ms: u64,
        threshold: u32,
        cooldown_sec: u64,
    ) -> Result<ServerHealthEntry, AgyLazyError> {
        let _lock = self.acquire_lock()?;
        let mut file = self.load_file()?;
        let next_failures = file
            .servers
            .get(server_name)
            .map(|prev| prev.consecutive_failures.saturating_add(1))
            .unwrap_or(1);
        let truncated = truncate_error(error_summary);
        let open_until_unix_ms = if threshold > 0 && cooldown_sec > 0 && next_failures >= threshold
        {
            Some(now_ms.saturating_add(cooldown_sec.saturating_mul(1_000)))
        } else {
            None
        };
        let stored = StoredServerHealth {
            consecutive_failures: next_failures,
            last_failure_unix_ms: now_ms,
            open_until_unix_ms,
            last_error: truncated.clone(),
        };
        file.servers.insert(server_name.to_string(), stored);
        self.save_file(&file)?;
        Ok(ServerHealthEntry {
            server_name: server_name.to_string(),
            consecutive_failures: next_failures,
            circuit_open: open_until_unix_ms.is_some_and(|until| now_ms < until),
            open_until_unix_ms,
            last_error: truncated,
            last_failure_unix_ms: now_ms,
        })
    }

    /// Lists all servers with recorded failures, marking whether each circuit is open at `now_ms`.
    pub fn list_unhealthy(&self, now_ms: u64) -> Vec<ServerHealthEntry> {
        let file = match self.load_file() {
            Ok(file) => file,
            Err(err) => {
                eprintln!("agy-lazy: warning: {}", err.message);
                return Vec::new();
            }
        };
        file.servers
            .into_iter()
            .map(|(server_name, stored)| {
                let circuit_open = stored
                    .open_until_unix_ms
                    .is_some_and(|u| now_ms >= stored.last_failure_unix_ms && now_ms < u);
                ServerHealthEntry {
                    server_name,
                    consecutive_failures: stored.consecutive_failures,
                    circuit_open,
                    open_until_unix_ms: stored.open_until_unix_ms,
                    last_error: stored.last_error,
                    last_failure_unix_ms: stored.last_failure_unix_ms,
                }
            })
            .collect()
    }

    /// Removes recorded failure entries whose server names are not present in `known_servers`,
    /// returning the count of pruned server entries.
    pub fn prune_stale_servers(
        &self,
        known_servers: &BTreeSet<String>,
    ) -> Result<usize, AgyLazyError> {
        if verify_regular_file_target(&self.path, "server health file")?.is_none() {
            return Ok(0);
        }
        let _lock = self.acquire_lock()?;
        let mut file = self.load_file()?;
        let before = file.servers.len();
        file.servers.retain(|name, _| known_servers.contains(name));
        let pruned = before.saturating_sub(file.servers.len());
        if pruned > 0 {
            self.save_file(&file)?;
        }
        Ok(pruned)
    }
}

fn is_sensitive_key(key: &str) -> bool {
    matches!(
        key,
        "api_key"
            | "apikey"
            | "api-key"
            | "x-api-key"
            | "x-auth-token"
            | "token"
            | "access_token"
            | "refresh_token"
            | "secret"
            | "client_secret"
            | "password"
            | "authorization"
    )
}

fn has_secret_prefix(raw: &str) -> bool {
    let bare = raw.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '`'
        )
    });
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "ghp_",
        "gho_",
        "github_pat_",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "glpat-",
        "eyJ",
    ];
    PREFIXES.iter().any(|p| bare.starts_with(p))
}

fn redact_url_userinfo(tok: &str) -> Option<String> {
    let mut out = String::new();
    let mut cursor = 0usize;
    let mut modified = false;

    while let Some(rel_scheme) = tok[cursor..].find("://") {
        let after_scheme = cursor + rel_scheme + 3;
        let rest = &tok[after_scheme..];
        let delim_pos = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let authority = &rest[..delim_pos];
        if let Some(at_pos) = authority.rfind('@') {
            if at_pos > 0 {
                if !modified {
                    out.reserve(tok.len());
                    out.push_str(&tok[..cursor]);
                    modified = true;
                }
                out.push_str(&tok[cursor..after_scheme]);
                out.push_str("[REDACTED]@");
                out.push_str(&authority[at_pos + 1..]);
                cursor = after_scheme + delim_pos;
                continue;
            }
        }
        if modified {
            out.push_str(&tok[cursor..after_scheme + delim_pos]);
        }
        cursor = after_scheme + delim_pos;
    }

    if modified {
        out.push_str(&tok[cursor..]);
        Some(out)
    } else {
        None
    }
}

fn find_unescaped_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(idx);
        }
    }
    None
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn redact_key_value_pairs(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut modified = false;
    let bytes = input.as_bytes();

    while pos < bytes.len() {
        let rel_sep = input[pos..].find(['=', ':']);
        let Some(offset) = rel_sep else {
            out.push_str(&input[pos..]);
            break;
        };
        let sep_pos = pos + offset;
        let sep_char = input.as_bytes()[sep_pos] as char;

        // Walk backwards from sep_pos over optional closing quotes (for JSON `"api_key": "val"`)
        // to extract the candidate key identifier after a non-key boundary.
        let mut key_end = sep_pos;
        if sep_char == ':' && key_end > pos && matches!(bytes[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > pos && is_key_char(bytes[key_start - 1] as char) {
            key_start -= 1;
        }
        let key = input[key_start..key_end].to_ascii_lowercase();
        let after_sep = sep_pos + 1;
        let val_slice = &input[after_sep..];

        // Skip URL scheme `http://` / `https://` colons.
        let is_scheme = sep_char == ':' && val_slice.starts_with("//");
        // For `:` separator, require sensitive key to start at a non-key boundary and have non-empty value.
        let has_val =
            !val_slice.is_empty() && !matches!(val_slice.as_bytes()[0], b'&' | b';' | b'#' | b',');

        if !is_scheme && is_sensitive_key(&key) && has_val {
            out.push_str(&input[pos..=sep_pos]);
            let val_end = if sep_char == '=' {
                val_slice
                    .find(['&', ';', '#', ',', '"', '\'', ')', '}'])
                    .map(|rel| after_sep + rel)
                    .unwrap_or(input.len())
            } else {
                // Skip optional quote right after `:` when value is `"secret"`.
                let (quote, start) = match val_slice.as_bytes().first() {
                    Some(b'"') => (Some('"'), after_sep + 1),
                    Some(b'\'') => (Some('\''), after_sep + 1),
                    _ => (None, after_sep),
                };
                if let Some(q) = quote {
                    out.push(q);
                    if let Some(end_rel) = find_unescaped_quote(&input[start..], q) {
                        out.push_str("[REDACTED]");
                        out.push(q);
                        pos = start + end_rel + 1;
                        modified = true;
                        continue;
                    }
                    input.len()
                } else {
                    val_slice
                        .find(['&', ';', '#', ',', ')', '}'])
                        .map(|rel| after_sep + rel)
                        .unwrap_or(input.len())
                }
            };
            // Preserve a trailing closing quote if `=` value was wrapped in quotes.
            if sep_char == '=' && matches!(val_slice.as_bytes().first(), Some(b'"' | b'\'')) {
                let q = val_slice.as_bytes()[0] as char;
                out.push(q);
                out.push_str("[REDACTED]");
                if let Some(end_rel) = find_unescaped_quote(&input[after_sep + 1..], q) {
                    out.push(q);
                    pos = after_sep + 1 + end_rel + 1;
                } else {
                    pos = input.len();
                }
            } else {
                out.push_str("[REDACTED]");
                pos = val_end;
            }
            modified = true;
            continue;
        }

        out.push_str(&input[pos..=sep_pos]);
        pos = after_sep;
    }

    (out, modified)
}

fn token_ends_with_sensitive_colon(tok: &str) -> bool {
    let trimmed = tok.trim_end_matches(['"', '\'', ',']);
    let Some(before_colon) = trimmed.strip_suffix(':') else {
        return false;
    };
    let clean = before_colon.trim_end_matches(['"', '\'']);
    let key_start = clean
        .char_indices()
        .rfind(|(_, c)| !is_key_char(*c))
        .map(|(idx, c)| idx + c.len_utf8())
        .unwrap_or(0);
    let key = clean[key_start..].to_ascii_lowercase();
    is_sensitive_key(&key)
}

/// Redacts common credential patterns before truncating error text for `.server-health.json`.
pub fn redact_secrets(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut tokens = raw.split_whitespace();
    while let Some(tok) = tokens.next() {
        if !out.is_empty() {
            out.push(' ');
        }
        let leading_quote = tok.chars().next().filter(|c| *c == '"' || *c == '\'');
        let stripped_scheme = tok.trim_start_matches(['"', '\'']);
        if stripped_scheme.eq_ignore_ascii_case("bearer")
            || stripped_scheme.eq_ignore_ascii_case("basic")
        {
            out.push_str(tok);
            if let Some(next_tok) = tokens.next() {
                out.push_str(" [REDACTED]");
                if let Some(q) = leading_quote {
                    if let Some(q_pos) = next_tok.rfind(q) {
                        out.push_str(&next_tok[q_pos..]);
                    }
                }
            }
            continue;
        }

        // Redact next token when a token ends with `<sensitive_key>:`.
        // Still run URL userinfo & KV redaction on `tok` itself so earlier secrets in the
        // same token (e.g., `{"password":"leak","token": "next"}`) are not leaked.
        if token_ends_with_sensitive_colon(tok) {
            let working = redact_url_userinfo(tok).unwrap_or_else(|| tok.to_string());
            let (redacted_kv, kv_changed) = redact_key_value_pairs(&working);
            if kv_changed {
                out.push_str(&redacted_kv);
            } else {
                out.push_str(&working);
            }
            if let Some(next_tok) = tokens.next() {
                let next_bare = next_tok.trim_start_matches(['"', '\'']);
                if next_bare.eq_ignore_ascii_case("bearer")
                    || next_bare.eq_ignore_ascii_case("basic")
                {
                    out.push(' ');
                    out.push_str(next_tok);
                    if let Some(secret_tok) = tokens.next() {
                        out.push_str(" [REDACTED]");
                        let trail_q = secret_tok
                            .chars()
                            .last()
                            .filter(|c| *c == '"' || *c == '\'');
                        if let Some(q) = trail_q {
                            out.push(q);
                        }
                    }
                } else {
                    out.push_str(" [REDACTED]");
                    let trail = next_tok
                        .trim_end_matches([',', ';'])
                        .chars()
                        .last()
                        .filter(|c| *c == '"' || *c == '\'');
                    if let Some(q) = trail {
                        out.push(q);
                    }
                }
            }
            continue;
        }

        // Step 1: redact URL userinfo credentials (`scheme://userinfo@host`, including single-token).
        let working = redact_url_userinfo(tok).unwrap_or_else(|| tok.to_string());

        // Step 2: redact sensitive `key=val` / `key:val` anywhere after non-key boundaries
        // (including URL query/fragment params like `?token=...&api_key=...`).
        let (redacted_kv, kv_changed) = redact_key_value_pairs(&working);
        if kv_changed {
            out.push_str(&redacted_kv);
            // Handle trailing `Bearer <token>` / `Basic <token>` split across whitespace
            // after quoted or unquoted `authorization=Bearer ...` / `authorization:Bearer ...`.
            let lower = working.to_ascii_lowercase();
            let trailing_scheme = [
                ("\"bearer", Some('"')),
                ("'bearer", Some('\'')),
                ("\"basic", Some('"')),
                ("'basic", Some('\'')),
                ("=bearer", None),
                ("=basic", None),
                (":bearer", None),
                (":basic", None),
            ]
            .into_iter()
            .find(|(suffix, _)| lower.ends_with(suffix));
            if let Some((_, quote)) = trailing_scheme {
                if let Some(next_tok) = tokens.next() {
                    if let Some(q) = quote {
                        if let Some(q_pos) = next_tok.rfind(q) {
                            out.push_str(&next_tok[q_pos..]);
                        }
                    } else if let Some(p) = next_tok
                        .chars()
                        .last()
                        .filter(|c| matches!(c, ',' | ';' | ')' | '}'))
                    {
                        out.push(p);
                    }
                }
            }
            continue;
        }

        // Step 3: redact well-known secret token prefixes after stripping surrounding punctuation.
        if has_secret_prefix(&working) {
            out.push_str("[REDACTED]");
            continue;
        }

        out.push_str(&working);
    }
    out
}

fn truncate_error(raw: &str) -> String {
    let redacted = redact_secrets(raw);
    if redacted.chars().count() <= MAX_ERROR_CHARS {
        return redacted;
    }
    let mut out: String = redacted.chars().take(MAX_ERROR_CHARS - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn redacts_bearer_api_key_and_url_credentials() {
        let dir = TempDir::new().unwrap();
        let store = ServerHealthStore::new(dir.path().to_path_buf());
        let entry = store
            .record_failure(
                "srv",
                "GET https://alice:s3cr3t@example.com/mcp failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 api_key=abc123 sk-live999",
                1000,
                2,
                60,
            )
            .unwrap();
        assert!(!entry.last_error.contains("s3cr3t"));
        assert!(!entry.last_error.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!entry.last_error.contains("abc123"));
        assert!(!entry.last_error.contains("sk-live999"));
        assert!(entry.last_error.contains("[REDACTED]"));
    }

    #[test]
    fn clock_rollback_does_not_lock_circuit_open() {
        let dir = TempDir::new().unwrap();
        let store = ServerHealthStore::new(dir.path().to_path_buf());
        store.record_failure("srv", "err", 10_000, 1, 60).unwrap();
        assert!(store.is_circuit_open("srv", 10_001).is_some());
        assert!(store.is_circuit_open("srv", 5_000).is_none());
    }

    #[test]
    fn redact_secrets_covers_query_params_userinfo_prefixes_and_split_colon_tokens() {
        let raw = concat!(
            "GET https://ghp_USERINFO@api.example.com/v1?foo=1&token=qtok123&api_key=qk456#access_token=frag789 ",
            "header token: nexttok999 ",
            "{\"secret\":\"jsec888\"} ",
            "prefix,password=midpw123;ok ",
            "(\"github_pat_abc\") (xoxp-111) [xoxa-222] AKIAEXAMPLE123 glpat-xyz sk_live_999 eyJhbG.sig"
        );
        let redacted = redact_secrets(raw);
        for leaked in [
            "ghp_USERINFO",
            "qtok123",
            "qk456",
            "frag789",
            "nexttok999",
            "jsec888",
            "midpw123",
            "github_pat_abc",
            "xoxp-111",
            "xoxa-222",
            "AKIAEXAMPLE123",
            "glpat-xyz",
            "sk_live_999",
            "eyJhbG.sig",
        ] {
            assert!(
                !redacted.contains(leaked),
                "secret {leaked:?} leaked in: {redacted}"
            );
        }
        assert!(redacted.contains("foo=1"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn health_store_recovers_from_corrupt_json_and_rejects_symlink_or_dir_lock() {
        let dir = TempDir::new().unwrap();
        let store = ServerHealthStore::new(dir.path().to_path_buf());
        fs::write(store.path(), "{not valid json").unwrap();

        let entry = store
            .record_failure("srv", "boom", 5_000, 2, 60)
            .expect("corrupt health file should reset on write");
        assert_eq!(entry.consecutive_failures, 1);

        // Unlocked stale lockfile on disk must not block acquisition.
        let lock_path = dir.path().join(SERVER_HEALTH_LOCK_FILENAME);
        fs::write(&lock_path, "pid=999999\n").unwrap();
        store.record_success("srv").unwrap();
        assert!(lock_path.exists());

        // Directory at lock path must fail closed.
        let bad_dir = TempDir::new().unwrap();
        let bad_store = ServerHealthStore::new(bad_dir.path().to_path_buf());
        fs::create_dir_all(bad_dir.path().join(SERVER_HEALTH_LOCK_FILENAME)).unwrap();
        assert!(bad_store.record_failure("srv", "err", 1, 1, 10).is_err());

        // Directory at health path must fail closed.
        let bad_dir2 = TempDir::new().unwrap();
        let bad_store2 = ServerHealthStore::new(bad_dir2.path().to_path_buf());
        fs::create_dir_all(bad_store2.path()).unwrap();
        assert!(bad_store2.record_failure("srv", "err", 1, 1, 10).is_err());
        assert!(bad_store2.prune_stale_servers(&BTreeSet::new()).is_err());
    }

    #[test]
    fn redact_secrets_handles_unicode_colons_unquoted_bearer_multi_urls_and_escaped_quotes() {
        let non_ascii = redact_secrets("오류: 연결 실패");
        assert_eq!(non_ascii, "오류: 연결 실패");

        let non_ascii_before_key = redact_secrets("오류token: secret_kor_999");
        assert!(!non_ascii_before_key.contains("secret_kor_999"));
        assert!(non_ascii_before_key.contains("[REDACTED]"));

        let unquoted = redact_secrets(
            "authorization=Bearer unq_tok_1 authorization:Basic unq_bas_2, header=authorization=basic unq_bas_3;",
        );
        for leaked in ["unq_tok_1", "unq_bas_2", "unq_bas_3"] {
            assert!(
                !unquoted.contains(leaked),
                "unquoted scheme secret {leaked:?} leaked in: {unquoted}"
            );
        }

        let urls = redact_secrets(
            "https://alice:p@ss@one.example/path,https://bob:x@y@two.example/?next=https://carol:z@three.example/end",
        );
        for leaked in ["alice", "p@ss", "bob", "x@y", "carol", ":z@"] {
            assert!(
                !urls.contains(leaked),
                "url userinfo {leaked:?} leaked in: {urls}"
            );
        }
        assert!(urls.contains("https://[REDACTED]@one.example/path"));
        assert!(urls.contains("https://[REDACTED]@two.example/"));
        assert!(urls.contains("https://[REDACTED]@three.example/end"));

        let escaped = redact_secrets(
            r#"{"api_key":"part1\"part2\\end_secret"} token='q1\'q2_secret' x-api-key: xak_123 x-auth-token=xat_456"#,
        );
        for leaked in [
            "part1",
            "part2",
            "end_secret",
            "q1",
            "q2_secret",
            "xak_123",
            "xat_456",
        ] {
            assert!(
                !escaped.contains(leaked),
                "escaped/header secret {leaked:?} leaked in: {escaped}"
            );
        }

        // Regression: earlier secret in the same token ending with `<sensitive_key>:` must also redact,
        // and prefix text before a clean URL must survive when a later URL has userinfo.
        let same_tok = redact_secrets(r#"{"password":"leak123","token": "nextval"}"#);
        assert!(
            !same_tok.contains("leak123"),
            "earlier secret leaked in: {same_tok}"
        );
        assert!(
            !same_tok.contains("nextval"),
            "nextval secret leaked in: {same_tok}"
        );
        let prefix_url =
            redact_secrets("https://one.example/?next=https://carol:z@three.example/end");
        assert!(
            prefix_url
                .starts_with("https://one.example/?next=https://[REDACTED]@three.example/end"),
            "prefix URL dropped: {prefix_url}"
        );
    }
}
