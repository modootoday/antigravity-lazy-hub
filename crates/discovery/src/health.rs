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

pub(crate) fn open_regular_no_follow(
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

pub(crate) fn verify_regular_file_target(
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
        let bytes = serde_json::to_vec_pretty(file)
            .map_err(|err| parse_err(format!("failed to serialize server health: {err}")))?;
        crate::cache::write_atomic_file(&self.path, &bytes, "server health file")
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
            | "key"
            | "cookie"
            | "auth"
            | "session"
            | "bearer"
            | "basic"
    )
}

const SECRET_PREFIXES: &[&str] = &[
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

fn has_secret_prefix_at(s: &str) -> bool {
    SECRET_PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_unquoted_value_delim(c: char, allow_single_quote: bool) -> bool {
    c.is_whitespace()
        || (!allow_single_quote && c == '\'')
        || matches!(
            c,
            '&' | ';' | '#' | ',' | '"' | ')' | ']' | '}' | '>' | '<' | '`'
        )
}

fn is_after_quote_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']' | ')' | ':' | '=' | '&' | '#')
}

fn is_url_authority_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '/' | '?' | '#' | '\\' | '"' | '\'' | ',' | ';' | ')' | '}' | ']' | '>' | '<'
        )
}

fn skip_ws(s: &str, start: usize) -> usize {
    let mut i = start;
    for ch in s[start..].chars() {
        if ch.is_whitespace() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

/// Matches a leading quote (`"`, `'`) or JSON/Debug-escaped quote (`\"`, `\'`).
/// Returns `(quote_char, prefix_byte_len, is_escaped)`.
fn match_quote_prefix(s: &str) -> Option<(char, usize, bool)> {
    if s.starts_with('"') {
        Some(('"', 1, false))
    } else if s.starts_with('\'') {
        Some(('\'', 1, false))
    } else if s.starts_with("\\\"") {
        Some(('"', 2, true))
    } else if s.starts_with("\\'") {
        Some(('\'', 2, true))
    } else {
        None
    }
}

/// Matches a leading `Bearer` or `Basic` scheme (case-insensitive) followed by whitespace
/// (including newlines). Returns `after_ws` relative to `s`.
fn match_auth_scheme_ws(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let lower_len = if bytes.len() >= 6 && bytes[..6].eq_ignore_ascii_case(b"bearer") {
        6
    } else if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"basic") {
        5
    } else {
        return None;
    };
    let after_ws = skip_ws(s, lower_len);
    if after_ws > lower_len {
        Some(after_ws)
    } else {
        None
    }
}

/// Consumes a quoted value starting immediately after the opening quote (or escaped quote).
/// Handles backslash escapes (`\"`, `\'`, `\\`) and embedded matching quotes followed by
/// non-delimiter continuation characters (e.g. `"Bearer part1"part2"`).
/// Returns `(consumed_bytes_including_closing_quote, closed_with_quote)`.
fn consume_quoted_value(s: &str, quote: char, is_escaped_quote: bool) -> (usize, bool) {
    if is_escaped_quote {
        let mut idx = 0usize;
        let bytes = s.as_bytes();
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == b'\\' {
                if bytes.get(idx + 1) == Some(&b'\\') {
                    idx += 2;
                    continue;
                }
                if bytes.get(idx + 1) == Some(&(quote as u8)) {
                    let after_q = idx + 2;
                    match s[after_q..].chars().next() {
                        None => return (after_q, true),
                        Some(next) if is_after_quote_delimiter(next) || next == quote => {
                            return (after_q, true);
                        }
                        Some(_) => {
                            idx = after_q;
                            continue;
                        }
                    }
                }
                idx += 1;
                continue;
            }
            if b == quote as u8 {
                // Hit an unescaped outer string terminator before seeing closing escaped quote.
                return (idx, false);
            }
            idx += s[idx..].chars().next().map(char::len_utf8).unwrap_or(1);
        }
        return (s.len(), false);
    }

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
            let after_q = idx + ch.len_utf8();
            match s[after_q..].chars().next() {
                None => return (after_q, true),
                Some(next) if is_after_quote_delimiter(next) => return (after_q, true),
                // Embedded matching quote followed by continuation characters; keep consuming.
                Some(_) => continue,
            }
        }
    }
    (s.len(), false)
}

fn consume_unquoted_value(s: &str, allow_single_quote: bool) -> usize {
    for (idx, ch) in s.char_indices() {
        if is_unquoted_value_delim(ch, allow_single_quote) {
            return idx;
        }
    }
    s.len()
}

fn redact_quoted_secret(
    raw: &str,
    start_after_open_quote: usize,
    quote: char,
    is_escaped_quote: bool,
    out: &mut String,
) -> usize {
    let rest = &raw[start_after_open_quote..];
    let mut val_start = start_after_open_quote;
    if let Some(after_ws) = match_auth_scheme_ws(rest) {
        out.push_str(&rest[..after_ws]);
        val_start = start_after_open_quote + after_ws;
    }
    let val_rest = &raw[val_start..];
    let (consumed, closed) = consume_quoted_value(val_rest, quote, is_escaped_quote);
    let close_len = if is_escaped_quote {
        2
    } else {
        quote.len_utf8()
    };
    let content_len = if closed {
        consumed.saturating_sub(close_len)
    } else {
        consumed
    };
    if content_len > 0 {
        out.push_str("[REDACTED]");
    }
    if closed {
        if is_escaped_quote {
            out.push('\\');
        }
        out.push(quote);
    }
    val_start + consumed
}

fn redact_secret_value(raw: &str, start: usize, in_double_quote: bool, out: &mut String) -> usize {
    let ws_end = skip_ws(raw, start);
    let rest = &raw[ws_end..];
    let Some(first) = rest.chars().next() else {
        return start;
    };
    if let Some((q, q_len, q_escaped)) = match_quote_prefix(rest) {
        out.push_str(&raw[start..ws_end]);
        out.push_str(&rest[..q_len]);
        return redact_quoted_secret(raw, ws_end + q_len, q, q_escaped, out);
    }
    if is_unquoted_value_delim(first, in_double_quote) {
        return start;
    }
    out.push_str(&raw[start..ws_end]);
    let mut val_start = ws_end;
    if let Some(after_ws) = match_auth_scheme_ws(rest) {
        out.push_str(&rest[..after_ws]);
        val_start = ws_end + after_ws;
        let after_scheme = &raw[val_start..];
        let Some(next_ch) = after_scheme.chars().next() else {
            return val_start;
        };
        if let Some((q, q_len, q_escaped)) = match_quote_prefix(after_scheme) {
            out.push_str(&after_scheme[..q_len]);
            return redact_quoted_secret(raw, val_start + q_len, q, q_escaped, out);
        }
        if is_unquoted_value_delim(next_ch, in_double_quote) {
            return val_start;
        }
    }
    let consumed = consume_unquoted_value(&raw[val_start..], in_double_quote);
    if consumed == 0 {
        return val_start;
    }
    out.push_str("[REDACTED]");
    val_start + consumed
}

/// Redacts common credential patterns using a single-pass, quote-aware scanner
/// before truncating error text for `.server-health.json`.
pub fn redact_secrets(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_double_quote = false;

    while i < raw.len() {
        let rest = &raw[i..];

        // 1. URL userinfo authority (`scheme://userinfo@host`).
        if rest.starts_with("://") {
            out.push_str("://");
            i += 3;
            let auth_slice = &raw[i..];
            let auth_len = auth_slice
                .char_indices()
                .find(|(_, c)| is_url_authority_delim(*c))
                .map(|(idx, _)| idx)
                .unwrap_or(auth_slice.len());
            let authority = &auth_slice[..auth_len];
            if let Some(at_pos) = authority.rfind('@') {
                if at_pos > 0 {
                    out.push_str("[REDACTED]@");
                    out.push_str(&authority[at_pos + 1..]);
                    i += auth_len;
                    continue;
                }
            }
            out.push_str(authority);
            i += auth_len;
            continue;
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };

        // 2. Quoted or escaped-quoted auth schemes (e.g. `error("Bearer secret123")`, `\"Bearer s\"`).
        if let Some((q, q_len, q_escaped)) = match_quote_prefix(rest) {
            let after_q = i + q_len;
            if match_auth_scheme_ws(&raw[after_q..]).is_some() {
                out.push_str(&rest[..q_len]);
                i = redact_quoted_secret(raw, after_q, q, q_escaped, &mut out);
                continue;
            }
            if !q_escaped && q == '"' {
                in_double_quote = !in_double_quote;
            }
            out.push_str(&rest[..q_len]);
            i = after_q;
            continue;
        }

        // Preserve backslash escapes so `\"` or `\\` cannot corrupt `in_double_quote` parity.
        if ch == '\\' {
            if let Some(next_ch) = rest[1..].chars().next() {
                let adv = 1 + next_ch.len_utf8();
                out.push_str(&rest[..adv]);
                i += adv;
                continue;
            }
        }

        // 3. ASCII key/token runs at non-key boundaries.
        if is_key_char(ch) {
            let run_len = rest
                .char_indices()
                .find(|(_, c)| !is_key_char(*c))
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            let run = &rest[..run_len];
            let after_run = i + run_len;
            let lower = run.to_ascii_lowercase();

            // 3a. Sensitive key followed by optional closing quote + optional ws + `=`/`:`.
            if is_sensitive_key(&lower) {
                let mut sep_probe = after_run;
                let mut saw_key_quote = None;
                if let Some((q, q_len, q_escaped)) = match_quote_prefix(&raw[sep_probe..]) {
                    let q_end = sep_probe + q_len;
                    let ws_after_q = skip_ws(raw, q_end);
                    if raw[ws_after_q..].starts_with(':') || raw[ws_after_q..].starts_with('=') {
                        sep_probe = ws_after_q;
                        saw_key_quote = Some((q, q_escaped));
                    }
                }
                if saw_key_quote.is_none() {
                    sep_probe = skip_ws(raw, after_run);
                }
                if let Some(sep) = raw[sep_probe..]
                    .chars()
                    .next()
                    .filter(|c| *c == '=' || *c == ':')
                {
                    if saw_key_quote == Some(('"', false)) && in_double_quote {
                        in_double_quote = false;
                    }
                    let after_sep = sep_probe + sep.len_utf8();
                    let is_scheme = sep == ':' && raw[after_sep..].starts_with("//");
                    if !is_scheme {
                        out.push_str(&raw[i..after_sep]);
                        let next_i = redact_secret_value(raw, after_sep, in_double_quote, &mut out);
                        i = if next_i > after_sep {
                            next_i
                        } else {
                            after_sep
                        };
                        continue;
                    }
                }
            }

            // 3b. Standalone `Bearer <secret>` / `Basic <secret>` followed by whitespace.
            if lower == "bearer" || lower == "basic" {
                if let Some(after_ws) = match_auth_scheme_ws(rest) {
                    let val_pos = i + after_ws;
                    let after_scheme = &raw[val_pos..];
                    if let Some(next_ch) = after_scheme.chars().next() {
                        if let Some((q, q_len, q_escaped)) = match_quote_prefix(after_scheme) {
                            out.push_str(&rest[..after_ws]);
                            out.push_str(&after_scheme[..q_len]);
                            i = redact_quoted_secret(raw, val_pos + q_len, q, q_escaped, &mut out);
                            continue;
                        }
                        if !is_unquoted_value_delim(next_ch, in_double_quote) {
                            out.push_str(&rest[..after_ws]);
                            let consumed = consume_unquoted_value(after_scheme, in_double_quote);
                            out.push_str("[REDACTED]");
                            i = val_pos + consumed;
                            continue;
                        }
                    }
                }
            }

            // 3c. Well-known secret prefixes (e.g. `sk-`, `ghp_`, `AIza`, `eyJ` including `.sig`).
            if has_secret_prefix_at(rest) {
                let consumed = consume_unquoted_value(rest, in_double_quote);
                out.push_str("[REDACTED]");
                i += consumed.max(run_len);
                continue;
            }

            out.push_str(run);
            i = after_run;
            continue;
        }

        out.push(ch);
        i += ch.len_utf8();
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

    #[test]
    fn redact_secrets_single_pass_lexer_covers_h5_edge_cases() {
        let cases = [
            (
                "api_key= secret123 next",
                &["secret123"][..],
                &["next"][..],
            ),
            (
                r#"token="part1 part2" ok"#,
                &["part1", "part2"][..],
                &["ok"][..],
            ),
            (
                r#"{"api_key": "part1 part2", "safe": 1}"#,
                &["part1", "part2"][..],
                &[r#""safe": 1"#][..],
            ),
            (
                r#"{"Authorization":"Bearer s1, s2"}"#,
                &["s1", "s2"][..],
                &["Bearer"][..],
            ),
            (
                "key=kval cookie=cval auth=aval session=sval bearer=bval basic=basval",
                &["kval", "cval", "aval", "sval", "bval", "basval"][..],
                &[][..],
            ),
            (
                "https://api.example/x?key=AIzaSySECRET123&foo=sk-live999&error=ghp_abc123&id=eyJhbG.sig",
                &["AIzaSySECRET123", "sk-live999", "ghp_abc123", "eyJhbG", "sig"][..],
                &["api.example"][..],
            ),
            (
                r#"error("Bearer secret123")"#,
                &["secret123"][..],
                &["error(", "Bearer"][..],
            ),
            (
                "Bearer:secret123",
                &["secret123"][..],
                &["Bearer:"][..],
            ),
            (
                r#""Bearer part1"part2""#,
                &["part1", "part2"][..],
                &["Bearer"][..],
            ),
            (
                "한국어접두사 token=비밀값_123 끝",
                &["비밀값_123"][..],
                &["한국어접두사", "끝"][..],
            ),
        ];

        for (input, forbidden, required) in cases {
            let redacted = redact_secrets(input);
            for leak in forbidden {
                assert!(
                    !redacted.contains(leak),
                    "secret {leak:?} leaked for input {input:?} -> {redacted:?}"
                );
            }
            for keep in required {
                assert!(
                    redacted.contains(keep),
                    "expected {keep:?} preserved for input {input:?} -> {redacted:?}"
                );
            }
            assert!(
                redacted.contains("[REDACTED]"),
                "expected [REDACTED] for input {input:?} -> {redacted:?}"
            );
        }
    }

    #[test]
    fn redact_secrets_covers_escaped_quotes_newlines_quoted_eq_and_embedded_apostrophe() {
        let cases = [
            (
                r#"{"msg": "token=\"secret123\""}"#,
                &["secret123"][..],
                &[r#"\"[REDACTED]\""#][..],
            ),
            (
                r#"api_key: \"secret123\""#,
                &["secret123"][..],
                &[r#"api_key: \"[REDACTED]\""#][..],
            ),
            (
                r#"Authorization: Bearer \"secret123\""#,
                &["secret123"][..],
                &[r#"Bearer \"[REDACTED]\""#][..],
            ),
            (
                r#"{"msg": "token=\"part1\"part2\""}"#,
                &["part1", "part2"][..],
                &[r#"\"[REDACTED]\""#][..],
            ),
            (
                "Authorization: Bearer\nsecret123",
                &["secret123"][..],
                &["Bearer\n[REDACTED]"][..],
            ),
            (
                "Bearer\r\nsecret123",
                &["secret123"][..],
                &["Bearer\r\n[REDACTED]"][..],
            ),
            (
                "token:\n  secret123",
                &["secret123"][..],
                &["token:\n  [REDACTED]"][..],
            ),
            (
                "api_key=\nsecret123",
                &["secret123"][..],
                &["api_key=\n[REDACTED]"][..],
            ),
            (
                r#""api_key"="secret123""#,
                &["secret123"][..],
                &[r#""api_key"="[REDACTED]""#][..],
            ),
            (
                "'token' = 'secret123'",
                &["secret123"][..],
                &["'token' = '[REDACTED]'"][..],
            ),
            (
                r#"err="password=p'ssw0rd""#,
                &["p'ssw0rd", "ssw0rd"][..],
                &[r#"err="password=[REDACTED]""#][..],
            ),
        ];

        for (input, forbidden, required) in cases {
            let redacted = redact_secrets(input);
            for leak in forbidden {
                assert!(
                    !redacted.contains(leak),
                    "secret {leak:?} leaked for input {input:?} -> {redacted:?}"
                );
            }
            for keep in required {
                assert!(
                    redacted.contains(keep),
                    "expected {keep:?} preserved for input {input:?} -> {redacted:?}"
                );
            }
            assert!(
                redacted.contains("[REDACTED]"),
                "expected [REDACTED] for input {input:?} -> {redacted:?}"
            );
        }
    }
}
