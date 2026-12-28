use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, ServerHealthEntry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Secret-free indexing health state persisted inside each `SchemaCache` directory.
pub const SERVER_HEALTH_FILENAME: &str = ".server-health.json";
const SERVER_HEALTH_LOCK_FILENAME: &str = ".server-health.lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const LOCK_STALE_AGE: Duration = Duration::from_secs(30);

const MAX_ERROR_CHARS: usize = 240;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct HealthFileLock {
    path: PathBuf,
}

impl HealthFileLock {
    fn acquire(lock_path: &Path) -> Result<Self, AgyLazyError> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                parse_err(format!(
                    "failed to create server health dir '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        let start = Instant::now();
        let mut backoff_ms = 5u64;
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(lock_path)
            {
                Ok(mut file) => {
                    let _ = std::io::Write::write_all(
                        &mut file,
                        format!("{}\n", std::process::id()).as_bytes(),
                    );
                    return Ok(Self {
                        path: lock_path.to_path_buf(),
                    });
                }
                Err(err)
                    if err.kind() == ErrorKind::AlreadyExists
                        || (cfg!(windows) && err.kind() == ErrorKind::PermissionDenied) =>
                {
                    if err.kind() == ErrorKind::AlreadyExists {
                        let is_stale = fs::metadata(lock_path)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|modified| modified.elapsed().ok())
                            .is_some_and(|age| age > LOCK_STALE_AGE);
                        if is_stale {
                            let _ = fs::remove_file(lock_path);
                            continue;
                        }
                    }
                    if start.elapsed() >= LOCK_TIMEOUT {
                        return Err(parse_err(format!(
                            "timed out acquiring server health lock '{}': {err}",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(50);
                }
                Err(err) => {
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
        let _ = fs::remove_file(&self.path);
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
        match fs::read_to_string(&self.path) {
            Ok(raw) => serde_json::from_str::<HealthFile>(&raw).map_err(|err| {
                parse_err(format!(
                    "failed to parse server health '{}': {err}",
                    self.path.display()
                ))
            }),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(HealthFile::default()),
            Err(err) => Err(parse_err(format!(
                "failed to read server health '{}': {err}",
                self.path.display()
            ))),
        }
    }

    fn save_file(&self, file: &HealthFile) -> Result<(), AgyLazyError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                parse_err(format!(
                    "failed to create server health dir '{}': {err}",
                    parent.display()
                ))
            })?;
        }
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
            use std::io::Write;
            let mut f = fs::File::create(&tmp_path)?;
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
        if !self.path.exists() {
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
        // Redact URL userinfo credentials (`scheme://user:pass@host`).
        if let Some(scheme_pos) = tok.find("://") {
            let after_scheme = scheme_pos + 3;
            let rest = &tok[after_scheme..];
            if let Some(at_pos) = rest.find('@') {
                let slash_pos = rest.find('/').unwrap_or(rest.len());
                if at_pos < slash_pos && rest[..at_pos].contains(':') {
                    out.push_str(&tok[..after_scheme]);
                    out.push_str("[REDACTED]@");
                    out.push_str(&rest[at_pos + 1..]);
                    continue;
                }
            }
        }
        // Redact `key=value` / `key:value` pairs for sensitive keys.
        if let Some(sep_pos) = tok.find(['=', ':']) {
            let key = tok[..sep_pos]
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            let val = &tok[sep_pos + 1..];
            if matches!(
                key.as_str(),
                "api_key"
                    | "apikey"
                    | "api-key"
                    | "token"
                    | "access_token"
                    | "refresh_token"
                    | "secret"
                    | "client_secret"
                    | "password"
                    | "authorization"
            ) && !val.is_empty()
            {
                out.push_str(&tok[..=sep_pos]);
                out.push_str("[REDACTED]");
                if let Some(q) = val.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    let after_q = &val[q.len_utf8()..];
                    if !after_q.contains(q)
                        && (after_q.eq_ignore_ascii_case("bearer")
                            || after_q.eq_ignore_ascii_case("basic"))
                    {
                        if let Some(next_tok) = tokens.next() {
                            if let Some(q_pos) = next_tok.rfind(q) {
                                out.push_str(&next_tok[q_pos..]);
                            }
                        }
                    }
                }
                continue;
            }
        }
        // Redact well-known secret token prefixes.
        let bare = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'));
        if bare.starts_with("sk-")
            || bare.starts_with("ghp_")
            || bare.starts_with("gho_")
            || bare.starts_with("AIza")
            || bare.starts_with("xoxb-")
        {
            out.push_str("[REDACTED]");
            continue;
        }
        out.push_str(tok);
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
}
