use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, ServerHealthEntry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Secret-free indexing health state persisted inside each `SchemaCache` directory.
pub const SERVER_HEALTH_FILENAME: &str = ".server-health.json";

const MAX_ERROR_CHARS: usize = 240;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

    fn load_file(&self) -> HealthFile {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return HealthFile::default();
        };
        serde_json::from_str::<HealthFile>(&raw).unwrap_or_default()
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
        fs::write(&tmp_path, bytes).map_err(|err| {
            parse_err(format!(
                "failed to write temp server health '{}': {err}",
                tmp_path.display()
            ))
        })?;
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
        let file = self.load_file();
        let stored = file.servers.get(server_name)?;
        let until = stored.open_until_unix_ms?;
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
        let mut file = self.load_file();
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
        let mut file = self.load_file();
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
        let file = self.load_file();
        file.servers
            .into_iter()
            .map(|(server_name, stored)| {
                let circuit_open = stored.open_until_unix_ms.is_some_and(|u| now_ms < u);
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
}

fn truncate_error(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_ERROR_CHARS {
        return collapsed;
    }
    let mut out: String = collapsed.chars().take(MAX_ERROR_CHARS - 1).collect();
    out.push('…');
    out
}
