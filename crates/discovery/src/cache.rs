use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, McpServerConfig, McpToolDescriptor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_SCHEMA_VERSION: u32 = 1;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome of consulting the file-backed MCP tool schema cache.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheLookup {
    /// Entry exists, config fingerprint matches, and age is within `ttl_sec`.
    Hit(Vec<McpToolDescriptor>),
    /// Entry exists and config fingerprint matches, but age meets or exceeds `ttl_sec`.
    Stale(Vec<McpToolDescriptor>),
    /// No valid cache entry exists for this server config.
    Miss,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct CachedServerSchemas {
    schema_version: u32,
    server_name: String,
    config_fingerprint: String,
    cached_at_unix_sec: u64,
    tools: Vec<McpToolDescriptor>,
}

/// File-backed MCP tool schema cache keyed by server-name SHA-256 and config fingerprint.
#[derive(Debug, Clone)]
pub struct SchemaCache {
    cache_dir: PathBuf,
    ttl_sec: u64,
}

impl SchemaCache {
    pub fn new(cache_dir: PathBuf, ttl_sec: u64) -> Self {
        Self { cache_dir, ttl_sec }
    }

    pub fn lookup(&self, server: &McpServerConfig, now_unix_sec: u64) -> CacheLookup {
        let path = self.entry_path(&server.name);
        let Ok(raw) = fs::read_to_string(&path) else {
            return CacheLookup::Miss;
        };
        let Ok(entry) = serde_json::from_str::<CachedServerSchemas>(&raw) else {
            return CacheLookup::Miss;
        };
        if entry.schema_version != CACHE_SCHEMA_VERSION {
            return CacheLookup::Miss;
        }
        let expected_fp = config_fingerprint(server);
        if entry.config_fingerprint != expected_fp {
            return CacheLookup::Miss;
        }
        let age_sec = now_unix_sec.saturating_sub(entry.cached_at_unix_sec);
        if self.ttl_sec > 0 && age_sec < self.ttl_sec {
            CacheLookup::Hit(entry.tools)
        } else {
            CacheLookup::Stale(entry.tools)
        }
    }

    pub fn store(
        &self,
        server: &McpServerConfig,
        tools: &[McpToolDescriptor],
        now_unix_sec: u64,
    ) -> Result<(), AgyLazyError> {
        fs::create_dir_all(&self.cache_dir).map_err(|err| {
            parse_err(format!(
                "failed to create schema cache dir '{}': {err}",
                self.cache_dir.display()
            ))
        })?;

        let entry = CachedServerSchemas {
            schema_version: CACHE_SCHEMA_VERSION,
            server_name: server.name.clone(),
            config_fingerprint: config_fingerprint(server),
            cached_at_unix_sec: now_unix_sec,
            tools: tools.to_vec(),
        };

        let bytes = serde_json::to_vec_pretty(&entry).map_err(|err| {
            parse_err(format!(
                "failed to serialize schema cache entry for '{}': {err}",
                server.name
            ))
        })?;

        let target = self.entry_path(&server.name);
        write_atomic(&target, &bytes)
    }

    fn entry_path(&self, server_name: &str) -> PathBuf {
        let digest = sha256_hex(server_name.as_bytes());
        self.cache_dir.join(format!("{digest}.json"))
    }
}

pub(crate) fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn config_fingerprint(server: &McpServerConfig) -> String {
    let payload = serde_json::to_vec(&(&server.name, &server.transport)).unwrap_or_default();
    sha256_hex(&payload)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), AgyLazyError> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| parse_err("invalid cache target filename"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = target.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp_path, bytes).map_err(|err| {
        parse_err(format!(
            "failed to write temporary schema cache file '{}': {err}",
            tmp_path.display()
        ))
    })?;
    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        parse_err(format!(
            "failed to finalize schema cache file '{}': {err}",
            target.display()
        ))
    })
}
