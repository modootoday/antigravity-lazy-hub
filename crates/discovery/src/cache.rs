use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, CacheScope, McpServerConfig, McpToolDescriptor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current on-disk schema version for `SchemaCache` entries (v1 entries cleanly miss).
pub const CACHE_SCHEMA_VERSION: u32 = 2;

/// Stamp file updated atomically inside each `SchemaCache` directory whenever a server entry is stored.
pub const INDEX_STAMP_FILENAME: &str = ".index-stamp";

/// Upper bound (24h) applied to downstream MCP `tools/list` `ttlMs` hints.
pub const MAX_CACHE_TTL_MS: u64 = 86_400_000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome of consulting the file-backed MCP tool schema cache.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheLookup {
    /// Entry exists, scope and config fingerprint match, and age is within `ttl_ms`.
    Hit(Vec<McpToolDescriptor>),
    /// Entry exists and scope/config fingerprint match, but age meets or exceeds `ttl_ms`.
    Stale(Vec<McpToolDescriptor>),
    /// No valid v2 cache entry exists for this scoped server config.
    Miss,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct CachedServerSchemas {
    schema_version: u32,
    server_name: String,
    cache_scope: String,
    config_fingerprint: String,
    cached_at_unix_ms: u64,
    ttl_ms: u64,
    tools: Vec<McpToolDescriptor>,
}

/// File-backed MCP tool schema cache keyed by `sha256("{scope}\0{server_name}")`
/// and a scope-aware config fingerprint.
#[derive(Debug, Clone)]
pub struct SchemaCache {
    cache_dir: PathBuf,
    ttl_ms: u64,
}

impl SchemaCache {
    pub fn new(cache_dir: PathBuf, ttl_sec: u64) -> Self {
        Self {
            cache_dir,
            ttl_ms: ttl_sec.saturating_mul(1_000),
        }
    }

    pub fn lookup(&self, server: &McpServerConfig, now_unix_sec: u64) -> CacheLookup {
        let scope = cache_scope_for_source(&server.source);
        self.lookup_scoped(server, &scope, now_unix_sec.saturating_mul(1_000))
    }

    pub fn lookup_ms(&self, server: &McpServerConfig, now_unix_ms: u64) -> CacheLookup {
        let scope = cache_scope_for_source(&server.source);
        self.lookup_scoped(server, &scope, now_unix_ms)
    }

    pub fn lookup_scoped(
        &self,
        server: &McpServerConfig,
        cache_scope: &str,
        now_unix_ms: u64,
    ) -> CacheLookup {
        let scope = normalize_cache_scope(cache_scope);
        let path = self.entry_path(&scope, &server.name);
        let Ok(raw) = fs::read_to_string(&path) else {
            return CacheLookup::Miss;
        };
        let Ok(entry) = serde_json::from_str::<CachedServerSchemas>(&raw) else {
            return CacheLookup::Miss;
        };
        if entry.schema_version != CACHE_SCHEMA_VERSION
            || entry.server_name != server.name
            || entry.cache_scope != scope
        {
            return CacheLookup::Miss;
        }
        let expected_fp = config_fingerprint(&scope, server);
        if entry.config_fingerprint != expected_fp {
            return CacheLookup::Miss;
        }
        if now_unix_ms < entry.cached_at_unix_ms {
            return CacheLookup::Stale(entry.tools);
        }
        let age_ms = now_unix_ms.saturating_sub(entry.cached_at_unix_ms);
        let effective_ttl_ms = if self.ttl_ms == 0 {
            0
        } else {
            entry.ttl_ms.min(self.ttl_ms)
        };
        if effective_ttl_ms > 0
            && age_ms < effective_ttl_ms
            && now_unix_ms <= entry.cached_at_unix_ms.saturating_add(self.ttl_ms)
        {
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
        let scope = cache_scope_for_source(&server.source);
        self.store_scoped(
            server,
            &scope,
            tools,
            now_unix_sec.saturating_mul(1_000),
            None,
        )
    }

    pub fn store_ms(
        &self,
        server: &McpServerConfig,
        tools: &[McpToolDescriptor],
        now_unix_ms: u64,
        ttl_ms_override: Option<u64>,
    ) -> Result<(), AgyLazyError> {
        let scope = cache_scope_for_source(&server.source);
        self.store_scoped(server, &scope, tools, now_unix_ms, ttl_ms_override)
    }

    pub fn store_scoped(
        &self,
        server: &McpServerConfig,
        cache_scope: &str,
        tools: &[McpToolDescriptor],
        now_unix_ms: u64,
        ttl_ms_override: Option<u64>,
    ) -> Result<(), AgyLazyError> {
        let scope = normalize_cache_scope(cache_scope);
        let target = self.entry_path(&scope, &server.name);
        let cacheable_tools: Vec<McpToolDescriptor> = tools
            .iter()
            .filter(|t| !matches!(t.cache_scope, Some(CacheScope::None | CacheScope::Session)))
            .cloned()
            .collect();

        if cacheable_tools.is_empty() {
            let removed = match fs::remove_file(&target) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => {
                    return Err(parse_err(format!(
                        "failed to remove stale schema cache file '{}': {err}",
                        target.display()
                    )));
                }
            };
            if removed {
                let stamp_path = self.cache_dir.join(INDEX_STAMP_FILENAME);
                let stamp_payload = format!("{now_unix_ms}:{scope}:{}\n", server.name);
                write_atomic(&stamp_path, stamp_payload.as_bytes())?;
            }
            return Ok(());
        }

        fs::create_dir_all(&self.cache_dir).map_err(|err| {
            parse_err(format!(
                "failed to create schema cache dir '{}': {err}",
                self.cache_dir.display()
            ))
        })?;

        let ttl_ms = match ttl_ms_override {
            Some(ms) => ms.min(MAX_CACHE_TTL_MS),
            None => match cacheable_tools
                .iter()
                .filter_map(|t| t.ttl_ms)
                .map(|ms| ms.min(MAX_CACHE_TTL_MS))
                .min()
            {
                Some(tool_ttl) => self.ttl_ms.min(tool_ttl),
                None => self.ttl_ms,
            },
        };

        let entry = CachedServerSchemas {
            schema_version: CACHE_SCHEMA_VERSION,
            server_name: server.name.clone(),
            cache_scope: scope.clone(),
            config_fingerprint: config_fingerprint(&scope, server),
            cached_at_unix_ms: now_unix_ms,
            ttl_ms,
            tools: cacheable_tools,
        };

        let bytes = serde_json::to_vec_pretty(&entry).map_err(|err| {
            parse_err(format!(
                "failed to serialize schema cache entry for '{}': {err}",
                server.name
            ))
        })?;

        write_atomic(&target, &bytes)?;
        let stamp_path = self.cache_dir.join(INDEX_STAMP_FILENAME);
        let stamp_payload = format!("{now_unix_ms}:{scope}:{}\n", server.name);
        write_atomic(&stamp_path, stamp_payload.as_bytes())
    }

    fn entry_path(&self, scope: &str, server_name: &str) -> PathBuf {
        let digest = cache_entry_key(scope, server_name);
        self.cache_dir.join(format!("{digest}.json"))
    }
}

/// Computes the canonical `<sha256>` stem used for a scoped server entry in `SchemaCache`.
pub fn cache_entry_key(scope: &str, server_name: &str) -> String {
    let normalized = normalize_cache_scope(scope);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hasher.update([0u8]);
    hasher.update(server_name.as_bytes());
    hex::encode(hasher.finalize())
}

/// Deletes orphaned `<sha>.json` cache files in `cache_dir` whose stem is not present in
/// `valid_keys`, skipping `.server-health.json`, `.index-stamp`, and other dotfiles.
pub fn prune_orphaned_cache_files(
    cache_dir: &Path,
    valid_keys: &BTreeSet<String>,
) -> Result<usize, AgyLazyError> {
    let entries = match fs::read_dir(cache_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(parse_err(format!(
                "failed to read schema cache dir '{}': {err}",
                cache_dir.display()
            )));
        }
    };

    let mut pruned = 0usize;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            parse_err(format!(
                "failed to iterate schema cache dir '{}': {err}",
                cache_dir.display()
            ))
        })?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == crate::health::SERVER_HEALTH_FILENAME
            || name == INDEX_STAMP_FILENAME
            || name.starts_with('.')
        {
            continue;
        }
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if crate::capabilities::is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
            continue;
        }
        if !valid_keys.contains(stem) {
            fs::remove_file(&path).map_err(|err| {
                parse_err(format!(
                    "failed to delete orphaned schema cache file '{}': {err}",
                    path.display()
                ))
            })?;
            pruned += 1;
        }
    }
    Ok(pruned)
}

/// Derives a deterministic cache scope key (`global`, `workspace`, `workspace:<id>`, or `extra`)
/// from a discovered server's `source` label.
pub fn cache_scope_for_source(source: &str) -> String {
    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed == "global" || trimmed.starts_with("global:") {
        "global".to_string()
    } else if trimmed == "extra" || trimmed.starts_with("extra:") {
        "extra".to_string()
    } else if trimmed == "workspace" || trimmed.starts_with("workspace:plugin:") {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_cache_scope(scope: &str) -> String {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        "global".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn config_fingerprint(scope: &str, server: &McpServerConfig) -> String {
    let payload = serde_json::to_vec(&(scope, &server.name, &server.transport)).unwrap_or_default();
    sha256_hex(&payload)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), AgyLazyError> {
    use std::io::Write;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| parse_err("invalid cache target filename"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = target.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(parse_err(format!(
            "failed to write temporary schema cache file '{}': {err}",
            tmp_path.display()
        )));
    }
    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        parse_err(format!(
            "failed to finalize schema cache file '{}': {err}",
            target.display()
        ))
    })
}
