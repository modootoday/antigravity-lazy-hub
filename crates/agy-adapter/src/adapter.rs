use crate::integrity::{
    atomic_write_bytes, atomic_write_bytes_with_mode, capture_unix_mode, generate_snapshot_id,
    make_backup_filename, path_map_key, resolve_contained_path, sha256_hex,
    validate_manifest_strict, validate_no_cross_collection_collisions, validate_safe_relative_path,
    verify_no_symlink_ancestors, SNAPSHOT_HISTORY_DIR,
};
use crate::lock::{verify_snapshot_dir_not_symlink, SnapshotFileLock};
use crate::projection::{
    merge_disabled_mcp_servers, reconcile_global_config_baseline, render_catalog_index_markdown,
    render_demoted_rule_markdown, render_projected_file, render_proxied_plugin_mcp_config,
    strip_utf8_bom, validate_disable_plugins,
};
use crate::protection::{evaluate_protection, extract_source_plugin, plugin_name_key};
use crate::vault::{
    apply_vault_links_restore, apply_vault_restore, detect_duplicate_direct_skill_warnings,
    gc_unreferenced_blobs, is_reparse_or_symlink, prepare_plugin_skill_vault_plans,
    prepare_vault_link_plans, prepare_vault_plans, preview_plugin_skill_targets,
    preview_vault_link_dirs, preview_vault_skill_dirs, remove_vaulted_originals,
    restore_unlinked_links_best_effort, restore_vault_plans_best_effort, sweep_unreferenced_blobs,
    unlink_vaulted_links, validate_plain_dir_name, verify_vault_for_restore,
    verify_vault_links_for_restore, write_and_verify_vault,
};
use agy_lazy_contracts::{
    validate_snapshot_id, AdapterConfig, AdapterProjectionPort, AgyLazyError, ErrorCode,
    ManagedInventory, McpServerConfig, PinTier, ProjectionPlan, ProjectionScope, SnapshotEntry,
    SnapshotManifest, SnapshotSummary, SyncDryRunReport, SNAPSHOT_MANIFEST_VERSION,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SNAPSHOT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Estimated static overhead (tokens) introduced by `agy-lazy` meta-tools (`lazy_find`,
/// `lazy_inspect`, `lazy_call`), matching `meta-tool-protocol.sot.md`.
const META_TOOL_OVERHEAD_TOKENS: u64 = 303;
/// Estimated static overhead (tokens) for each retained non-meta native MCP server.
const RETAINED_SERVER_OVERHEAD_TOKENS: u64 = 200;

/// Summary returned by [`AntigravityAdapter::gc_storage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdapterGcReport {
    pub history_pruned: usize,
    pub orphan_baks_pruned: usize,
    pub blobs_pruned: usize,
}

pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot.json";
pub const INVENTORY_FILENAME: &str = "inventory.json";
pub const DEFAULT_TARGET_FILES: [&str; 3] = ["mcp_config.json", "skills.json", "plugins.json"];
pub const DEFAULT_GLOBAL_TARGET_FILES: [&str; 4] = [
    "mcp_config.json",
    "skills.json",
    "plugins.json",
    "config.json",
];

/// Non-destructive Google Antigravity configuration projector with SHA-256 snapshot restore.
pub struct AntigravityAdapter {
    config_root: PathBuf,
    snapshot_dir: PathBuf,
    verify_checksums_on_restore: bool,
    scope: ProjectionScope,
    target_files: Vec<String>,
}

type PlannedEntryRestore = (String, PathBuf, Option<Vec<u8>>, Option<u32>);
type PreSyncTargetSnapshot = (String, PathBuf, Option<Vec<u8>>, Option<u32>);

impl AntigravityAdapter {
    pub fn new(config_root: PathBuf, adapter_config: &AdapterConfig) -> Self {
        Self::new_with_scope(config_root, adapter_config, ProjectionScope::Workspace)
    }

    pub fn new_with_scope(
        config_root: PathBuf,
        adapter_config: &AdapterConfig,
        scope: ProjectionScope,
    ) -> Self {
        let configured_snapshot = PathBuf::from(&adapter_config.snapshot_dir);
        let snapshot_dir = if configured_snapshot.is_absolute() {
            configured_snapshot
        } else {
            config_root.join(configured_snapshot)
        };
        let defaults: &[&str] = match scope {
            ProjectionScope::Workspace => &DEFAULT_TARGET_FILES,
            ProjectionScope::Global => &DEFAULT_GLOBAL_TARGET_FILES,
        };
        Self {
            config_root,
            snapshot_dir,
            verify_checksums_on_restore: adapter_config.verify_checksums_on_restore,
            scope,
            target_files: defaults.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    pub fn scope(&self) -> ProjectionScope {
        self.scope
    }

    pub fn with_target_files(mut self, target_files: Vec<String>) -> Self {
        self.target_files = target_files;
        self
    }

    pub fn config_root(&self) -> &Path {
        &self.config_root
    }

    pub fn snapshot_dir(&self) -> &Path {
        &self.snapshot_dir
    }

    /// Read-only integrity verification of active `snapshot.json`, all backup files,
    /// and all vaulted files/blobs (SHA-256 + symlink checks).
    /// Returns `(entry_count, vault_entry_count, vault_link_count)`.
    pub fn verify_snapshot_integrity(&self) -> Result<(usize, usize, usize), AgyLazyError> {
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        if !manifest_path.is_file() {
            return Ok((0, 0, 0));
        }
        let manifest_bytes = fs::read(&manifest_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "failed to read snapshot manifest '{}': {err}",
                    manifest_path.display()
                ),
            )
        })?;
        let manifest: SnapshotManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed snapshot manifest: {err}"),
                )
            })?;
        validate_manifest_strict(&manifest)?;

        for entry in &manifest.entries {
            if entry.original_exists {
                let backup_name = entry.backup_file.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!("missing backup_file for '{}'", entry.relative_path),
                    )
                })?;
                let expected_sha = entry.sha256.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!("missing sha256 for '{}'", entry.relative_path),
                    )
                })?;
                verify_no_symlink_ancestors(&self.snapshot_dir, backup_name)?;
                let backup_path = resolve_contained_path(&self.snapshot_dir, backup_name)?;
                let bytes = fs::read(&backup_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "missing or unreadable backup file '{}': {err}",
                            backup_path.display()
                        ),
                    )
                })?;
                let actual_sha = sha256_hex(&bytes);
                if actual_sha != expected_sha {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterChecksumMismatch,
                        format!(
                            "SHA-256 mismatch for backup '{backup_name}': expected {expected_sha}, got {actual_sha}"
                        ),
                    ));
                }
            }
        }

        verify_vault_for_restore(
            &self.config_root,
            &self.snapshot_dir,
            &manifest.vault_entries,
            true,
        )?;
        verify_vault_links_for_restore(&self.config_root, &manifest.vault_links)?;

        Ok((
            manifest.entries.len(),
            manifest.vault_entries.len(),
            manifest.vault_links.len(),
        ))
    }

    /// Removes persisted state for an uninstalled plugin from active `snapshot.json`,
    /// `inventory.json`, and live `config.json` (only if `plugins.<name>.enabled == false`).
    /// Preserves immutable `history/` snapshots and content-addressed `vault/blobs/`.
    pub fn prune_plugin(&self, plugin_name: &str) -> Result<bool, AgyLazyError> {
        let trimmed = plugin_name.trim();
        if trimmed.is_empty()
            || trimmed.contains(['/', '\\'])
            || trimmed.contains("..")
            || trimmed == "."
        {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("invalid plugin name for prune: '{plugin_name}'"),
            ));
        }
        if trimmed.eq_ignore_ascii_case("agy-lazy") {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                "self-plugin 'agy-lazy' must never be pruned",
            ));
        }

        let _lock = SnapshotFileLock::acquire(&self.snapshot_dir, SNAPSHOT_LOCK_TIMEOUT)?;

        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        let inventory_path = self.snapshot_dir.join(INVENTORY_FILENAME);
        let has_manifest = manifest_path.is_file();
        let has_inventory = inventory_path.is_file();
        if !has_manifest && !has_inventory {
            return Ok(false);
        }

        let trimmed_key = plugin_name_key(trimmed);
        let matches_plugin_rel = |rel: &str| -> bool {
            let norm = rel.replace('\\', "/");
            if let Some(rest) = norm.strip_prefix("plugins/") {
                let first = rest.split('/').next().unwrap_or("");
                plugin_name_key(first) == trimmed_key
            } else {
                false
            }
        };
        let matches_plugin_name = |name: &str| -> bool { plugin_name_key(name) == trimmed_key };
        let matches_plugin_source = |source: &str| -> bool {
            if let Some((_, pname)) = source.rsplit_once(":plugin:") {
                matches_plugin_name(pname)
            } else {
                false
            }
        };

        let mut pending_manifest: Option<Vec<u8>> = None;
        if has_manifest {
            verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
            let bytes = fs::read(&manifest_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "failed to read snapshot manifest '{}': {err}",
                        manifest_path.display()
                    ),
                )
            })?;
            let mut manifest: SnapshotManifest = serde_json::from_slice(&bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed snapshot manifest: {err}"),
                )
            })?;
            validate_manifest_strict(&manifest)?;

            let before_entries = manifest.entries.len();
            let before_vault = manifest.vault_entries.len();
            manifest
                .entries
                .retain(|e| !matches_plugin_rel(&e.relative_path));
            manifest
                .vault_entries
                .retain(|ve| !matches_plugin_rel(&ve.relative_path));
            if manifest.entries.len() != before_entries
                || manifest.vault_entries.len() != before_vault
            {
                manifest.updated_at = Utc::now();
                let updated = serde_json::to_vec_pretty(&manifest).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!("failed to serialize pruned snapshot manifest: {err}"),
                    )
                })?;
                pending_manifest = Some(updated);
            }
        }

        let mut was_disabled_in_inventory = false;
        let mut pending_inventory: Option<Vec<u8>> = None;
        if has_inventory {
            verify_no_symlink_ancestors(&self.snapshot_dir, INVENTORY_FILENAME)?;
            let bytes = fs::read(&inventory_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "failed to read managed inventory '{}': {err}",
                        inventory_path.display()
                    ),
                )
            })?;
            let mut inv: ManagedInventory = serde_json::from_slice(&bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed managed inventory: {err}"),
                )
            })?;
            validate_inventory_strict(&inv)?;

            let before_vaulted = inv.vaulted_skills.len();
            let before_servers = inv.servers.len();
            let before_skills = inv.skills.len();
            let before_disabled = inv.disabled_plugins.len();

            inv.vaulted_skills
                .retain(|vs| !matches_plugin_rel(&vs.source_rel_path));
            inv.servers.retain(|s| !matches_plugin_source(&s.source));
            inv.skills.retain(|s| !matches_plugin_source(&s.source));
            inv.disabled_plugins.retain(|p| {
                let drop = matches_plugin_name(p);
                if drop {
                    was_disabled_in_inventory = true;
                }
                !drop
            });

            if inv.vaulted_skills.len() != before_vaulted
                || inv.servers.len() != before_servers
                || inv.skills.len() != before_skills
                || inv.disabled_plugins.len() != before_disabled
            {
                let updated = serde_json::to_vec_pretty(&inv).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!("failed to serialize pruned managed inventory: {err}"),
                    )
                })?;
                pending_inventory = Some(updated);
            }
        }

        let config_path = self.config_root.join("config.json");
        let mut pending_config: Option<Vec<u8>> = None;
        if was_disabled_in_inventory && config_path.is_file() {
            verify_no_symlink_ancestors(&self.config_root, "config.json")?;
            let raw = fs::read(&config_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read config.json '{}' during plugin prune: {err}",
                        config_path.display()
                    ),
                )
            })?;
            let mut root = serde_json::from_slice::<serde_json::Value>(strip_utf8_bom(&raw))
                .map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "config.json '{}' is not valid JSON during plugin prune: {err}",
                            config_path.display()
                        ),
                    )
                })?;
            if !root.is_object() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "config.json root must be a JSON object",
                ));
            }
            let mut removed = false;
            if let Some(plugins_obj) = root
                .get_mut("plugins")
                .and_then(serde_json::Value::as_object_mut)
            {
                let keys_to_clean: Vec<String> = plugins_obj
                    .iter()
                    .filter(|(k, v)| {
                        matches_plugin_name(k)
                            && v.get("enabled").and_then(serde_json::Value::as_bool) == Some(false)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in keys_to_clean {
                    let should_remove_entry = if let Some(entry_obj) = plugins_obj
                        .get_mut(&k)
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        entry_obj.remove("enabled");
                        removed = true;
                        entry_obj.is_empty()
                    } else {
                        false
                    };
                    if should_remove_entry {
                        plugins_obj.remove(&k);
                    }
                }
            }
            if removed {
                let mut out = serde_json::to_vec_pretty(&root).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!("failed to serialize pruned config.json: {err}"),
                    )
                })?;
                out.push(b'\n');
                pending_config = Some(out);
            }
        }

        let mut changed = false;
        if let Some(updated) = pending_manifest {
            atomic_write_bytes(&manifest_path, &updated)?;
            changed = true;
        }
        if let Some(updated) = pending_inventory {
            atomic_write_bytes(&inventory_path, &updated)?;
            changed = true;
        }
        if let Some(updated) = pending_config {
            atomic_write_bytes(&config_path, &updated)?;
            changed = true;
        }

        Ok(changed)
    }

    /// Prunes expired history snapshots beyond `history_max_snapshots` (min `1`), orphaned
    /// `*.bak` files in `snapshot_dir`, and unreferenced `vault/blobs/` entries under
    /// `SnapshotFileLock`. When `dry_run` is `true`, computes counts without mutating disk.
    pub fn gc_storage(
        &self,
        history_max_snapshots: usize,
        dry_run: bool,
    ) -> Result<AdapterGcReport, AgyLazyError> {
        if !self.snapshot_dir.exists() {
            return Ok(AdapterGcReport::default());
        }
        let _lock = SnapshotFileLock::acquire(&self.snapshot_dir, SNAPSHOT_LOCK_TIMEOUT)?;

        let retain_count = history_max_snapshots.max(1);
        let history_dir = self.snapshot_dir.join(SNAPSHOT_HISTORY_DIR);
        let mut history_files: Vec<(String, PathBuf)> = Vec::new();
        if history_dir.is_dir() {
            verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_HISTORY_DIR)?;
            let entries = fs::read_dir(&history_dir).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read snapshot history directory '{}': {err}",
                        history_dir.display()
                    ),
                )
            })?;
            for entry_res in entries {
                let entry = entry_res.map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!("failed to iterate snapshot history: {err}"),
                    )
                })?;
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let Some(stem_id) = file_name.strip_suffix(".snapshot.json") else {
                    continue;
                };
                validate_snapshot_id(stem_id)?;
                let rel = format!("{SNAPSHOT_HISTORY_DIR}/{file_name}");
                verify_no_symlink_ancestors(&self.snapshot_dir, &rel)?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to stat history snapshot '{}': {err}",
                            path.display()
                        ),
                    )
                })?;
                if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                    continue;
                }
                history_files.push((stem_id.to_string(), path));
            }
        }

        // Sort descending by snapshot ID/filename (newest first).
        history_files.sort_by(|a, b| b.0.cmp(&a.0));
        let split_idx = retain_count.min(history_files.len());
        let (retained_history, pruned_history) = history_files.split_at(split_idx);
        let history_pruned = pruned_history.len();

        let mut referenced_baks: HashSet<String> = HashSet::new();
        let mut referenced_shas: HashSet<String> = HashSet::new();
        let collect_refs = |manifest_path: &Path,
                            baks: &mut HashSet<String>,
                            shas: &mut HashSet<String>|
         -> Result<(), AgyLazyError> {
            let bytes = fs::read(manifest_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "failed to read snapshot manifest '{}' during GC: {err}",
                        manifest_path.display()
                    ),
                )
            })?;
            let manifest: SnapshotManifest = serde_json::from_slice(&bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "malformed snapshot manifest '{}' during GC: {err}",
                        manifest_path.display()
                    ),
                )
            })?;
            for entry in &manifest.entries {
                if let Some(ref bak) = entry.backup_file {
                    baks.insert(path_map_key(bak));
                }
            }
            for ve in &manifest.vault_entries {
                shas.insert(ve.sha256.to_ascii_lowercase());
                if let Some(blob_name) = ve
                    .vault_rel_path
                    .replace('\\', "/")
                    .strip_prefix("vault/blobs/")
                {
                    if !blob_name.is_empty() && !blob_name.contains('/') {
                        shas.insert(blob_name.to_ascii_lowercase());
                    }
                }
            }
            Ok(())
        };

        let active_manifest = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        if active_manifest.is_file() {
            verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
            collect_refs(&active_manifest, &mut referenced_baks, &mut referenced_shas)?;
        }
        for (_, hist_path) in retained_history {
            collect_refs(hist_path, &mut referenced_baks, &mut referenced_shas)?;
        }

        if !dry_run {
            for (_, hist_path) in pruned_history {
                fs::remove_file(hist_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to prune history snapshot '{}': {err}",
                            hist_path.display()
                        ),
                    )
                })?;
            }
        }

        let mut orphan_baks_pruned = 0usize;
        let snap_entries = fs::read_dir(&self.snapshot_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to read snapshot directory '{}': {err}",
                    self.snapshot_dir.display()
                ),
            )
        })?;
        for entry_res in snap_entries {
            let entry = entry_res.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to iterate snapshot directory: {err}"),
                )
            })?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let is_bak = Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("bak"));
            if !is_bak {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to stat backup '{}': {err}", path.display()),
                )
            })?;
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                continue;
            }
            if !referenced_baks.contains(&path_map_key(name)) {
                if !dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed to prune orphaned backup '{}': {err}",
                                path.display()
                            ),
                        )
                    })?;
                }
                orphan_baks_pruned += 1;
            }
        }

        let blobs_pruned = if dry_run {
            sweep_unreferenced_blobs(&self.snapshot_dir, &referenced_shas, true)?
        } else {
            gc_unreferenced_blobs(&self.snapshot_dir)?
        };

        Ok(AdapterGcReport {
            history_pruned,
            orphan_baks_pruned,
            blobs_pruned,
        })
    }

    fn validate_target_files(&self) -> Result<(), AgyLazyError> {
        let mut seen = HashSet::new();
        for rel in &self.target_files {
            validate_safe_relative_path(rel, "relative_path")?;
            let key = path_map_key(rel);
            if !seen.insert(key) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate target file '{rel}'"),
                ));
            }
        }
        Ok(())
    }

    fn verify_snapshot_dir_ancestors(&self) -> Result<(), AgyLazyError> {
        if let Ok(rel) = self.snapshot_dir.strip_prefix(&self.config_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() && !rel_str.starts_with('/') {
                verify_no_symlink_ancestors(&self.config_root, &rel_str)?;
            }
        }
        Ok(())
    }

    fn prepare_entry_restore(
        &self,
        entry: &SnapshotEntry,
    ) -> Result<PlannedEntryRestore, AgyLazyError> {
        verify_no_symlink_ancestors(&self.config_root, &entry.relative_path)?;
        let target_path = resolve_contained_path(&self.config_root, &entry.relative_path)?;
        if entry.original_exists {
            let backup_name = entry.backup_file.as_deref().ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("missing backup_file for '{}'", entry.relative_path),
                )
            })?;
            let expected_sha = entry.sha256.as_deref().ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("missing sha256 for '{}'", entry.relative_path),
                )
            })?;

            verify_no_symlink_ancestors(&self.snapshot_dir, backup_name)?;
            let backup_path = resolve_contained_path(&self.snapshot_dir, backup_name)?;
            let backup_bytes = fs::read(&backup_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "missing or unreadable backup file '{}': {err}",
                        backup_path.display()
                    ),
                )
            })?;

            if self.verify_checksums_on_restore {
                let actual_sha = sha256_hex(&backup_bytes);
                if actual_sha != expected_sha {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterChecksumMismatch,
                        format!(
                            "SHA-256 mismatch for '{}' (backup '{}'): expected {expected_sha}, got {actual_sha}",
                            entry.relative_path, backup_name
                        ),
                    ));
                }
            }

            Ok((
                entry.relative_path.clone(),
                target_path,
                Some(backup_bytes),
                entry.unix_mode,
            ))
        } else {
            Ok((entry.relative_path.clone(), target_path, None, None))
        }
    }

    fn restore_from_manifest_path(
        &self,
        manifest_path: &Path,
    ) -> Result<SnapshotManifest, AgyLazyError> {
        self.verify_snapshot_dir_ancestors()?;
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        if let Ok(rel) = manifest_path.strip_prefix(&self.snapshot_dir) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() && !rel_str.starts_with('/') {
                verify_no_symlink_ancestors(&self.snapshot_dir, &rel_str)?;
            }
        }
        let manifest_bytes = fs::read(manifest_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "failed to read snapshot manifest '{}': {err}",
                    manifest_path.display()
                ),
            )
        })?;

        let manifest: SnapshotManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed snapshot manifest: {err}"),
                )
            })?;
        validate_manifest_strict(&manifest)?;

        // Phase 1: load and verify EVERY backup AND EVERY vaulted file BEFORE touching any
        // target file (fail-closed, zero partial restore).
        let mut restore_plan: Vec<PlannedEntryRestore> = Vec::with_capacity(manifest.entries.len());
        let mut seen_entries: HashSet<String> = HashSet::with_capacity(manifest.entries.len());

        for entry in &manifest.entries {
            seen_entries.insert(path_map_key(&entry.relative_path));
            restore_plan.push(self.prepare_entry_restore(entry)?);
        }

        // When restoring an older history snapshot while a newer active snapshot holds
        // additional entries, vaulted files, or links, fail-closed validate the active
        // manifest and merge those extra entries into the restore plan so files added
        // or vaulted after `manifest` are cleanly restored.
        let mut effective_entries = manifest.entries.clone();
        let mut effective_vault_entries = manifest.vault_entries.clone();
        let mut effective_vault_links = manifest.vault_links.clone();
        let active_manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        if manifest_path != active_manifest_path {
            verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
            if active_manifest_path.is_file() {
                let active_bytes = fs::read(&active_manifest_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "failed to read active snapshot manifest '{}': {err}",
                            active_manifest_path.display()
                        ),
                    )
                })?;
                let active_manifest: SnapshotManifest = serde_json::from_slice(&active_bytes)
                    .map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::AdapterSnapshotInvalid,
                            format!("malformed active snapshot manifest: {err}"),
                        )
                    })?;
                validate_manifest_strict(&active_manifest)?;

                for entry in &active_manifest.entries {
                    let k = path_map_key(&entry.relative_path);
                    if seen_entries.insert(k) {
                        effective_entries.push(entry.clone());
                        restore_plan.push(self.prepare_entry_restore(entry)?);
                    }
                }

                let mut seen_vault: HashSet<String> = effective_vault_entries
                    .iter()
                    .map(|ve| path_map_key(&ve.relative_path))
                    .collect();
                for ve in active_manifest.vault_entries {
                    let k = path_map_key(&ve.relative_path);
                    if seen_vault.insert(k) {
                        effective_vault_entries.push(ve);
                    }
                }
                let mut seen_links: HashSet<String> = effective_vault_links
                    .iter()
                    .map(|vl| path_map_key(&vl.relative_path))
                    .collect();
                for vl in active_manifest.vault_links {
                    let k = path_map_key(&vl.relative_path);
                    if seen_links.insert(k) {
                        effective_vault_links.push(vl);
                    }
                }
            }
        }

        validate_no_cross_collection_collisions(
            &effective_entries,
            &effective_vault_entries,
            &effective_vault_links,
        )?;

        let vault_restore_plan = verify_vault_for_restore(
            &self.config_root,
            &self.snapshot_dir,
            &effective_vault_entries,
            self.verify_checksums_on_restore,
        )?;
        let link_restore_plan =
            verify_vault_links_for_restore(&self.config_root, &effective_vault_links)?;

        // Phase 2: apply all verified restores, clean up projected files that did not exist
        // before sync, and restore vaulted skill directories and links.
        for (rel_path, target_path, maybe_bytes, unix_mode) in restore_plan {
            verify_no_symlink_ancestors(&self.config_root, &rel_path)?;
            match maybe_bytes {
                Some(bytes) => atomic_write_bytes_with_mode(&target_path, &bytes, unix_mode)?,
                None => {
                    if target_path.exists() {
                        fs::remove_file(&target_path).map_err(|err| {
                            AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to remove projected file '{}': {err}",
                                    target_path.display()
                                ),
                            )
                        })?;
                    }
                }
            }
        }

        apply_vault_restore(
            &self.config_root,
            &vault_restore_plan,
            self.verify_checksums_on_restore,
        )?;
        apply_vault_links_restore(&self.config_root, &link_restore_plan)?;

        // Phase 3: ONLY after all target files, vaulted files, and vaulted links are restored,
        // remove active inventory.json and snapshot.json, then run refcounted blob GC.
        let inventory_path = self.snapshot_dir.join(INVENTORY_FILENAME);
        if let Err(err) = fs::remove_file(&inventory_path) {
            if err.kind() != ErrorKind::NotFound {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to remove managed inventory '{}': {err}",
                        inventory_path.display()
                    ),
                ));
            }
        }
        if let Err(err) = fs::remove_file(&active_manifest_path) {
            if err.kind() != ErrorKind::NotFound {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to remove active snapshot manifest '{}': {err}",
                        active_manifest_path.display()
                    ),
                ));
            }
        }
        let _gc_deleted = gc_unreferenced_blobs(&self.snapshot_dir)?;

        tracing::debug!(
            snapshot = %manifest_path.display(),
            snapshot_id = %manifest.snapshot_id,
            count = manifest.entries.len(),
            vaulted = manifest.vault_entries.len(),
            "agy-lazy restore complete"
        );
        Ok(manifest)
    }

    fn verify_active_resync_state(
        &self,
        manifest_path: &Path,
        inventory_path: &Path,
    ) -> Result<ActiveResyncState, AgyLazyError> {
        self.verify_snapshot_dir_ancestors()?;
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, INVENTORY_FILENAME)?;
        let manifest_bytes = fs::read(manifest_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "failed to read existing snapshot manifest '{}': {err}",
                    manifest_path.display()
                ),
            )
        })?;
        let manifest: SnapshotManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed existing snapshot manifest: {err}"),
                )
            })?;
        validate_manifest_strict(&manifest)?;

        let inv_bytes = fs::read(inventory_path).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "failed to read existing managed inventory '{}': {err}",
                    inventory_path.display()
                ),
            )
        })?;
        let inventory: ManagedInventory = serde_json::from_slice(&inv_bytes).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("malformed existing managed inventory: {err}"),
            )
        })?;
        validate_inventory_strict(&inventory)?;
        if inventory.scope != self.scope {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "managed inventory scope '{:?}' does not match adapter scope '{:?}'",
                    inventory.scope, self.scope
                ),
            ));
        }

        let mut baseline_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut entries_by_key: BTreeMap<String, SnapshotEntry> = BTreeMap::new();
        for entry in &manifest.entries {
            let key = path_map_key(&entry.relative_path);
            if entry.original_exists {
                let backup_name = entry.backup_file.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!("missing backup_file for '{}'", entry.relative_path),
                    )
                })?;
                let expected_sha = entry.sha256.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!("missing sha256 for '{}'", entry.relative_path),
                    )
                })?;
                verify_no_symlink_ancestors(&self.snapshot_dir, backup_name)?;
                let backup_path = resolve_contained_path(&self.snapshot_dir, backup_name)?;
                let bytes = fs::read(&backup_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "missing or unreadable baseline backup '{}': {err}",
                            backup_path.display()
                        ),
                    )
                })?;
                if self.verify_checksums_on_restore {
                    let actual_sha = sha256_hex(&bytes);
                    if actual_sha != expected_sha {
                        return Err(AgyLazyError::new(
                            ErrorCode::AdapterChecksumMismatch,
                            format!(
                                "baseline SHA-256 mismatch for '{}' (backup '{}'): expected {expected_sha}, got {actual_sha}",
                                entry.relative_path, backup_name
                            ),
                        ));
                    }
                }
                baseline_bytes.insert(key.clone(), bytes);
            }
            entries_by_key.insert(key, entry.clone());
        }

        // Fail closed if any previously vaulted file or link is missing or corrupted before re-syncing.
        let _ = verify_vault_for_restore(
            &self.config_root,
            &self.snapshot_dir,
            &manifest.vault_entries,
            self.verify_checksums_on_restore,
        )?;
        let _ = verify_vault_links_for_restore(&self.config_root, &manifest.vault_links)?;

        Ok(ActiveResyncState {
            manifest,
            manifest_bytes,
            inventory,
            inventory_bytes: inv_bytes,
            baseline_bytes,
            entries_by_key,
        })
    }
}

struct ActiveResyncState {
    manifest: SnapshotManifest,
    manifest_bytes: Vec<u8>,
    inventory: ManagedInventory,
    inventory_bytes: Vec<u8>,
    baseline_bytes: BTreeMap<String, Vec<u8>>,
    entries_by_key: BTreeMap<String, SnapshotEntry>,
}

fn validate_inventory_strict(inventory: &ManagedInventory) -> Result<(), AgyLazyError> {
    inventory.validate()?;
    for plugin in &inventory.disabled_plugins {
        if plugin.trim().eq_ignore_ascii_case("agy-lazy") {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                "self-plugin 'agy-lazy' must never appear in disabled_plugins",
            ));
        }
    }
    Ok(())
}

fn build_effective_keep_servers(
    meta_server_name: &str,
    pinned_servers: &[McpServerConfig],
    inventory_servers: &[McpServerConfig],
    keep_server_names: &BTreeSet<String>,
) -> Vec<McpServerConfig> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for server in pinned_servers {
        if server.name == meta_server_name || extract_source_plugin(&server.source).is_some() {
            continue;
        }
        if seen.insert(server.name.clone()) {
            out.push(server.clone());
        }
    }
    for server in inventory_servers {
        if server.name == meta_server_name || extract_source_plugin(&server.source).is_some() {
            continue;
        }
        if keep_server_names.contains(&server.name) && seen.insert(server.name.clone()) {
            out.push(server.clone());
        }
    }
    out
}

impl AdapterProjectionPort for AntigravityAdapter {
    fn sync(&self, plan: &ProjectionPlan) -> Result<SnapshotManifest, AgyLazyError> {
        self.validate_target_files()?;
        validate_disable_plugins(&plan.disable_plugins)?;
        validate_inventory_strict(&plan.inventory)?;
        for name in &plan.vault_skill_dirs {
            validate_plain_dir_name(name)?;
        }
        for target in &plan.vault_plugin_skill_targets {
            validate_plain_dir_name(&target.plugin_name)?;
            if let Some(ref sd) = target.skill_dir {
                validate_plain_dir_name(sd)?;
            }
        }
        for name in &plan.vault_link_dirs {
            validate_plain_dir_name(name)?;
        }

        self.verify_snapshot_dir_ancestors()?;
        let _lock = SnapshotFileLock::acquire(&self.snapshot_dir, SNAPSHOT_LOCK_TIMEOUT)?;
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, INVENTORY_FILENAME)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_HISTORY_DIR)?;

        let now = Utc::now();
        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        let inventory_path = self.snapshot_dir.join(INVENTORY_FILENAME);
        let active_resync = match (
            fs::symlink_metadata(&inventory_path).is_ok(),
            fs::symlink_metadata(&manifest_path).is_ok(),
        ) {
            (true, false) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "active inventory.json exists without snapshot.json; refusing to overwrite baseline",
                ));
            }
            (false, true) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "active snapshot.json exists without inventory.json; refusing to overwrite baseline (run restore first)",
                ));
            }
            (true, true) => Some(self.verify_active_resync_state(&manifest_path, &inventory_path)?),
            (false, false) => None,
        };
        let prev_manifest_bytes = active_resync
            .as_ref()
            .map(|state| state.manifest_bytes.clone());
        let prev_inventory_bytes = active_resync
            .as_ref()
            .map(|state| state.inventory_bytes.clone());

        let protection = evaluate_protection(plan);
        let effective_keep_servers = build_effective_keep_servers(
            &plan.meta_server.name,
            &plan.pinned_servers,
            &plan.inventory.servers,
            &protection.keep_server_names,
        );

        let (mut vault_plans, mut vault_warnings) =
            if plan.protection.vault_direct_skills && !plan.vault_skill_dirs.is_empty() {
                prepare_vault_plans(
                    &self.config_root,
                    &self.snapshot_dir,
                    &plan.vault_skill_dirs,
                    now,
                )?
            } else {
                (Vec::new(), Vec::new())
            };
        if plan.protection.vault_plugin_skills && !plan.vault_plugin_skill_targets.is_empty() {
            let (plugin_vault_plans, plugin_vault_warnings) = prepare_plugin_skill_vault_plans(
                &self.config_root,
                &self.snapshot_dir,
                &plan.vault_plugin_skill_targets,
                &protection.disable_plugins,
                &plan.pinned_items,
                now,
            )?;
            vault_plans.extend(plugin_vault_plans);
            vault_warnings.extend(plugin_vault_warnings);
        }
        let (vault_link_plans, vault_link_warnings) =
            if plan.protection.vault_links && !plan.vault_link_dirs.is_empty() {
                prepare_vault_link_plans(&self.config_root, &plan.vault_link_dirs, Some(now))?
            } else {
                (Vec::new(), Vec::new())
            };
        let dup_skill_warnings = detect_duplicate_direct_skill_warnings(
            &self.config_root,
            plan,
            &protection.disable_plugins,
        );
        for warning in vault_warnings
            .into_iter()
            .chain(vault_link_warnings)
            .chain(dup_skill_warnings)
        {
            eprintln!("agy-lazy: warning: {warning}");
        }

        fs::create_dir_all(&self.snapshot_dir).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create snapshot directory '{}': {err}",
                    self.snapshot_dir.display()
                ),
            )
        })?;

        let (baseline_snapshot_id, baseline_created_at, checkpoint_id) = match active_resync {
            Some(ref resync) => (
                resync.manifest.snapshot_id.clone(),
                resync.manifest.created_at,
                generate_snapshot_id(&self.snapshot_dir, now),
            ),
            None => {
                let id = generate_snapshot_id(&self.snapshot_dir, now);
                (id.clone(), now, id)
            }
        };

        let mut entries = Vec::with_capacity(self.target_files.len());
        let mut covered_keys: HashSet<String> = HashSet::new();
        let mut projections: Vec<(String, PathBuf, Vec<u8>)> =
            Vec::with_capacity(self.target_files.len());
        let mut pending_backups: Vec<(PathBuf, Vec<u8>)> = Vec::new();

        let self_plugin_mcp_exists = self
            .config_root
            .join("plugins")
            .join("agy-lazy")
            .join("mcp_config.json")
            .is_file();
        let self_plugin_disabled = is_self_plugin_disabled_in_config(
            &self.config_root.join("config.json"),
            active_resync
                .as_ref()
                .and_then(|resync| resync.baseline_bytes.get(&path_map_key("config.json")))
                .map(Vec::as_slice),
        );
        let include_meta_server = !(plan.scope == ProjectionScope::Global
            && self_plugin_mcp_exists
            && !self_plugin_disabled);

        for (idx, rel_path) in self.target_files.iter().enumerate() {
            let key = path_map_key(rel_path);
            covered_keys.insert(key.clone());
            verify_no_symlink_ancestors(&self.config_root, rel_path)?;
            let target_path = resolve_contained_path(&self.config_root, rel_path)?;
            let live_meta = match fs::symlink_metadata(&target_path) {
                Ok(meta) => Some(meta),
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to stat target file '{}': {err}",
                            target_path.display()
                        ),
                    ));
                }
            };
            let live_unix_mode = live_meta.as_ref().and_then(capture_unix_mode);
            let live_bytes = if live_meta.is_some() {
                Some(fs::read(&target_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to read target file '{}': {err}",
                            target_path.display()
                        ),
                    )
                })?)
            } else {
                None
            };

            let file_name = key.rsplit('/').next().unwrap_or(key.as_str());
            let projected_bytes = if let Some(ref resync) = active_resync {
                let baseline_ref = resync.baseline_bytes.get(&key).map(Vec::as_slice);
                let effective_existing: Option<Vec<u8>> =
                    match file_name.to_ascii_lowercase().as_str() {
                        "config.json" => reconcile_global_config_baseline(
                            live_bytes.as_deref(),
                            baseline_ref,
                            &resync.inventory.disabled_plugins,
                        )?,
                        "mcp_config.json" => {
                            merge_disabled_mcp_servers(live_bytes.as_deref(), baseline_ref)?
                        }
                        _ => live_bytes.clone(),
                    };
                render_projected_file(
                    rel_path,
                    plan,
                    effective_existing.as_deref(),
                    &effective_keep_servers,
                    &protection.disable_plugins,
                    include_meta_server,
                )?
            } else {
                render_projected_file(
                    rel_path,
                    plan,
                    live_bytes.as_deref(),
                    &effective_keep_servers,
                    &protection.disable_plugins,
                    include_meta_server,
                )?
            };
            projections.push((rel_path.to_string(), target_path, projected_bytes));

            if let Some(preserved) = active_resync
                .as_ref()
                .and_then(|resync| resync.entries_by_key.get(&key))
            {
                // Preserve original pre-first-sync backup entry & backed_up_at timestamp verbatim.
                entries.push(preserved.clone());
            } else if let Some(original_bytes) = live_bytes {
                let digest = sha256_hex(&original_bytes);
                let backup_file = make_backup_filename(&checkpoint_id, idx, rel_path);
                let backup_path = resolve_contained_path(&self.snapshot_dir, &backup_file)?;
                pending_backups.push((backup_path, original_bytes));

                entries.push(SnapshotEntry {
                    relative_path: rel_path.clone(),
                    original_exists: true,
                    sha256: Some(digest),
                    backup_file: Some(backup_file),
                    backed_up_at: now,
                    unix_mode: live_unix_mode,
                });
            } else {
                entries.push(SnapshotEntry {
                    relative_path: rel_path.clone(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                    backed_up_at: now,
                    unix_mode: None,
                });
            }
        }

        // RC10: Surgical plugin rule demotion (`trigger: model_decision`) and verified-indexable
        // sub-plugin MCP proxying, both backed up verbatim in `snapshot.json` `entries[]`.
        let disabled_plugin_set: BTreeSet<String> = protection
            .disable_plugins
            .iter()
            .map(|s| plugin_name_key(s))
            .collect();
        let mut next_backup_idx = self.target_files.len();

        if plan.protection.demote_plugin_rules {
            for target in &plan.demote_plugin_rule_targets {
                if target.plugin_name.eq_ignore_ascii_case("agy-lazy")
                    || disabled_plugin_set.contains(&plugin_name_key(&target.plugin_name))
                {
                    continue;
                }
                let rel_path = target.rel_path.replace('\\', "/");
                let key = path_map_key(&rel_path);
                if covered_keys.contains(&key) {
                    continue;
                }
                verify_no_symlink_ancestors(&self.config_root, &rel_path)?;
                let target_path = resolve_contained_path(&self.config_root, &rel_path)?;
                let preserved = active_resync
                    .as_ref()
                    .and_then(|resync| resync.entries_by_key.get(&key));
                let baseline_ref = active_resync
                    .as_ref()
                    .and_then(|resync| resync.baseline_bytes.get(&key))
                    .map(Vec::as_slice);
                let (source_bytes, source_unix_mode) = if let Some(b) = baseline_ref {
                    (b.to_vec(), None)
                } else {
                    let meta = match fs::symlink_metadata(&target_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to stat plugin rule '{}': {err}",
                                    target_path.display()
                                ),
                            ));
                        }
                    };
                    let mode = capture_unix_mode(&meta);
                    let b = match fs::read(&target_path) {
                        Ok(b) => b,
                        Err(err) if err.kind() == ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to read plugin rule '{}': {err}",
                                    target_path.display()
                                ),
                            ));
                        }
                    };
                    (b, mode)
                };
                let projected_bytes =
                    render_demoted_rule_markdown(&source_bytes, &target.plugin_name);
                if projected_bytes == source_bytes && preserved.is_none() {
                    continue;
                }
                covered_keys.insert(key.clone());
                projections.push((rel_path.clone(), target_path, projected_bytes));
                if let Some(p) = preserved {
                    entries.push(p.clone());
                } else {
                    let digest = sha256_hex(&source_bytes);
                    let backup_file =
                        make_backup_filename(&checkpoint_id, next_backup_idx, &rel_path);
                    next_backup_idx += 1;
                    let backup_path = resolve_contained_path(&self.snapshot_dir, &backup_file)?;
                    pending_backups.push((backup_path, source_bytes));
                    entries.push(SnapshotEntry {
                        relative_path: rel_path,
                        original_exists: true,
                        sha256: Some(digest),
                        backup_file: Some(backup_file),
                        backed_up_at: now,
                        unix_mode: source_unix_mode,
                    });
                }
            }
        }

        if plan.protection.proxy_plugin_mcp_servers {
            for target in &plan.proxy_plugin_mcp_targets {
                if target.plugin_name.eq_ignore_ascii_case("agy-lazy")
                    || disabled_plugin_set.contains(&plugin_name_key(&target.plugin_name))
                    || target.server_names.is_empty()
                {
                    continue;
                }
                let rel_path = target.mcp_config_rel_path.replace('\\', "/");
                let key = path_map_key(&rel_path);
                if covered_keys.contains(&key) {
                    continue;
                }
                verify_no_symlink_ancestors(&self.config_root, &rel_path)?;
                let target_path = resolve_contained_path(&self.config_root, &rel_path)?;
                let preserved = active_resync
                    .as_ref()
                    .and_then(|resync| resync.entries_by_key.get(&key));
                let baseline_ref = active_resync
                    .as_ref()
                    .and_then(|resync| resync.baseline_bytes.get(&key))
                    .map(Vec::as_slice);
                let (source_bytes, source_unix_mode) = if let Some(b) = baseline_ref {
                    (b.to_vec(), None)
                } else {
                    let meta = match fs::symlink_metadata(&target_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to stat plugin mcp_config '{}': {err}",
                                    target_path.display()
                                ),
                            ));
                        }
                    };
                    let mode = capture_unix_mode(&meta);
                    let b = match fs::read(&target_path) {
                        Ok(b) => b,
                        Err(err) if err.kind() == ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(AgyLazyError::new(
                                ErrorCode::AdapterIoError,
                                format!(
                                    "failed to read plugin mcp_config '{}': {err}",
                                    target_path.display()
                                ),
                            ));
                        }
                    };
                    (b, mode)
                };
                let projected_bytes =
                    render_proxied_plugin_mcp_config(&source_bytes, &target.server_names)?;
                if projected_bytes == source_bytes && preserved.is_none() {
                    continue;
                }
                covered_keys.insert(key.clone());
                projections.push((rel_path.clone(), target_path, projected_bytes));
                if let Some(p) = preserved {
                    entries.push(p.clone());
                } else {
                    let digest = sha256_hex(&source_bytes);
                    let backup_file =
                        make_backup_filename(&checkpoint_id, next_backup_idx, &rel_path);
                    next_backup_idx += 1;
                    let backup_path = resolve_contained_path(&self.snapshot_dir, &backup_file)?;
                    pending_backups.push((backup_path, source_bytes));
                    entries.push(SnapshotEntry {
                        relative_path: rel_path,
                        original_exists: true,
                        sha256: Some(digest),
                        backup_file: Some(backup_file),
                        backed_up_at: now,
                        unix_mode: source_unix_mode,
                    });
                }
            }
        }

        // Auto-generate compact `always_on` catalog index rule inside `plugins/agy-lazy/rules/`
        // so the LLM knows which domains exist behind `lazy_find` with minimal token overhead.
        if plan.scope == ProjectionScope::Global {
            let self_plugin_dir = self.config_root.join("plugins").join("agy-lazy");
            if let Ok(meta) = fs::symlink_metadata(&self_plugin_dir) {
                #[cfg(windows)]
                let is_link = {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400 != 0)
                };
                #[cfg(not(windows))]
                let is_link = meta.file_type().is_symlink();
                if !is_link && meta.file_type().is_dir() {
                    let rel_path = "plugins/agy-lazy/rules/catalog-index.md".to_string();
                    let key = path_map_key(&rel_path);
                    if !covered_keys.contains(&key) {
                        verify_no_symlink_ancestors(&self.config_root, &rel_path)?;
                        let target_path = resolve_contained_path(&self.config_root, &rel_path)?;
                        let mut keep_names = protection.keep_server_names.clone();
                        for w in &protection.whitelisted_servers {
                            keep_names.insert(w.server_name.clone());
                        }
                        let catalog_bytes = render_catalog_index_markdown(
                            plan,
                            &keep_names,
                            &protection.whitelisted_servers,
                            &protection.disable_plugins,
                        );
                        covered_keys.insert(key.clone());
                        projections.push((rel_path.clone(), target_path.clone(), catalog_bytes));
                        if let Some(preserved) = active_resync
                            .as_ref()
                            .and_then(|resync| resync.entries_by_key.get(&key))
                        {
                            entries.push(preserved.clone());
                        } else {
                            let existing_catalog = match fs::symlink_metadata(&target_path) {
                                Ok(meta) if meta.file_type().is_file() => Some(meta),
                                Ok(_) => None,
                                Err(err) if err.kind() == ErrorKind::NotFound => None,
                                Err(err) => {
                                    return Err(AgyLazyError::new(
                                        ErrorCode::AdapterIoError,
                                        format!(
                                            "failed to stat existing catalog index '{}': {err}",
                                            target_path.display()
                                        ),
                                    ));
                                }
                            };
                            if let Some(meta) = existing_catalog {
                                let original_unix_mode = capture_unix_mode(&meta);
                                let original_bytes = fs::read(&target_path).map_err(|err| {
                                    AgyLazyError::new(
                                        ErrorCode::AdapterIoError,
                                        format!(
                                            "failed to read existing catalog index '{}': {err}",
                                            target_path.display()
                                        ),
                                    )
                                })?;
                                let digest = sha256_hex(&original_bytes);
                                let backup_file =
                                    make_backup_filename(&checkpoint_id, entries.len(), &rel_path);
                                let backup_path =
                                    resolve_contained_path(&self.snapshot_dir, &backup_file)?;
                                pending_backups.push((backup_path, original_bytes));
                                entries.push(SnapshotEntry {
                                    relative_path: rel_path,
                                    original_exists: true,
                                    sha256: Some(digest),
                                    backup_file: Some(backup_file),
                                    backed_up_at: now,
                                    unix_mode: original_unix_mode,
                                });
                            } else {
                                entries.push(SnapshotEntry {
                                    relative_path: rel_path,
                                    original_exists: false,
                                    sha256: None,
                                    backup_file: None,
                                    backed_up_at: now,
                                    unix_mode: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref resync) = active_resync {
            for entry in &resync.manifest.entries {
                let norm_rel = entry.relative_path.replace('\\', "/");
                let key = path_map_key(&norm_rel);
                if covered_keys.contains(&key) {
                    continue;
                }
                if norm_rel.starts_with("plugins/") {
                    // Previously demoted non-always-on plugin rules are omitted from
                    // `discover_plugin_rule_demote_targets` on re-sync because they already
                    // carry `trigger: model_decision` on disk. Keep them preserved while
                    // rule demotion stays enabled for that plugin and the file still exists.
                    let keep_already_demoted_rule = if plan.protection.demote_plugin_rules {
                        if let Some(rest) = norm_rel.strip_prefix("plugins/") {
                            let mut parts = rest.splitn(3, '/');
                            let pname = parts.next().unwrap_or("");
                            let subdir = parts.next().unwrap_or("");
                            let tail = parts.next().unwrap_or("");
                            let file_name = tail.rsplit('/').next().unwrap_or(tail);
                            let is_always_on_name = file_name.eq_ignore_ascii_case("AGENTS.md")
                                || file_name.eq_ignore_ascii_case("GEMINI.md");
                            let is_excluded = plan
                                .protection
                                .demote_plugin_rules_exclude
                                .iter()
                                .any(|ex| plugin_name_key(ex.trim()) == plugin_name_key(pname));
                            let is_disabled = disabled_plugin_set.contains(&plugin_name_key(pname));
                            let is_rule_file =
                                Path::new(file_name).extension().is_some_and(|ext| {
                                    ext.eq_ignore_ascii_case("md")
                                        || ext.eq_ignore_ascii_case("mdc")
                                });
                            if subdir.eq_ignore_ascii_case("rules")
                                && is_rule_file
                                && !is_always_on_name
                                && !pname.eq_ignore_ascii_case("agy-lazy")
                                && !is_excluded
                                && !is_disabled
                            {
                                verify_no_symlink_ancestors(
                                    &self.config_root,
                                    &entry.relative_path,
                                )?;
                                let target_path = resolve_contained_path(
                                    &self.config_root,
                                    &entry.relative_path,
                                )?;
                                target_path.exists()
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if keep_already_demoted_rule {
                        entries.push(entry.clone());
                        continue;
                    }
                    // Otherwise the previously managed plugin file is no longer targeted:
                    // restore its baseline onto disk (if it still exists) and drop it from manifest.entries.
                    if entry.original_exists {
                        if let Some(baseline) = resync.baseline_bytes.get(&key) {
                            verify_no_symlink_ancestors(&self.config_root, &entry.relative_path)?;
                            let target_path =
                                resolve_contained_path(&self.config_root, &entry.relative_path)?;
                            if target_path.exists() {
                                projections.push((
                                    entry.relative_path.clone(),
                                    target_path,
                                    baseline.clone(),
                                ));
                            }
                        }
                    }
                } else {
                    entries.push(entry.clone());
                }
            }
        }

        // Build and strictly validate manifest & inventory BEFORE mutating backups or vault/.
        let mut vault_entries_map: BTreeMap<String, _> = BTreeMap::new();
        let mut vaulted_skills_map: BTreeMap<String, _> = BTreeMap::new();
        let mut vault_links_map: BTreeMap<String, _> = BTreeMap::new();

        if let Some(ref resync) = active_resync {
            for ve in &resync.manifest.vault_entries {
                vault_entries_map.insert(path_map_key(&ve.relative_path), ve.clone());
            }
            for vs in &resync.inventory.vaulted_skills {
                vaulted_skills_map.insert(path_map_key(&vs.source_rel_path), vs.clone());
            }
            for vl in &resync.manifest.vault_links {
                vault_links_map.insert(path_map_key(&vl.relative_path), vl.clone());
            }
        }

        for vp in &vault_plans {
            for ve in &vp.snapshot_entries {
                vault_entries_map.insert(path_map_key(&ve.relative_path), ve.clone());
            }
            vaulted_skills_map.insert(
                path_map_key(&vp.skill_entry.source_rel_path),
                vp.skill_entry.clone(),
            );
        }
        for lp in &vault_link_plans {
            vault_links_map.insert(path_map_key(&lp.entry.relative_path), lp.entry.clone());
        }

        let vault_entries: Vec<_> = vault_entries_map.into_values().collect();
        let vaulted_skills: Vec<_> = vaulted_skills_map.into_values().collect();
        let vault_links: Vec<_> = vault_links_map.into_values().collect();

        let mut persisted_inventory = plan.inventory.clone();
        persisted_inventory.disabled_plugins = protection.disable_plugins.clone();
        persisted_inventory.vaulted_skills = vaulted_skills;
        persisted_inventory.vaulted_links = vault_links.clone();
        validate_inventory_strict(&persisted_inventory)?;

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: baseline_snapshot_id,
            created_at: baseline_created_at,
            updated_at: now,
            entries,
            vault_entries,
            vault_links,
        };
        validate_manifest_strict(&manifest)?;

        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to serialize snapshot manifest: {err}"),
            )
        })?;
        manifest_bytes.push(b'\n');

        let mut inventory_bytes =
            serde_json::to_vec_pretty(&persisted_inventory).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to serialize managed inventory: {err}"),
                )
            })?;
        inventory_bytes.push(b'\n');

        // Capture pre-sync target bytes & modes so failed projection writes can roll back cleanly.
        let mut pre_sync_targets: Vec<PreSyncTargetSnapshot> =
            Vec::with_capacity(projections.len());
        for (rel_path, target_path, _) in &projections {
            let (orig, orig_mode) = match fs::symlink_metadata(target_path) {
                Ok(meta) => {
                    let mode = capture_unix_mode(&meta);
                    let b = fs::read(target_path).map_err(|err| {
                        AgyLazyError::new(
                            ErrorCode::AdapterIoError,
                            format!(
                                "failed to snapshot pre-sync target '{}': {err}",
                                target_path.display()
                            ),
                        )
                    })?;
                    (Some(b), mode)
                }
                Err(err) if err.kind() == ErrorKind::NotFound => (None, None),
                Err(err) => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to snapshot pre-sync target '{}': {err}",
                            target_path.display()
                        ),
                    ));
                }
            };
            pre_sync_targets.push((rel_path.clone(), target_path.clone(), orig, orig_mode));
        }

        // Write new immutable timestamped backups only after manifest & inventory validate.
        let mut written_backups: Vec<PathBuf> = Vec::with_capacity(pending_backups.len());
        for (backup_path, bytes) in pending_backups {
            if let Err(err) = atomic_write_bytes(&backup_path, &bytes) {
                for written in &written_backups {
                    let _ = fs::remove_file(written);
                }
                return Err(err);
            }
            written_backups.push(backup_path);
        }

        // Copy and SHA-256 verify all vaulted content-addressed blobs BEFORE writing manifests
        // or removing originals.
        if let Err(err) = write_and_verify_vault(&vault_plans) {
            for written in &written_backups {
                let _ = fs::remove_file(written);
            }
            return Err(err);
        }

        // Persist immutable timestamped history copy BEFORE updating active snapshot.json.
        let history_rel = format!("{SNAPSHOT_HISTORY_DIR}/{checkpoint_id}.snapshot.json");
        let history_path = resolve_contained_path(&self.snapshot_dir, &history_rel)?;

        // Define manifest rollback BEFORE writing history/manifest/inventory so any failure
        // writing active manifest or inventory restores prior manifests and cleans up orphans.
        let rollback_manifests = || {
            match prev_manifest_bytes.as_deref() {
                Some(b) => {
                    if let Err(err) = atomic_write_bytes(&manifest_path, b) {
                        tracing::error!(
                            path = %manifest_path.display(),
                            error = %err,
                            "failed to restore previous snapshot manifest during rollback"
                        );
                    }
                }
                None => {
                    let _ = fs::remove_file(&manifest_path);
                }
            }
            match prev_inventory_bytes.as_deref() {
                Some(b) => {
                    if let Err(err) = atomic_write_bytes(&inventory_path, b) {
                        tracing::error!(
                            path = %inventory_path.display(),
                            error = %err,
                            "failed to restore previous managed inventory during rollback"
                        );
                    }
                }
                None => {
                    let _ = fs::remove_file(&inventory_path);
                }
            }
            let _ = fs::remove_file(&history_path);
            for written in &written_backups {
                let _ = fs::remove_file(written);
            }
        };

        if let Err(err) = verify_no_symlink_ancestors(&self.snapshot_dir, &history_rel)
            .and_then(|()| atomic_write_bytes(&history_path, &manifest_bytes))
        {
            for written in &written_backups {
                let _ = fs::remove_file(written);
            }
            return Err(err);
        }
        if let Err(err) = atomic_write_bytes(&manifest_path, &manifest_bytes) {
            rollback_manifests();
            return Err(err);
        }
        if let Err(err) = atomic_write_bytes(&inventory_path, &inventory_bytes) {
            rollback_manifests();
            return Err(err);
        }

        if let Err(rm_err) = remove_vaulted_originals(&self.config_root, &vault_plans) {
            if !rm_err.rollback_had_errors {
                rollback_manifests();
            } else {
                tracing::error!(
                    error = %rm_err.error,
                    "preserving manifests and history blob references because vaulted-original rollback reported errors"
                );
            }
            return Err(rm_err.error);
        }
        if let Err(unlink_err) = unlink_vaulted_links(&self.config_root, &vault_link_plans) {
            let rb_errors = restore_vault_plans_best_effort(&self.config_root, &vault_plans);
            if !unlink_err.rollback_had_errors && rb_errors.is_empty() {
                rollback_manifests();
            } else {
                tracing::error!(
                    error = %unlink_err.error,
                    link_rollback_had_errors = unlink_err.rollback_had_errors,
                    rollback_errors = %rb_errors.join("; "),
                    "preserving manifests and history blob references because vault or link rollback reported errors"
                );
            }
            return Err(unlink_err.error);
        }

        for (idx, (rel_path, target_path, projected_bytes)) in projections.into_iter().enumerate() {
            let write_res = verify_no_symlink_ancestors(&self.config_root, &rel_path)
                .and_then(|()| atomic_write_bytes(&target_path, &projected_bytes));
            if let Err(err) = write_res {
                let mut target_rb_errors = Vec::new();
                for (orig_rel, orig_path, orig_bytes, orig_mode) in
                    pre_sync_targets.iter().take(idx + 1).rev()
                {
                    if let Err(anc_err) = verify_no_symlink_ancestors(&self.config_root, orig_rel) {
                        target_rb_errors.push(format!("{orig_rel}: {anc_err}"));
                        continue;
                    }
                    match orig_bytes.as_deref() {
                        Some(b) => {
                            if let Err(rb_err) =
                                atomic_write_bytes_with_mode(orig_path, b, *orig_mode)
                            {
                                target_rb_errors.push(format!("{orig_rel}: {rb_err}"));
                            }
                        }
                        None => match fs::symlink_metadata(orig_path) {
                            Ok(meta) if meta.file_type().is_file() => {
                                if let Err(rm_err) = fs::remove_file(orig_path) {
                                    target_rb_errors.push(format!("{orig_rel}: {rm_err}"));
                                }
                            }
                            Ok(_) => {
                                target_rb_errors.push(format!(
                                    "{orig_rel}: refused to remove non-regular file during rollback"
                                ));
                            }
                            Err(rm_err) if rm_err.kind() == ErrorKind::NotFound => {}
                            Err(rm_err) => {
                                target_rb_errors.push(format!("{orig_rel}: {rm_err}"));
                            }
                        },
                    }
                }
                let link_rb_errors =
                    restore_unlinked_links_best_effort(&self.config_root, &vault_link_plans);
                let rb_errors = restore_vault_plans_best_effort(&self.config_root, &vault_plans);
                if target_rb_errors.is_empty() && link_rb_errors.is_empty() && rb_errors.is_empty()
                {
                    rollback_manifests();
                } else {
                    tracing::error!(
                        error = %err,
                        target_rollback_errors = %target_rb_errors.join("; "),
                        link_rollback_errors = %link_rb_errors.join("; "),
                        rollback_errors = %rb_errors.join("; "),
                        "preserving manifests and history blob references because target, vault, or link rollback reported errors"
                    );
                }
                return Err(err);
            }
        }

        tracing::debug!(
            snapshot = %manifest_path.display(),
            history = %history_path.display(),
            snapshot_id = %manifest.snapshot_id,
            checkpoint_id = %checkpoint_id,
            count = manifest.entries.len(),
            vaulted = manifest.vault_entries.len(),
            "agy-lazy sync projection complete"
        );
        Ok(manifest)
    }

    fn dry_run_sync(&self, plan: &ProjectionPlan) -> Result<SyncDryRunReport, AgyLazyError> {
        let protection = evaluate_protection(plan);
        let mut warnings = Vec::new();

        let would_vault_skills =
            if plan.protection.vault_direct_skills && !plan.vault_skill_dirs.is_empty() {
                let (valid, vault_warnings) =
                    preview_vault_skill_dirs(&self.config_root, &plan.vault_skill_dirs)?;
                warnings.extend(vault_warnings);
                valid
            } else {
                Vec::new()
            };

        let would_vault_plugin_skills =
            if plan.protection.vault_plugin_skills && !plan.vault_plugin_skill_targets.is_empty() {
                let (valid_plugin_skills, plugin_vault_warnings) = preview_plugin_skill_targets(
                    &self.config_root,
                    &plan.vault_plugin_skill_targets,
                    &protection.disable_plugins,
                    &plan.pinned_items,
                )?;
                warnings.extend(plugin_vault_warnings);
                valid_plugin_skills
            } else {
                Vec::new()
            };

        let would_vault_links = if plan.protection.vault_links && !plan.vault_link_dirs.is_empty() {
            let (valid_links, link_warnings) =
                preview_vault_link_dirs(&self.config_root, &plan.vault_link_dirs)?;
            warnings.extend(link_warnings);
            valid_links
        } else {
            Vec::new()
        };

        warnings.extend(detect_duplicate_direct_skill_warnings(
            &self.config_root,
            plan,
            &protection.disable_plugins,
        ));

        let manifest_exists = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists();
        let inventory_exists = self.snapshot_dir.join(INVENTORY_FILENAME).exists();
        if inventory_exists && manifest_exists {
            warnings.push(
                "existing active snapshot.json detected; running sync will preserve original pre-sync backups and merge any newly vaulted entries"
                    .to_string(),
            );
        } else if manifest_exists {
            warnings.push(
                "active snapshot.json exists without inventory.json; sync will fail closed until restore is run"
                    .to_string(),
            );
        }

        let mut proxy_set = BTreeSet::new();
        for server in &plan.inventory.servers {
            if !protection.keep_server_names.contains(&server.name) {
                proxy_set.insert(server.name.clone());
            }
        }
        let would_proxy_servers: Vec<String> = proxy_set.into_iter().collect();

        let protected_plugin_names: BTreeSet<String> = protection
            .protected_plugins
            .iter()
            .map(|r| plugin_name_key(&r.plugin_name))
            .collect();

        let mut pinned_skill_ids = BTreeSet::new();
        let mut pinned_tokens = 0u64;
        for item in &plan.pinned_items {
            if item.tier == PinTier::Pinned {
                pinned_tokens = pinned_tokens.saturating_add(item.estimated_tokens);
                pinned_skill_ids.insert(item.id.as_str());
            }
        }

        let vaulted_plugin_names: BTreeSet<String> = would_vault_plugin_skills
            .iter()
            .filter_map(|label| label.split('/').next().map(plugin_name_key))
            .collect();
        let vaulted_plugin_pairs: BTreeSet<String> = would_vault_plugin_skills
            .iter()
            .map(|label| {
                if let Some((p, s)) = label.split_once('/') {
                    format!("{}/{s}", plugin_name_key(p))
                } else {
                    plugin_name_key(label)
                }
            })
            .collect();

        let mut protected_skill_tokens = 0u64;
        for skill in &plan.inventory.skills {
            if pinned_skill_ids.contains(skill.id.as_str()) {
                continue;
            }
            if let Some(plugin_name) = extract_source_plugin(&skill.source) {
                let pkey = plugin_name_key(plugin_name);
                if protected_plugin_names.contains(&pkey) {
                    let is_vaulted_flat = vaulted_plugin_pairs.contains(&format!("{pkey}/*"));
                    let is_vaulted_named = vaulted_plugin_pairs
                        .contains(&format!("{pkey}/{}", skill.name))
                        || (vaulted_plugin_names.contains(&pkey)
                            && skill.id.starts_with(&format!("skill:{plugin_name}:"))
                            && vaulted_plugin_pairs.contains(&format!(
                                "{pkey}/{}",
                                skill
                                    .id
                                    .strip_prefix(&format!("skill:{plugin_name}:"))
                                    .unwrap_or(&skill.name)
                            )));
                    if is_vaulted_flat || is_vaulted_named {
                        continue;
                    }
                    protected_skill_tokens =
                        protected_skill_tokens.saturating_add(skill.estimated_tokens);
                }
            }
        }

        let retained_non_meta_servers = protection
            .keep_server_names
            .iter()
            .filter(|name| name.as_str() != plan.meta_server.name.as_str())
            .count() as u64;
        let retained_server_tokens =
            retained_non_meta_servers.saturating_mul(RETAINED_SERVER_OVERHEAD_TOKENS);

        let before = plan.inventory.baseline_static_tokens;
        let after = META_TOOL_OVERHEAD_TOKENS
            .saturating_add(pinned_tokens)
            .saturating_add(protected_skill_tokens)
            .saturating_add(retained_server_tokens);
        let saved = i64::try_from(before)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(after).unwrap_or(i64::MAX));

        let disabled_set: BTreeSet<String> = protection
            .disable_plugins
            .iter()
            .map(|s| plugin_name_key(s))
            .collect();
        let mut would_demote_plugin_rules: Vec<String> = if plan.protection.demote_plugin_rules {
            plan.demote_plugin_rule_targets
                .iter()
                .filter(|t| {
                    !t.plugin_name.eq_ignore_ascii_case("agy-lazy")
                        && !disabled_set.contains(&plugin_name_key(&t.plugin_name))
                })
                .map(|t| t.rel_path.clone())
                .collect()
        } else {
            Vec::new()
        };
        would_demote_plugin_rules.sort();
        would_demote_plugin_rules.dedup();

        let mut would_proxy_plugin_mcp_servers: Vec<String> =
            if plan.protection.proxy_plugin_mcp_servers {
                plan.proxy_plugin_mcp_targets
                    .iter()
                    .filter(|t| {
                        !t.plugin_name.eq_ignore_ascii_case("agy-lazy")
                            && !disabled_set.contains(&plugin_name_key(&t.plugin_name))
                    })
                    .flat_map(|t| t.server_names.iter().cloned())
                    .collect()
            } else {
                Vec::new()
            };
        would_proxy_plugin_mcp_servers.sort();
        would_proxy_plugin_mcp_servers.dedup();

        Ok(SyncDryRunReport {
            scope: plan.scope,
            would_disable_plugins: protection.disable_plugins,
            protected_plugins: protection.protected_plugins,
            would_proxy_servers,
            whitelisted_servers: protection.whitelisted_servers,
            would_vault_skills,
            would_vault_plugin_skills,
            would_demote_plugin_rules,
            would_proxy_plugin_mcp_servers,
            would_vault_links,
            estimated_tokens_before: before,
            estimated_tokens_after: after,
            estimated_tokens_saved: saved,
            warnings,
        })
    }

    fn load_inventory(&self) -> Result<Option<ManagedInventory>, AgyLazyError> {
        if let Ok(rel) = self.snapshot_dir.strip_prefix(&self.config_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() && !rel_str.starts_with('/') {
                verify_no_symlink_ancestors(&self.config_root, &rel_str)?;
            }
        }
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, INVENTORY_FILENAME)?;
        let inventory_path = self.snapshot_dir.join(INVENTORY_FILENAME);
        let bytes = match fs::read(&inventory_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read managed inventory '{}': {err}",
                        inventory_path.display()
                    ),
                ));
            }
        };

        let inventory: ManagedInventory = serde_json::from_slice(&bytes).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("malformed managed inventory: {err}"),
            )
        })?;
        validate_inventory_strict(&inventory)?;
        if inventory.scope != self.scope {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "managed inventory scope '{:?}' does not match adapter scope '{:?}'",
                    inventory.scope, self.scope
                ),
            ));
        }
        Ok(Some(inventory))
    }

    fn restore(&self) -> Result<SnapshotManifest, AgyLazyError> {
        self.verify_snapshot_dir_ancestors()?;
        let _lock = SnapshotFileLock::acquire(&self.snapshot_dir, SNAPSHOT_LOCK_TIMEOUT)?;
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_MANIFEST_FILENAME)?;
        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        self.restore_from_manifest_path(&manifest_path)
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>, AgyLazyError> {
        if let Ok(rel) = self.snapshot_dir.strip_prefix(&self.config_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() && !rel_str.starts_with('/') {
                verify_no_symlink_ancestors(&self.config_root, &rel_str)?;
            }
        }
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, SNAPSHOT_HISTORY_DIR)?;
        let history_dir = self.snapshot_dir.join(SNAPSHOT_HISTORY_DIR);
        let entries = match fs::read_dir(&history_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!(
                        "failed to read snapshot history directory '{}': {err}",
                        history_dir.display()
                    ),
                ));
            }
        };

        let mut summaries = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to iterate snapshot history: {err}"),
                )
            })?;
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem_id) = file_name.strip_suffix(".snapshot.json") else {
                continue;
            };
            validate_snapshot_id(stem_id)?;
            verify_no_symlink_ancestors(
                &self.snapshot_dir,
                &format!("{SNAPSHOT_HISTORY_DIR}/{file_name}"),
            )?;
            let path = entry.path();
            let bytes = fs::read(&path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("failed to read archived snapshot '{file_name}': {err}"),
                )
            })?;
            let manifest: SnapshotManifest = serde_json::from_slice(&bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("malformed archived snapshot '{file_name}': {err}"),
                )
            })?;
            validate_manifest_strict(&manifest)?;
            summaries.push(SnapshotSummary {
                snapshot_id: stem_id.to_string(),
                created_at: manifest.created_at,
                updated_at: manifest.updated_at,
                entry_count: manifest.entries.len(),
                vault_entry_count: manifest.vault_entries.len(),
                vault_link_count: manifest.vault_links.len(),
                history_file: file_name,
            });
        }

        summaries.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        Ok(summaries)
    }

    fn restore_snapshot(&self, snapshot_id: &str) -> Result<SnapshotManifest, AgyLazyError> {
        validate_snapshot_id(snapshot_id)?;
        self.verify_snapshot_dir_ancestors()?;
        let _lock = SnapshotFileLock::acquire(&self.snapshot_dir, SNAPSHOT_LOCK_TIMEOUT)?;
        let rel = format!("{SNAPSHOT_HISTORY_DIR}/{snapshot_id}.snapshot.json");
        verify_snapshot_dir_not_symlink(&self.snapshot_dir)?;
        verify_no_symlink_ancestors(&self.snapshot_dir, &rel)?;
        let manifest_path = resolve_contained_path(&self.snapshot_dir, &rel)?;
        self.restore_from_manifest_path(&manifest_path)
    }
}

fn is_self_plugin_disabled_in_config(live_path: &Path, baseline_bytes: Option<&[u8]>) -> bool {
    let check_bytes = |bytes: &[u8]| -> bool {
        let Ok(serde_json::Value::Object(root)) =
            serde_json::from_slice::<serde_json::Value>(strip_utf8_bom(bytes))
        else {
            return false;
        };
        let Some(plugins) = root.get("plugins").and_then(serde_json::Value::as_object) else {
            return false;
        };
        plugins.iter().any(|(name, spec)| {
            name.trim().eq_ignore_ascii_case("agy-lazy")
                && spec
                    .as_object()
                    .and_then(|obj| obj.get("enabled"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(false)
        })
    };

    if let Ok(live_bytes) = fs::read(live_path) {
        if check_bytes(&live_bytes) {
            return true;
        }
    }
    baseline_bytes.is_some_and(check_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        AdapterMode, AdapterProtectionConfig, CatalogItem, McpServerConfig, McpToolDescriptor,
        McpTransportKind, PinTier, SkillDescriptor, INVENTORY_SCHEMA_VERSION,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn make_plan(
        scope: ProjectionScope,
        pinned_items: Vec<CatalogItem>,
        pinned_servers: Vec<McpServerConfig>,
        disable_plugins: Vec<String>,
        meta_server: McpServerConfig,
        inventory: ManagedInventory,
    ) -> ProjectionPlan {
        ProjectionPlan {
            scope,
            pinned_items,
            pinned_servers,
            disable_plugins,
            meta_server,
            inventory,
            protection: AdapterProtectionConfig::default(),
            plugin_capabilities: Vec::new(),
            protected_plugins: Vec::new(),
            whitelisted_servers: Vec::new(),
            vault_skill_dirs: Vec::new(),
            vault_plugin_skill_targets: Vec::new(),
            demote_plugin_rule_targets: Vec::new(),
            proxy_plugin_mcp_targets: Vec::new(),
            vault_link_dirs: Vec::new(),
        }
    }

    fn empty_inventory(scope: ProjectionScope) -> ManagedInventory {
        ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope,
            baseline_static_tokens: 0,
            servers: Vec::new(),
            skills: Vec::new(),
            disabled_plugins: Vec::new(),
            vaulted_skills: Vec::new(),
            vaulted_links: Vec::new(),
        }
    }

    fn meta_server() -> McpServerConfig {
        McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["serve".to_string()],
                env: BTreeMap::new(),
            },
            source: "builtin".to_string(),
        }
    }

    fn pinned_stdio_server() -> McpServerConfig {
        let mut env = BTreeMap::new();
        env.insert("TOKEN".to_string(), "secret-ref".to_string());
        McpServerConfig {
            name: "github".to_string(),
            transport: McpTransportKind::Stdio {
                command: "npx".to_string(),
                args: vec!["-y".to_string(), "mcp-github".to_string()],
                env,
            },
            source: "workspace".to_string(),
        }
    }

    fn pinned_http_server() -> McpServerConfig {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer tok".to_string());
        McpServerConfig {
            name: "remote".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "https://mcp.example.com/v1".to_string(),
                headers,
            },
            source: "workspace".to_string(),
        }
    }

    fn sample_skill(id: &str, name: &str, source: &str) -> SkillDescriptor {
        SkillDescriptor {
            id: id.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            summary: format!("{name} summary"),
            description: format!("Pinned {name} skill"),
            body: format!("# {name}"),
            references: vec![],
            tags: vec![],
            estimated_tokens: 100,
        }
    }

    fn sample_pinned_items() -> Vec<CatalogItem> {
        vec![
            CatalogItem::from_skill(
                sample_skill("skill:review", "review", "workspace"),
                PinTier::Pinned,
            ),
            CatalogItem::from_skill(
                sample_skill("skill:alpha", "alpha", "workspace"),
                PinTier::Pinned,
            ),
            CatalogItem::from_skill(
                sample_skill("skill:team:helper", "helper", "workspace:plugin:team"),
                PinTier::Pinned,
            ),
            CatalogItem::from_skill(
                sample_skill("skill:lazy-hidden", "lazy-hidden", "workspace"),
                PinTier::Lazy,
            ),
            CatalogItem::from_mcp_tool(
                McpToolDescriptor {
                    id: "mcp:fs/read".to_string(),
                    server_name: "fs".to_string(),
                    name: "read".to_string(),
                    source: "global".to_string(),
                    summary: "read file".to_string(),
                    description: "Should not appear in slim projection".to_string(),
                    input_schema: json!({"type": "object"}),
                    tags: vec![],
                    estimated_tokens: 80,
                    ttl_ms: None,
                    cache_scope: None,
                },
                PinTier::Lazy,
            ),
        ]
    }

    fn make_adapter(root: &Path, snap_dir: &Path, scope: ProjectionScope) -> AntigravityAdapter {
        AntigravityAdapter::new_with_scope(
            root.to_path_buf(),
            &AdapterConfig {
                mode: AdapterMode::Projection,
                snapshot_dir: snap_dir.to_string_lossy().to_string(),
                verify_checksums_on_restore: true,
                protection: AdapterProtectionConfig::default(),
            },
            scope,
        )
    }

    #[test]
    fn sync_projects_official_workspace_schemas_and_restore_is_byte_identical() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let original_mcp = b"{\r\n  \"mcpServers\": {\r\n    \"huge-server\": { \"command\": \"node\", \"args\": [\"big.js\"] }\r\n  }\r\n}\r\n";
        let original_skills =
            b"{\"entries\": [{\"path\": \"skills\", \"include_only\": [\"legacy-skill\"]}]}\n";
        fs::write(config_root.join("mcp_config.json"), original_mcp).unwrap();
        fs::write(config_root.join("skills.json"), original_skills).unwrap();
        // plugins.json intentionally absent -> original_exists: false

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        assert_eq!(adapter.load_inventory().unwrap(), None);

        let inv = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Workspace,
            baseline_static_tokens: 4200,
            servers: vec![pinned_stdio_server(), pinned_http_server()],
            skills: vec![
                sample_skill("skill:review", "review", "workspace"),
                sample_skill("skill:lazy-hidden", "lazy-hidden", "workspace"),
            ],
            disabled_plugins: vec![],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        let plan = make_plan(
            ProjectionScope::Workspace,
            sample_pinned_items(),
            vec![pinned_stdio_server(), pinned_http_server()],
            vec![],
            meta_server(),
            inv.clone(),
        );
        let manifest = adapter.sync(&plan).expect("sync ok");

        assert_eq!(manifest.version, SNAPSHOT_MANIFEST_VERSION);
        assert_eq!(manifest.entries.len(), 3);
        assert!(manifest.entries[0].original_exists);
        assert!(manifest.entries[1].original_exists);
        assert!(!manifest.entries[2].original_exists);
        assert!(manifest.entries[2].sha256.is_none());
        assert!(manifest.entries[2].backup_file.is_none());

        // Official mcp_config.json contains meta_server AND all pinned servers with exact configs.
        let proj_mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        let mcp_servers = proj_mcp["mcpServers"].as_object().unwrap();
        assert_eq!(mcp_servers.len(), 3);
        assert_eq!(mcp_servers["agy-lazy"]["command"], "agy-lazy");
        assert_eq!(mcp_servers["agy-lazy"]["args"], json!(["serve"]));
        assert_eq!(mcp_servers["github"]["command"], "npx");
        assert_eq!(mcp_servers["github"]["args"], json!(["-y", "mcp-github"]));
        assert_eq!(mcp_servers["github"]["env"]["TOKEN"], "secret-ref");
        assert_eq!(mcp_servers["remote"]["url"], "https://mcp.example.com/v1");
        assert_eq!(
            mcp_servers["remote"]["headers"]["Authorization"],
            "Bearer tok"
        );

        // Official skills.json groups pinned skills deterministically by parent directory.
        let proj_skills: Value =
            serde_json::from_slice(&fs::read(config_root.join("skills.json")).unwrap()).unwrap();
        assert_eq!(
            proj_skills,
            json!({
                "entries": [
                    {
                        "path": "plugins/team/skills",
                        "include_only": ["helper"]
                    },
                    {
                        "path": "skills",
                        "include_only": ["alpha", "review"]
                    }
                ]
            })
        );

        // Official plugins.json contains pinned plugin entries.
        let proj_plugins: Value =
            serde_json::from_slice(&fs::read(config_root.join("plugins.json")).unwrap()).unwrap();
        assert_eq!(
            proj_plugins,
            json!({
                "entries": [
                    {
                        "path": "plugins",
                        "include_only": ["team"]
                    }
                ]
            })
        );

        // inventory.json lifecycle: sync -> load matches exactly -> restore -> None.
        assert!(snapshot_dir.join(INVENTORY_FILENAME).exists());
        let loaded = adapter.load_inventory().expect("load inventory ok");
        assert_eq!(loaded, Some(inv));

        // Restore brings originals back byte-for-byte, removes plugins.json and inventory.json.
        adapter.restore().expect("restore ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            original_mcp
        );
        assert_eq!(
            fs::read(config_root.join("skills.json")).unwrap(),
            original_skills
        );
        assert!(!config_root.join("plugins.json").exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
        assert_eq!(adapter.load_inventory().unwrap(), None);
    }

    #[test]
    fn empty_pinned_sets_emit_empty_official_entries_arrays() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );
        adapter.sync(&plan).expect("sync ok");

        let proj_skills: Value =
            serde_json::from_slice(&fs::read(config_root.join("skills.json")).unwrap()).unwrap();
        assert_eq!(proj_skills, json!({ "entries": [] }));

        let proj_plugins: Value =
            serde_json::from_slice(&fs::read(config_root.join("plugins.json")).unwrap()).unwrap();
        assert_eq!(proj_plugins, json!({ "entries": [] }));
    }

    #[test]
    fn global_scope_merges_config_json_nondestructively_and_restores_bit_for_bit() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let original_config = b"{\r\n  \"theme\": \"dark\",\r\n  \"customFlag\": true,\r\n  \"plugins\": {\r\n    \"agy-lazy\": { \"enabled\": true, \"mode\": \"auto\" },\r\n    \"noisy-a\": { \"enabled\": true, \"apiKeyEnv\": \"NOISY_A\" },\r\n    \"kept\": { \"enabled\": true }\r\n  }\r\n}\r\n";
        fs::write(config_root.join("config.json"), original_config).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let inv = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 9000,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec!["noisy-a".to_string(), "noisy-b".to_string()],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        let plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["noisy-a".to_string(), "noisy-b".to_string()],
            meta_server(),
            inv,
        );
        let manifest = adapter.sync(&plan).expect("global sync ok");
        assert_eq!(manifest.entries.len(), 4);
        assert_eq!(manifest.entries[3].relative_path, "config.json");
        assert!(manifest.entries[3].original_exists);

        let proj_cfg: Value =
            serde_json::from_slice(&fs::read(config_root.join("config.json")).unwrap()).unwrap();
        assert_eq!(proj_cfg["theme"], "dark");
        assert_eq!(proj_cfg["customFlag"], true);
        assert_eq!(proj_cfg["plugins"]["agy-lazy"]["enabled"], true);
        assert_eq!(proj_cfg["plugins"]["agy-lazy"]["mode"], "auto");
        assert_eq!(proj_cfg["plugins"]["kept"]["enabled"], true);
        assert_eq!(proj_cfg["plugins"]["noisy-a"]["enabled"], false);
        assert_eq!(proj_cfg["plugins"]["noisy-a"]["apiKeyEnv"], "NOISY_A");
        assert_eq!(proj_cfg["plugins"]["noisy-b"]["enabled"], false);

        adapter.restore().expect("global restore ok");
        assert_eq!(
            fs::read(config_root.join("config.json")).unwrap(),
            original_config
        );
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
    }

    #[test]
    fn sync_rejects_self_disable_with_and_without_whitespace() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        for bad in ["agy-lazy", " agy-lazy ", "\tagy-lazy\n"] {
            let plan_disable = make_plan(
                ProjectionScope::Global,
                vec![],
                vec![],
                vec![bad.to_string()],
                meta_server(),
                empty_inventory(ProjectionScope::Global),
            );
            let err = adapter
                .sync(&plan_disable)
                .expect_err("disable_plugins must reject self-disable");
            assert_eq!(err.code, ErrorCode::PolicyDenied);

            let mut inv = empty_inventory(ProjectionScope::Global);
            inv.disabled_plugins = vec![bad.to_string()];
            let plan_inv = make_plan(
                ProjectionScope::Global,
                vec![],
                vec![],
                vec![],
                meta_server(),
                inv,
            );
            let err_inv = adapter
                .sync(&plan_inv)
                .expect_err("inventory.disabled_plugins must reject self-disable");
            assert_eq!(err_inv.code, ErrorCode::AdapterSnapshotInvalid);
        }

        // Fail-closed: nothing was written to config_root or snapshot_dir.
        assert!(!config_root.join("mcp_config.json").exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
    }

    #[test]
    fn load_inventory_rejects_whitespace_padded_self_disable() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();
        fs::create_dir_all(&snapshot_dir).unwrap();

        let bad_inv = json!({
            "schema_version": 1,
            "created_at": Utc::now().to_rfc3339(),
            "scope": "global",
            "baseline_static_tokens": 0,
            "servers": [],
            "skills": [],
            "disabled_plugins": [" agy-lazy "]
        });
        fs::write(
            snapshot_dir.join(INVENTORY_FILENAME),
            serde_json::to_vec(&bad_inv).unwrap(),
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let err = adapter
            .load_inventory()
            .expect_err("must reject whitespace-padded agy-lazy");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn restore_rejects_tampered_backup_with_zero_partial_restore() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        fs::write(config_root.join("mcp_config.json"), b"{\"orig\":\"mcp\"}\n").unwrap();
        fs::write(config_root.join("skills.json"), b"{\"orig\":\"skills\"}\n").unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let manifest = adapter
            .sync(&make_plan(
                ProjectionScope::Workspace,
                vec![],
                vec![],
                vec![],
                meta_server(),
                empty_inventory(ProjectionScope::Workspace),
            ))
            .expect("sync ok");

        let projected_mcp = fs::read(config_root.join("mcp_config.json")).unwrap();
        let projected_skills = fs::read(config_root.join("skills.json")).unwrap();

        // Tamper with the SECOND backup file so phase 1 must fail before restoring the FIRST.
        let tampered_backup = manifest.entries[1].backup_file.as_ref().unwrap();
        fs::write(snapshot_dir.join(tampered_backup), b"TAMPERED").unwrap();

        let err = adapter.restore().expect_err("must fail checksum check");
        assert_eq!(err.code, ErrorCode::AdapterChecksumMismatch);

        // Zero partial restore occurred: both files remain at projected contents,
        // plugins.json exists, and inventory.json is preserved.
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            projected_mcp
        );
        assert_eq!(
            fs::read(config_root.join("skills.json")).unwrap(),
            projected_skills
        );
        assert!(config_root.join("plugins.json").exists());
        assert!(snapshot_dir.join(INVENTORY_FILENAME).exists());
    }

    #[test]
    fn manifest_validation_rejects_traversal_ads_nul_and_duplicates() {
        let bad_paths = [
            "../evil.json",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "mcp_config.json:ads",
            "mcp\0config.json",
            "./mcp_config.json",
        ];

        for bad in bad_paths {
            let now = Utc::now();
            let manifest = SnapshotManifest {
                version: SNAPSHOT_MANIFEST_VERSION,
                snapshot_id: "20261227T040000000Z".to_string(),
                created_at: now,
                updated_at: now,
                entries: vec![SnapshotEntry {
                    relative_path: bad.to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                    backed_up_at: now,
                    unix_mode: None,
                }],
                vault_entries: vec![],
                vault_links: vec![],
            };
            let err = validate_manifest_strict(&manifest)
                .expect_err(&format!("expected rejection for '{bad}'"));
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }

        let bad_backups = ["../x.bak", "sub/x.bak", "x.bak:stream", "x\0.bak", "."];
        for bad in bad_backups {
            let now = Utc::now();
            let manifest = SnapshotManifest {
                version: SNAPSHOT_MANIFEST_VERSION,
                snapshot_id: "20261227T040000000Z".to_string(),
                created_at: now,
                updated_at: now,
                entries: vec![SnapshotEntry {
                    relative_path: "mcp_config.json".to_string(),
                    original_exists: true,
                    sha256: Some("a".repeat(64)),
                    backup_file: Some(bad.to_string()),
                    backed_up_at: now,
                    unix_mode: None,
                }],
                vault_entries: vec![],
                vault_links: vec![],
            };
            let err = validate_manifest_strict(&manifest)
                .expect_err(&format!("expected rejection for backup '{bad}'"));
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }

        let now = Utc::now();
        let dup_manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T040000000Z".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![
                SnapshotEntry {
                    relative_path: "mcp_config.json".to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                    backed_up_at: now,
                    unix_mode: None,
                },
                SnapshotEntry {
                    relative_path: "MCP_CONFIG.JSON".to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                    backed_up_at: now,
                    unix_mode: None,
                },
            ],
            vault_entries: vec![],
            vault_links: vec![],
        };
        #[cfg(any(windows, target_os = "macos"))]
        {
            let err = validate_manifest_strict(&dup_manifest).expect_err("duplicate rejected");
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            assert!(
                validate_manifest_strict(&dup_manifest).is_ok(),
                "distinct-case filenames are valid on case-sensitive Unix"
            );
            let mut exact_dup = dup_manifest;
            exact_dup.entries[1].relative_path = "mcp_config.json".to_string();
            let err = validate_manifest_strict(&exact_dup).expect_err("exact duplicate rejected");
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }
    }

    #[test]
    fn restore_rejects_malicious_manifest_on_disk() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();
        fs::create_dir_all(&snapshot_dir).unwrap();

        let now = Utc::now().to_rfc3339();
        let bad_manifest = json!({
            "version": 2,
            "snapshot_id": "20261227T040000000Z",
            "created_at": now,
            "updated_at": now,
            "entries": [{
                "relative_path": "mcp_config.json:hidden",
                "original_exists": false,
                "sha256": null,
                "backup_file": null,
                "backed_up_at": now
            }]
        });
        fs::write(
            snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME),
            serde_json::to_vec(&bad_manifest).unwrap(),
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let err = adapter.restore().expect_err("ADS path must fail");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn evaluate_protection_covers_all_reasons_and_keeps_disjoint_disable_list() {
        use agy_lazy_contracts::{PluginCapabilitySummary, ProtectionReason};

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.servers = vec![
            McpServerConfig {
                name: "stitch-oauth".to_string(),
                transport: McpTransportKind::StreamableHttp {
                    url: "https://stitch.googleapis.com/mcp".to_string(),
                    headers: BTreeMap::new(),
                },
                source: "global:plugin:stitch".to_string(),
            },
            McpServerConfig {
                name: "official-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "off".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:official-one".to_string(),
            },
            McpServerConfig {
                name: "allowlisted-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "keep".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:noisy".to_string(),
            },
            McpServerConfig {
                name: "noisy-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "proxy".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:noisy".to_string(),
            },
        ];

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![
                "agy-lazy".to_string(),
                "with-hooks".to_string(),
                "with-rules".to_string(),
                "with-agents".to_string(),
                "with-sidecars".to_string(),
                "with-themes".to_string(),
                "official-one".to_string(),
                "stitch".to_string(),
                "explicit-plugin".to_string(),
                "noisy".to_string(),
                "noisy".to_string(),
            ],
            meta_server(),
            inv,
        );
        plan.protection = AdapterProtectionConfig {
            protect_hooks_rules_agents: true,
            official_marketplace_policy: agy_lazy_contracts::OfficialMarketplacePolicy::All,
            vault_direct_skills: true,
            vault_links: true,
            vault_plugin_skills: true,
            protect_executable_skills: true,
            vault_plugin_skills_exclude: vec![],
            demote_plugin_rules: true,
            demote_plugin_rules_exclude: vec![],
            proxy_plugin_mcp_servers: true,
            proxy_plugin_mcp_exclude: vec![],
            protected_plugins: vec!["explicit-plugin".to_string()],
            protected_servers: vec!["allowlisted-srv".to_string()],
        };
        plan.plugin_capabilities = vec![
            PluginCapabilitySummary {
                plugin_name: "with-hooks".to_string(),
                has_hooks: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "with-rules".to_string(),
                has_rules: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "with-agents".to_string(),
                has_agents: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "with-sidecars".to_string(),
                has_sidecars: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "with-themes".to_string(),
                has_themes: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "official-one".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "stitch".to_string(),
                marketplace: Some("antigravity-plugins-partners".to_string()),
                oauth_managed_servers: vec!["stitch-oauth".to_string()],
                ..Default::default()
            },
        ];

        let eval = evaluate_protection(&plan);
        assert_eq!(eval.disable_plugins, vec!["noisy"]);

        let reasons_for = |name: &str| -> Vec<ProtectionReason> {
            eval.protected_plugins
                .iter()
                .find(|r| r.plugin_name == name)
                .expect("protected plugin present")
                .reasons
                .clone()
        };
        assert_eq!(reasons_for("agy-lazy"), vec![ProtectionReason::SelfPlugin]);
        assert_eq!(reasons_for("with-hooks"), vec![ProtectionReason::HasHooks]);
        assert_eq!(reasons_for("with-rules"), vec![ProtectionReason::HasRules]);
        assert_eq!(
            reasons_for("with-agents"),
            vec![ProtectionReason::HasAgents]
        );
        assert_eq!(
            reasons_for("with-sidecars"),
            vec![ProtectionReason::HasSidecars]
        );
        assert_eq!(
            reasons_for("with-themes"),
            vec![ProtectionReason::HasThemes]
        );
        assert_eq!(
            reasons_for("official-one"),
            vec![ProtectionReason::OfficialMarketplace]
        );
        assert_eq!(
            reasons_for("stitch"),
            vec![
                ProtectionReason::OfficialMarketplace,
                ProtectionReason::OAuthManagedMcp
            ]
        );
        assert_eq!(
            reasons_for("explicit-plugin"),
            vec![ProtectionReason::ExplicitPluginAllowlist]
        );

        assert!(eval.keep_server_names.contains("agy-lazy"));
        assert!(eval.keep_server_names.contains("stitch-oauth"));
        assert!(eval.keep_server_names.contains("official-srv"));
        assert!(eval.keep_server_names.contains("allowlisted-srv"));
        assert!(!eval.keep_server_names.contains("noisy-srv"));
    }

    #[test]
    fn sync_keeps_whitelisted_servers_natively_and_protects_plugins_in_config_json() {
        use agy_lazy_contracts::PluginCapabilitySummary;

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();
        fs::write(
            config_root.join("config.json"),
            br#"{ "plugins": { "guard": { "enabled": true }, "noisy": { "enabled": true } } }"#,
        )
        .unwrap();

        let oauth_srv = McpServerConfig {
            name: "stitch".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "https://stitch.googleapis.com/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global:plugin:stitch-plugin".to_string(),
        };
        let noisy_srv = McpServerConfig {
            name: "noisy-mcp".to_string(),
            transport: McpTransportKind::Stdio {
                command: "npx".to_string(),
                args: vec!["noisy".to_string()],
                env: BTreeMap::new(),
            },
            source: "global:plugin:noisy".to_string(),
        };

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.servers = vec![oauth_srv.clone(), noisy_srv];
        inv.baseline_static_tokens = 3000;

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["guard".to_string(), "noisy".to_string()],
            meta_server(),
            inv,
        );
        plan.plugin_capabilities = vec![
            PluginCapabilitySummary {
                plugin_name: "guard".to_string(),
                has_hooks: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "stitch-plugin".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                oauth_managed_servers: vec!["stitch".to_string()],
                ..Default::default()
            },
        ];

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        adapter.sync(&plan).expect("sync ok");

        let mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        let servers = mcp["mcpServers"].as_object().unwrap();
        assert!(servers.contains_key("agy-lazy"));
        assert!(
            !servers.contains_key("stitch"),
            "plugin-owned server must never be copied into top-level mcp_config.json"
        );
        assert!(!servers.contains_key("noisy-mcp"));

        let cfg: Value =
            serde_json::from_slice(&fs::read(config_root.join("config.json")).unwrap()).unwrap();
        assert_eq!(cfg["plugins"]["guard"]["enabled"], true);
        assert_eq!(cfg["plugins"]["stitch-plugin"]["enabled"], Value::Null);
        assert_eq!(cfg["plugins"]["noisy"]["enabled"], false);
    }

    #[test]
    fn rc3_adapter_omits_plugin_copies_preserves_disabled_and_deduplicates_global_meta() {
        use agy_lazy_contracts::{PluginCapabilitySummary, ProtectionReason};

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(config_root.join("plugins").join("agy-lazy")).unwrap();
        fs::write(
            config_root
                .join("plugins")
                .join("agy-lazy")
                .join("mcp_config.json"),
            br#"{"mcpServers":{"hub":{"command":"node","args":["agy-lazy-mcp.mjs","serve"]}}}"#,
        )
        .unwrap();

        let original_mcp = br#"{
  "mcpServers": {
    "GitKraken": { "command": "gk", "args": ["mcp"], "disabled": true },
    "top-keep": { "command": "keep", "args": [] },
    "top-proxy": { "command": "proxy", "args": [] }
  }
}
"#;
        fs::write(config_root.join("mcp_config.json"), original_mcp).unwrap();

        let hook_plugin_srv = McpServerConfig {
            name: "arks-mcp".to_string(),
            transport: McpTransportKind::Stdio {
                command: "arks".to_string(),
                args: vec!["mcp".to_string()],
                env: BTreeMap::new(),
            },
            source: "global:plugin:arks".to_string(),
        };
        let ws_plugin_srv = McpServerConfig {
            name: "ws-plugin-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "ws".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "workspace:plugin:team".to_string(),
        };
        let top_keep_srv = McpServerConfig {
            name: "top-keep".to_string(),
            transport: McpTransportKind::Stdio {
                command: "keep".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let top_proxy_srv = McpServerConfig {
            name: "top-proxy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "proxy".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.servers = vec![
            hook_plugin_srv.clone(),
            ws_plugin_srv.clone(),
            top_keep_srv.clone(),
            top_proxy_srv,
        ];
        inv.baseline_static_tokens = 4000;

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![hook_plugin_srv, ws_plugin_srv],
            vec!["arks".to_string()],
            meta_server(),
            inv,
        );
        plan.protection.protected_servers = vec!["top-keep".to_string()];
        plan.plugin_capabilities = vec![PluginCapabilitySummary {
            plugin_name: "arks".to_string(),
            has_hooks: true,
            ..Default::default()
        }];

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let dry = adapter.dry_run_sync(&plan).expect("dry_run ok");
        assert_eq!(dry.would_proxy_servers, vec!["top-proxy"]);
        let arks_wl = dry
            .whitelisted_servers
            .iter()
            .find(|r| r.server_name == "arks-mcp")
            .expect("protected-plugin server must be in whitelisted_servers");
        assert_eq!(arks_wl.source_plugin.as_deref(), Some("arks"));
        assert_eq!(arks_wl.reasons, vec![ProtectionReason::HasHooks]);

        adapter.sync(&plan).expect("global sync ok");
        let mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        let servers = mcp["mcpServers"].as_object().unwrap();
        assert!(
            !servers.contains_key("agy-lazy"),
            "global sync must omit duplicate top-level agy-lazy when plugin mcp_config.json exists"
        );
        assert!(
            !servers.contains_key("arks-mcp"),
            "global:plugin server must not be copied to top-level mcp_config.json"
        );
        assert!(
            !servers.contains_key("ws-plugin-srv"),
            "workspace:plugin server must not be copied to top-level mcp_config.json"
        );
        assert!(!servers.contains_key("top-proxy"));
        assert!(servers.contains_key("top-keep"));
        assert_eq!(
            servers["GitKraken"],
            json!({ "command": "gk", "args": ["mcp"], "disabled": true })
        );

        adapter.restore().expect("restore ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            original_mcp
        );

        // Workspace scope still injects `agy-lazy` even when plugins/agy-lazy/mcp_config.json exists.
        let ws_adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let ws_plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );
        ws_adapter.sync(&ws_plan).expect("workspace sync ok");
        let ws_mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        assert!(ws_mcp["mcpServers"]
            .as_object()
            .unwrap()
            .contains_key("agy-lazy"));
    }

    #[test]
    fn vault_round_trip_restores_byte_for_byte_and_tampered_vault_fails_closed() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let skill_dir = config_root.join("skills").join("heavy-skill");
        let refs_dir = skill_dir.join("references");
        fs::create_dir_all(&refs_dir).unwrap();

        let skill_md_bytes =
            b"---\r\nname: heavy-skill\r\ndescription: \"Big runbook\"\r\n---\r\n# Body\r\n";
        let ref_bytes = b"reference data \x00\x01\x02 binary ok\n";
        fs::write(skill_dir.join("SKILL.md"), skill_md_bytes).unwrap();
        fs::write(refs_dir.join("notes.md"), ref_bytes).unwrap();
        fs::write(config_root.join("mcp_config.json"), b"{\"orig\":true}\n").unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_skill_dirs = vec!["heavy-skill".to_string(), "missing-skill".to_string()];

        let manifest = adapter.sync(&plan).expect("sync with vault ok");
        assert_eq!(manifest.vault_entries.len(), 2);
        assert!(!skill_dir.exists());
        let skill_md_entry = manifest
            .vault_entries
            .iter()
            .find(|e| e.relative_path == "skills/heavy-skill/SKILL.md")
            .expect("SKILL.md vault entry");
        let notes_entry = manifest
            .vault_entries
            .iter()
            .find(|e| e.relative_path == "skills/heavy-skill/references/notes.md")
            .expect("notes.md vault entry");
        assert!(snapshot_dir.join(&skill_md_entry.vault_rel_path).exists());
        assert!(snapshot_dir.join(&notes_entry.vault_rel_path).exists());

        let loaded = adapter.load_inventory().unwrap().unwrap();
        assert_eq!(loaded.vaulted_skills.len(), 1);
        assert_eq!(loaded.vaulted_skills[0].dir_name, "heavy-skill");
        assert_eq!(loaded.vaulted_skills[0].name, "heavy-skill");
        assert_eq!(loaded.vaulted_skills[0].description, "Big runbook");
        assert_eq!(loaded.vaulted_skills[0].file_count, 2);

        // Tamper with vaulted reference file -> restore must fail closed with zero partial restore.
        let tampered_vault_file = snapshot_dir.join(&notes_entry.vault_rel_path);
        fs::write(&tampered_vault_file, b"CORRUPTED").unwrap();
        let projected_mcp = fs::read(config_root.join("mcp_config.json")).unwrap();

        let err = adapter.restore().expect_err("tampered vault must fail");
        assert_eq!(err.code, ErrorCode::AdapterChecksumMismatch);
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            projected_mcp
        );
        assert!(!skill_dir.exists());
        assert!(snapshot_dir.join(INVENTORY_FILENAME).exists());

        // Fix vault file and verify byte-for-byte restore + vault cleanup.
        fs::write(&tampered_vault_file, ref_bytes).unwrap();
        adapter.restore().expect("restore ok after un-tamper");
        assert_eq!(
            fs::read(skill_dir.join("SKILL.md")).unwrap(),
            skill_md_bytes
        );
        assert_eq!(fs::read(refs_dir.join("notes.md")).unwrap(), ref_bytes);
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            b"{\"orig\":true}\n"
        );
        assert!(!snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
        // History-referenced blobs are retained so point-in-time `restore_snapshot` keeps working.
        assert!(snapshot_dir.join(&skill_md_entry.vault_rel_path).is_file());
        assert!(snapshot_dir.join(&notes_entry.vault_rel_path).is_file());
    }

    #[test]
    fn vault_rejects_path_traversal_dir_names() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        for bad in ["..", ".", "a/b", "a\\b", "c:ads", "bad\0name", ""] {
            let mut plan = make_plan(
                ProjectionScope::Global,
                vec![],
                vec![],
                vec![],
                meta_server(),
                empty_inventory(ProjectionScope::Global),
            );
            plan.vault_skill_dirs = vec![bad.to_string()];

            let err_sync = adapter
                .sync(&plan)
                .expect_err(&format!("sync must reject '{bad}'"));
            assert_eq!(err_sync.code, ErrorCode::AdapterSnapshotInvalid);

            let err_dry = adapter
                .dry_run_sync(&plan)
                .expect_err(&format!("dry_run_sync must reject '{bad}'"));
            assert_eq!(err_dry.code, ErrorCode::AdapterSnapshotInvalid);
        }
        assert!(!snapshot_dir.exists());
    }

    #[test]
    fn dry_run_sync_is_zero_mutation_and_computes_accurate_preview() {
        use agy_lazy_contracts::PluginCapabilitySummary;

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let skill_dir = config_root.join("skills").join("loose-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: loose-skill\ndescription: d\n---\nbody\n",
        )
        .unwrap();

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.baseline_static_tokens = 5000;
        inv.servers = vec![
            McpServerConfig {
                name: "oauth-srv".to_string(),
                transport: McpTransportKind::StreamableHttp {
                    url: "https://stitch.googleapis.com/mcp".to_string(),
                    headers: BTreeMap::new(),
                },
                source: "global:plugin:stitch".to_string(),
            },
            McpServerConfig {
                name: "heavy-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "npx".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:heavy".to_string(),
            },
        ];

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![CatalogItem::from_skill(
                sample_skill("skill:pin", "pin", "global"),
                PinTier::Pinned,
            )],
            vec![],
            vec![
                "agy-lazy".to_string(),
                "stitch".to_string(),
                "heavy".to_string(),
            ],
            meta_server(),
            inv,
        );
        plan.plugin_capabilities = vec![PluginCapabilitySummary {
            plugin_name: "stitch".to_string(),
            marketplace: Some("antigravity-plugins-official".to_string()),
            oauth_managed_servers: vec!["oauth-srv".to_string()],
            ..Default::default()
        }];
        plan.vault_skill_dirs = vec!["loose-skill".to_string(), "absent".to_string()];

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let report = adapter.dry_run_sync(&plan).expect("dry_run_sync ok");

        assert_eq!(report.would_disable_plugins, vec!["heavy"]);
        assert_eq!(report.would_proxy_servers, vec!["heavy-srv"]);
        assert_eq!(report.would_vault_skills, vec!["loose-skill"]);
        assert_eq!(report.estimated_tokens_before, 5000);
        // 303 (meta) + 100 (pinned skill) + 200 (1 retained non-meta server) = 603
        assert_eq!(report.estimated_tokens_after, 603);
        assert_eq!(report.estimated_tokens_saved, 4397);
        assert!(!report.warnings.is_empty());

        // Zero mutation assertions:
        assert!(!snapshot_dir.exists());
        assert!(!config_root.join("mcp_config.json").exists());
        assert!(!config_root.join("config.json").exists());
        assert!(skill_dir.join("SKILL.md").exists());
    }

    fn create_test_dir_link(link_path: &Path, target_path: &Path) {
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        #[cfg(windows)]
        {
            let win_link = link_path.to_string_lossy().replace('/', "\\");
            let win_target = target_path.to_string_lossy().replace('/', "\\");
            let output = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&win_link)
                .arg(&win_target)
                .output()
                .expect("spawn mklink /J");
            assert!(
                output.status.success(),
                "mklink /J failed: {} {}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_path, link_path).expect("create symlink");
        }
    }

    #[test]
    fn official_marketplace_policy_compares_all_capabilities_only_and_none() {
        use crate::ProtectionEvaluation;
        use agy_lazy_contracts::{
            OfficialMarketplacePolicy, PluginCapabilitySummary, ProtectionReason,
        };

        let make_srv = |name: &str, plugin: &str| McpServerConfig {
            name: name.to_string(),
            transport: McpTransportKind::Stdio {
                command: "cmd".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: format!("global:plugin:{plugin}"),
        };

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.servers = vec![
            make_srv("skill-only-srv", "skill-only-official"),
            make_srv("hooks-srv", "hooks-official"),
            make_srv("oauth-srv", "oauth-official"),
            make_srv("auth-flag-srv", "auth-flag"),
            make_srv("auth-list-srv", "auth-list"),
            make_srv("explicit-srv", "explicit-plugin"),
        ];
        inv.skills = vec![SkillDescriptor {
            id: "skill:official:heavy".to_string(),
            name: "heavy".to_string(),
            source: "global:plugin:skill-only-official".to_string(),
            summary: "s".to_string(),
            description: "d".to_string(),
            body: "b".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 500,
        }];
        inv.baseline_static_tokens = 5000;

        let caps = vec![
            PluginCapabilitySummary {
                plugin_name: "skill-only-official".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                skill_count: 1,
                mcp_server_count: 1,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "hooks-official".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                has_hooks: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "oauth-official".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                oauth_managed_servers: vec!["oauth-srv".to_string()],
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "auth-flag".to_string(),
                marketplace: Some("antigravity-plugins-official".to_string()),
                has_auth_providers: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "auth-list".to_string(),
                marketplace: Some("third-party".to_string()),
                auth_providers: vec!["google".to_string()],
                ..Default::default()
            },
        ];

        let build = |policy: OfficialMarketplacePolicy| {
            let mut plan = make_plan(
                ProjectionScope::Global,
                vec![],
                vec![],
                vec![
                    "agy-lazy".to_string(),
                    "skill-only-official".to_string(),
                    "hooks-official".to_string(),
                    "oauth-official".to_string(),
                    "auth-flag".to_string(),
                    "auth-list".to_string(),
                    "explicit-plugin".to_string(),
                ],
                meta_server(),
                inv.clone(),
            );
            plan.plugin_capabilities = caps.clone();
            plan.protection = AdapterProtectionConfig {
                protect_hooks_rules_agents: true,
                official_marketplace_policy: policy,
                vault_direct_skills: true,
                vault_links: true,
                vault_plugin_skills: true,
                protect_executable_skills: true,
                vault_plugin_skills_exclude: vec![],
                demote_plugin_rules: true,
                demote_plugin_rules_exclude: vec![],
                proxy_plugin_mcp_servers: true,
                proxy_plugin_mcp_exclude: vec![],
                protected_plugins: vec!["explicit-plugin".to_string()],
                protected_servers: vec!["explicit-srv".to_string()],
            };
            plan
        };

        let reasons_for =
            |eval: &ProtectionEvaluation, name: &str| -> Option<Vec<ProtectionReason>> {
                eval.protected_plugins
                    .iter()
                    .find(|r| r.plugin_name == name)
                    .map(|r| r.reasons.clone())
            };
        let srv_reasons_for =
            |eval: &ProtectionEvaluation, name: &str| -> Option<Vec<ProtectionReason>> {
                eval.whitelisted_servers
                    .iter()
                    .find(|r| r.server_name == name)
                    .map(|r| r.reasons.clone())
            };

        // 1. All: OfficialMarketplace protects skill-only-official; AuthProvider protects both auth plugins + servers.
        let eval_all = evaluate_protection(&build(OfficialMarketplacePolicy::All));
        assert!(eval_all.disable_plugins.is_empty());
        assert_eq!(
            reasons_for(&eval_all, "skill-only-official"),
            Some(vec![ProtectionReason::OfficialMarketplace])
        );
        assert_eq!(
            reasons_for(&eval_all, "auth-flag"),
            Some(vec![
                ProtectionReason::OfficialMarketplace,
                ProtectionReason::AuthProvider
            ])
        );
        assert_eq!(
            srv_reasons_for(&eval_all, "auth-flag-srv"),
            Some(vec![
                ProtectionReason::OfficialMarketplace,
                ProtectionReason::AuthProvider
            ])
        );
        assert_eq!(
            reasons_for(&eval_all, "auth-list"),
            Some(vec![ProtectionReason::AuthProvider])
        );
        assert_eq!(
            srv_reasons_for(&eval_all, "auth-list-srv"),
            Some(vec![ProtectionReason::AuthProvider])
        );

        // 2. CapabilitiesOnly: drops skill-only-official, keeps hooks/oauth/auth/self/explicit.
        let eval_cap = evaluate_protection(&build(OfficialMarketplacePolicy::CapabilitiesOnly));
        assert_eq!(eval_cap.disable_plugins, vec!["skill-only-official"]);
        assert_eq!(reasons_for(&eval_cap, "skill-only-official"), None);
        assert!(!eval_cap.keep_server_names.contains("skill-only-srv"));
        assert_eq!(
            reasons_for(&eval_cap, "agy-lazy"),
            Some(vec![ProtectionReason::SelfPlugin])
        );
        assert_eq!(
            reasons_for(&eval_cap, "hooks-official"),
            Some(vec![ProtectionReason::HasHooks])
        );
        assert_eq!(
            reasons_for(&eval_cap, "oauth-official"),
            Some(vec![ProtectionReason::OAuthManagedMcp])
        );
        assert_eq!(
            reasons_for(&eval_cap, "auth-flag"),
            Some(vec![ProtectionReason::AuthProvider])
        );
        assert_eq!(
            srv_reasons_for(&eval_cap, "auth-flag-srv"),
            Some(vec![ProtectionReason::AuthProvider])
        );
        assert_eq!(
            reasons_for(&eval_cap, "auth-list"),
            Some(vec![ProtectionReason::AuthProvider])
        );
        assert_eq!(
            srv_reasons_for(&eval_cap, "auth-list-srv"),
            Some(vec![ProtectionReason::AuthProvider])
        );
        assert_eq!(
            reasons_for(&eval_cap, "explicit-plugin"),
            Some(vec![ProtectionReason::ExplicitPluginAllowlist])
        );
        assert!(eval_cap.keep_server_names.contains("explicit-srv"));

        // Verify dry_run_sync reflects lower retained tokens under CapabilitiesOnly vs All.
        let dir = TempDir::new().unwrap();
        let adapter = make_adapter(
            &dir.path().join("cfg"),
            &dir.path().join("snap"),
            ProjectionScope::Global,
        );
        let dry_all = adapter
            .dry_run_sync(&build(OfficialMarketplacePolicy::All))
            .unwrap();
        let dry_cap = adapter
            .dry_run_sync(&build(OfficialMarketplacePolicy::CapabilitiesOnly))
            .unwrap();
        assert!(dry_cap.estimated_tokens_after < dry_all.estimated_tokens_after);

        // 3. None: skips official/oauth/auth auto-protection; keeps SelfPlugin + explicit + hooks.
        let eval_none = evaluate_protection(&build(OfficialMarketplacePolicy::None));
        assert_eq!(
            eval_none.disable_plugins,
            vec![
                "auth-flag",
                "auth-list",
                "oauth-official",
                "skill-only-official"
            ]
        );
        assert_eq!(
            reasons_for(&eval_none, "agy-lazy"),
            Some(vec![ProtectionReason::SelfPlugin])
        );
        assert_eq!(
            reasons_for(&eval_none, "hooks-official"),
            Some(vec![ProtectionReason::HasHooks])
        );
        assert_eq!(
            reasons_for(&eval_none, "explicit-plugin"),
            Some(vec![ProtectionReason::ExplicitPluginAllowlist])
        );
        assert!(eval_none.keep_server_names.contains("explicit-srv"));
        assert!(!eval_none.keep_server_names.contains("oauth-srv"));
        assert!(!eval_none.keep_server_names.contains("auth-flag-srv"));
        assert!(!eval_none.keep_server_names.contains("auth-list-srv"));
    }

    #[test]
    fn vault_links_round_trip_preserves_live_target_and_restores_dangling_link() {
        use crate::vault::is_reparse_or_symlink;

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let live_target = dir.path().join("external-live-skill");
        let dangling_target = dir.path().join("does-not-exist-yet");
        fs::create_dir_all(&live_target).unwrap();
        fs::write(live_target.join("SKILL.md"), b"# Keep me intact\n").unwrap();
        fs::write(live_target.join("secret.txt"), b"DO NOT DELETE").unwrap();

        let live_link = config_root.join("skills").join("live-skill");
        let dangling_link = config_root.join("skills").join("dangling-skill");
        create_test_dir_link(&live_link, &live_target);
        create_test_dir_link(&dangling_link, &dangling_target);

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_link_dirs = vec![
            "live-skill".to_string(),
            "dangling-skill".to_string(),
            "missing-link".to_string(),
        ];

        let expected_kind = if cfg!(windows) {
            agy_lazy_contracts::VaultLinkKind::Junction
        } else {
            agy_lazy_contracts::VaultLinkKind::Symlink
        };
        let expected_kind_json = if cfg!(windows) { "junction" } else { "symlink" };

        // 1. dry_run_sync previews links with zero mutation.
        let dry = adapter.dry_run_sync(&plan).expect("dry_run_sync ok");
        assert_eq!(dry.would_vault_links.len(), 2);
        assert_eq!(
            dry.would_vault_links[0].relative_path,
            "skills/dangling-skill"
        );
        assert_eq!(dry.would_vault_links[0].link_type, expected_kind);
        assert_eq!(dry.would_vault_links[1].relative_path, "skills/live-skill");
        assert_eq!(dry.would_vault_links[1].link_type, expected_kind);
        assert!(!snapshot_dir.exists());
        assert!(fs::symlink_metadata(&live_link).is_ok());
        assert!(fs::symlink_metadata(&dangling_link).is_ok());

        // 2. sync commits manifest + inventory before unlinking; target contents untouched!
        let manifest = adapter.sync(&plan).expect("sync with links ok");
        assert_eq!(manifest.vault_links.len(), 2);
        for entry in &manifest.vault_links {
            assert_eq!(entry.link_type, expected_kind);
            let encoded = serde_json::to_value(entry).unwrap();
            assert_eq!(encoded["link_type"], expected_kind_json);
        }
        assert!(fs::symlink_metadata(&live_link).is_err());
        assert!(fs::symlink_metadata(&dangling_link).is_err());
        assert_eq!(
            fs::read(live_target.join("secret.txt")).unwrap(),
            b"DO NOT DELETE"
        );
        assert!(live_target.join("SKILL.md").exists());

        let inv = adapter.load_inventory().unwrap().unwrap();
        assert_eq!(inv.vaulted_links.len(), 2);
        assert_eq!(inv.vaulted_links, manifest.vault_links);

        // 3. restore recreates both live and dangling links.
        adapter.restore().expect("restore links ok");
        let live_meta = fs::symlink_metadata(&live_link).unwrap();
        let dangling_meta = fs::symlink_metadata(&dangling_link).unwrap();
        assert!(is_reparse_or_symlink(&live_meta));
        assert!(is_reparse_or_symlink(&dangling_meta));
        assert_eq!(
            crate::vault::detect_link_kind(&live_link, &live_meta),
            expected_kind
        );
        assert_eq!(
            crate::vault::detect_link_kind(&dangling_link, &dangling_meta),
            expected_kind
        );
        #[cfg(windows)]
        for restored in [&live_link, &dangling_link] {
            let output = std::process::Command::new("fsutil")
                .args(["reparsepoint", "query"])
                .arg(restored)
                .output()
                .expect("spawn fsutil reparsepoint query");
            assert!(output.status.success(), "fsutil failed for {restored:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                crate::vault::parse_windows_reparse_tag(&stdout),
                Some(0xA000_0003),
                "expected NTFS Junction (0xa0000003), got:\n{stdout}"
            );
        }
        assert_eq!(
            fs::read(live_link.join("secret.txt")).unwrap(),
            b"DO NOT DELETE"
        );
        assert!(!dangling_target.exists());

        // 4. idempotent restore skips when identical links already exist.
        adapter
            .restore_snapshot(&manifest.snapshot_id)
            .expect("idempotent restore ok");
        assert!(is_reparse_or_symlink(
            &fs::symlink_metadata(&live_link).unwrap()
        ));

        // 5. conflicting link fails closed.
        #[cfg(windows)]
        fs::remove_dir(&dangling_link).unwrap();
        #[cfg(unix)]
        fs::remove_file(&dangling_link).unwrap();
        let wrong_target = dir.path().join("other-target");
        create_test_dir_link(&dangling_link, &wrong_target);
        let err = adapter
            .restore_snapshot(&manifest.snapshot_id)
            .expect_err("conflicting link target must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn vault_rejects_nested_reparse_or_symlink_without_traversing_or_deleting_target() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let skill_dir = config_root.join("skills").join("outer-skill");
        let external_target = dir.path().join("external-keep");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::create_dir_all(&external_target).unwrap();
        fs::write(skill_dir.join("SKILL.md"), b"---\nname: outer-skill\n---\n").unwrap();
        fs::write(external_target.join("keep.txt"), b"SAFE").unwrap();

        let nested_link = skill_dir.join("nested-link");
        create_test_dir_link(&nested_link, &external_target);

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_skill_dirs = vec!["outer-skill".to_string()];

        let err = adapter
            .sync(&plan)
            .expect_err("nested junction/symlink inside regular skill dir must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(external_target.join("keep.txt").exists());
        assert_eq!(fs::read(external_target.join("keep.txt")).unwrap(), b"SAFE");
        assert!(skill_dir.join("SKILL.md").exists());
        assert!(!snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
    }

    #[test]
    fn duplicate_direct_skill_warnings_cover_target_path_name_and_skip_disabled_plugin() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");

        let active_plugin_skill = config_root.join("plugins/active-p/skills/shared-name");
        let disabled_plugin_skill = config_root.join("plugins/disabled-p/skills/off-name");
        fs::create_dir_all(&active_plugin_skill).unwrap();
        fs::create_dir_all(&disabled_plugin_skill).unwrap();
        fs::write(
            active_plugin_skill.join("SKILL.md"),
            b"---\nname: shared-name\n---\n",
        )
        .unwrap();
        fs::write(
            disabled_plugin_skill.join("SKILL.md"),
            b"---\nname: off-name\n---\n",
        )
        .unwrap();

        // Direct link pointing to active plugin skill dir (different dir name, target-path match).
        let target_dup_link = config_root.join("skills/alias-link");
        create_test_dir_link(&target_dup_link, &active_plugin_skill);

        // Direct regular dir with matching name to active plugin skill.
        let name_dup_dir = config_root.join("skills/shared-name");
        fs::create_dir_all(&name_dup_dir).unwrap();
        fs::write(
            name_dup_dir.join("SKILL.md"),
            b"---\nname: shared-name\n---\n",
        )
        .unwrap();

        // Direct regular dir matching disabled plugin skill (must NOT warn).
        let off_dir = config_root.join("skills/off-name");
        fs::create_dir_all(&off_dir).unwrap();
        fs::write(off_dir.join("SKILL.md"), b"---\nname: off-name\n---\n").unwrap();

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.skills = vec![
            sample_skill(
                "skill:active-p:shared",
                "shared-name",
                "global:plugin:active-p",
            ),
            sample_skill(
                "skill:disabled-p:off",
                "off-name",
                "global:plugin:disabled-p",
            ),
        ];

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["disabled-p".to_string()],
            meta_server(),
            inv,
        );
        plan.vault_skill_dirs = vec!["shared-name".to_string(), "off-name".to_string()];
        plan.vault_link_dirs = vec!["alias-link".to_string()];

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let dry = adapter.dry_run_sync(&plan).expect("dry_run_sync ok");
        assert!(
            dry.warnings.iter().any(|w| w.contains("alias-link")
                && w.contains("active-p")
                && w.contains("target")),
            "expected target-path duplicate warning, got {:?}",
            dry.warnings
        );
        assert!(
            dry.warnings
                .iter()
                .any(|w| w.contains("shared-name") && w.contains("active-p")),
            "expected name duplicate warning, got {:?}",
            dry.warnings
        );
        assert!(
            !dry.warnings.iter().any(|w| w.contains("off-name")),
            "disabled plugin skill must not trigger duplicate warning, got {:?}",
            dry.warnings
        );
        assert!(!snapshot_dir.exists());
    }

    #[test]
    fn render_skills_config_deduplicates_preferring_plugin_scope_regardless_of_order() {
        use crate::projection::render_skills_config;

        let inv = empty_inventory(ProjectionScope::Global);
        let bare = CatalogItem::from_skill(
            sample_skill("skill:bare:helper", "helper", "global"),
            PinTier::Pinned,
        );
        let plugin = CatalogItem::from_skill(
            sample_skill("skill:team:helper", "helper", "global:plugin:team"),
            PinTier::Pinned,
        );
        let unique_bare = CatalogItem::from_skill(
            sample_skill("skill:bare:solo", "solo", "workspace"),
            PinTier::Pinned,
        );

        let expected = json!({
            "entries": [
                {
                    "path": "plugins/team/skills",
                    "include_only": ["helper"]
                },
                {
                    "path": "skills",
                    "include_only": ["solo"]
                }
            ]
        });

        let order_a = render_skills_config(&[&bare, &plugin, &unique_bare], &inv);
        let order_b = render_skills_config(&[&unique_bare, &plugin, &bare], &inv);
        assert_eq!(order_a, expected);
        assert_eq!(order_b, expected);
    }

    #[test]
    fn manifest_validation_rejects_invalid_and_duplicate_vault_links() {
        use agy_lazy_contracts::{VaultLinkEntry, VaultLinkKind};

        let now = Utc::now();
        let dup = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T040000000Z".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![],
            vault_links: vec![
                VaultLinkEntry {
                    link_type: VaultLinkKind::Junction,
                    relative_path: "skills/dup".to_string(),
                    target_path: r"C:\target\a".to_string(),
                    target_is_dir: None,
                    backed_up_at: Some(now),
                },
                VaultLinkEntry {
                    link_type: VaultLinkKind::Junction,
                    relative_path: "skills/dup".to_string(),
                    target_path: r"C:\target\b".to_string(),
                    target_is_dir: None,
                    backed_up_at: Some(now),
                },
            ],
        };
        assert_eq!(
            validate_manifest_strict(&dup).unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid
        );

        let case_variant = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T040000000Z".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![],
            vault_links: vec![
                VaultLinkEntry {
                    link_type: VaultLinkKind::Junction,
                    relative_path: "skills/dup".to_string(),
                    target_path: r"C:\target\a".to_string(),
                    target_is_dir: None,
                    backed_up_at: Some(now),
                },
                VaultLinkEntry {
                    link_type: VaultLinkKind::Junction,
                    relative_path: "SKILLS/DUP".to_string(),
                    target_path: r"C:\target\b".to_string(),
                    target_is_dir: None,
                    backed_up_at: Some(now),
                },
            ],
        };
        #[cfg(any(windows, target_os = "macos"))]
        assert_eq!(
            validate_manifest_strict(&case_variant).unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid
        );
        #[cfg(not(any(windows, target_os = "macos")))]
        assert!(validate_manifest_strict(&case_variant).is_ok());

        for bad_target in [
            r"C:\a & calc",
            r"C:\a|dir",
            r"C:\a%PATH%",
            r"C:\a\..\b",
            r"\\?\C:\target",
            r"\??\C:\target",
            r"\/?\C:\target",
            r"\\?/C:\target",
            r"/\?\C:\target",
            r"\/.\C:\target",
            r"/??/C:/target",
            r"\\??\C:\target",
            r"C:\a:stream",
        ] {
            let now = Utc::now();
            let bad = SnapshotManifest {
                version: SNAPSHOT_MANIFEST_VERSION,
                snapshot_id: "20261227T040000000Z".to_string(),
                created_at: now,
                updated_at: now,
                entries: vec![],
                vault_entries: vec![],
                vault_links: vec![VaultLinkEntry {
                    link_type: VaultLinkKind::Junction,
                    relative_path: "skills/bad".to_string(),
                    target_path: bad_target.to_string(),
                    target_is_dir: None,
                    backed_up_at: Some(now),
                }],
            };
            assert_eq!(
                validate_manifest_strict(&bad).unwrap_err().code,
                ErrorCode::AdapterSnapshotInvalid,
                "expected rejection for target '{bad_target}'"
            );
            assert_eq!(
                crate::vault::verify_vault_links_for_restore(Path::new("cfg"), &bad.vault_links)
                    .err()
                    .expect("verify_vault_links_for_restore must reject")
                    .code,
                ErrorCode::AdapterSnapshotInvalid,
                "expected restore verifier rejection for target '{bad_target}'"
            );
        }
    }

    #[test]
    fn strip_windows_verbatim_prefix_normalizes_nt_prefixes() {
        use crate::vault::strip_windows_verbatim_prefix;

        assert_eq!(
            strip_windows_verbatim_prefix(r"\??\C:\Users\me\skill"),
            r"C:\Users\me\skill"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\me\skill"),
            r"C:\Users\me\skill"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\??\UNC\server\share\skill"),
            r"\\server\share\skill"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\skill"),
            r"\\server\share\skill"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"C:\plain\path"),
            r"C:\plain\path"
        );
    }

    #[test]
    fn double_sync_preserves_original_backups_timestamps_vault_entries_and_links() {
        use crate::vault::is_reparse_or_symlink;

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(config_root.join("skills").join("alpha")).unwrap();
        fs::create_dir_all(config_root.join("plugins").join("plugin-a")).unwrap();
        fs::create_dir_all(config_root.join("plugins").join("plugin-b")).unwrap();

        let target_a = dir.path().join("target-a");
        fs::create_dir_all(&target_a).unwrap();
        fs::write(target_a.join("SKILL.md"), b"---\nname: link-a\n---\n# A\n").unwrap();
        let link_a = config_root.join("skills").join("link-a");
        create_test_dir_link(&link_a, &target_a);

        let orig_mcp = b"{\n  \"mcpServers\": {\n    \"active-srv\": { \"command\": \"node\", \"args\": [\"a.js\"] },\n    \"pre-disabled\": { \"command\": \"node\", \"args\": [\"d.js\"], \"disabled\": true }\n  }\n}\n";
        let orig_plugins = b"{\"entries\": []}\n";
        let orig_cfg = b"{\n  \"theme\": \"dark\",\n  \"plugins\": {\n    \"plugin-a\": { \"enabled\": true },\n    \"plugin-b\": { \"enabled\": true }\n  }\n}\n";
        let orig_alpha = b"---\nname: alpha\ndescription: Alpha skill\n---\n# Alpha\n";
        fs::write(config_root.join("mcp_config.json"), orig_mcp).unwrap();
        fs::write(config_root.join("plugins.json"), orig_plugins).unwrap();
        fs::write(config_root.join("config.json"), orig_cfg).unwrap();
        fs::write(config_root.join("skills/alpha/SKILL.md"), orig_alpha).unwrap();
        // skills.json intentionally absent before Sync #1

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        // Sync #1 disables plugin-a and vaults alpha + link-a.
        let mut plan1 = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["plugin-a".to_string()],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan1.vault_skill_dirs = vec!["alpha".to_string()];
        plan1.vault_link_dirs = vec!["link-a".to_string()];
        let m1 = adapter.sync(&plan1).expect("sync #1 ok");
        assert_eq!(m1.version, SNAPSHOT_MANIFEST_VERSION);
        assert_eq!(m1.created_at, m1.updated_at);
        let skills_entry_1 = m1
            .entries
            .iter()
            .find(|e| e.relative_path == "skills.json")
            .unwrap();
        assert!(!skills_entry_1.original_exists);
        let mcp_entry_1 = m1
            .entries
            .iter()
            .find(|e| e.relative_path == "mcp_config.json")
            .unwrap();
        let cfg_entry_1 = m1
            .entries
            .iter()
            .find(|e| e.relative_path == "config.json")
            .unwrap();
        let mcp_bak_1 = snapshot_dir.join(mcp_entry_1.backup_file.as_deref().unwrap());
        let cfg_bak_1 = snapshot_dir.join(cfg_entry_1.backup_file.as_deref().unwrap());
        assert_eq!(fs::read(&mcp_bak_1).unwrap(), orig_mcp);
        assert_eq!(fs::read(&cfg_bak_1).unwrap(), orig_cfg);

        std::thread::sleep(std::time::Duration::from_millis(15));

        // Simulate user adding beta + link-b and editing unrelated theme key in live config.json.
        fs::create_dir_all(config_root.join("skills").join("beta")).unwrap();
        let orig_beta = b"---\nname: beta\ndescription: Beta skill\n---\n# Beta\n";
        fs::write(config_root.join("skills/beta/SKILL.md"), orig_beta).unwrap();
        let target_b = dir.path().join("target-b");
        fs::create_dir_all(&target_b).unwrap();
        fs::write(target_b.join("SKILL.md"), b"---\nname: link-b\n---\n# B\n").unwrap();
        let link_b = config_root.join("skills").join("link-b");
        create_test_dir_link(&link_b, &target_b);

        let mut live_cfg: Value =
            serde_json::from_slice(&fs::read(config_root.join("config.json")).unwrap()).unwrap();
        live_cfg["theme"] = json!("light");
        fs::write(
            config_root.join("config.json"),
            serde_json::to_vec_pretty(&live_cfg).unwrap(),
        )
        .unwrap();

        // Sync #2 switches disabled plugin from plugin-a to plugin-b and vaults beta + link-b.
        let mut plan2 = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["plugin-b".to_string()],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan2.vault_skill_dirs = vec!["beta".to_string()];
        plan2.vault_link_dirs = vec!["link-b".to_string()];
        let m2 = adapter.sync(&plan2).expect("sync #2 ok");

        assert_eq!(m2.snapshot_id, m1.snapshot_id);
        assert_eq!(m2.created_at, m1.created_at);
        assert!(m2.updated_at > m1.updated_at);
        let skills_entry_2 = m2
            .entries
            .iter()
            .find(|e| e.relative_path == "skills.json")
            .unwrap();
        assert!(!skills_entry_2.original_exists);
        assert_eq!(skills_entry_2.backed_up_at, skills_entry_1.backed_up_at);

        let mcp_entry_2 = m2
            .entries
            .iter()
            .find(|e| e.relative_path == "mcp_config.json")
            .unwrap();
        let cfg_entry_2 = m2
            .entries
            .iter()
            .find(|e| e.relative_path == "config.json")
            .unwrap();
        assert_eq!(mcp_entry_2, mcp_entry_1);
        assert_eq!(cfg_entry_2, cfg_entry_1);
        assert_eq!(fs::read(&mcp_bak_1).unwrap(), orig_mcp);
        assert_eq!(fs::read(&cfg_bak_1).unwrap(), orig_cfg);

        // Live config.json must re-enable plugin-a, disable plugin-b, and keep theme="light".
        let live_after_2: Value =
            serde_json::from_slice(&fs::read(config_root.join("config.json")).unwrap()).unwrap();
        assert_eq!(live_after_2["theme"], json!("light"));
        assert_eq!(live_after_2["plugins"]["plugin-a"]["enabled"], json!(true));
        assert_eq!(live_after_2["plugins"]["plugin-b"]["enabled"], json!(false));

        // Live mcp_config.json still preserves pre-disabled server.
        let mcp_after_2: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        assert_eq!(
            mcp_after_2["mcpServers"]["pre-disabled"]["disabled"],
            json!(true)
        );

        // Vault entries, links, and inventory vaulted_skills are unioned with timestamps preserved.
        assert_eq!(m2.vault_entries.len(), 2);
        let alpha_ve = m2
            .vault_entries
            .iter()
            .find(|v| v.relative_path == "skills/alpha/SKILL.md")
            .unwrap();
        let beta_ve = m2
            .vault_entries
            .iter()
            .find(|v| v.relative_path == "skills/beta/SKILL.md")
            .unwrap();
        assert_eq!(alpha_ve.backed_up_at, m1.created_at);
        assert!(beta_ve.backed_up_at > alpha_ve.backed_up_at);
        assert_eq!(m2.vault_links.len(), 2);
        assert!(m2.vault_links.iter().all(|l| l.backed_up_at.is_some()));

        let inv2 = adapter.load_inventory().unwrap().unwrap();
        assert_eq!(inv2.vaulted_skills.len(), 2);
        assert_eq!(inv2.vaulted_links.len(), 2);

        // Immutable history archive contains both checkpoints.
        let history = adapter.list_snapshots().expect("list_snapshots ok");
        assert_eq!(history.len(), 2);
        assert!(history[0].updated_at >= history[1].updated_at);

        // Restore returns EVERY file, skill directory, and link to pre-Sync-#1 state.
        adapter.restore().expect("restore after double sync ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            orig_mcp
        );
        assert_eq!(
            fs::read(config_root.join("plugins.json")).unwrap(),
            orig_plugins
        );
        assert_eq!(fs::read(config_root.join("config.json")).unwrap(), orig_cfg);
        assert!(!config_root.join("skills.json").exists());
        assert_eq!(
            fs::read(config_root.join("skills/alpha/SKILL.md")).unwrap(),
            orig_alpha
        );
        assert_eq!(
            fs::read(config_root.join("skills/beta/SKILL.md")).unwrap(),
            orig_beta
        );
        assert!(is_reparse_or_symlink(
            &fs::symlink_metadata(&link_a).unwrap()
        ));
        assert!(is_reparse_or_symlink(
            &fs::symlink_metadata(&link_b).unwrap()
        ));
    }

    #[test]
    fn double_sync_fails_closed_if_existing_backup_or_vault_is_tampered() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(config_root.join("skills/alpha")).unwrap();
        fs::write(
            config_root.join("mcp_config.json"),
            b"{\"mcpServers\":{}}\n",
        )
        .unwrap();
        fs::write(
            config_root.join("skills/alpha/SKILL.md"),
            b"---\nname: alpha\n---\n# A\n",
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let mut plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );
        plan.vault_skill_dirs = vec!["alpha".to_string()];
        let m1 = adapter.sync(&plan).expect("sync #1 ok");

        // Corrupt baseline mcp_config backup.
        let mcp_bak = m1
            .entries
            .iter()
            .find(|e| e.relative_path == "mcp_config.json")
            .unwrap()
            .backup_file
            .as_deref()
            .unwrap();
        let mcp_bak_path = snapshot_dir.join(mcp_bak);
        let good_bak = fs::read(&mcp_bak_path).unwrap();
        fs::write(&mcp_bak_path, b"corrupted").unwrap();
        let err = adapter
            .sync(&plan)
            .expect_err("corrupted baseline backup must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterChecksumMismatch);
        fs::write(&mcp_bak_path, &good_bak).unwrap();

        // Corrupt vaulted file.
        let vault_rel = &m1.vault_entries[0].vault_rel_path;
        let vault_path = snapshot_dir.join(vault_rel);
        fs::write(&vault_path, b"tampered-vault").unwrap();
        let err = adapter
            .sync(&plan)
            .expect_err("corrupted vault file must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterChecksumMismatch);
    }

    #[test]
    fn sync_after_restore_captures_fresh_timestamped_baseline_and_preserves_history() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let mcp_v1 = b"{\"mcpServers\":{\"one\":{\"command\":\"node\",\"args\":[\"1.js\"]}}}\n";
        let mcp_v2 = b"{\"mcpServers\":{\"two\":{\"command\":\"node\",\"args\":[\"2.js\"]}}}\n";
        fs::write(config_root.join("mcp_config.json"), mcp_v1).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );

        let m1 = adapter.sync(&plan).expect("sync #1 ok");
        adapter.restore().expect("restore #1 ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            mcp_v1
        );

        std::thread::sleep(std::time::Duration::from_millis(15));
        fs::write(config_root.join("mcp_config.json"), mcp_v2).unwrap();
        let m2 = adapter.sync(&plan).expect("sync #2 ok");
        assert_ne!(m1.snapshot_id, m2.snapshot_id);

        let history = adapter.list_snapshots().expect("list_snapshots ok");
        assert_eq!(history.len(), 2);
        assert!(history.iter().any(|s| s.snapshot_id == m1.snapshot_id));
        assert!(history.iter().any(|s| s.snapshot_id == m2.snapshot_id));

        // Point-in-time restore to m1 yields mcp_v1; restore to m2 yields mcp_v2.
        adapter
            .restore_snapshot(&m1.snapshot_id)
            .expect("restore_snapshot m1 ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            mcp_v1
        );

        adapter
            .restore_snapshot(&m2.snapshot_id)
            .expect("restore_snapshot m2 ok");
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            mcp_v2
        );
    }

    #[test]
    fn subplugin_skill_vaulting_keeps_plugin_enabled_and_restores_bit_for_bit() {
        use agy_lazy_contracts::{PluginCapabilitySummary, PluginSkillVaultTarget};

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let cf = config_root.join("plugins/cloudflare");
        let android = config_root.join("plugins/android-cli");

        fs::create_dir_all(cf.join("rules")).unwrap();
        fs::create_dir_all(cf.join("skills/wrangler")).unwrap();
        fs::create_dir_all(cf.join("skills/pinned-one")).unwrap();
        fs::create_dir_all(android.join("skills/sub")).unwrap();

        let cf_auth = b"{\"providers\":[\"cloudflare\"]}\n";
        let cf_rules = b"# Cloudflare rules\n";
        let cf_wrangler = b"---\nname: wrangler\ndescription: Wrangler CLI\n---\n# Wrangler\n";
        let cf_pinned = b"---\nname: pinned-one\ndescription: Pinned skill\n---\n# Pinned\n";
        let android_root = b"---\nname: android-cli\ndescription: Android root\n---\n# Android\n";
        let android_sub = b"---\nname: sub\ndescription: Android sub\n---\n# Sub\n";

        fs::write(cf.join("auth.json"), cf_auth).unwrap();
        fs::write(cf.join("rules/AGENTS.md"), cf_rules).unwrap();
        fs::write(cf.join("skills/wrangler/SKILL.md"), cf_wrangler).unwrap();
        fs::write(cf.join("skills/pinned-one/SKILL.md"), cf_pinned).unwrap();
        fs::write(android.join("skills/SKILL.md"), android_root).unwrap();
        fs::write(android.join("skills/sub/SKILL.md"), android_sub).unwrap();
        fs::write(config_root.join("config.json"), b"{\"plugins\":{}}\n").unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![CatalogItem::from_skill(
                sample_skill(
                    "skill:cloudflare:pinned-one",
                    "pinned-one",
                    "global:plugin:cloudflare",
                ),
                PinTier::Pinned,
            )],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.plugin_capabilities = vec![
            PluginCapabilitySummary {
                plugin_name: "cloudflare".to_string(),
                has_rules: true,
                has_auth_providers: true,
                auth_providers: vec!["cloudflare".to_string()],
                skill_count: 2,
                ..PluginCapabilitySummary::default()
            },
            PluginCapabilitySummary {
                plugin_name: "android-cli".to_string(),
                has_hooks: true,
                skill_count: 2,
                ..PluginCapabilitySummary::default()
            },
        ];
        plan.vault_plugin_skill_targets = vec![
            PluginSkillVaultTarget {
                plugin_name: "cloudflare".to_string(),
                skill_dir: Some("wrangler".to_string()),
            },
            PluginSkillVaultTarget {
                plugin_name: "cloudflare".to_string(),
                skill_dir: Some("pinned-one".to_string()),
            },
            PluginSkillVaultTarget {
                plugin_name: "android-cli".to_string(),
                skill_dir: None,
            },
        ];

        // Dry-run lists wrangler + android-cli/*, NOT pinned-one.
        let dry = adapter.dry_run_sync(&plan).expect("dry run ok");
        assert_eq!(
            dry.would_vault_plugin_skills,
            vec![
                "android-cli/*".to_string(),
                "cloudflare/wrangler".to_string()
            ]
        );

        let manifest = adapter.sync(&plan).expect("sync ok");
        // Both plugins remain enabled (auth.json / rules preserved untouched).
        assert!(cf.join("auth.json").is_file());
        assert!(cf.join("rules/AGENTS.md").is_file());
        assert!(cf.join("skills/pinned-one/SKILL.md").is_file());
        // Vaulted skills removed from active plugin dirs.
        assert!(!cf.join("skills/wrangler").exists());
        assert!(!android.join("skills").exists());
        assert_eq!(manifest.vault_entries.len(), 3);

        // Idempotent second sync preserves vaulted entries.
        let manifest2 = adapter.sync(&plan).expect("second sync ok");
        assert_eq!(manifest2.vault_entries.len(), 3);
        assert_eq!(manifest2.snapshot_id, manifest.snapshot_id);

        // Restore brings every file back bit-for-bit.
        adapter.restore().expect("restore ok");
        assert_eq!(fs::read(cf.join("auth.json")).unwrap(), cf_auth);
        assert_eq!(fs::read(cf.join("rules/AGENTS.md")).unwrap(), cf_rules);
        assert_eq!(
            fs::read(cf.join("skills/wrangler/SKILL.md")).unwrap(),
            cf_wrangler
        );
        assert_eq!(
            fs::read(cf.join("skills/pinned-one/SKILL.md")).unwrap(),
            cf_pinned
        );
        assert_eq!(
            fs::read(android.join("skills/SKILL.md")).unwrap(),
            android_root
        );
        assert_eq!(
            fs::read(android.join("skills/sub/SKILL.md")).unwrap(),
            android_sub
        );
    }

    #[test]
    fn restore_older_history_snapshot_preserves_later_vaulted_plugin_skills() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("skills/direct-a")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        let direct_bytes = b"---\nname: direct-a\ndescription: A\n---\nBody A\n";
        fs::write(config_root.join("skills/direct-a/SKILL.md"), direct_bytes).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        let mut plan1 = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan1.protection = AdapterProtectionConfig::default();
        plan1.vault_skill_dirs = vec!["direct-a".to_string()];
        adapter.sync(&plan1).expect("sync1 ok");
        let h1 = adapter.list_snapshots().unwrap()[0].snapshot_id.clone();
        assert!(!config_root.join("skills/direct-a").exists());

        // Sync 2 vaults an additional plugin skill.
        let pskill = config_root.join("plugins/cf/skills/wrangler");
        fs::create_dir_all(&pskill).unwrap();
        let cf_bytes = b"---\nname: wrangler\ndescription: W\n---\nWrangler v1\n";
        fs::write(pskill.join("SKILL.md"), cf_bytes).unwrap();
        let mut plan2 = plan1.clone();
        plan2.vault_plugin_skill_targets = vec![agy_lazy_contracts::PluginSkillVaultTarget {
            plugin_name: "cf".to_string(),
            skill_dir: Some("wrangler".to_string()),
        }];
        adapter.sync(&plan2).expect("sync2 ok");
        assert!(!pskill.exists());

        // Restoring older snapshot H1 MUST still restore `cf/wrangler` instead of deleting it!
        adapter.restore_snapshot(&h1).expect("restore h1 ok");
        assert_eq!(
            fs::read(config_root.join("skills/direct-a/SKILL.md")).unwrap(),
            direct_bytes
        );
        assert_eq!(fs::read(pskill.join("SKILL.md")).unwrap(), cf_bytes);
        assert!(!snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
    }

    #[test]
    fn resync_with_updated_skill_preserves_older_checkpoint_blob_integrity() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("skills/foo")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        let v1 = b"---\nname: foo\ndescription: v1\n---\nBody v1\n";
        fs::write(config_root.join("skills/foo/SKILL.md"), v1).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection = AdapterProtectionConfig::default();
        plan.vault_skill_dirs = vec!["foo".to_string()];
        let m1 = adapter.sync(&plan).expect("sync1 ok");
        let h1_blob = snapshot_dir.join(&m1.vault_entries[0].vault_rel_path);
        assert!(h1_blob.is_file());
        let h1_sha = m1.vault_entries[0].sha256.clone();

        // Recreate skill with updated bytes (v2) and re-sync.
        fs::create_dir_all(config_root.join("skills/foo")).unwrap();
        let v2 = b"---\nname: foo\ndescription: v2\n---\nBody v2\n";
        fs::write(config_root.join("skills/foo/SKILL.md"), v2).unwrap();
        let m2 = adapter.sync(&plan).expect("sync2 ok");
        assert_ne!(m2.vault_entries[0].sha256, h1_sha);
        // Content-addressed H1 blob remains intact with original v1 bytes!
        assert_eq!(fs::read(&h1_blob).unwrap(), v1);
        assert_eq!(
            fs::read(snapshot_dir.join(&m2.vault_entries[0].vault_rel_path)).unwrap(),
            v2
        );
    }

    #[test]
    fn pinned_plugin_skill_with_custom_frontmatter_name_is_not_vaulted() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let sdir = config_root.join("plugins/p/skills/folder-a");
        fs::create_dir_all(&sdir).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            sdir.join("SKILL.md"),
            b"---\nname: custom-name # inline comment\ndescription: Pinned\n---\nKeep me\n",
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection = AdapterProtectionConfig::default();
        plan.pinned_items = vec![CatalogItem {
            id: "skill:p:custom-name".to_string(),
            kind: agy_lazy_contracts::CatalogItemKind::Skill,
            name: "custom-name".to_string(),
            source: "global:plugin:p".to_string(),
            summary: String::new(),
            description: String::new(),
            input_schema: None,
            server_name: None,
            skill_body: None,
            search_hits: 0,
            references: vec![],
            tags: vec![],
            estimated_tokens: 10,
            tier: PinTier::Pinned,
        }];
        plan.vault_plugin_skill_targets = vec![agy_lazy_contracts::PluginSkillVaultTarget {
            plugin_name: "p".to_string(),
            skill_dir: Some("folder-a".to_string()),
        }];

        let dry = adapter.dry_run_sync(&plan).unwrap();
        assert!(dry.would_vault_plugin_skills.is_empty());
        let manifest = adapter.sync(&plan).unwrap();
        assert!(manifest.vault_entries.is_empty());
        assert!(sdir.join("SKILL.md").is_file());
    }

    #[test]
    fn demote_plugin_rules_and_proxy_plugin_mcp_round_trip_is_idempotent_and_restores_bit_for_bit()
    {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/gcd/rules")).unwrap();
        fs::create_dir_all(config_root.join("plugins/arks/rules")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let gcd_rule_orig =
            b"---\ntrigger: always_on\ndescription: GCP auth rules\n---\n\n# GCP Rules\nAlways scope project.\n";
        let arks_rule_orig = b"# Arks Governance\n\nUse arks first.\n";
        let arks_mcp_orig =
            br#"{"mcpServers":{"arks":{"command":"arks","args":["mcp"]},"oauth-only":{"serverUrl":"https://example.com/mcp"}}}"#;

        fs::write(
            config_root.join("plugins/gcd/rules/remote.md"),
            gcd_rule_orig,
        )
        .unwrap();
        fs::write(
            config_root.join("plugins/arks/rules/AGENTS.md"),
            arks_rule_orig,
        )
        .unwrap();
        fs::write(
            config_root.join("plugins/arks/mcp_config.json"),
            arks_mcp_orig,
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection = AdapterProtectionConfig::default();
        plan.demote_plugin_rule_targets = vec![
            agy_lazy_contracts::PluginRuleDemoteTarget {
                plugin_name: "gcd".to_string(),
                rel_path: "plugins/gcd/rules/remote.md".to_string(),
            },
            agy_lazy_contracts::PluginRuleDemoteTarget {
                plugin_name: "arks".to_string(),
                rel_path: "plugins/arks/rules/AGENTS.md".to_string(),
            },
        ];
        plan.proxy_plugin_mcp_targets = vec![agy_lazy_contracts::PluginMcpProxyTarget {
            plugin_name: "arks".to_string(),
            mcp_config_rel_path: "plugins/arks/mcp_config.json".to_string(),
            server_names: vec!["arks".to_string()],
        }];

        let dry = adapter.dry_run_sync(&plan).unwrap();
        assert_eq!(
            dry.would_demote_plugin_rules,
            vec![
                "plugins/arks/rules/AGENTS.md",
                "plugins/gcd/rules/remote.md"
            ]
        );
        assert_eq!(dry.would_proxy_plugin_mcp_servers, vec!["arks"]);

        // Sync 1 demotes rules & removes ONLY `arks` from plugins/arks/mcp_config.json.
        adapter.sync(&plan).expect("sync1 ok");
        let gcd_after =
            fs::read_to_string(config_root.join("plugins/gcd/rules/remote.md")).unwrap();
        assert!(gcd_after.contains("trigger: model_decision"));
        assert!(gcd_after.contains("# GCP Rules"));
        let arks_after =
            fs::read_to_string(config_root.join("plugins/arks/rules/AGENTS.md")).unwrap();
        assert!(arks_after.starts_with("---\ntrigger: model_decision\n"));
        assert!(arks_after.contains("# Arks Governance"));
        let arks_mcp_after: Value = serde_json::from_slice(
            &fs::read(config_root.join("plugins/arks/mcp_config.json")).unwrap(),
        )
        .unwrap();
        assert!(arks_mcp_after["mcpServers"].get("arks").is_none());
        assert!(arks_mcp_after["mcpServers"].get("oauth-only").is_some());

        // Sync 2 is 100% idempotent (no double-prepended frontmatter!).
        adapter.sync(&plan).expect("sync2 ok");
        let arks_after2 =
            fs::read_to_string(config_root.join("plugins/arks/rules/AGENTS.md")).unwrap();
        assert_eq!(arks_after2, arks_after);
        assert_eq!(arks_after2.matches("trigger: model_decision").count(), 1);
        adapter.verify_snapshot_integrity().expect("integrity ok");

        // Restore restores every single file bit-for-bit!
        adapter.restore().expect("restore ok");
        assert_eq!(
            fs::read(config_root.join("plugins/gcd/rules/remote.md")).unwrap(),
            gcd_rule_orig
        );
        assert_eq!(
            fs::read(config_root.join("plugins/arks/rules/AGENTS.md")).unwrap(),
            arks_rule_orig
        );
        assert_eq!(
            fs::read(config_root.join("plugins/arks/mcp_config.json")).unwrap(),
            arks_mcp_orig
        );
    }

    #[test]
    fn resync_restores_dropped_plugin_rule_and_mcp_and_removes_from_manifest() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/p1/rules")).unwrap();
        fs::create_dir_all(config_root.join("plugins/p2/rules")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let rule1_orig = b"---\ntrigger: always_on\ndescription: P1 rule\n---\n# P1\nBody 1\n";
        let rule2_orig = b"# P2\nBody 2\n";
        let mcp1_orig =
            br#"{"mcpServers":{"srv1":{"command":"srv1","args":[]},"oauth":{"url":"https://e.com"}}}"#;
        fs::write(config_root.join("plugins/p1/rules/r1.md"), rule1_orig).unwrap();
        fs::write(config_root.join("plugins/p2/rules/r2.md"), rule2_orig).unwrap();
        fs::write(config_root.join("plugins/p1/mcp_config.json"), mcp1_orig).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection = AdapterProtectionConfig::default();
        plan.demote_plugin_rule_targets = vec![
            agy_lazy_contracts::PluginRuleDemoteTarget {
                plugin_name: "p1".to_string(),
                rel_path: "plugins/p1/rules/r1.md".to_string(),
            },
            agy_lazy_contracts::PluginRuleDemoteTarget {
                plugin_name: "p2".to_string(),
                rel_path: "plugins/p2/rules/r2.md".to_string(),
            },
        ];
        plan.proxy_plugin_mcp_targets = vec![agy_lazy_contracts::PluginMcpProxyTarget {
            plugin_name: "p1".to_string(),
            mcp_config_rel_path: "plugins/p1/mcp_config.json".to_string(),
            server_names: vec!["srv1".to_string()],
        }];

        let m1 = adapter.sync(&plan).expect("sync1 ok");
        assert!(m1
            .entries
            .iter()
            .any(|e| e.relative_path == "plugins/p1/rules/r1.md"));
        assert!(m1
            .entries
            .iter()
            .any(|e| e.relative_path == "plugins/p2/rules/r2.md"));
        assert!(m1
            .entries
            .iter()
            .any(|e| e.relative_path == "plugins/p1/mcp_config.json"));

        // User deletes p2 rule before re-sync; p1 rule & mcp are toggled off in plan.
        fs::remove_file(config_root.join("plugins/p2/rules/r2.md")).unwrap();
        plan.protection.demote_plugin_rules = false;
        plan.protection.proxy_plugin_mcp_servers = false;

        let m2 = adapter.sync(&plan).expect("sync2 ok");
        assert_eq!(
            fs::read(config_root.join("plugins/p1/rules/r1.md")).unwrap(),
            rule1_orig
        );
        assert_eq!(
            fs::read(config_root.join("plugins/p1/mcp_config.json")).unwrap(),
            mcp1_orig
        );
        assert!(
            !config_root.join("plugins/p2/rules/r2.md").exists(),
            "deleted plugin file must not be recreated on re-sync"
        );
        assert!(
            !m2.entries
                .iter()
                .any(|e| e.relative_path.starts_with("plugins/")),
            "dropped plugin entries must be removed from manifest.entries"
        );
        adapter.verify_snapshot_integrity().expect("integrity ok");
    }

    #[test]
    fn noop_plugin_mcp_config_is_not_backed_up_or_rewritten() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/p1")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        // Compact JSON with disabled server: proxying it is a no-op.
        let mcp_orig = br#"{"mcpServers":{"srv1":{"command":"srv1","disabled":true}}}"#;
        fs::write(config_root.join("plugins/p1/mcp_config.json"), mcp_orig).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection = AdapterProtectionConfig::default();
        plan.proxy_plugin_mcp_targets = vec![agy_lazy_contracts::PluginMcpProxyTarget {
            plugin_name: "p1".to_string(),
            mcp_config_rel_path: "plugins/p1/mcp_config.json".to_string(),
            server_names: vec!["srv1".to_string()],
        }];

        let manifest = adapter.sync(&plan).expect("sync ok");
        assert_eq!(
            fs::read(config_root.join("plugins/p1/mcp_config.json")).unwrap(),
            mcp_orig
        );
        assert!(
            !manifest
                .entries
                .iter()
                .any(|e| e.relative_path == "plugins/p1/mcp_config.json"),
            "no-op plugin mcp_config.json must not be added to manifest.entries"
        );
        let has_plugin_backup = fs::read_dir(&snapshot_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains("plugins_p1_mcp_config")
            });
        assert!(!has_plugin_backup, "no-op must not create a backup file");
    }

    #[test]
    fn restore_snapshot_merges_newer_active_entries_and_fails_closed_on_corrupt_active_manifest() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/p1/rules")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let rule_orig = b"---\ntrigger: always_on\ndescription: Rule\n---\n# Body\n";
        let mcp_orig = br#"{"mcpServers":{"s1":{"command":"s1","args":[]}}}"#;
        fs::write(config_root.join("plugins/p1/rules/r.md"), rule_orig).unwrap();
        fs::write(config_root.join("plugins/p1/mcp_config.json"), mcp_orig).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection.demote_plugin_rules = false;
        plan.protection.proxy_plugin_mcp_servers = false;

        // Sync 1 does not manage plugin files yet.
        adapter.sync(&plan).expect("sync1 ok");
        let history_id_1 = adapter.list_snapshots().unwrap()[0].snapshot_id.clone();

        // Sync 2 enables rule demotion and MCP proxying.
        plan.protection.demote_plugin_rules = true;
        plan.protection.proxy_plugin_mcp_servers = true;
        plan.demote_plugin_rule_targets = vec![agy_lazy_contracts::PluginRuleDemoteTarget {
            plugin_name: "p1".to_string(),
            rel_path: "plugins/p1/rules/r.md".to_string(),
        }];
        plan.proxy_plugin_mcp_targets = vec![agy_lazy_contracts::PluginMcpProxyTarget {
            plugin_name: "p1".to_string(),
            mcp_config_rel_path: "plugins/p1/mcp_config.json".to_string(),
            server_names: vec!["s1".to_string()],
        }];
        adapter.sync(&plan).expect("sync2 ok");
        assert_ne!(
            fs::read(config_root.join("plugins/p1/rules/r.md")).unwrap(),
            rule_orig
        );

        // Corrupt active snapshot.json -> restoring older history snapshot must fail closed.
        let active_path = snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        let valid_active_bytes = fs::read(&active_path).unwrap();
        fs::write(&active_path, b"{not valid json").unwrap();
        let err = adapter
            .restore_snapshot(&history_id_1)
            .expect_err("corrupt active manifest must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);

        // Restore valid active manifest -> restoring older history snapshot merges newer
        // active entries and restores both plugin files bit-for-bit.
        fs::write(&active_path, &valid_active_bytes).unwrap();
        adapter
            .restore_snapshot(&history_id_1)
            .expect("restore_snapshot ok");
        assert_eq!(
            fs::read(config_root.join("plugins/p1/rules/r.md")).unwrap(),
            rule_orig
        );
        assert_eq!(
            fs::read(config_root.join("plugins/p1/mcp_config.json")).unwrap(),
            mcp_orig
        );
    }

    #[test]
    fn verify_snapshot_integrity_validates_vault_links() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let target_dir = dir.path().join("linked-target");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("SKILL.md"), b"---\nname: linked\n---\n").unwrap();
        fs::create_dir_all(&config_root).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let link_path = config_root.join("skills").join("linked-skill");
        create_test_dir_link(&link_path, &target_dir);

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_link_dirs = vec!["linked-skill".to_string()];

        adapter.sync(&plan).expect("sync ok");
        let (_, _, link_count) = adapter
            .verify_snapshot_integrity()
            .expect("integrity ok with valid unlinked slot");
        assert_eq!(link_count, 1);

        // Creating a conflicting regular directory at the vaulted link slot must fail integrity.
        fs::create_dir_all(&link_path).unwrap();
        let err = adapter
            .verify_snapshot_integrity()
            .expect_err("conflicting directory at vault_links slot must fail integrity");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn render_demoted_rule_markdown_handles_bom_empty_comments_and_empty_description() {
        // 1. Empty & BOM+whitespace files are returned unchanged.
        assert_eq!(render_demoted_rule_markdown(b"", "p"), b"");
        let bom_ws = b"\xef\xbb\xbf  \r\n\t ";
        assert_eq!(render_demoted_rule_markdown(bom_ws, "p"), bom_ws);

        // 2. UTF-8 BOM + existing frontmatter does not emit duplicate `---` header.
        let bom_fm =
            b"\xef\xbb\xbf---\ntrigger: always_on\ndescription: \"\"\n---\n# Title\nBody\n";
        let rendered_bom =
            String::from_utf8(render_demoted_rule_markdown(bom_fm, "my-plugin")).unwrap();
        assert!(!rendered_bom.starts_with('\u{feff}'));
        assert_eq!(rendered_bom.matches("---\n").count(), 2);
        assert!(rendered_bom.contains("trigger: model_decision\n"));
        assert!(rendered_bom.contains("description: \"Title (read when working with my-plugin)\""));
        assert!(!rendered_bom.contains("description: \"\""));

        // 3. Inline `#` comment on `trigger: model_decision # note` is recognized as already demoted.
        let inline_comment =
            b"\xef\xbb\xbf---\ntrigger: model_decision # keep me\ndescription: Keep\n---\n# Title\n";
        assert_eq!(
            render_demoted_rule_markdown(inline_comment, "p"),
            inline_comment
        );

        // 4. Inline `#` comment containing `model_decision` on `always_on` is NOT treated as demoted.
        let misleading_comment =
            b"---\ntrigger: always_on # model_decision\ndescription: ''\n---\n# Rule\n";
        let rendered_misleading =
            String::from_utf8(render_demoted_rule_markdown(misleading_comment, "p")).unwrap();
        assert!(rendered_misleading.contains("trigger: model_decision\n"));
        assert!(rendered_misleading.contains("description: \"Rule (read when working with p)\""));

        // 5. Block scalar `description: >` is preserved as non-empty.
        let block_scalar =
            b"---\ntrigger: always_on\ndescription: >\n  Multi-line description\n---\n# Rule\n";
        let rendered_block =
            String::from_utf8(render_demoted_rule_markdown(block_scalar, "p")).unwrap();
        assert!(rendered_block.contains("description: >\n  Multi-line description"));
        assert!(!rendered_block.contains("Rule (read when working with p)"));

        // 6. BOM without frontmatter strips BOM before body so no mid-file BOM appears.
        let bom_plain = b"\xef\xbb\xbf# Plain Rule\nUse carefully.\n";
        let rendered_plain =
            String::from_utf8(render_demoted_rule_markdown(bom_plain, "p")).unwrap();
        assert!(!rendered_plain.contains('\u{feff}'));
        assert!(rendered_plain.starts_with("---\ntrigger: model_decision\n"));
        assert!(rendered_plain.ends_with("# Plain Rule\nUse carefully.\n"));
    }

    #[test]
    fn render_proxied_plugin_mcp_config_preserves_disabled_servers() {
        let orig = br#"{
  "mcpServers": {
    "enabled-srv": { "command": "npx", "args": ["a"] },
    "disabled-srv": { "command": "npx", "args": ["b"], "disabled": true },
    "kept-srv": { "url": "https://example.com/mcp" }
  },
  "extraKey": 42
}"#;
        let out = render_proxied_plugin_mcp_config(
            orig,
            &["enabled-srv".to_string(), "disabled-srv".to_string()],
        )
        .expect("render ok");
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert!(parsed["mcpServers"].get("enabled-srv").is_none());
        assert!(parsed["mcpServers"].get("disabled-srv").is_some());
        assert!(parsed["mcpServers"].get("kept-srv").is_some());
        assert_eq!(parsed["extraKey"], 42);
    }

    #[test]
    fn prune_plugin_clears_ghost_state_and_keeps_other_plugins_and_integrity() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/gone/skills/s1")).unwrap();
        fs::create_dir_all(config_root.join("plugins/gone/rules")).unwrap();
        fs::create_dir_all(config_root.join("plugins/keep/skills/k1")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            config_root.join("plugins/gone/skills/s1/SKILL.md"),
            "---\nname: s1\ndescription: Gone skill\n---\n# Gone\n",
        )
        .unwrap();
        fs::write(
            config_root.join("plugins/gone/rules/r1.md"),
            "# Gone rule\n",
        )
        .unwrap();
        fs::write(
            config_root.join("plugins/keep/skills/k1/SKILL.md"),
            "---\nname: k1\ndescription: Keep skill\n---\n# Keep\n",
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.servers = vec![
            McpServerConfig {
                name: "gone-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "gone".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:gone".to_string(),
            },
            McpServerConfig {
                name: "keep-srv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "keep".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:keep".to_string(),
            },
        ];
        inv.skills = vec![
            SkillDescriptor {
                id: "skill:gone:s1".to_string(),
                name: "s1".to_string(),
                source: "global:plugin:gone".to_string(),
                summary: "gone".to_string(),
                description: "gone".to_string(),
                body: "# Gone".to_string(),
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
            },
            SkillDescriptor {
                id: "skill:keep:k1".to_string(),
                name: "k1".to_string(),
                source: "global:plugin:keep".to_string(),
                summary: "keep".to_string(),
                description: "keep".to_string(),
                body: "# Keep".to_string(),
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
            },
        ];
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["gone".to_string()],
            meta_server(),
            inv,
        );
        plan.vault_plugin_skill_targets = vec![agy_lazy_contracts::PluginSkillVaultTarget {
            plugin_name: "keep".to_string(),
            skill_dir: Some("k1".to_string()),
        }];
        plan.demote_plugin_rule_targets = vec![agy_lazy_contracts::PluginRuleDemoteTarget {
            plugin_name: "gone".to_string(),
            rel_path: "plugins/gone/rules/r1.md".to_string(),
        }];
        adapter.sync(&plan).expect("sync ok");

        assert!(adapter.prune_plugin("agy-lazy").is_err());
        assert!(adapter.prune_plugin("gone").expect("prune ok"));

        let inv_after = adapter.load_inventory().unwrap().unwrap();
        assert!(!inv_after.disabled_plugins.iter().any(|p| p == "gone"));
        assert!(!inv_after.servers.iter().any(|s| s.name == "gone-srv"));
        assert!(inv_after.servers.iter().any(|s| s.name == "keep-srv"));
        assert!(!inv_after.skills.iter().any(|s| s.name == "s1"));
        assert!(inv_after.skills.iter().any(|s| s.name == "k1"));

        let cfg: Value =
            serde_json::from_slice(&fs::read(config_root.join("config.json")).unwrap()).unwrap();
        assert!(cfg["plugins"].get("gone").is_none());

        adapter
            .verify_snapshot_integrity()
            .expect("integrity still green after prune");
    }

    #[test]
    fn global_sync_writes_catalog_index_idempotently_caps_size_and_restore_removes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let config_root = tmp.path().join("global");
        fs::create_dir_all(config_root.join("plugins").join("agy-lazy")).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let adapter = AntigravityAdapter::new_with_scope(
            config_root.clone(),
            &AdapterConfig::default(),
            ProjectionScope::Global,
        );
        let mut skills = Vec::new();
        for i in 0..200 {
            skills.push(agy_lazy_contracts::SkillDescriptor {
                id: format!("skill:plug-{i:03}:skill-{i:03}"),
                name: format!("skill-{i:03}"),
                source: format!("global:plugin:plug-{i:03}"),
                summary: "summary".to_string(),
                description: "description".to_string(),
                body: "body".to_string(),
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
            });
        }
        let mut plan = ProjectionPlan {
            scope: ProjectionScope::Global,
            pinned_items: vec![],
            pinned_servers: vec![],
            disable_plugins: vec![],
            meta_server: meta_server(),
            inventory: ManagedInventory {
                schema_version: agy_lazy_contracts::INVENTORY_SCHEMA_VERSION,
                created_at: Utc::now(),
                scope: ProjectionScope::Global,
                baseline_static_tokens: 0,
                servers: vec![McpServerConfig {
                    name: "arks".to_string(),
                    transport: agy_lazy_contracts::McpTransportKind::Stdio {
                        command: "arks".to_string(),
                        args: vec!["mcp".to_string()],
                        env: BTreeMap::new(),
                    },
                    source: "global:plugin:arks".to_string(),
                }],
                skills,
                disabled_plugins: vec![],
                vaulted_skills: vec![],
                vaulted_links: vec![],
            },
            protection: Default::default(),
            plugin_capabilities: vec![],
            protected_plugins: vec![],
            whitelisted_servers: vec![],
            vault_skill_dirs: vec![],
            vault_plugin_skill_targets: vec![],
            demote_plugin_rule_targets: vec![],
            proxy_plugin_mcp_targets: vec![],
            vault_link_dirs: vec![],
        };
        let m1 = adapter.sync(&plan).expect("first sync ok");
        let idx_path = config_root
            .join("plugins")
            .join("agy-lazy")
            .join("rules")
            .join("catalog-index.md");
        assert!(idx_path.is_file(), "catalog-index.md must be created");
        let text = fs::read_to_string(&idx_path).unwrap();
        assert!(text.contains("trigger: always_on"));
        assert!(text.contains("arks"));
        assert!(
            text.chars().count() <= 2200,
            "catalog-index.md exceeded 2200 chars: {}",
            text.chars().count()
        );
        assert!(m1.entries.iter().any(|e| e.relative_path
            == "plugins/agy-lazy/rules/catalog-index.md"
            && !e.original_exists));

        // Second sync must stay idempotent and preserve the original entry.
        plan.inventory.created_at = Utc::now();
        let m2 = adapter.sync(&plan).expect("second sync ok");
        let text2 = fs::read_to_string(&idx_path).unwrap();
        assert_eq!(text, text2);
        assert!(m2.entries.iter().any(|e| e.relative_path
            == "plugins/agy-lazy/rules/catalog-index.md"
            && !e.original_exists));

        // Restore must cleanly delete the generated catalog-index.md.
        adapter.restore().expect("restore ok");
        assert!(!idx_path.exists(), "restore must delete catalog-index.md");
    }

    #[test]
    fn snapshot_file_lock_enforces_exclusivity_stale_recovery_and_raii_drop() {
        let dir = TempDir::new().unwrap();
        let snap_dir = dir.path().join("snap");

        // 1. Acquiring lock creates `.snapshot.lock`, blocks concurrent acquires, and releases on Drop.
        let lock_path = snap_dir.join(crate::lock::SNAPSHOT_LOCK_FILENAME);
        {
            let _guard =
                SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(500)).expect("lock ok");
            assert!(lock_path.is_file());

            // Concurrent acquire times out while held.
            let err = SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(40))
                .err()
                .expect("held lock must block second acquire");
            assert_eq!(err.code, ErrorCode::AdapterIoError);
        }
        // After Drop, lockfile metadata is readable and another acquire succeeds immediately.
        let body = fs::read_to_string(&lock_path).unwrap();
        assert!(body.contains("pid="));
        assert!(body.contains("timestamp_ms="));

        // 2. Unowned stale lockfile on disk with no active flock locks cleanly without waiting.
        fs::write(&lock_path, "pid=999999\ntimestamp_ms=1000\n").unwrap();
        let recovered = SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(500))
            .expect("stale unowned lockfile locked cleanly");
        assert!(lock_path.is_file());
        drop(recovered);
        let reacquired = SnapshotFileLock::acquire(&snap_dir, Duration::from_millis(50))
            .expect("lock must be free after Drop");
        drop(reacquired);
    }

    #[test]
    fn inventory_scope_mismatch_fails_closed_in_load_and_resync() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(&config_root).unwrap();
        fs::create_dir_all(&snapshot_dir).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let ws_adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Workspace);
        let ws_plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );
        ws_adapter.sync(&ws_plan).expect("ws sync ok");

        // Global adapter reading workspace inventory must fail closed.
        let global_adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let err = global_adapter
            .load_inventory()
            .expect_err("scope mismatch on load_inventory must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);

        let global_plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        let resync_err = global_adapter
            .sync(&global_plan)
            .expect_err("scope mismatch on resync must fail closed");
        assert_eq!(resync_err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn global_sync_keeps_meta_server_when_self_plugin_disabled_in_config_json() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/agy-lazy")).unwrap();
        fs::write(
            config_root.join("plugins/agy-lazy/mcp_config.json"),
            r#"{"mcpServers":{"agy-lazy":{"command":"agy-lazy","args":["serve"]}}}"#,
        )
        .unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(
            config_root.join("config.json"),
            r#"{"plugins":{"agy-lazy":{"enabled":false}}}"#,
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        adapter.sync(&plan).expect("sync ok");

        let proj_mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        assert!(
            proj_mcp["mcpServers"].get("agy-lazy").is_some(),
            "top-level agy-lazy must be included when plugins.agy-lazy.enabled == false"
        );
    }

    #[test]
    fn restore_runs_refcounted_blob_gc_without_deleting_history_blobs() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let skill_dir = config_root.join("skills/my-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            b"---\nname: my-skill\ndescription: D\n---\nBody\n",
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_skill_dirs = vec!["my-skill".to_string()];
        let m1 = adapter.sync(&plan).expect("sync ok");
        let live_blob = snapshot_dir.join(&m1.vault_entries[0].vault_rel_path);
        assert!(live_blob.is_file());

        // Plant an orphan unreferenced blob inside vault/blobs/.
        let orphan_blob = snapshot_dir.join("vault/blobs").join("0".repeat(64));
        fs::write(&orphan_blob, b"orphan").unwrap();

        adapter.restore().expect("restore ok");
        assert!(!snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
        assert!(!orphan_blob.exists(), "unreferenced blob must be GC'd");
        assert!(
            live_blob.is_file(),
            "blob referenced by history snapshot must be preserved"
        );
    }

    #[test]
    fn catalog_index_excludes_whitelisted_and_pinned_and_adapts_layout() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        fs::create_dir_all(config_root.join("plugins/agy-lazy")).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let make_srv = |name: &str, source: &str| McpServerConfig {
            name: name.to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "https://example.com/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: source.to_string(),
        };
        let make_skill = |plugin: &str, name: &str| SkillDescriptor {
            id: format!("skill:{plugin}:{name}"),
            name: name.to_string(),
            source: format!("global:plugin:{plugin}"),
            summary: "sum".to_string(),
            description: "desc".to_string(),
            body: "body".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 10,
        };

        let mut skills = Vec::new();
        for plugin in ["alpha-plug", "middle-plug", "zeta-plug"] {
            for idx in 0..8 {
                skills.push(make_skill(plugin, &format!("{plugin}-sk-{idx:02}")));
            }
        }
        let pinned_items = vec![
            CatalogItem {
                id: "skill:alpha-plug:alpha-plug-sk-00".to_string(),
                kind: agy_lazy_contracts::CatalogItemKind::Skill,
                name: "alpha-plug-sk-00".to_string(),
                source: "global:plugin:alpha-plug".to_string(),
                summary: String::new(),
                description: String::new(),
                input_schema: None,
                server_name: None,
                skill_body: None,
                search_hits: 0,
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
                tier: PinTier::Pinned,
            },
            CatalogItem {
                id: "skill:alpha-plug:alpha-plug-sk-01".to_string(),
                kind: agy_lazy_contracts::CatalogItemKind::Skill,
                name: "alpha-plug-sk-01".to_string(),
                source: "global:plugin:alpha-plug".to_string(),
                summary: String::new(),
                description: String::new(),
                input_schema: None,
                server_name: None,
                skill_body: None,
                search_hits: 0,
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
                tier: PinTier::Excluded,
            },
        ];

        let mut plan = make_plan(
            ProjectionScope::Global,
            pinned_items,
            vec![],
            vec![],
            meta_server(),
            ManagedInventory {
                schema_version: INVENTORY_SCHEMA_VERSION,
                created_at: Utc::now(),
                scope: ProjectionScope::Global,
                baseline_static_tokens: 1000,
                servers: vec![
                    make_srv("stitch", "global:plugin:stitch-plug"),
                    make_srv("cloudflare", "global:plugin:cf-plug"),
                ],
                skills,
                disabled_plugins: vec![],
                vaulted_skills: vec![],
                vaulted_links: vec![],
            },
        );
        plan.protection.protected_servers = vec!["stitch".to_string()];
        let mut keep = BTreeSet::new();
        keep.insert("stitch".to_string());
        keep.insert("agy-lazy".to_string());

        let bytes = render_catalog_index_markdown(&plan, &keep, &plan.whitelisted_servers, &[]);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.chars().count() <= 2200);
        assert!(text.contains("- **Proxied MCPs:** cloudflare\n"));
        assert!(!text.contains("stitch"));
        assert!(!text.contains("alpha-plug-sk-00"));
        assert!(!text.contains("alpha-plug-sk-01"));
        assert!(text.contains("`zeta-plug`"));
    }

    #[test]
    fn catalog_index_includes_proxied_mcp_from_rule_protected_plugin() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/agy-lazy")).unwrap();
        fs::create_dir_all(config_root.join("plugins/arks/rules")).unwrap();
        fs::write(
            config_root.join("plugins/arks/rules/AGENTS.md"),
            b"# Arks Rules\n",
        )
        .unwrap();
        fs::write(
            config_root.join("plugins/arks/mcp_config.json"),
            r#"{"mcpServers":{"arks":{"command":"arks"}}}"#,
        )
        .unwrap();
        fs::create_dir_all(config_root.join("plugins/oauth-plug")).unwrap();
        fs::write(
            config_root.join("plugins/oauth-plug/mcp_config.json"),
            r#"{"mcpServers":{"oauth-srv":{"command":"oauth","authProviderType":"google"}}}"#,
        )
        .unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let make_srv = |name: &str, source: &str| McpServerConfig {
            name: name.to_string(),
            transport: McpTransportKind::Stdio {
                command: name.to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: source.to_string(),
        };
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            ManagedInventory {
                schema_version: INVENTORY_SCHEMA_VERSION,
                created_at: Utc::now(),
                scope: ProjectionScope::Global,
                baseline_static_tokens: 1000,
                servers: vec![
                    make_srv("arks", "global:plugin:arks"),
                    make_srv("oauth-srv", "global:plugin:oauth-plug"),
                ],
                skills: vec![],
                disabled_plugins: vec![],
                vaulted_skills: vec![],
                vaulted_links: vec![],
            },
        );
        plan.protection.proxy_plugin_mcp_servers = true;
        plan.plugin_capabilities = vec![
            agy_lazy_contracts::PluginCapabilitySummary {
                plugin_name: "arks".to_string(),
                has_rules: true,
                ..agy_lazy_contracts::PluginCapabilitySummary::default()
            },
            agy_lazy_contracts::PluginCapabilitySummary {
                plugin_name: "oauth-plug".to_string(),
                has_auth_providers: true,
                ..agy_lazy_contracts::PluginCapabilitySummary::default()
            },
        ];
        // Leave `plan.whitelisted_servers` empty to match production `build_projection_plan()`.
        assert!(plan.whitelisted_servers.is_empty());
        plan.proxy_plugin_mcp_targets = vec![
            agy_lazy_contracts::PluginMcpProxyTarget {
                plugin_name: "arks".to_string(),
                mcp_config_rel_path: "plugins/arks/mcp_config.json".to_string(),
                server_names: vec!["arks".to_string()],
            },
            agy_lazy_contracts::PluginMcpProxyTarget {
                plugin_name: "oauth-plug".to_string(),
                mcp_config_rel_path: "plugins/oauth-plug/mcp_config.json".to_string(),
                server_names: vec!["oauth-srv".to_string()],
            },
        ];

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        adapter.sync(&plan).expect("sync ok");
        let text = fs::read_to_string(config_root.join("plugins/agy-lazy/rules/catalog-index.md"))
            .expect("catalog-index.md written");
        assert!(
            text.contains("- **Proxied MCPs:** arks\n"),
            "rule-protected proxied MCP must appear in catalog-index via adapter.sync(): {text}"
        );
        assert!(
            !text.contains("oauth-srv"),
            "AuthProvider/OAuth-protected MCP must stay excluded from catalog-index via adapter.sync(): {text}"
        );
    }

    #[test]
    fn resync_preserves_already_demoted_mdc_rule() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let rule_dir = config_root.join("plugins/cloudflare/rules");
        fs::create_dir_all(&rule_dir).unwrap();
        let rule_path = rule_dir.join("workers.mdc");
        let original = b"---\ntrigger: always_on\ndescription: workers\n---\n# Workers\n";
        fs::write(&rule_path, original).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan1 = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan1.protection.demote_plugin_rules = true;
        plan1.demote_plugin_rule_targets = vec![agy_lazy_contracts::PluginRuleDemoteTarget {
            plugin_name: "cloudflare".to_string(),
            rel_path: "plugins/cloudflare/rules/workers.mdc".to_string(),
        }];
        let m1 = adapter.sync(&plan1).expect("first sync ok");
        assert!(
            m1.entries
                .iter()
                .any(|e| e.relative_path == "plugins/cloudflare/rules/workers.mdc"),
            "workers.mdc must be tracked in snapshot entries"
        );
        let after_first = fs::read_to_string(&rule_path).unwrap();
        assert!(after_first.contains("trigger: model_decision"));

        let mut plan2 = plan1.clone();
        plan2.demote_plugin_rule_targets.clear();
        let m2 = adapter.sync(&plan2).expect("second sync ok");
        assert!(
            m2.entries
                .iter()
                .any(|e| e.relative_path == "plugins/cloudflare/rules/workers.mdc"),
            "already-demoted workers.mdc must remain tracked on re-sync"
        );
        let after_second = fs::read_to_string(&rule_path).unwrap();
        assert!(
            after_second.contains("trigger: model_decision"),
            "workers.mdc must stay demoted on re-sync, got: {after_second}"
        );
    }

    #[test]
    fn resync_preserves_multi_mcp_files_and_skips_untouched_empty_candidate() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let plugin_dir = config_root.join("plugins/arks");
        fs::create_dir_all(&plugin_dir).unwrap();
        let cfg_a = plugin_dir.join("mcp_config.json");
        let cfg_b = plugin_dir.join("mcp.json");
        fs::write(&cfg_a, r#"{"mcpServers":{"arks":{"command":"arks"}}}"#).unwrap();
        fs::write(&cfg_b, r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            ManagedInventory {
                schema_version: INVENTORY_SCHEMA_VERSION,
                created_at: Utc::now(),
                scope: ProjectionScope::Global,
                baseline_static_tokens: 0,
                servers: vec![McpServerConfig {
                    name: "arks".to_string(),
                    transport: McpTransportKind::Stdio {
                        command: "arks".to_string(),
                        args: vec![],
                        env: BTreeMap::new(),
                    },
                    source: "global:plugin:arks".to_string(),
                }],
                skills: vec![],
                disabled_plugins: vec![],
                vaulted_skills: vec![],
                vaulted_links: vec![],
            },
        );
        plan.protection.proxy_plugin_mcp_servers = true;
        plan.proxy_plugin_mcp_targets = vec![
            agy_lazy_contracts::PluginMcpProxyTarget {
                plugin_name: "arks".to_string(),
                mcp_config_rel_path: "plugins/arks/mcp_config.json".to_string(),
                server_names: vec!["arks".to_string()],
            },
            agy_lazy_contracts::PluginMcpProxyTarget {
                plugin_name: "arks".to_string(),
                mcp_config_rel_path: "plugins/arks/mcp.json".to_string(),
                server_names: vec!["arks".to_string()],
            },
        ];

        let m1 = adapter.sync(&plan).expect("first sync ok");
        assert!(m1
            .entries
            .iter()
            .any(|e| e.relative_path == "plugins/arks/mcp_config.json"));
        assert!(
            !m1.entries
                .iter()
                .any(|e| e.relative_path == "plugins/arks/mcp.json"),
            "untouched empty mcp.json must not be backed up on fresh sync"
        );

        let m2 = adapter.sync(&plan).expect("second sync ok");
        assert!(m2
            .entries
            .iter()
            .any(|e| e.relative_path == "plugins/arks/mcp_config.json"));
        assert_eq!(
            fs::read_to_string(&cfg_a).unwrap(),
            "{\n  \"mcpServers\": {}\n}\n"
        );
        assert_eq!(fs::read_to_string(&cfg_b).unwrap(), r#"{"mcpServers":{}}"#);
    }

    #[test]
    fn vault_link_entry_records_target_is_dir() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        let target_dir = dir.path().join("real-skill");
        fs::create_dir_all(config_root.join("skills")).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("SKILL.md"), b"---\nname: real\n---\n").unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let link_path = config_root.join("skills/linked-skill");
        create_test_dir_link(&link_path, &target_dir);

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.vault_link_dirs = vec!["linked-skill".to_string()];
        let manifest = adapter.sync(&plan).expect("sync ok");
        assert_eq!(manifest.vault_links.len(), 1);
        assert_eq!(manifest.vault_links[0].target_is_dir, Some(true));
    }

    #[test]
    fn sync_fails_closed_on_non_not_found_target_read_error_without_deleting_existing_target() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/agy-lazy/rules")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        // Place a non-empty directory at `catalog-index.md` so `target_path.is_file()` is false
        // while `target_path` exists on disk and `fs::read(target_path)` fails with non-NotFound.
        let bad_target = config_root.join("plugins/agy-lazy/rules/catalog-index.md");
        fs::create_dir_all(&bad_target).unwrap();
        let sentinel = bad_target.join("keep-me.txt");
        fs::write(&sentinel, b"must-not-be-removed").unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        let err = adapter
            .sync(&plan)
            .expect_err("non-NotFound read error must abort sync");
        assert_eq!(err.code, ErrorCode::AdapterIoError);
        assert!(sentinel.is_file(), "pre-existing entry must remain intact");
        assert!(!snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
    }

    #[test]
    fn sync_catalog_index_lists_proxied_mcp_owned_by_protected_plugin() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snap");
        fs::create_dir_all(config_root.join("plugins/agy-lazy/rules")).unwrap();
        fs::create_dir_all(config_root.join("plugins/protected-plug")).unwrap();
        fs::write(config_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            config_root.join("plugins/protected-plug/mcp_config.json"),
            r#"{"mcpServers":{"prot-srv":{"command":"npx","args":["prot-srv"]}}}"#,
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);
        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            // Raw `disable_plugins` requests disabling `protected-plug`,
            // but `protected_plugins` overrides it so `protection.disable_plugins` omits it.
            vec!["protected-plug".to_string()],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.protection.proxy_plugin_mcp_servers = true;
        plan.protection.protected_plugins = vec!["protected-plug".to_string()];
        plan.proxy_plugin_mcp_targets = vec![agy_lazy_contracts::PluginMcpProxyTarget {
            plugin_name: "protected-plug".to_string(),
            mcp_config_rel_path: "plugins/protected-plug/mcp_config.json".to_string(),
            server_names: vec!["prot-srv".to_string()],
        }];

        adapter.sync(&plan).expect("sync ok");
        let catalog =
            fs::read_to_string(config_root.join("plugins/agy-lazy/rules/catalog-index.md"))
                .unwrap();
        assert!(
            catalog.contains("- **Proxied MCPs:** prot-srv\n"),
            "protected plugin's proxied MCP must appear in catalog-index.md, got:\n{catalog}"
        );
    }

    #[test]
    fn validate_manifest_strict_rejects_mismatched_vault_rel_path() {
        let now = Utc::now();
        let sha = "a".repeat(64);
        let bad_manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T040000000Z".to_string(),
            created_at: now,
            updated_at: now,
            entries: vec![],
            vault_entries: vec![agy_lazy_contracts::VaultSnapshotEntry {
                relative_path: "skills/my-skill/SKILL.md".to_string(),
                vault_rel_path: format!("vault/blobs/{}", "b".repeat(64)),
                sha256: sha.clone(),
                size_bytes: 12,
                backed_up_at: now,
                unix_mode: None,
            }],
            vault_links: vec![],
        };
        let err = validate_manifest_strict(&bad_manifest)
            .expect_err("mismatched vault_rel_path must be rejected");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);

        let nested_manifest = SnapshotManifest {
            vault_entries: vec![agy_lazy_contracts::VaultSnapshotEntry {
                relative_path: "skills/my-skill/SKILL.md".to_string(),
                vault_rel_path: format!("vault/blobs/sub/{sha}"),
                sha256: sha.clone(),
                size_bytes: 12,
                backed_up_at: now,
                unix_mode: None,
            }],
            ..bad_manifest.clone()
        };
        let nested_err = validate_manifest_strict(&nested_manifest)
            .expect_err("nested vault_rel_path under vault/blobs must be rejected");
        assert_eq!(nested_err.code, ErrorCode::AdapterSnapshotInvalid);

        let good_manifest = SnapshotManifest {
            vault_entries: vec![agy_lazy_contracts::VaultSnapshotEntry {
                relative_path: "skills/my-skill/SKILL.md".to_string(),
                vault_rel_path: format!("vault/blobs/{sha}"),
                sha256: sha,
                size_bytes: 12,
                backed_up_at: now,
                unix_mode: None,
            }],
            ..bad_manifest
        };
        assert!(validate_manifest_strict(&good_manifest).is_ok());
    }

    #[test]
    fn protection_includes_has_commands_and_has_workflows_when_enabled() {
        use agy_lazy_contracts::{PluginCapabilitySummary, ProtectionReason};

        let mut plan = make_plan(
            ProjectionScope::Global,
            vec![],
            vec![],
            vec!["cmd-plugin".to_string(), "wf-plugin".to_string()],
            meta_server(),
            empty_inventory(ProjectionScope::Global),
        );
        plan.plugin_capabilities = vec![
            PluginCapabilitySummary {
                plugin_name: "cmd-plugin".to_string(),
                has_commands: true,
                ..Default::default()
            },
            PluginCapabilitySummary {
                plugin_name: "wf-plugin".to_string(),
                has_workflows: true,
                ..Default::default()
            },
        ];

        let eval = evaluate_protection(&plan);
        assert!(eval.disable_plugins.is_empty());
        let cmd_reasons = &eval
            .protected_plugins
            .iter()
            .find(|p| p.plugin_name == "cmd-plugin")
            .unwrap()
            .reasons;
        assert_eq!(cmd_reasons, &vec![ProtectionReason::HasCommands]);
        let wf_reasons = &eval
            .protected_plugins
            .iter()
            .find(|p| p.plugin_name == "wf-plugin")
            .unwrap()
            .reasons;
        assert_eq!(wf_reasons, &vec![ProtectionReason::HasWorkflows]);

        plan.protection.protect_hooks_rules_agents = false;
        let eval_disabled = evaluate_protection(&plan);
        assert_eq!(
            eval_disabled.disable_plugins,
            vec!["cmd-plugin".to_string(), "wf-plugin".to_string()]
        );
    }

    #[test]
    fn render_demoted_rule_markdown_passes_through_non_utf8_and_trims_leading_blank_lines() {
        let non_utf8 = b"\xff\xfe---\ntrigger: always_on\n---\n# Binary\n";
        assert_eq!(render_demoted_rule_markdown(non_utf8, "p"), non_utf8);

        let leading_blanks = b"\xef\xbb\xbf\r\n  \r\n---\r\ntrigger: always_on\r\ndescription: Keep\r\n---\r\n# Title\r\n";
        let rendered =
            String::from_utf8(render_demoted_rule_markdown(leading_blanks, "p")).unwrap();
        assert_eq!(rendered.matches("---\r\n").count(), 2);
        assert!(rendered.starts_with("---\r\ntrigger: model_decision\r\n"));
        assert!(rendered.contains("description: Keep\r\n"));

        let already_model_decision =
            b"\n\n---\ntrigger: model_decision\ndescription: Keep\n---\n# Title\n";
        assert_eq!(
            render_demoted_rule_markdown(already_model_decision, "p"),
            already_model_decision
        );
    }

    #[test]
    fn gc_storage_dry_run_and_live_prunes_old_history_orphan_baks_and_blobs_while_preserving_active_and_newest(
    ) {
        use agy_lazy_contracts::VaultSnapshotEntry;

        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("global");
        let snapshot_dir = dir.path().join("snapshots");
        let adapter = make_adapter(&config_root, &snapshot_dir, ProjectionScope::Global);

        // Missing snapshot_dir/history returns zero counts cleanly without creating directories.
        assert_eq!(
            adapter.gc_storage(10, true).unwrap(),
            AdapterGcReport::default()
        );
        assert!(!snapshot_dir.exists());

        fs::create_dir_all(snapshot_dir.join(SNAPSHOT_HISTORY_DIR)).unwrap();
        fs::create_dir_all(snapshot_dir.join("vault").join("blobs")).unwrap();

        let now = Utc::now();
        let active_bak = "20261228T030000000Z__000_mcp_config.json.bak";
        let retained_bak = "20261228T020000000Z__000_skills.json.bak";
        let pruned_bak = "20261228T010000000Z__000_plugins.json.bak";
        let orphan_bak = "19990101T000000000Z__000_orphan.json.bak";
        for bak in [active_bak, retained_bak, pruned_bak, orphan_bak] {
            fs::write(snapshot_dir.join(bak), b"bak").unwrap();
        }

        let active_sha = "1".repeat(64);
        let retained_sha = "2".repeat(64);
        let pruned_sha = "3".repeat(64);
        let orphan_sha = "4".repeat(64);
        for sha in [&active_sha, &retained_sha, &pruned_sha, &orphan_sha] {
            fs::write(snapshot_dir.join("vault").join("blobs").join(sha), b"blob").unwrap();
        }

        let write_manifest = |path: &Path, id: &str, bak: &str, sha: &str| {
            let m = SnapshotManifest {
                version: SNAPSHOT_MANIFEST_VERSION,
                snapshot_id: id.to_string(),
                created_at: now,
                updated_at: now,
                entries: vec![SnapshotEntry {
                    relative_path: "mcp_config.json".to_string(),
                    original_exists: true,
                    sha256: Some("a".repeat(64)),
                    backup_file: Some(bak.to_string()),
                    backed_up_at: now,
                    unix_mode: None,
                }],
                vault_entries: vec![VaultSnapshotEntry {
                    relative_path: "skills/s/SKILL.md".to_string(),
                    vault_rel_path: format!("vault/blobs/{sha}"),
                    sha256: sha.to_string(),
                    size_bytes: 4,
                    backed_up_at: now,
                    unix_mode: None,
                }],
                vault_links: vec![],
            };
            fs::write(path, serde_json::to_vec(&m).unwrap()).unwrap();
        };

        write_manifest(
            &snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME),
            "20261228T030000000Z",
            active_bak,
            &active_sha,
        );
        write_manifest(
            &snapshot_dir
                .join(SNAPSHOT_HISTORY_DIR)
                .join("20261228T020000000Z.snapshot.json"),
            "20261228T020000000Z",
            retained_bak,
            &retained_sha,
        );
        write_manifest(
            &snapshot_dir
                .join(SNAPSHOT_HISTORY_DIR)
                .join("20261228T010000000Z.snapshot.json"),
            "20261228T010000000Z",
            pruned_bak,
            &pruned_sha,
        );

        // Keep active + newest 1 history snapshot -> prunes 1 old history, 2 baks (pruned_bak + orphan_bak), 2 blobs (pruned_sha + orphan_sha).
        let dry = adapter.gc_storage(1, true).unwrap();
        assert_eq!(
            dry,
            AdapterGcReport {
                history_pruned: 1,
                orphan_baks_pruned: 2,
                blobs_pruned: 2,
            }
        );
        assert!(snapshot_dir
            .join(SNAPSHOT_HISTORY_DIR)
            .join("20261228T010000000Z.snapshot.json")
            .is_file());
        assert!(snapshot_dir.join(pruned_bak).is_file());
        assert!(snapshot_dir
            .join("vault")
            .join("blobs")
            .join(&pruned_sha)
            .is_file());

        let live = adapter.gc_storage(1, false).unwrap();
        assert_eq!(live, dry);
        assert!(!snapshot_dir
            .join(SNAPSHOT_HISTORY_DIR)
            .join("20261228T010000000Z.snapshot.json")
            .exists());
        assert!(snapshot_dir
            .join(SNAPSHOT_HISTORY_DIR)
            .join("20261228T020000000Z.snapshot.json")
            .is_file());
        assert!(snapshot_dir.join(active_bak).is_file());
        assert!(snapshot_dir.join(retained_bak).is_file());
        assert!(!snapshot_dir.join(pruned_bak).exists());
        assert!(!snapshot_dir.join(orphan_bak).exists());
        assert!(snapshot_dir
            .join("vault")
            .join("blobs")
            .join(&active_sha)
            .is_file());
        assert!(snapshot_dir
            .join("vault")
            .join("blobs")
            .join(&retained_sha)
            .is_file());
        assert!(!snapshot_dir
            .join("vault")
            .join("blobs")
            .join(&pruned_sha)
            .exists());
        assert!(!snapshot_dir
            .join("vault")
            .join("blobs")
            .join(&orphan_sha)
            .exists());

        // Second live GC is a no-op.
        assert_eq!(
            adapter.gc_storage(1, false).unwrap(),
            AdapterGcReport::default()
        );
    }

    #[test]
    fn sync_refuses_snapshot_without_inventory() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("cfg");
        let snap_dir = dir.path().join("snap");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::create_dir_all(&config_root).unwrap();

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261228T010000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![],
            vault_entries: vec![],
            vault_links: vec![],
        };
        fs::write(
            snap_dir.join(SNAPSHOT_MANIFEST_FILENAME),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let adapter = make_adapter(&config_root, &snap_dir, ProjectionScope::Workspace);
        let plan = make_plan(
            ProjectionScope::Workspace,
            vec![],
            vec![],
            vec![],
            meta_server(),
            empty_inventory(ProjectionScope::Workspace),
        );
        let err = adapter
            .sync(&plan)
            .expect_err("snapshot.json without inventory.json must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(err.message.contains("without inventory.json"));
    }

    #[test]
    fn validate_manifest_strict_rejects_cross_collection_prefix_collisions() {
        use agy_lazy_contracts::{VaultLinkEntry, VaultLinkKind, VaultSnapshotEntry};

        let make_link = |rel: &str| VaultLinkEntry {
            link_type: VaultLinkKind::Symlink,
            relative_path: rel.to_string(),
            target_path: "/opt/ext".to_string(),
            target_is_dir: Some(true),
            backed_up_at: Some(Utc::now()),
        };
        let sha = sha256_hex(b"abc");
        let make_vault = |rel: &str| VaultSnapshotEntry {
            relative_path: rel.to_string(),
            vault_rel_path: format!("vault/blobs/{sha}"),
            sha256: sha.clone(),
            size_bytes: 3,
            backed_up_at: Utc::now(),
            unix_mode: None,
        };
        let make_entry = |rel: &str| SnapshotEntry {
            relative_path: rel.to_string(),
            original_exists: false,
            sha256: None,
            backup_file: None,
            backed_up_at: Utc::now(),
            unix_mode: None,
        };

        // vault_links vs vault_links prefix collision
        let m1 = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261228T010000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![],
            vault_entries: vec![],
            vault_links: vec![make_link("skills/foo"), make_link("skills/foo/bar")],
        };
        assert_eq!(
            validate_manifest_strict(&m1).unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid
        );

        // entries vs vault_entries collision
        let m2 = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261228T010000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![make_entry("skills/foo/SKILL.md")],
            vault_entries: vec![make_vault("skills/foo/SKILL.md")],
            vault_links: vec![],
        };
        assert_eq!(
            validate_manifest_strict(&m2).unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid
        );

        // entries vs vault_links collision
        let m3 = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261228T010000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![make_entry("skills/foo/SKILL.md")],
            vault_entries: vec![],
            vault_links: vec![make_link("skills/foo")],
        };
        assert_eq!(
            validate_manifest_strict(&m3).unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid
        );
    }

    #[test]
    fn render_mcp_config_strips_bom_preserves_keys_and_fails_closed_on_invalid_json() {
        let bom_json = b"\xef\xbb\xbf{\"extraTop\":123,\"mcpServers\":{\"off\":{\"command\":\"x\",\"disabled\":true}}}";
        let rendered = render_projected_file(
            "mcp_config.json",
            &make_plan(
                ProjectionScope::Workspace,
                vec![],
                vec![],
                vec![],
                meta_server(),
                empty_inventory(ProjectionScope::Workspace),
            ),
            Some(bom_json),
            &[],
            &[],
            true,
        )
        .expect("BOM JSON must parse");
        let parsed: Value = serde_json::from_slice(&rendered).unwrap();
        assert_eq!(parsed["extraTop"], 123);
        assert_eq!(parsed["mcpServers"]["off"]["disabled"], true);
        assert_eq!(parsed["mcpServers"]["agy-lazy"]["command"], "agy-lazy");

        let err = render_projected_file(
            "mcp_config.json",
            &make_plan(
                ProjectionScope::Workspace,
                vec![],
                vec![],
                vec![],
                meta_server(),
                empty_inventory(ProjectionScope::Workspace),
            ),
            Some(b"{not-valid-json"),
            &[],
            &[],
            true,
        )
        .expect_err("invalid mcp_config.json must fail closed");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);

        let merge_err = merge_disabled_mcp_servers(Some(b"{bad"), None)
            .expect_err("merge_disabled_mcp_servers must fail closed");
        assert_eq!(merge_err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn reconcile_global_config_baseline_preserves_live_reenabled_plugin() {
        let baseline = br#"{"plugins":{"p1":{"enabled":true},"p2":{"enabled":true}}}"#;
        let live = br#"{"plugins":{"p1":{"enabled":true},"p2":{"enabled":false}}}"#;
        let reconciled = reconcile_global_config_baseline(
            Some(live),
            Some(baseline),
            &["p1".to_string(), "p2".to_string()],
        )
        .unwrap()
        .unwrap();
        let val: Value = serde_json::from_slice(&reconciled).unwrap();
        assert_eq!(val["plugins"]["p1"]["enabled"], true);
        assert_eq!(val["plugins"]["p2"]["enabled"], true);

        // If baseline had no p3 and user manually enabled p3 live, keep p3 enabled: true.
        let live_manual = br#"{"plugins":{"p3":{"enabled":true}}}"#;
        let out_manual =
            reconcile_global_config_baseline(Some(live_manual), None, &["p3".to_string()])
                .unwrap()
                .unwrap();
        let val_manual: Value = serde_json::from_slice(&out_manual).unwrap();
        assert_eq!(val_manual["plugins"]["p3"]["enabled"], true);
    }

    #[test]
    fn render_demoted_rule_markdown_does_not_misparse_thematic_break() {
        let md = b"---\n\nThis is a regular prose paragraph.\n\n---\n\nMore text.\n";
        let out = render_demoted_rule_markdown(md, "demo");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("---\ntrigger: model_decision\n"));
        assert!(text.contains("This is a regular prose paragraph."));
        assert!(
            text.matches("\n---\n").count() >= 2,
            "original thematic breaks must remain intact: {text}"
        );
    }

    #[test]
    fn prune_plugin_propagates_invalid_config_json_error() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&snap).unwrap();

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261228T010000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![SnapshotEntry {
                relative_path: "plugins/gone/plugin.json".to_string(),
                original_exists: false,
                sha256: None,
                backup_file: None,
                backed_up_at: Utc::now(),
                unix_mode: None,
            }],
            vault_entries: Vec::new(),
            vault_links: Vec::new(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        fs::write(snap.join(SNAPSHOT_MANIFEST_FILENAME), &manifest_bytes).unwrap();

        let mut inv = empty_inventory(ProjectionScope::Global);
        inv.disabled_plugins.push("gone".to_string());
        let inv_bytes = serde_json::to_vec_pretty(&inv).unwrap();
        fs::write(snap.join(INVENTORY_FILENAME), &inv_bytes).unwrap();
        fs::write(cfg.join("config.json"), b"{broken-json").unwrap();

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Global);
        let err = adapter
            .prune_plugin("gone")
            .expect_err("corrupt config.json must propagate error");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert_eq!(
            fs::read(snap.join(SNAPSHOT_MANIFEST_FILENAME)).unwrap(),
            manifest_bytes,
            "snapshot.json must remain untouched when config.json is corrupt"
        );
        assert_eq!(
            fs::read(snap.join(INVENTORY_FILENAME)).unwrap(),
            inv_bytes,
            "inventory.json must remain untouched when config.json is corrupt"
        );
    }

    #[test]
    fn is_self_plugin_disabled_in_config_handles_utf8_bom() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("config.json");
        let bom_json = b"\xEF\xBB\xBF{\"plugins\":{\"agy-lazy\":{\"enabled\":false}}}";
        fs::write(&cfg, bom_json).unwrap();
        assert!(is_self_plugin_disabled_in_config(&cfg, None));
        let missing = dir.path().join("missing.json");
        assert!(is_self_plugin_disabled_in_config(&missing, Some(bom_json)));
    }

    #[test]
    fn atomic_write_bytes_creates_file_with_owner_only_mode() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("secret.json");
        atomic_write_bytes(&target, b"hello").expect("atomic write ok");
        assert_eq!(fs::read(&target).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn load_inventory_and_list_snapshots_reject_symlink_targets() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(snap.join(SNAPSHOT_HISTORY_DIR)).unwrap();

        let real_file = dir.path().join("real.json");
        fs::write(&real_file, b"{}").unwrap();
        let inv_link = snap.join(INVENTORY_FILENAME);
        let hist_link = snap
            .join(SNAPSHOT_HISTORY_DIR)
            .join("20261228T010000000Z.snapshot.json");

        #[cfg(unix)]
        let linked_inv = std::os::unix::fs::symlink(&real_file, &inv_link).is_ok();
        #[cfg(windows)]
        let linked_inv = std::os::windows::fs::symlink_file(&real_file, &inv_link).is_ok();
        #[cfg(unix)]
        let linked_hist = std::os::unix::fs::symlink(&real_file, &hist_link).is_ok();
        #[cfg(windows)]
        let linked_hist = std::os::windows::fs::symlink_file(&real_file, &hist_link).is_ok();

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Workspace);
        if linked_inv {
            assert_eq!(
                adapter.load_inventory().unwrap_err().code,
                ErrorCode::AdapterSnapshotInvalid
            );
        }
        if linked_hist {
            assert_eq!(
                adapter.list_snapshots().unwrap_err().code,
                ErrorCode::AdapterSnapshotInvalid
            );
        }
    }

    #[test]
    fn sync_rolls_back_history_and_manifest_when_inventory_write_fails() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&snap).unwrap();
        fs::write(cfg.join("mcp_config.json"), b"{\"mcpServers\":{}}\n").unwrap();

        // Placing a directory at `inventory.json` forces `atomic_write_bytes(&inventory_path, ..)`
        // to fail during rename after `history/` and `snapshot.json` were already written.
        fs::create_dir_all(snap.join(INVENTORY_FILENAME)).unwrap();

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Workspace);
        let meta = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["mcp".to_string()],
                env: BTreeMap::new(),
            },
            source: "self".to_string(),
        };
        let plan = make_plan(
            ProjectionScope::Workspace,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            meta,
            empty_inventory(ProjectionScope::Workspace),
        );
        assert!(adapter.sync(&plan).is_err());

        assert!(
            !snap.join(SNAPSHOT_MANIFEST_FILENAME).exists(),
            "active snapshot.json must be rolled back on inventory write failure"
        );
        let history_dir = snap.join(SNAPSHOT_HISTORY_DIR);
        let hist_count = if history_dir.is_dir() {
            fs::read_dir(&history_dir).unwrap().count()
        } else {
            0
        };
        assert_eq!(
            hist_count, 0,
            "orphaned history snapshot must be cleaned up on inventory write failure"
        );
    }

    #[test]
    fn restore_and_sync_reject_symlinked_manifest_files() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(snap.join(SNAPSHOT_HISTORY_DIR)).unwrap();

        let real_file = dir.path().join("real.json");
        fs::write(&real_file, b"{}").unwrap();
        let snap_link = snap.join(SNAPSHOT_MANIFEST_FILENAME);
        let hist_id = "20261228T010000000Z";
        let hist_link = snap
            .join(SNAPSHOT_HISTORY_DIR)
            .join(format!("{hist_id}.snapshot.json"));

        #[cfg(unix)]
        let linked_snap = std::os::unix::fs::symlink(&real_file, &snap_link).is_ok();
        #[cfg(windows)]
        let linked_snap = std::os::windows::fs::symlink_file(&real_file, &snap_link).is_ok();
        #[cfg(unix)]
        let linked_hist = std::os::unix::fs::symlink(&real_file, &hist_link).is_ok();
        #[cfg(windows)]
        let linked_hist = std::os::windows::fs::symlink_file(&real_file, &hist_link).is_ok();

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Workspace);
        let meta = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["mcp".to_string()],
                env: BTreeMap::new(),
            },
            source: "self".to_string(),
        };
        if linked_snap {
            assert_eq!(
                adapter.restore().unwrap_err().code,
                ErrorCode::AdapterSnapshotInvalid
            );
            assert_eq!(
                adapter
                    .sync(&make_plan(
                        ProjectionScope::Workspace,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        meta,
                        empty_inventory(ProjectionScope::Workspace),
                    ))
                    .unwrap_err()
                    .code,
                ErrorCode::AdapterSnapshotInvalid
            );
        }
        if linked_hist {
            assert_eq!(
                adapter.restore_snapshot(hist_id).unwrap_err().code,
                ErrorCode::AdapterSnapshotInvalid
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn vault_sync_and_restore_preserve_executable_unix_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        let skill_dir = cfg.join("skills").join("exec-skill");
        let scripts_dir = skill_dir.join("scripts");
        fs::create_dir_all(&scripts_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: exec-skill\ndescription: demo\n---\n# exec-skill\n",
        )
        .unwrap();
        let script_path = scripts_dir.join("run.sh");
        fs::write(&script_path, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Workspace);
        let meta = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["mcp".to_string()],
                env: BTreeMap::new(),
            },
            source: "self".to_string(),
        };
        let mut plan = make_plan(
            ProjectionScope::Workspace,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            meta,
            empty_inventory(ProjectionScope::Workspace),
        );
        plan.protection.vault_direct_skills = true;
        plan.vault_skill_dirs = vec!["exec-skill".to_string()];

        let manifest = adapter.sync(&plan).expect("sync should succeed");
        let recorded = manifest
            .vault_entries
            .iter()
            .find(|e| e.relative_path == "skills/exec-skill/scripts/run.sh")
            .expect("script must be in vault_entries");
        assert_eq!(recorded.unix_mode, Some(0o755));
        assert!(!script_path.exists());

        adapter.restore().expect("restore should succeed");
        let restored_mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(restored_mode, 0o755);
    }

    #[test]
    fn sync_rejects_symlinked_history_directory() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("cfg");
        let snap = dir.path().join("snap");
        let outside = dir.path().join("outside-history");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&snap).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let history_link = snap.join(SNAPSHOT_HISTORY_DIR);
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &history_link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&outside, &history_link).is_ok();

        if !linked {
            // Skip only if OS denies creating directory symlinks (e.g. unprivileged Windows).
            return;
        }

        let adapter = make_adapter(&cfg, &snap, ProjectionScope::Workspace);
        let meta = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["mcp".to_string()],
                env: BTreeMap::new(),
            },
            source: "self".to_string(),
        };
        let plan = make_plan(
            ProjectionScope::Workspace,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            meta,
            empty_inventory(ProjectionScope::Workspace),
        );

        let err = adapter
            .sync(&plan)
            .expect_err("sync must refuse symlinked history directory");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }
}
