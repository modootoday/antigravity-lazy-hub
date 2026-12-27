use crate::integrity::{
    atomic_write_bytes, make_backup_filename, resolve_contained_path, sha256_hex,
    validate_manifest_strict, validate_safe_relative_path,
};
use crate::projection::{render_projected_file, validate_disable_plugins};
use crate::protection::{evaluate_protection, extract_source_plugin};
use crate::vault::{
    apply_vault_restore, prepare_vault_plans, preview_vault_skill_dirs, remove_vaulted_originals,
    verify_vault_for_restore, write_and_verify_vault,
};
use agy_lazy_contracts::{
    AdapterConfig, AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory,
    McpServerConfig, PinTier, ProjectionPlan, ProjectionScope, SnapshotEntry, SnapshotManifest,
    SyncDryRunReport, SNAPSHOT_MANIFEST_VERSION,
};
use chrono::Utc;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Estimated static overhead (tokens) introduced by `agy-lazy` meta-tools (`lazy_find`,
/// `lazy_inspect`, `lazy_call`).
const META_TOOL_OVERHEAD_TOKENS: u64 = 250;
/// Estimated static overhead (tokens) for each retained non-meta native MCP server.
const RETAINED_SERVER_OVERHEAD_TOKENS: u64 = 200;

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

    fn validate_target_files(&self) -> Result<(), AgyLazyError> {
        let mut seen = HashSet::new();
        for rel in &self.target_files {
            validate_safe_relative_path(rel, "relative_path")?;
            let key = rel.replace('\\', "/").to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate target file '{rel}'"),
                ));
            }
        }
        Ok(())
    }
}

fn validate_inventory_strict(inventory: &ManagedInventory) -> Result<(), AgyLazyError> {
    inventory.validate()?;
    for plugin in &inventory.disabled_plugins {
        if plugin.trim() == "agy-lazy" {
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

        let protection = evaluate_protection(plan);
        let effective_keep_servers = build_effective_keep_servers(
            &plan.meta_server.name,
            &plan.pinned_servers,
            &plan.inventory.servers,
            &protection.keep_server_names,
        );

        let (vault_plans, vault_warnings) =
            if plan.protection.vault_direct_skills && !plan.vault_skill_dirs.is_empty() {
                prepare_vault_plans(
                    &self.config_root,
                    &self.snapshot_dir,
                    &plan.vault_skill_dirs,
                )?
            } else {
                (Vec::new(), Vec::new())
            };
        for warning in vault_warnings {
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

        let mut entries = Vec::with_capacity(self.target_files.len());
        let mut projections = Vec::with_capacity(self.target_files.len());

        let include_meta_server = !(plan.scope == ProjectionScope::Global
            && self
                .config_root
                .join("plugins")
                .join("agy-lazy")
                .join("mcp_config.json")
                .is_file());

        for (idx, rel_path) in self.target_files.iter().enumerate() {
            let target_path = resolve_contained_path(&self.config_root, rel_path)?;
            let existing_bytes = if target_path.exists() {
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

            let projected_bytes = render_projected_file(
                rel_path,
                plan,
                existing_bytes.as_deref(),
                &effective_keep_servers,
                &protection.disable_plugins,
                include_meta_server,
            )?;
            projections.push((target_path, projected_bytes));

            if let Some(original_bytes) = existing_bytes {
                let digest = sha256_hex(&original_bytes);
                let backup_file = make_backup_filename(idx, rel_path);
                let backup_path = resolve_contained_path(&self.snapshot_dir, &backup_file)?;
                atomic_write_bytes(&backup_path, &original_bytes)?;

                entries.push(SnapshotEntry {
                    relative_path: rel_path.clone(),
                    original_exists: true,
                    sha256: Some(digest),
                    backup_file: Some(backup_file),
                });
            } else {
                entries.push(SnapshotEntry {
                    relative_path: rel_path.clone(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                });
            }
        }

        // Copy and SHA-256 verify all vaulted files BEFORE writing manifests or removing originals.
        write_and_verify_vault(&vault_plans)?;

        let mut vault_entries = Vec::new();
        let mut vaulted_skills = Vec::new();
        for vp in &vault_plans {
            vault_entries.extend(vp.snapshot_entries.clone());
            vaulted_skills.push(vp.skill_entry.clone());
        }

        let mut persisted_inventory = plan.inventory.clone();
        persisted_inventory.disabled_plugins = protection.disable_plugins.clone();
        persisted_inventory.vaulted_skills = vaulted_skills;
        validate_inventory_strict(&persisted_inventory)?;

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            created_at: Utc::now(),
            entries,
            vault_entries,
            vault_links: Vec::new(),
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

        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        let inventory_path = self.snapshot_dir.join(INVENTORY_FILENAME);
        atomic_write_bytes(&manifest_path, &manifest_bytes)?;
        atomic_write_bytes(&inventory_path, &inventory_bytes)?;

        // Remove originals only AFTER vault copies and manifests are committed.
        remove_vaulted_originals(&vault_plans)?;

        for (target_path, projected_bytes) in projections {
            atomic_write_bytes(&target_path, &projected_bytes)?;
        }

        tracing::debug!(
            snapshot = %manifest_path.display(),
            inventory = %inventory_path.display(),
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

        if self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists() {
            warnings.push(
                "existing snapshot.json detected; running sync will overwrite the current snapshot"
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

        let protected_plugin_names: BTreeSet<&str> = protection
            .protected_plugins
            .iter()
            .map(|r| r.plugin_name.as_str())
            .collect();

        let mut pinned_skill_ids = BTreeSet::new();
        let mut pinned_tokens = 0u64;
        for item in &plan.pinned_items {
            if item.tier == PinTier::Pinned {
                pinned_tokens = pinned_tokens.saturating_add(item.estimated_tokens);
                pinned_skill_ids.insert(item.id.as_str());
            }
        }

        let mut protected_skill_tokens = 0u64;
        for skill in &plan.inventory.skills {
            if pinned_skill_ids.contains(skill.id.as_str()) {
                continue;
            }
            if let Some(plugin_name) = extract_source_plugin(&skill.source) {
                if protected_plugin_names.contains(plugin_name) {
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

        Ok(SyncDryRunReport {
            scope: plan.scope,
            would_disable_plugins: protection.disable_plugins,
            protected_plugins: protection.protected_plugins,
            would_proxy_servers,
            whitelisted_servers: protection.whitelisted_servers,
            would_vault_skills,
            would_vault_links: Vec::new(),
            estimated_tokens_before: before,
            estimated_tokens_after: after,
            estimated_tokens_saved: saved,
            warnings,
        })
    }

    fn load_inventory(&self) -> Result<Option<ManagedInventory>, AgyLazyError> {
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
        Ok(Some(inventory))
    }

    fn restore(&self) -> Result<SnapshotManifest, AgyLazyError> {
        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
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

        // Phase 1: load and verify EVERY backup AND EVERY vaulted file BEFORE touching any
        // target file (fail-closed, zero partial restore).
        let mut restore_plan: Vec<(PathBuf, Option<Vec<u8>>)> =
            Vec::with_capacity(manifest.entries.len());

        for entry in &manifest.entries {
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

                restore_plan.push((target_path, Some(backup_bytes)));
            } else {
                restore_plan.push((target_path, None));
            }
        }

        let vault_restore_plan = verify_vault_for_restore(
            &self.config_root,
            &self.snapshot_dir,
            &manifest.vault_entries,
            self.verify_checksums_on_restore,
        )?;

        // Phase 2: apply all verified restores, clean up projected files that did not exist
        // before sync, and restore vaulted skill directories.
        for (target_path, maybe_bytes) in restore_plan {
            match maybe_bytes {
                Some(bytes) => atomic_write_bytes(&target_path, &bytes)?,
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
            &self.snapshot_dir,
            &vault_restore_plan,
            self.verify_checksums_on_restore,
        )?;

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

        tracing::debug!(
            snapshot = %manifest_path.display(),
            count = manifest.entries.len(),
            vaulted = manifest.vault_entries.len(),
            "agy-lazy restore complete"
        );
        Ok(manifest)
    }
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
            let manifest = SnapshotManifest {
                version: 1,
                created_at: Utc::now(),
                entries: vec![SnapshotEntry {
                    relative_path: bad.to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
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
            let manifest = SnapshotManifest {
                version: 1,
                created_at: Utc::now(),
                entries: vec![SnapshotEntry {
                    relative_path: "mcp_config.json".to_string(),
                    original_exists: true,
                    sha256: Some("a".repeat(64)),
                    backup_file: Some(bad.to_string()),
                }],
                vault_entries: vec![],
                vault_links: vec![],
            };
            let err = validate_manifest_strict(&manifest)
                .expect_err(&format!("expected rejection for backup '{bad}'"));
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }

        let dup_manifest = SnapshotManifest {
            version: 1,
            created_at: Utc::now(),
            entries: vec![
                SnapshotEntry {
                    relative_path: "mcp_config.json".to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                },
                SnapshotEntry {
                    relative_path: "MCP_CONFIG.JSON".to_string(),
                    original_exists: false,
                    sha256: None,
                    backup_file: None,
                },
            ],
            vault_entries: vec![],
            vault_links: vec![],
        };
        let err = validate_manifest_strict(&dup_manifest).expect_err("duplicate rejected");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }

    #[test]
    fn restore_rejects_malicious_manifest_on_disk() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();
        fs::create_dir_all(&snapshot_dir).unwrap();

        let bad_manifest = json!({
            "version": 1,
            "created_at": Utc::now().to_rfc3339(),
            "entries": [{
                "relative_path": "mcp_config.json:hidden",
                "original_exists": false,
                "sha256": null,
                "backup_file": null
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
        assert!(snapshot_dir
            .join("vault/skills/heavy-skill/SKILL.md")
            .exists());
        assert!(snapshot_dir
            .join("vault/skills/heavy-skill/references/notes.md")
            .exists());

        let loaded = adapter.load_inventory().unwrap().unwrap();
        assert_eq!(loaded.vaulted_skills.len(), 1);
        assert_eq!(loaded.vaulted_skills[0].dir_name, "heavy-skill");
        assert_eq!(loaded.vaulted_skills[0].name, "heavy-skill");
        assert_eq!(loaded.vaulted_skills[0].description, "Big runbook");
        assert_eq!(loaded.vaulted_skills[0].file_count, 2);

        // Tamper with vaulted reference file -> restore must fail closed with zero partial restore.
        let tampered_vault_file = snapshot_dir.join("vault/skills/heavy-skill/references/notes.md");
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
        assert!(!snapshot_dir.join("vault").exists());
        assert!(!snapshot_dir.join(INVENTORY_FILENAME).exists());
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
        // 250 (meta) + 100 (pinned skill) + 200 (1 retained non-meta server) = 550
        assert_eq!(report.estimated_tokens_after, 550);
        assert_eq!(report.estimated_tokens_saved, 4450);
        assert!(!report.warnings.is_empty());

        // Zero mutation assertions:
        assert!(!snapshot_dir.exists());
        assert!(!config_root.join("mcp_config.json").exists());
        assert!(!config_root.join("config.json").exists());
        assert!(skill_dir.join("SKILL.md").exists());
    }
}
