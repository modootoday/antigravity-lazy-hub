use crate::integrity::{
    atomic_write_bytes, make_backup_filename, resolve_contained_path, sha256_hex,
    validate_manifest_strict, validate_safe_relative_path,
};
use crate::projection::{render_projected_file, validate_disable_plugins};
use agy_lazy_contracts::{
    AdapterConfig, AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory,
    ProjectionPlan, ProjectionScope, SnapshotEntry, SnapshotManifest, SyncDryRunReport,
    SNAPSHOT_MANIFEST_VERSION,
};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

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

impl AdapterProjectionPort for AntigravityAdapter {
    fn sync(&self, plan: &ProjectionPlan) -> Result<SnapshotManifest, AgyLazyError> {
        self.validate_target_files()?;
        validate_disable_plugins(&plan.disable_plugins)?;
        validate_inventory_strict(&plan.inventory)?;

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

            let projected_bytes = render_projected_file(rel_path, plan, existing_bytes.as_deref())?;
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

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            created_at: Utc::now(),
            entries,
            vault_entries: Vec::new(),
        };
        validate_manifest_strict(&manifest)?;

        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to serialize snapshot manifest: {err}"),
            )
        })?;
        manifest_bytes.push(b'\n');

        let mut inventory_bytes = serde_json::to_vec_pretty(&plan.inventory).map_err(|err| {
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

        for (target_path, projected_bytes) in projections {
            atomic_write_bytes(&target_path, &projected_bytes)?;
        }

        tracing::debug!(
            snapshot = %manifest_path.display(),
            inventory = %inventory_path.display(),
            count = manifest.entries.len(),
            "agy-lazy sync projection complete"
        );
        Ok(manifest)
    }

    fn dry_run_sync(&self, plan: &ProjectionPlan) -> Result<SyncDryRunReport, AgyLazyError> {
        let before = plan.inventory.baseline_static_tokens;
        Ok(SyncDryRunReport {
            scope: plan.scope,
            would_disable_plugins: plan.disable_plugins.clone(),
            protected_plugins: plan.protected_plugins.clone(),
            would_proxy_servers: plan
                .inventory
                .servers
                .iter()
                .map(|server| server.name.clone())
                .collect(),
            whitelisted_servers: plan.whitelisted_servers.clone(),
            would_vault_skills: plan.vault_skill_dirs.clone(),
            estimated_tokens_before: before,
            estimated_tokens_after: 0,
            estimated_tokens_saved: i64::try_from(before).unwrap_or(i64::MAX),
            warnings: vec![
                "dry_run_sync stub: Wave 2 protection and vaulting estimation pending".to_string(),
            ],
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

        // Phase 1: load and verify EVERY backup BEFORE touching any target file (fail-closed).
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

        // Phase 2: apply all verified restores and clean up files that did not exist before sync.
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
            source: "global:plugin:cloud".to_string(),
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
                        "include_only": ["cloud", "team"]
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
}
