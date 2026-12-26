use crate::integrity::{
    atomic_write_bytes, make_backup_filename, resolve_contained_path, sha256_hex,
    validate_manifest_strict, validate_safe_relative_path,
};
use crate::projection::render_projected_file;
use agy_lazy_contracts::{
    AdapterConfig, AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory,
    ProjectionPlan, ProjectionScope, SnapshotEntry, SnapshotManifest, SNAPSHOT_MANIFEST_VERSION,
};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot.json";
pub const DEFAULT_TARGET_FILES: [&str; 3] = ["mcp_config.json", "skills.json", "plugins.json"];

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
        Self {
            config_root,
            snapshot_dir,
            verify_checksums_on_restore: adapter_config.verify_checksums_on_restore,
            scope,
            target_files: DEFAULT_TARGET_FILES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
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

impl AdapterProjectionPort for AntigravityAdapter {
    fn sync(&self, plan: &ProjectionPlan) -> Result<SnapshotManifest, AgyLazyError> {
        self.validate_target_files()?;
        plan.inventory.validate()?;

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
            let projected_bytes =
                render_projected_file(rel_path, &plan.pinned_items, &plan.meta_server)?;
            projections.push((target_path.clone(), projected_bytes));

            if target_path.exists() {
                let original_bytes = fs::read(&target_path).map_err(|err| {
                    AgyLazyError::new(
                        ErrorCode::AdapterIoError,
                        format!(
                            "failed to read target file '{}': {err}",
                            target_path.display()
                        ),
                    )
                })?;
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
        };
        validate_manifest_strict(&manifest)?;

        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!("failed to serialize snapshot manifest: {err}"),
            )
        })?;
        manifest_bytes.push(b'\n');

        let manifest_path = self.snapshot_dir.join(SNAPSHOT_MANIFEST_FILENAME);
        atomic_write_bytes(&manifest_path, &manifest_bytes)?;

        for (target_path, projected_bytes) in projections {
            atomic_write_bytes(&target_path, &projected_bytes)?;
        }

        tracing::debug!(
            snapshot = %manifest_path.display(),
            count = manifest.entries.len(),
            "agy-lazy sync projection complete"
        );
        Ok(manifest)
    }

    fn load_inventory(&self) -> Result<Option<ManagedInventory>, AgyLazyError> {
        Ok(None)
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
        AdapterMode, CatalogItem, McpServerConfig, McpToolDescriptor, McpTransportKind, PinTier,
        SkillDescriptor, INVENTORY_SCHEMA_VERSION,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn make_plan(pinned_items: Vec<CatalogItem>, meta_server: McpServerConfig) -> ProjectionPlan {
        ProjectionPlan {
            scope: ProjectionScope::Workspace,
            pinned_items,
            pinned_servers: Vec::new(),
            disable_plugins: Vec::new(),
            meta_server,
            inventory: ManagedInventory {
                schema_version: INVENTORY_SCHEMA_VERSION,
                created_at: Utc::now(),
                scope: ProjectionScope::Workspace,
                baseline_static_tokens: 0,
                servers: Vec::new(),
                skills: Vec::new(),
                disabled_plugins: Vec::new(),
            },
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

    fn sample_pinned_items() -> Vec<CatalogItem> {
        vec![
            CatalogItem::from_skill(
                SkillDescriptor {
                    id: "skill:core/review".to_string(),
                    name: "review".to_string(),
                    source: "workspace".to_string(),
                    summary: "code review".to_string(),
                    description: "Pinned review skill".to_string(),
                    body: "# Review".to_string(),
                    references: vec![],
                    tags: vec![],
                    estimated_tokens: 100,
                },
                PinTier::Pinned,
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

    fn make_adapter(root: &Path, snap_dir: &Path) -> AntigravityAdapter {
        AntigravityAdapter::new(
            root.to_path_buf(),
            &AdapterConfig {
                mode: AdapterMode::Projection,
                snapshot_dir: snap_dir.to_string_lossy().to_string(),
                verify_checksums_on_restore: true,
            },
        )
    }

    #[test]
    fn sync_projects_slim_config_and_restore_is_byte_identical_with_cleanup() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        let original_mcp = b"{\r\n  \"mcpServers\": {\r\n    \"huge-server\": { \"command\": \"node\", \"args\": [\"big.js\"] }\r\n  }\r\n}\r\n";
        let original_skills = b"{\"skills\": [{\"id\": \"legacy-skill\"}]}\n";
        fs::write(config_root.join("mcp_config.json"), original_mcp).unwrap();
        fs::write(config_root.join("skills.json"), original_skills).unwrap();
        // plugins.json intentionally absent -> original_exists: false

        let adapter = make_adapter(&config_root, &snapshot_dir);
        let plan = make_plan(sample_pinned_items(), meta_server());
        let manifest = adapter.sync(&plan).expect("sync ok");

        assert_eq!(manifest.version, SNAPSHOT_MANIFEST_VERSION);
        assert_eq!(manifest.entries.len(), 3);
        assert!(manifest.entries[0].original_exists);
        assert!(manifest.entries[1].original_exists);
        assert!(!manifest.entries[2].original_exists);
        assert!(manifest.entries[2].sha256.is_none());
        assert!(manifest.entries[2].backup_file.is_none());

        // Projected mcp_config.json has ONLY agy-lazy.
        let proj_mcp: Value =
            serde_json::from_slice(&fs::read(config_root.join("mcp_config.json")).unwrap())
                .unwrap();
        let server_keys: Vec<&String> =
            proj_mcp["mcpServers"].as_object().unwrap().keys().collect();
        assert_eq!(server_keys, vec!["agy-lazy"]);

        // Projected skills.json has ONLY pinned skill.
        let proj_skills: Value =
            serde_json::from_slice(&fs::read(config_root.join("skills.json")).unwrap()).unwrap();
        assert_eq!(proj_skills["skills"].as_array().unwrap().len(), 1);
        assert_eq!(proj_skills["skills"][0]["id"], "skill:core/review");

        // Projected plugins.json was created by sync.
        assert!(config_root.join("plugins.json").exists());

        // Restore brings originals back byte-for-byte and removes plugins.json.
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
    }

    #[test]
    fn restore_rejects_tampered_backup_with_zero_partial_restore() {
        let dir = TempDir::new().unwrap();
        let config_root = dir.path().join("config");
        let snapshot_dir = dir.path().join("snapshots");
        fs::create_dir_all(&config_root).unwrap();

        fs::write(config_root.join("mcp_config.json"), b"{\"orig\":\"mcp\"}\n").unwrap();
        fs::write(config_root.join("skills.json"), b"{\"orig\":\"skills\"}\n").unwrap();

        let adapter = make_adapter(&config_root, &snapshot_dir);
        let manifest = adapter
            .sync(&make_plan(vec![], meta_server()))
            .expect("sync ok");

        let projected_mcp = fs::read(config_root.join("mcp_config.json")).unwrap();
        let projected_skills = fs::read(config_root.join("skills.json")).unwrap();

        // Tamper with the SECOND backup file so phase 1 must fail before restoring the FIRST.
        let tampered_backup = manifest.entries[1].backup_file.as_ref().unwrap();
        fs::write(snapshot_dir.join(tampered_backup), b"TAMPERED").unwrap();

        let err = adapter.restore().expect_err("must fail checksum check");
        assert_eq!(err.code, ErrorCode::AdapterChecksumMismatch);

        // Zero partial restore occurred: both files remain at projected contents and plugins.json exists.
        assert_eq!(
            fs::read(config_root.join("mcp_config.json")).unwrap(),
            projected_mcp
        );
        assert_eq!(
            fs::read(config_root.join("skills.json")).unwrap(),
            projected_skills
        );
        assert!(config_root.join("plugins.json").exists());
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

        let adapter = make_adapter(&config_root, &snapshot_dir);
        let err = adapter.restore().expect_err("ADS path must fail");
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
    }
}
