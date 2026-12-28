use crate::catalog::{CatalogItem, McpServerConfig, McpTransportKind, SkillDescriptor};
use crate::config::AdapterProtectionConfig;
use crate::error::{AgyLazyError, ErrorCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const SNAPSHOT_MANIFEST_VERSION: u32 = 2;
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

/// Validates a UTC timestamp snapshot identifier (`YYYYMMDDTHHMMSSmmmZ` with optional `-NN`..`-NNNN` suffix).
pub fn validate_snapshot_id(id: &str) -> Result<(), AgyLazyError> {
    let bytes = id.as_bytes();
    let base_ok = bytes.len() >= 19
        && bytes[..8].iter().all(|b| b.is_ascii_digit())
        && bytes[8] == b'T'
        && bytes[9..18].iter().all(|b| b.is_ascii_digit())
        && bytes[18] == b'Z';
    if !base_ok {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("invalid snapshot_id '{id}': expected YYYYMMDDTHHMMSSmmmZ[-NN]"),
        ));
    }
    let tail = &bytes[19..];
    if !tail.is_empty() {
        let suffix_ok = tail[0] == b'-'
            && (2..=4).contains(&(tail.len() - 1))
            && tail[1..].iter().all(|b| b.is_ascii_digit());
        if !suffix_ok {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("invalid snapshot_id suffix in '{id}': expected -NN..-NNNN"),
            ));
        }
    }
    Ok(())
}

/// Target projection scope for `sync`, `restore`, and `ManagedInventory`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionScope {
    #[default]
    Workspace,
    Global,
}

impl ProjectionScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Global => "global",
        }
    }
}

/// Reason a plugin or MCP server is protected from automatic disabling or proxying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionReason {
    SelfPlugin,
    HasHooks,
    HasRules,
    HasAgents,
    HasCommands,
    HasWorkflows,
    HasSidecars,
    HasThemes,
    OfficialMarketplace,
    #[serde(rename = "oauth_managed_mcp")]
    OAuthManagedMcp,
    AuthProvider,
    ExplicitPluginAllowlist,
    ExplicitServerAllowlist,
}

/// Non-mutating capability summary discovered for an Antigravity plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCapabilitySummary {
    pub plugin_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marketplace: Option<String>,
    #[serde(default)]
    pub has_hooks: bool,
    #[serde(default)]
    pub has_rules: bool,
    #[serde(default)]
    pub has_agents: bool,
    #[serde(default)]
    pub has_commands: bool,
    #[serde(default)]
    pub has_workflows: bool,
    #[serde(default)]
    pub has_sidecars: bool,
    #[serde(default)]
    pub has_themes: bool,
    #[serde(default)]
    pub oauth_managed_servers: Vec<String>,
    #[serde(default)]
    pub has_auth_providers: bool,
    #[serde(default)]
    pub auth_providers: Vec<String>,
    #[serde(default)]
    pub skill_count: usize,
    #[serde(default)]
    pub mcp_server_count: usize,
}

/// Plugin retained in active configuration with its recorded protection reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedPluginRecord {
    pub plugin_name: String,
    pub reasons: Vec<ProtectionReason>,
}

/// MCP server retained directly in `mcp_config.json` instead of being lazy-proxied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhitelistedServerRecord {
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_plugin: Option<String>,
    pub reasons: Vec<ProtectionReason>,
}

/// Metadata entry for a loose direct `skills/` directory vaulted into `<snapshot_dir>/vault/skills/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultedSkillEntry {
    pub dir_name: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub source_rel_path: String,
    pub vault_rel_path: String,
    pub file_count: u64,
    pub sha256: String,
}

/// Type of reparse-point link recorded inside `snapshot.json` and `inventory.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultLinkKind {
    Junction,
    Symlink,
}

impl VaultLinkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Junction => "junction",
            Self::Symlink => "symlink",
        }
    }
}

/// Manifest entry for a vaulted direct `skills/` junction or symlink.
///
/// Dangling targets are intentionally allowed when path validation passes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultLinkEntry {
    pub link_type: VaultLinkKind,
    pub relative_path: String,
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_is_dir: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backed_up_at: Option<DateTime<Utc>>,
}

impl VaultLinkEntry {
    /// Enforce strict path safety on `relative_path` and `target_path` while allowing
    /// dangling target paths.
    pub fn validate(&self) -> Result<(), AgyLazyError> {
        validate_relative_path(&self.relative_path, "vault_links.relative_path")?;
        reject_control_and_cmd_chars(&self.relative_path, "vault_links.relative_path")?;
        if has_device_prefix(&self.relative_path) {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "vault_links.relative_path contains forbidden device prefix: '{}'",
                    self.relative_path
                ),
            ));
        }

        validate_vault_link_target_path(&self.target_path, "vault_links.target_path")?;
        Ok(())
    }
}

/// Per-file integrity entry for a vaulted skill file recorded inside `snapshot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSnapshotEntry {
    pub relative_path: String,
    pub vault_rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub backed_up_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_mode: Option<u32>,
}

/// Target for surgical sub-plugin skill vaulting inside an enabled protected plugin.
///
/// When `skill_dir` is `None`, the entire `plugins/<plugin_name>/skills` directory is vaulted
/// (flat-root layouts such as `SKILL.md` directly under `skills/`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSkillVaultTarget {
    pub plugin_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_dir: Option<String>,
}

/// Target for surgical demotion of an enabled plugin's `rules/*.md` file to
/// Antigravity's native `trigger: model_decision` progressive disclosure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRuleDemoteTarget {
    pub plugin_name: String,
    pub rel_path: String,
}

/// Target for reversible proxying of verified-indexable MCP servers inside an enabled
/// protected plugin's `mcp_config.json`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginMcpProxyTarget {
    pub plugin_name: String,
    pub mcp_config_rel_path: String,
    pub server_names: Vec<String>,
}

/// Zero-mutation preview report returned by `AdapterProjectionPort::dry_run_sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDryRunReport {
    pub scope: ProjectionScope,
    pub would_disable_plugins: Vec<String>,
    pub protected_plugins: Vec<ProtectedPluginRecord>,
    pub would_proxy_servers: Vec<String>,
    pub whitelisted_servers: Vec<WhitelistedServerRecord>,
    pub would_vault_skills: Vec<String>,
    #[serde(default)]
    pub would_vault_plugin_skills: Vec<String>,
    #[serde(default)]
    pub would_demote_plugin_rules: Vec<String>,
    #[serde(default)]
    pub would_proxy_plugin_mcp_servers: Vec<String>,
    #[serde(default)]
    pub would_vault_links: Vec<VaultLinkEntry>,
    pub estimated_tokens_before: u64,
    pub estimated_tokens_after: u64,
    pub estimated_tokens_saved: i64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Pre-sync managed inventory persisted to `<snapshot_dir>/inventory.json`.
/// Eliminates `sync` -> `serve` self-recursion and preserves pre-sync baseline static tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedInventory {
    pub schema_version: u32,
    pub created_at: DateTime<Utc>,
    pub scope: ProjectionScope,
    pub baseline_static_tokens: u64,
    pub servers: Vec<McpServerConfig>,
    pub skills: Vec<SkillDescriptor>,
    pub disabled_plugins: Vec<String>,
    #[serde(default)]
    pub vaulted_skills: Vec<VaultedSkillEntry>,
    #[serde(default)]
    pub vaulted_links: Vec<VaultLinkEntry>,
}

impl ManagedInventory {
    /// Enforce schema version, descriptor validity, uniqueness, and self-plugin safety.
    pub fn validate(&self) -> Result<(), AgyLazyError> {
        if self.schema_version != INVENTORY_SCHEMA_VERSION {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "unsupported inventory schema_version {}; expected {}",
                    self.schema_version, INVENTORY_SCHEMA_VERSION
                ),
            ));
        }

        for server in &self.servers {
            if server.name.trim().is_empty() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "inventory server name must not be empty",
                ));
            }
            match &server.transport {
                McpTransportKind::Stdio { command, .. } if command.trim().is_empty() => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!("inventory server '{}' has empty stdio command", server.name),
                    ));
                }
                McpTransportKind::StreamableHttp { url, .. } if url.trim().is_empty() => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "inventory server '{}' has empty streamable_http url",
                            server.name
                        ),
                    ));
                }
                _ => {}
            }
        }

        for skill in &self.skills {
            if skill.id.trim().is_empty() || skill.name.trim().is_empty() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "inventory skill id and name must not be empty",
                ));
            }
        }

        let mut seen_plugins = HashSet::new();
        for plugin in &self.disabled_plugins {
            if plugin.trim().is_empty() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "inventory disabled_plugins entry must not be empty",
                ));
            }
            if plugin.eq_ignore_ascii_case("agy-lazy") {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "self-plugin 'agy-lazy' must never appear in disabled_plugins",
                ));
            }
            if !seen_plugins.insert(plugin.clone()) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate entry '{plugin}' in disabled_plugins"),
                ));
            }
        }

        let mut seen_vault_dirs = HashSet::new();
        for vaulted in &self.vaulted_skills {
            validate_plain_name(&vaulted.dir_name, "vaulted_skills.dir_name")?;
            if !seen_vault_dirs.insert(vaulted.dir_name.clone()) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate entry '{}' in vaulted_skills", vaulted.dir_name),
                ));
            }
            if vaulted.name.trim().is_empty() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("vaulted_skills entry '{}' has empty name", vaulted.dir_name),
                ));
            }
            validate_relative_path(&vaulted.source_rel_path, "vaulted_skills.source_rel_path")?;
            validate_relative_path(&vaulted.vault_rel_path, "vaulted_skills.vault_rel_path")?;
            if !is_valid_sha256_hex(&vaulted.sha256) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "vaulted_skills entry '{}' has invalid sha256 digest '{}'",
                        vaulted.dir_name, vaulted.sha256
                    ),
                ));
            }
        }

        let mut seen_vault_links = HashSet::new();
        for link in &self.vaulted_links {
            link.validate()?;
            if !seen_vault_links.insert(link.relative_path.clone()) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate entry '{}' in vaulted_links", link.relative_path),
                ));
            }
        }

        Ok(())
    }
}

/// Complete projection plan passed to `AdapterProjectionPort::sync` and `dry_run_sync`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectionPlan {
    pub scope: ProjectionScope,
    pub pinned_items: Vec<CatalogItem>,
    pub pinned_servers: Vec<McpServerConfig>,
    pub disable_plugins: Vec<String>,
    pub meta_server: McpServerConfig,
    pub inventory: ManagedInventory,
    #[serde(default)]
    pub protection: AdapterProtectionConfig,
    #[serde(default)]
    pub plugin_capabilities: Vec<PluginCapabilitySummary>,
    #[serde(default)]
    pub protected_plugins: Vec<ProtectedPluginRecord>,
    #[serde(default)]
    pub whitelisted_servers: Vec<WhitelistedServerRecord>,
    #[serde(default)]
    pub vault_skill_dirs: Vec<String>,
    #[serde(default)]
    pub vault_plugin_skill_targets: Vec<PluginSkillVaultTarget>,
    #[serde(default)]
    pub demote_plugin_rule_targets: Vec<PluginRuleDemoteTarget>,
    #[serde(default)]
    pub proxy_plugin_mcp_targets: Vec<PluginMcpProxyTarget>,
    #[serde(default)]
    pub vault_link_dirs: Vec<String>,
}

/// Single target-file entry inside `snapshot.json` matching `schemas/snapshot.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEntry {
    pub relative_path: String,
    pub original_exists: bool,
    pub sha256: Option<String>,
    pub backup_file: Option<String>,
    pub backed_up_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_mode: Option<u32>,
}

/// Summary metadata returned by `AdapterProjectionPort::list_snapshots` (`restore --list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub entry_count: usize,
    pub vault_entry_count: usize,
    pub vault_link_count: usize,
    pub history_file: String,
}

/// Manifest written by `agy-lazy sync` and verified by `agy-lazy restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub version: u32,
    pub snapshot_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub entries: Vec<SnapshotEntry>,
    #[serde(default)]
    pub vault_entries: Vec<VaultSnapshotEntry>,
    #[serde(default)]
    pub vault_links: Vec<VaultLinkEntry>,
}

impl SnapshotManifest {
    /// Enforce structural, nullability, timestamp, SHA-256 format, and path-traversal invariants.
    pub fn validate(&self) -> Result<(), AgyLazyError> {
        if self.version != SNAPSHOT_MANIFEST_VERSION {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "unsupported snapshot version {}; expected {}",
                    self.version, SNAPSHOT_MANIFEST_VERSION
                ),
            ));
        }

        validate_snapshot_id(&self.snapshot_id)?;

        if self.updated_at < self.created_at {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!(
                    "snapshot updated_at ({}) precedes created_at ({})",
                    self.updated_at, self.created_at
                ),
            ));
        }

        for entry in &self.entries {
            validate_relative_path(&entry.relative_path, "relative_path")?;

            if entry.original_exists {
                let sha = entry.sha256.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=true but missing sha256",
                            entry.relative_path
                        ),
                    )
                })?;
                if !is_valid_sha256_hex(sha) {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has invalid sha256 digest '{sha}'",
                            entry.relative_path
                        ),
                    ));
                }

                let backup = entry.backup_file.as_deref().ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=true but missing backup_file",
                            entry.relative_path
                        ),
                    )
                })?;
                validate_backup_filename(backup)?;
                if let Some(mode) = entry.unix_mode {
                    if mode > 0o777 {
                        return Err(AgyLazyError::new(
                            ErrorCode::AdapterSnapshotInvalid,
                            format!(
                                "snapshot entry '{}' has invalid unix_mode {mode:#o}; must be <= 0o777",
                                entry.relative_path
                            ),
                        ));
                    }
                }
            } else {
                if entry.sha256.is_some() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=false but non-null sha256",
                            entry.relative_path
                        ),
                    ));
                }
                if entry.backup_file.is_some() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=false but non-null backup_file",
                            entry.relative_path
                        ),
                    ));
                }
                if entry.unix_mode.is_some() {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "snapshot entry '{}' has original_exists=false but non-null unix_mode",
                            entry.relative_path
                        ),
                    ));
                }
            }
        }

        for vault_entry in &self.vault_entries {
            validate_relative_path(&vault_entry.relative_path, "vault_entries.relative_path")?;
            validate_relative_path(&vault_entry.vault_rel_path, "vault_entries.vault_rel_path")?;
            if !is_valid_sha256_hex(&vault_entry.sha256) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "vault entry '{}' has invalid sha256 digest '{}'",
                        vault_entry.relative_path, vault_entry.sha256
                    ),
                ));
            }
            if let Some(mode) = vault_entry.unix_mode {
                if mode > 0o777 {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        format!(
                            "vault entry '{}' has invalid unix_mode {mode:#o}; must be <= 0o777",
                            vault_entry.relative_path
                        ),
                    ));
                }
            }
        }

        let mut seen_vault_links = HashSet::new();
        for link in &self.vault_links {
            link.validate()?;
            if link.backed_up_at.is_none() {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "snapshot vault_links entry '{}' is missing backed_up_at timestamp",
                        link.relative_path
                    ),
                ));
            }
            if !seen_vault_links.insert(link.relative_path.clone()) {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("duplicate entry '{}' in vault_links", link.relative_path),
                ));
            }
        }

        Ok(())
    }
}

fn validate_relative_path(path: &str, field: &str) -> Result<(), AgyLazyError> {
    if path.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must not be empty"),
        ));
    }
    if path.contains('\0') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden NUL byte"),
        ));
    }
    if path.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden ':' character (drive/ADS rejected): '{path}'"),
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must be relative: '{path}'"),
        ));
    }
    if path
        .split(['/', '\\'])
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden path segment or traversal: '{path}'"),
        ));
    }
    Ok(())
}

fn is_path_sep_byte(b: u8) -> bool {
    matches!(b, b'\\' | b'/')
}

fn has_device_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 4
        && is_path_sep_byte(bytes[0])
        && is_path_sep_byte(bytes[1])
        && matches!(bytes[2], b'?' | b'.')
        && is_path_sep_byte(bytes[3])
}

fn has_unc_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && is_path_sep_byte(bytes[0]) && is_path_sep_byte(bytes[1])
}

fn reject_control_and_cmd_chars(path: &str, field: &str) -> Result<(), AgyLazyError> {
    for ch in path.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("{field} contains forbidden control character"),
            ));
        }
        if matches!(ch, '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"') {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("{field} contains forbidden shell metacharacter '{ch}': '{path}'"),
            ));
        }
    }
    Ok(())
}

fn validate_vault_link_target_path(path: &str, field: &str) -> Result<(), AgyLazyError> {
    if path.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must not be empty"),
        ));
    }
    reject_control_and_cmd_chars(path, field)?;
    if has_device_prefix(path) {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden device prefix: '{path}'"),
        ));
    }
    if has_unc_prefix(path) {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden UNC path prefix: '{path}'"),
        ));
    }

    let bytes = path.as_bytes();
    let has_drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if has_drive_prefix && !matches!(bytes.get(2), Some(b'\\' | b'/')) {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden drive-relative path: '{path}'"),
        ));
    }
    let colon_check_slice = if has_drive_prefix { &path[2..] } else { path };
    if colon_check_slice.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden ':' outside drive prefix: '{path}'"),
        ));
    }

    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden traversal segment '..': '{path}'"),
        ));
    }

    Ok(())
}

fn validate_plain_name(name: &str, field: &str) -> Result<(), AgyLazyError> {
    if name.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must not be empty"),
        ));
    }
    if name.contains('\0') || name.contains(':') {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} contains forbidden character (':' or NUL): '{name}'"),
        ));
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(AgyLazyError::new(
            ErrorCode::AdapterSnapshotInvalid,
            format!("{field} must be a plain name without path separators: '{name}'"),
        ));
    }
    Ok(())
}

fn validate_backup_filename(name: &str) -> Result<(), AgyLazyError> {
    validate_plain_name(name, "backup_file")
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_snapshot_id_rejects_18_char_timestamp_without_panic() {
        let err = validate_snapshot_id("20261227T064132000").unwrap_err();
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(validate_snapshot_id("20261227T064132000Z").is_ok());
        assert!(validate_snapshot_id("20261227T064132000Z-01").is_ok());
    }

    #[test]
    fn validate_vault_link_target_rejects_unc_and_drive_relative_paths() {
        for bad in [
            r"\\server\share\skill",
            "//server/share/skill",
            r"\/server\share\skill",
            r"/\server\share\skill",
            r"\\server",
            r"\/",
            r"/\",
            r"\\?\C:\abs\skill",
            r"\\.\pipe\foo",
            r"\/?\C:\abs\skill",
            r"/\.\pipe\foo",
            r"\\?/C:\abs\skill",
            r"//.\COM1",
            "C:relative",
            "c:foo/bar",
            "C:",
        ] {
            let err = validate_vault_link_target_path(bad, "vault_links.target_path")
                .expect_err(&format!("expected rejection for {bad:?}"));
            assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        }
        assert!(has_device_prefix(r"\/?\C:\abs"));
        assert!(has_device_prefix(r"/\.\COM1"));
        assert!(has_device_prefix(r"\\?/C:\abs"));
        assert!(
            validate_vault_link_target_path(r"C:\abs\skill", "vault_links.target_path").is_ok()
        );
        assert!(validate_vault_link_target_path("C:/abs/skill", "vault_links.target_path").is_ok());
        assert!(validate_vault_link_target_path("/abs/skill", "vault_links.target_path").is_ok());
    }
}
