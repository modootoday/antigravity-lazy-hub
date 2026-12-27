use agy_lazy_adapter::AntigravityAdapter;
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, CatalogIndexPort, CatalogItem, ErrorCode,
    LuaPolicyConfig, ManagedInventory, McpServerConfig, McpTransportKind, McpTransportPort,
    PinTier, ProjectionScope, SkillDescriptor, CONFIG_SCHEMA_VERSION, MAX_SUMMARY_CHARS,
};
use agy_lazy_discovery::{
    estimate_tokens, parse_skill_markdown, AntigravityDiscovery, DiscoveryOptions,
};
use agy_lazy_pinning::{validate_pinning_config, PinningEngine};
use agy_lazy_policy_lua::{validate_lua_policy_config, LuaPolicyEngine};
use agy_lazy_registry::CatalogRegistry;
use agy_lazy_router::{LazyMcpTransport, MetaToolRouter};
use agy_lazy_telemetry::JsonlTelemetrySink;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_CONFIG_CANDIDATES: [&str; 4] = [
    ".agy-lazy/config.toml",
    ".agy-lazy/config.json",
    "agy-lazy.toml",
    "agy-lazy.json",
];

pub const DEFAULT_CACHE_REL: &str = ".agy-lazy/cache";
pub const DEFAULT_TELEMETRY_REL: &str = ".agy-lazy/telemetry.jsonl";
pub const DEFAULT_CONFIG_ROOT_REL: &str = ".agents";

/// Loaded configuration metadata produced by the Composition Root.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AgyLazyConfig,
    pub path: Option<PathBuf>,
}

/// Fully wired Composition Root binding all 7 bounded-context crates.
pub struct AppRuntime {
    pub workspace: PathBuf,
    pub config: AgyLazyConfig,
    pub config_path: Option<PathBuf>,
    pub servers: Vec<McpServerConfig>,
    pub skills: Vec<SkillDescriptor>,
    pub catalog_items: Vec<CatalogItem>,
    pub telemetry: Arc<JsonlTelemetrySink>,
    pub transport: Arc<LazyMcpTransport>,
    pub router: MetaToolRouter,
}

impl AppRuntime {
    /// Loads configuration, discovers skills/MCP configs, merges any hidden
    /// entries from workspace `ManagedInventory`, applies hybrid pinning +
    /// optional Lua 5.4 sandbox policy, indexes the catalog, and wires the router.
    pub fn load(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
    ) -> Result<Self, AgyLazyError> {
        let loaded = load_and_validate_config(&workspace, explicit_config)?;
        let config = loaded.config;
        let config_path = loaded.path;

        let discovery_cfg = config.discovery.clone().unwrap_or_default();
        let include_global = discovery_cfg.include_global;
        let cache_dir = workspace.join(DEFAULT_CACHE_REL);
        let mut discovery_opts = DiscoveryOptions {
            config: discovery_cfg,
            workspace_start_dir: Some(workspace.clone()),
            cache_dir: Some(cache_dir),
            ..DiscoveryOptions::default()
        };
        if !include_global {
            discovery_opts.global_config_dir = None;
        }

        let default_ws_root = workspace.join(DEFAULT_CONFIG_ROOT_REL);
        let ws_adapter = AntigravityAdapter::new_with_scope(
            default_ws_root,
            &config.adapter,
            ProjectionScope::Workspace,
        );
        let mut ws_inventory = ws_adapter.load_inventory()?;
        if let Some(ref mut ws) = ws_inventory {
            hydrate_vaulted_skills(ws, ws_adapter.snapshot_dir(), "workspace");
        }
        let mut global_inventory = if include_global {
            match default_global_config_dir() {
                Some(global_root) if global_root.is_dir() => {
                    let global_adapter = AntigravityAdapter::new_with_scope(
                        global_root,
                        &config.adapter,
                        ProjectionScope::Global,
                    );
                    let mut inv = global_adapter.load_inventory()?;
                    if let Some(ref mut global) = inv {
                        hydrate_vaulted_skills(global, global_adapter.snapshot_dir(), "global");
                    }
                    inv
                }
                _ => None,
            }
        } else {
            None
        };

        let discovery = AntigravityDiscovery::new(discovery_opts);
        let combined_inventory = match (ws_inventory, global_inventory.take()) {
            (Some(mut ws), Some(global)) => {
                merge_inventories(&mut ws, global);
                Some(ws)
            }
            (Some(ws), None) => Some(ws),
            (None, Some(global)) => Some(global),
            (None, None) => None,
        };
        let mut bundle = discovery.discover_with_inventory(combined_inventory.as_ref())?;
        bundle.servers.retain(|server| !is_self_server(server));

        let servers = bundle.servers;
        let skills = bundle.skills;

        let mut raw_items = Vec::with_capacity(skills.len() + bundle.mcp_tools.len());
        for skill in &skills {
            raw_items.push(CatalogItem::from_skill(skill.clone(), PinTier::Lazy));
        }
        for tool in bundle.mcp_tools {
            raw_items.push(CatalogItem::from_mcp_tool(tool, PinTier::Lazy));
        }

        let policy_engine = build_policy_engine(&config.lua_policy)?;
        let pinning = PinningEngine::new(
            config.pinning.clone(),
            config.telemetry.promote_after_searches,
            config.telemetry.baseline_turns,
        );
        let outcome = pinning.classify_all(&raw_items, Some(&policy_engine));

        let mut registry = CatalogRegistry::new();
        for item in &outcome.items {
            registry.upsert(item.clone());
        }

        let telemetry_path = resolve_telemetry_path(&workspace, &config.telemetry.log_path);
        let telemetry = Arc::new(JsonlTelemetrySink::new(telemetry_path));
        let transport = Arc::new(LazyMcpTransport::new(config.mcp_proxy.clone())?);
        let router = MetaToolRouter::new(
            Arc::new(registry),
            transport.clone(),
            telemetry.clone(),
            servers.clone(),
            config.mcp_proxy.call_timeout_ms,
        );

        Ok(Self {
            workspace,
            config,
            config_path,
            servers,
            skills,
            catalog_items: outcome.items,
            telemetry,
            transport,
            router,
        })
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.workspace.join(DEFAULT_CACHE_REL)
    }

    pub fn resolve_config_root(
        &self,
        scope: ProjectionScope,
        override_root: Option<PathBuf>,
    ) -> Result<PathBuf, AgyLazyError> {
        if let Some(root) = override_root {
            return Ok(root);
        }
        match scope {
            ProjectionScope::Workspace => Ok(self.workspace.join(DEFAULT_CONFIG_ROOT_REL)),
            ProjectionScope::Global => default_global_config_dir().ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    "cannot resolve global Antigravity config root: neither HOME nor USERPROFILE is set",
                )
            }),
        }
    }

    pub fn adapter(&self, config_root: PathBuf, scope: ProjectionScope) -> AntigravityAdapter {
        AntigravityAdapter::new_with_scope(config_root, &self.config.adapter, scope)
    }

    pub fn pinned_items(&self) -> Vec<CatalogItem> {
        self.catalog_items
            .iter()
            .filter(|item| item.tier == PinTier::Pinned)
            .cloned()
            .collect()
    }

    pub fn self_mcp_server_config(&self) -> McpServerConfig {
        let command = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "agy-lazy".to_string());
        let mut args = vec![
            "serve".to_string(),
            "--workspace".to_string(),
            self.workspace.to_string_lossy().into_owned(),
        ];
        if let Some(ref cfg_path) = self.config_path {
            args.push("--config".to_string());
            args.push(cfg_path.to_string_lossy().into_owned());
        }
        McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command,
                args,
                env: BTreeMap::new(),
            },
            source: "agy-lazy".to_string(),
        }
    }

    pub async fn shutdown_transport(&self) {
        self.transport.shutdown_all().await;
    }
}

/// Loads `AgyLazyConfig` from an explicit path or default workspace candidates,
/// validating schema version, pinning bounds, and Lua sandbox bounds.
pub fn load_and_validate_config(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
) -> Result<LoadedConfig, AgyLazyError> {
    let resolved_path = match explicit_config {
        Some(path) => {
            if !path.is_file() {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("config file '{}' does not exist", path.display()),
                ));
            }
            Some(path)
        }
        None => DEFAULT_CONFIG_CANDIDATES
            .iter()
            .map(|rel| workspace.join(rel))
            .find(|candidate| candidate.is_file()),
    };

    let (mut config, path) = match resolved_path {
        Some(cfg_path) => {
            let raw = fs::read_to_string(&cfg_path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!("failed to read config '{}': {err}", cfg_path.display()),
                )
            })?;
            let parsed = parse_config_text(&cfg_path, &raw)?;
            (parsed, Some(cfg_path))
        }
        None => (AgyLazyConfig::default(), None),
    };

    if config.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!(
                "unsupported config schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
                config.schema_version
            ),
        ));
    }

    // Resolve relative Lua script_path relative to the config file directory or workspace.
    if let Some(ref script_rel) = config.lua_policy.script_path {
        let script_path = Path::new(script_rel);
        if script_path.is_relative() {
            let base = path.as_deref().and_then(Path::parent).unwrap_or(workspace);
            config.lua_policy.script_path =
                Some(base.join(script_path).to_string_lossy().into_owned());
        }
    }

    validate_pinning_config(&config.pinning)?;
    validate_lua_policy_config(&config.lua_policy)?;

    Ok(LoadedConfig { config, path })
}

pub fn build_policy_engine(config: &LuaPolicyConfig) -> Result<LuaPolicyEngine, AgyLazyError> {
    if !config.enabled || config.script_path.is_none() {
        validate_lua_policy_config(config)?;
        return Ok(LuaPolicyEngine::disabled());
    }
    LuaPolicyEngine::from_config(config)
}

fn parse_config_text(path: &Path, raw: &str) -> Result<AgyLazyConfig, AgyLazyError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("json") => serde_json::from_str(raw).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid JSON config '{}': {err}", path.display()),
            )
        }),
        Some("toml") => toml::from_str(raw).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                format!("invalid TOML config '{}': {err}", path.display()),
            )
        }),
        _ => serde_json::from_str(raw)
            .or_else(|_| toml::from_str(raw))
            .map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "failed to parse config '{}' as JSON or TOML: {err}",
                        path.display()
                    ),
                )
            }),
    }
}

fn resolve_telemetry_path(workspace: &Path, configured: &Option<String>) -> PathBuf {
    match configured {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else {
                workspace.join(p)
            }
        }
        None => workspace.join(DEFAULT_TELEMETRY_REL),
    }
}

pub fn default_global_config_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".gemini").join("config"))
}

/// Ensures every entry in `inventory.vaulted_skills` is present in `inventory.skills`
/// with its full runbook body and references loaded from `<snapshot_dir>/<vault_rel_path>/SKILL.md`.
/// Existing non-empty entries are deduplicated without duplication; path escapes are rejected.
fn hydrate_vaulted_skills(inventory: &mut ManagedInventory, snapshot_dir: &Path, source: &str) {
    if inventory.vaulted_skills.is_empty() {
        return;
    }

    let mut skill_idx_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, skill) in inventory.skills.iter().enumerate() {
        skill_idx_by_id.entry(skill.id.clone()).or_insert(idx);
    }

    for vaulted in &inventory.vaulted_skills {
        let default_id = format!("skill:{}", vaulted.name);
        if let Some(&existing_idx) = skill_idx_by_id.get(&default_id) {
            if !inventory.skills[existing_idx].body.trim().is_empty() {
                continue;
            }
        }

        let Some(vault_skill_dir) = resolve_vault_skill_dir(snapshot_dir, &vaulted.vault_rel_path)
        else {
            tracing::warn!(
                dir_name = %vaulted.dir_name,
                vault_rel_path = %vaulted.vault_rel_path,
                "skipping vaulted skill whose path is missing or escapes snapshot_dir"
            );
            continue;
        };

        let skill_md_path = vault_skill_dir.join("SKILL.md");
        let raw = match fs::read_to_string(&skill_md_path) {
            Ok(text) => text,
            Err(err) => {
                tracing::warn!(
                    dir_name = %vaulted.dir_name,
                    path = %skill_md_path.display(),
                    error = %err,
                    "failed to read vaulted SKILL.md"
                );
                continue;
            }
        };

        let fm = match parse_skill_markdown(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                tracing::warn!(
                    dir_name = %vaulted.dir_name,
                    path = %skill_md_path.display(),
                    error = %err,
                    "failed to parse vaulted SKILL.md"
                );
                continue;
            }
        };

        let name = fm.name.unwrap_or_else(|| vaulted.name.clone());
        let id = format!("skill:{name}");
        let description = if fm.description.is_empty() {
            vaulted.description.clone()
        } else {
            fm.description
        };
        let references = list_vault_references(&vault_skill_dir);
        let summary = compact_summary(&description, MAX_SUMMARY_CHARS);
        let estimated_tokens = estimate_tokens(&description) + estimate_tokens(&fm.body);

        let hydrated = SkillDescriptor {
            id: id.clone(),
            name,
            source: source.to_string(),
            summary,
            description,
            body: fm.body,
            references,
            tags: fm.tags,
            estimated_tokens,
        };

        if let Some(&existing_idx) = skill_idx_by_id.get(&id) {
            if inventory.skills[existing_idx].body.trim().is_empty() {
                inventory.skills[existing_idx] = hydrated;
            }
        } else {
            let new_idx = inventory.skills.len();
            inventory.skills.push(hydrated);
            skill_idx_by_id.insert(id, new_idx);
        }
    }
}

fn merge_inventories(primary: &mut ManagedInventory, secondary: ManagedInventory) {
    let mut seen_servers: BTreeSet<String> =
        primary.servers.iter().map(|s| s.name.clone()).collect();
    for server in secondary.servers {
        if seen_servers.insert(server.name.clone()) {
            primary.servers.push(server);
        }
    }

    let mut seen_skills: BTreeSet<String> = primary.skills.iter().map(|s| s.id.clone()).collect();
    for skill in secondary.skills {
        if seen_skills.insert(skill.id.clone()) {
            primary.skills.push(skill);
        }
    }

    let mut seen_vaulted: BTreeSet<String> = primary
        .vaulted_skills
        .iter()
        .map(|v| v.dir_name.clone())
        .collect();
    for vaulted in secondary.vaulted_skills {
        if seen_vaulted.insert(vaulted.dir_name.clone()) {
            primary.vaulted_skills.push(vaulted);
        }
    }
}

fn resolve_vault_skill_dir(snapshot_dir: &Path, vault_rel_path: &str) -> Option<PathBuf> {
    if vault_rel_path.is_empty() || vault_rel_path.contains('\0') || vault_rel_path.contains(':') {
        return None;
    }
    let rel = Path::new(vault_rel_path);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return None,
        }
    }
    let canon_root = fs::canonicalize(snapshot_dir).ok()?;
    let canon_candidate = fs::canonicalize(snapshot_dir.join(rel)).ok()?;
    if !canon_candidate.starts_with(&canon_root) || !canon_candidate.is_dir() {
        return None;
    }
    Some(canon_candidate)
}

fn list_vault_references(skill_dir: &Path) -> Vec<String> {
    let refs_dir = skill_dir.join("references");
    if !refs_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_vault_files(&refs_dir, skill_dir, &mut out);
    out.sort();
    out
}

fn collect_vault_files(current: &Path, skill_root: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_vault_files(&path, skill_root, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(skill_root) {
                let normalized = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(normalized);
            }
        }
    }
}

fn compact_summary(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    if count <= max_chars {
        return collapsed;
    }
    if max_chars <= 1 {
        return collapsed.chars().take(max_chars).collect();
    }
    let mut out: String = collapsed.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Returns `true` when `server` refers to `agy-lazy` itself so `index`, `sync`,
/// and `serve` never recursively probe or proxy themselves.
pub fn is_self_server(server: &McpServerConfig) -> bool {
    if agy_lazy_discovery::is_self_server(server) {
        return true;
    }
    let lower_name = server.name.to_ascii_lowercase();
    if lower_name == "agy-lazy" || lower_name == "agy-lazy_hub" {
        return true;
    }

    if let McpTransportKind::Stdio { command, args, .. } = &server.transport {
        let cmd_base = file_basename_lower(command);
        if matches!(
            cmd_base.as_str(),
            "agy-lazy" | "agy-lazy.exe" | "agy-lazy-mcp.mjs"
        ) {
            return true;
        }
        let is_js_runtime = matches!(
            cmd_base.as_str(),
            "node" | "node.exe" | "bun" | "bun.exe" | "deno" | "deno.exe"
        );
        for arg in args {
            let arg_base = file_basename_lower(arg);
            if arg_base == "agy-lazy-mcp.mjs" {
                return true;
            }
            if is_js_runtime && matches!(arg_base.as_str(), "agy-lazy" | "agy-lazy.exe") {
                return true;
            }
        }
    }

    false
}

fn file_basename_lower(raw: &str) -> String {
    Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        DiscoveryBundle, DiscoveryConfig, ManagedInventory, McpToolDescriptor,
        INVENTORY_SCHEMA_VERSION,
    };
    use agy_lazy_discovery::{current_unix_sec, merge_inventory, SchemaCache};
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn is_self_server_matches_self_without_false_positive_on_parent_dir() {
        let self_by_name = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec!["server.js".to_string()],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        assert!(is_self_server(&self_by_name));

        let self_hub = McpServerConfig {
            name: "agy-lazy_hub".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "http://127.0.0.1:9999/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        assert!(is_self_server(&self_hub));

        let self_wrapper = McpServerConfig {
            name: "hub".to_string(),
            transport: McpTransportKind::Stdio {
                command: "node".to_string(),
                args: vec![
                    "/plugins/scripts/agy-lazy-mcp.mjs".to_string(),
                    "serve".to_string(),
                ],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        assert!(is_self_server(&self_wrapper));

        let mock_inside_wt = McpServerConfig {
            name: "live-mock".to_string(),
            transport: McpTransportKind::Stdio {
                command:
                    r"D:\workspace\@modootoday\_wt\agy-lazy-index-cli\target\debug\deps\e2e_cli.exe"
                        .to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        assert!(!is_self_server(&mock_inside_wt));
    }

    #[test]
    fn merge_inventory_restores_hidden_servers_skills_and_cached_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let cache = SchemaCache::new(cache_dir.clone(), 3600);
        let hidden_server = McpServerConfig {
            name: "hidden-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        };
        let cached_tool = McpToolDescriptor {
            id: "mcp:hidden-srv:ping".to_string(),
            server_name: "hidden-srv".to_string(),
            name: "ping".to_string(),
            source: "hidden-srv".to_string(),
            summary: "Ping hidden server".to_string(),
            description: "Ping hidden server".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 20,
            ttl_ms: None,
            cache_scope: None,
        };
        cache
            .store(
                &hidden_server,
                std::slice::from_ref(&cached_tool),
                current_unix_sec(),
            )
            .unwrap();

        let self_server = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["serve".to_string()],
                env: BTreeMap::new(),
            },
            source: "agy-lazy".to_string(),
        };
        let hidden_skill = SkillDescriptor {
            id: "skill:hidden".to_string(),
            name: "hidden".to_string(),
            source: "workspace".to_string(),
            summary: "hidden skill".to_string(),
            description: "hidden skill".to_string(),
            body: "# Hidden".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 10,
        };

        let inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Workspace,
            baseline_static_tokens: 1234,
            servers: vec![hidden_server.clone(), self_server],
            skills: vec![hidden_skill.clone()],
            disabled_plugins: vec![],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };

        let discovery = AntigravityDiscovery::new(DiscoveryOptions {
            config: DiscoveryConfig {
                include_workspace: false,
                include_global: false,
                ..DiscoveryConfig::default()
            },
            workspace_start_dir: None,
            global_config_dir: None,
            cache_dir: Some(cache_dir),
            now_unix_sec: None,
        });
        let bundle = discovery
            .discover_with_inventory(Some(&inventory))
            .expect("discover with inventory");
        assert_eq!(bundle.servers, vec![hidden_server.clone()]);
        assert_eq!(bundle.skills, vec![hidden_skill.clone()]);
        assert_eq!(bundle.mcp_tools, vec![cached_tool]);

        let mut direct_bundle = DiscoveryBundle::default();
        merge_inventory(&mut direct_bundle, &inventory);
        assert_eq!(direct_bundle.servers, vec![hidden_server]);
        assert_eq!(direct_bundle.skills, vec![hidden_skill]);
    }

    #[test]
    fn hydrate_vaulted_skills_loads_missing_deduplicates_and_rejects_escape() {
        use agy_lazy_contracts::VaultedSkillEntry;

        let tmp = tempfile::tempdir().unwrap();
        let snapshot_dir = tmp.path().join("snapshots");
        let vaulted_dir = snapshot_dir.join("vault").join("skills").join("solo-skill");
        let refs_dir = vaulted_dir.join("references");
        fs::create_dir_all(&refs_dir).unwrap();
        fs::write(
            vaulted_dir.join("SKILL.md"),
            "---\nname: solo-skill\ndescription: Vaulted runbook description.\ntags: [\"ops\"]\n---\n\n# Solo Runbook\nStep 1.\n",
        )
        .unwrap();
        fs::write(refs_dir.join("guide.md"), "# Guide\n").unwrap();

        let existing_dir = snapshot_dir.join("vault").join("skills").join("dup-skill");
        fs::create_dir_all(&existing_dir).unwrap();
        fs::write(
            existing_dir.join("SKILL.md"),
            "---\nname: dup-skill\ndescription: Disk copy.\n---\n\n# Disk\n",
        )
        .unwrap();

        let existing_skill = SkillDescriptor {
            id: "skill:dup-skill".to_string(),
            name: "dup-skill".to_string(),
            source: "global".to_string(),
            summary: "Already loaded.".to_string(),
            description: "Already loaded.".to_string(),
            body: "# Existing Body\n".to_string(),
            references: vec![],
            tags: vec![],
            estimated_tokens: 12,
        };

        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(
            outside_dir.join("SKILL.md"),
            "---\nname: evil-skill\ndescription: Should never load.\n---\n\n# Evil\n",
        )
        .unwrap();

        let mut inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 500,
            servers: vec![],
            skills: vec![existing_skill.clone()],
            disabled_plugins: vec![],
            vaulted_skills: vec![
                VaultedSkillEntry {
                    dir_name: "solo-skill".to_string(),
                    name: "solo-skill".to_string(),
                    description: "Vaulted runbook description.".to_string(),
                    source_rel_path: "skills/solo-skill".to_string(),
                    vault_rel_path: "vault/skills/solo-skill".to_string(),
                    file_count: 2,
                    sha256: "a".repeat(64),
                },
                VaultedSkillEntry {
                    dir_name: "dup-skill".to_string(),
                    name: "dup-skill".to_string(),
                    description: "Disk copy.".to_string(),
                    source_rel_path: "skills/dup-skill".to_string(),
                    vault_rel_path: "vault/skills/dup-skill".to_string(),
                    file_count: 1,
                    sha256: "b".repeat(64),
                },
                VaultedSkillEntry {
                    dir_name: "evil-skill".to_string(),
                    name: "evil-skill".to_string(),
                    description: "Escape attempt.".to_string(),
                    source_rel_path: "skills/evil-skill".to_string(),
                    vault_rel_path: "../outside".to_string(),
                    file_count: 1,
                    sha256: "c".repeat(64),
                },
            ],
            vaulted_links: vec![],
        };

        hydrate_vaulted_skills(&mut inventory, &snapshot_dir, "global");

        assert_eq!(inventory.skills.len(), 2);
        assert_eq!(inventory.skills[0], existing_skill);
        let solo = &inventory.skills[1];
        assert_eq!(solo.id, "skill:solo-skill");
        assert_eq!(solo.source, "global");
        assert_eq!(solo.description, "Vaulted runbook description.");
        assert!(solo.body.contains("# Solo Runbook"));
        assert_eq!(solo.references, vec!["references/guide.md"]);
        assert_eq!(solo.tags, vec!["ops"]);
    }
}
