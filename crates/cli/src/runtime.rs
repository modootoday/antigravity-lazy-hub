use agy_lazy_adapter::AntigravityAdapter;
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, CatalogIndexPort, CatalogItem, ErrorCode,
    LuaPolicyConfig, McpServerConfig, McpTransportKind, McpTransportPort, PinTier, ProjectionScope,
    SkillDescriptor, CONFIG_SCHEMA_VERSION,
};
use agy_lazy_discovery::{AntigravityDiscovery, CacheLookup, DiscoveryOptions, SchemaCache};
use agy_lazy_pinning::{validate_pinning_config, PinningEngine};
use agy_lazy_policy_lua::{validate_lua_policy_config, LuaPolicyEngine};
use agy_lazy_registry::CatalogRegistry;
use agy_lazy_router::{LazyMcpTransport, MetaToolRouter};
use agy_lazy_telemetry::JsonlTelemetrySink;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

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
        let cache_ttl_sec = discovery_cfg.schema_cache_ttl_sec;
        let cache_dir = workspace.join(DEFAULT_CACHE_REL);
        let mut discovery_opts = DiscoveryOptions {
            config: discovery_cfg,
            workspace_start_dir: Some(workspace.clone()),
            cache_dir: Some(cache_dir.clone()),
            ..DiscoveryOptions::default()
        };
        if !discovery_opts.config.include_global {
            discovery_opts.global_config_dir = None;
        }

        let discovery = AntigravityDiscovery::new(discovery_opts);
        let mut bundle = discovery.discover_sync()?;
        bundle.servers.retain(|server| !is_self_server(server));

        let default_ws_root = workspace.join(DEFAULT_CONFIG_ROOT_REL);
        let ws_adapter = AntigravityAdapter::new_with_scope(
            default_ws_root,
            &config.adapter,
            ProjectionScope::Workspace,
        );
        if let Some(inventory) = ws_adapter.load_inventory()? {
            merge_inventory_into_bundle(&mut bundle, &inventory, &cache_dir, cache_ttl_sec);
        }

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

pub fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` when `server` refers to `agy-lazy` itself so `index`, `sync`,
/// and `serve` never recursively probe or proxy themselves.
pub fn is_self_server(server: &McpServerConfig) -> bool {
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

fn merge_inventory_into_bundle(
    bundle: &mut agy_lazy_contracts::DiscoveryBundle,
    inventory: &agy_lazy_contracts::ManagedInventory,
    cache_dir: &Path,
    cache_ttl_sec: u64,
) {
    let mut seen_servers: BTreeSet<String> =
        bundle.servers.iter().map(|s| s.name.clone()).collect();
    let mut seen_skills: BTreeSet<String> = bundle.skills.iter().map(|s| s.id.clone()).collect();
    let mut seen_tools: BTreeSet<String> = bundle.mcp_tools.iter().map(|t| t.id.clone()).collect();

    let mut added_servers = Vec::new();
    for server in &inventory.servers {
        if is_self_server(server) {
            continue;
        }
        if seen_servers.insert(server.name.clone()) {
            bundle.servers.push(server.clone());
            added_servers.push(server.clone());
        }
    }

    for skill in &inventory.skills {
        if seen_skills.insert(skill.id.clone()) {
            bundle.skills.push(skill.clone());
        }
    }

    if !added_servers.is_empty() {
        let cache = SchemaCache::new(cache_dir.to_path_buf(), cache_ttl_sec);
        let now = current_unix_sec();
        for server in &added_servers {
            let cached = match cache.lookup(server, now) {
                CacheLookup::Hit(tools) | CacheLookup::Stale(tools) => tools,
                CacheLookup::Miss => continue,
            };
            for tool in cached {
                if seen_tools.insert(tool.id.clone()) {
                    bundle.mcp_tools.push(tool);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        DiscoveryBundle, ManagedInventory, McpToolDescriptor, INVENTORY_SCHEMA_VERSION,
    };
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
        };

        let mut bundle = DiscoveryBundle::default();
        merge_inventory_into_bundle(&mut bundle, &inventory, &cache_dir, 3600);

        assert_eq!(bundle.servers, vec![hidden_server]);
        assert_eq!(bundle.skills, vec![hidden_skill]);
        assert_eq!(bundle.mcp_tools, vec![cached_tool]);
    }
}
