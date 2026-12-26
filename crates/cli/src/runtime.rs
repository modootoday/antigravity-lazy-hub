use agy_lazy_adapter::AntigravityAdapter;
use agy_lazy_contracts::{
    AgyLazyConfig, AgyLazyError, CatalogIndexPort, CatalogItem, ErrorCode, LuaPolicyConfig,
    McpServerConfig, McpTransportKind, McpTransportPort, PinTier, CONFIG_SCHEMA_VERSION,
};
use agy_lazy_discovery::{AntigravityDiscovery, DiscoveryOptions};
use agy_lazy_pinning::{validate_pinning_config, PinningEngine};
use agy_lazy_policy_lua::{validate_lua_policy_config, LuaPolicyEngine};
use agy_lazy_registry::CatalogRegistry;
use agy_lazy_router::{LazyMcpTransport, MetaToolRouter};
use agy_lazy_telemetry::JsonlTelemetrySink;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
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
    pub catalog_items: Vec<CatalogItem>,
    pub telemetry: Arc<JsonlTelemetrySink>,
    pub transport: Arc<LazyMcpTransport>,
    pub router: MetaToolRouter,
}

impl AppRuntime {
    /// Loads configuration, discovers skills/MCP configs, applies hybrid pinning +
    /// optional Lua 5.4 sandbox policy, indexes the catalog, and wires the router.
    pub fn load(
        workspace: PathBuf,
        explicit_config: Option<PathBuf>,
    ) -> Result<Self, AgyLazyError> {
        let loaded = load_and_validate_config(&workspace, explicit_config)?;
        let config = loaded.config;
        let config_path = loaded.path;

        let discovery_cfg = config.discovery.clone().unwrap_or_default();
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
        let bundle = discovery.discover_sync()?;

        let mut raw_items = Vec::with_capacity(bundle.skills.len() + bundle.mcp_tools.len());
        for skill in bundle.skills {
            raw_items.push(CatalogItem::from_skill(skill, PinTier::Lazy));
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
            bundle.servers,
            config.mcp_proxy.call_timeout_ms,
        );

        Ok(Self {
            workspace,
            config,
            config_path,
            catalog_items: outcome.items,
            telemetry,
            transport,
            router,
        })
    }

    pub fn resolve_config_root(&self, override_root: Option<PathBuf>) -> PathBuf {
        override_root.unwrap_or_else(|| self.workspace.join(DEFAULT_CONFIG_ROOT_REL))
    }

    pub fn adapter(&self, config_root: PathBuf) -> AntigravityAdapter {
        AntigravityAdapter::new(config_root, &self.config.adapter)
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
