use crate::runtime::{
    build_policy_engine, is_self_server, load_and_validate_config, AppRuntime,
    DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyError, CatalogItem, CatalogItemKind, ErrorCode, IndexSummary,
    LazyCallInput, LazyCallOutput, LazyFindInput, LazyFindKind, LazyFindOutput, LazyInspectInput,
    LazyInspectOutput, ManagedInventory, McpServerConfig, McpTransportPort, PinTier,
    ProjectionPlan, ProjectionScope, SnapshotManifest, SyncDryRunReport, TelemetryReport,
    TelemetrySinkPort, INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    current_unix_sec, discover_direct_skill_dirs, load_agy_plugin_metadata,
    read_disabled_plugins_from_config, scan_plugin_capabilities, CacheLookup, SchemaCache,
};
use agy_lazy_router::{estimate_tokens_conservative, meta_tool_definitions};
use agy_lazy_telemetry::{TelemetryCalculator, TelemetryInput};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn write_json_stdout<T: Serialize>(value: &T) -> Result<(), AgyLazyError> {
    let mut text = serde_json::to_string_pretty(value).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to serialize output JSON: {err}"),
        )
    })?;
    text.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed writing stdout: {err}"),
        )
    })?;
    out.flush().map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed flushing stdout: {err}"),
        )
    })
}

pub async fn run_index(
    app: &AppRuntime,
    server_filter: Option<String>,
    force: bool,
    allowed_servers: Option<&BTreeSet<String>>,
) -> Result<IndexSummary, AgyLazyError> {
    let targets: Vec<&McpServerConfig> = app
        .servers
        .iter()
        .filter(|server| !is_self_server(server))
        .filter(|server| allowed_servers.is_none_or(|allowed| allowed.contains(&server.name)))
        .filter(|server| {
            server_filter
                .as_deref()
                .is_none_or(|name| server.name == name)
        })
        .collect();

    if let Some(ref requested) = server_filter {
        if targets.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterNotFound,
                format!("downstream MCP server '{requested}' not found"),
            ));
        }
    }

    let ttl_sec = app
        .config
        .discovery
        .as_ref()
        .map(|d| d.schema_cache_ttl_sec)
        .unwrap_or(3600);
    let cache = SchemaCache::new(app.cache_dir(), ttl_sec);
    let now = current_unix_sec();

    let mut summary = IndexSummary::default();
    for server in targets {
        if !force && matches!(cache.lookup(server, now), CacheLookup::Hit(_)) {
            summary.skipped_fresh += 1;
            continue;
        }

        match app
            .transport
            .list_tools(server, app.config.mcp_proxy.call_timeout_ms)
            .await
        {
            Ok(tools) => {
                cache.store(server, &tools, now)?;
                summary.probed_servers += 1;
                summary.discovered_tools += tools.len();
            }
            Err(err) => {
                tracing::warn!(
                    server = %server.name,
                    error = %err,
                    "failed to index downstream MCP server"
                );
                summary.failed_servers.push(server.name.clone());
            }
        }
    }

    Ok(summary)
}

pub fn run_sync(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<SnapshotManifest, AgyLazyError> {
    let use_external_meta = config_root_override.is_none() && scope == ProjectionScope::Global;
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root.clone(), scope);
    let prev_inventory = adapter.load_inventory()?;
    let plan = build_projection_plan(
        app,
        scope,
        &config_root,
        prev_inventory.as_ref(),
        use_external_meta,
    )?;
    adapter.sync(&plan)
}

pub fn compute_proxy_server_names(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<BTreeSet<String>, AgyLazyError> {
    let use_external_meta = config_root_override.is_none() && scope == ProjectionScope::Global;
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root.clone(), scope);
    let prev_inventory = adapter.load_inventory()?;
    let plan = build_projection_plan(
        app,
        scope,
        &config_root,
        prev_inventory.as_ref(),
        use_external_meta,
    )?;
    let report = adapter.dry_run_sync(&plan)?;
    Ok(report.would_proxy_servers.into_iter().collect())
}

pub fn run_sync_dry_run(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<SyncDryRunReport, AgyLazyError> {
    let use_external_meta = config_root_override.is_none() && scope == ProjectionScope::Global;
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root.clone(), scope);
    let prev_inventory = adapter.load_inventory()?;
    let plan = build_projection_plan(
        app,
        scope,
        &config_root,
        prev_inventory.as_ref(),
        use_external_meta,
    )?;
    adapter.dry_run_sync(&plan)
}

fn build_projection_plan(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root: &Path,
    prev_inventory: Option<&ManagedInventory>,
    use_external_meta: bool,
) -> Result<ProjectionPlan, AgyLazyError> {
    let external_meta = if use_external_meta {
        load_agy_plugin_metadata()
    } else {
        std::collections::BTreeMap::new()
    };
    let plugin_capabilities = scan_plugin_capabilities(config_root, &external_meta)?;
    let vault_skill_dirs = if app.config.adapter.protection.vault_direct_skills {
        discover_direct_skill_dirs(config_root)
    } else {
        Vec::new()
    };

    let pinned_items = app.pinned_items();
    let pinned_server_names: HashSet<&str> = pinned_items
        .iter()
        .filter(|item| item.kind == CatalogItemKind::McpTool)
        .filter_map(|item| item.server_name.as_deref())
        .collect();
    let pinned_servers: Vec<McpServerConfig> = app
        .servers
        .iter()
        .filter(|server| {
            !is_self_server(server) && pinned_server_names.contains(server.name.as_str())
        })
        .cloned()
        .collect();

    let disable_plugins =
        collect_disabled_plugins(config_root, &app.servers, &pinned_items, prev_inventory);

    let baseline_static_tokens = prev_inventory
        .map(|inv| inv.baseline_static_tokens)
        .filter(|&tokens| tokens > 0)
        .unwrap_or_else(|| {
            let per_turn: u64 = app
                .catalog_items
                .iter()
                .filter(|item| item.tier != PinTier::Excluded)
                .map(|item| item.estimated_tokens)
                .fold(0u64, u64::saturating_add);
            app.config
                .telemetry
                .baseline_turns
                .max(1)
                .saturating_mul(per_turn)
        });

    let servers: Vec<McpServerConfig> = app
        .servers
        .iter()
        .filter(|server| !is_self_server(server))
        .cloned()
        .collect();

    let meta_server = app.self_mcp_server_config();
    Ok(ProjectionPlan {
        scope,
        pinned_items,
        pinned_servers,
        disable_plugins: disable_plugins.clone(),
        meta_server,
        inventory: ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope,
            baseline_static_tokens,
            servers,
            skills: app.skills.clone(),
            disabled_plugins: disable_plugins,
            vaulted_skills: prev_inventory
                .map(|inv| inv.vaulted_skills.clone())
                .unwrap_or_default(),
            vaulted_links: prev_inventory
                .map(|inv| inv.vaulted_links.clone())
                .unwrap_or_default(),
        },
        protection: app.config.adapter.protection.clone(),
        plugin_capabilities,
        protected_plugins: Vec::new(),
        whitelisted_servers: Vec::new(),
        vault_skill_dirs,
        vault_link_dirs: Vec::new(),
    })
}

pub fn run_restore(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<SnapshotManifest, AgyLazyError> {
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root, scope);
    adapter.restore()
}

fn collect_disabled_plugins(
    config_root: &Path,
    servers: &[McpServerConfig],
    pinned_items: &[CatalogItem],
    prev_inventory: Option<&ManagedInventory>,
) -> Vec<String> {
    let pre_disabled = read_disabled_plugins_from_config(config_root);
    let prev_disabled: BTreeSet<&str> = prev_inventory
        .map(|inv| inv.disabled_plugins.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let mut candidates = BTreeSet::new();
    let plugins_dir = config_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if pre_disabled.contains(name) && !prev_disabled.contains(name) {
                        continue;
                    }
                    candidates.insert(name.to_string());
                }
            }
        }
    }
    for name in prev_disabled {
        candidates.insert(name.to_string());
    }

    candidates
        .into_iter()
        .filter(|plugin| !plugin.trim().is_empty() && plugin != "agy-lazy")
        .filter(|plugin| !plugin_has_pinned_item(plugin, servers, pinned_items))
        .collect()
}

fn plugin_has_pinned_item(
    plugin: &str,
    servers: &[McpServerConfig],
    pinned_items: &[CatalogItem],
) -> bool {
    let source_suffix = format!(":plugin:{plugin}");
    let skill_prefix = format!("skill:{plugin}:");
    let plugin_servers: HashSet<&str> = servers
        .iter()
        .filter(|server| server.source.ends_with(&source_suffix))
        .map(|server| server.name.as_str())
        .collect();

    pinned_items.iter().any(|item| {
        item.source.ends_with(&source_suffix)
            || item.id.starts_with(&skill_prefix)
            || item
                .server_name
                .as_deref()
                .is_some_and(|name| plugin_servers.contains(name))
    })
}

pub fn run_find(
    app: &AppRuntime,
    query: String,
    kind: LazyFindKind,
    source: Option<String>,
    limit: u32,
    cursor: Option<String>,
) -> Result<LazyFindOutput, AgyLazyError> {
    app.router.find(LazyFindInput {
        query,
        kind,
        source,
        limit,
        cursor,
        include_schema: false,
    })
}

pub fn run_inspect(
    app: &AppRuntime,
    id: String,
    include_examples: bool,
    max_chars: usize,
) -> Result<LazyInspectOutput, AgyLazyError> {
    app.router.inspect(LazyInspectInput {
        id,
        include_examples,
        max_chars,
    })
}

pub async fn run_call(
    app: &AppRuntime,
    id: String,
    args_json: &str,
    timeout_ms: u64,
) -> Result<LazyCallOutput, AgyLazyError> {
    let parsed: Value = serde_json::from_str(args_json).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("--args must be a valid JSON object: {err}"),
        )
    })?;
    let arguments: Map<String, Value> = match parsed {
        Value::Object(map) => map,
        _ => {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                "--args must be a JSON object",
            ));
        }
    };
    Ok(app
        .router
        .call(LazyCallInput {
            id: Some(id),
            arguments: Some(arguments),
            pipeline: None,
            select: None,
            max_result_chars: None,
            timeout_ms,
        })
        .await)
}

pub fn run_report(
    app: &AppRuntime,
    turns_override: Option<u64>,
) -> Result<TelemetryReport, AgyLazyError> {
    let events = app.telemetry.load_events()?;
    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tool_tokens = estimate_tokens_conservative(&defs_json);
    let turns = turns_override.unwrap_or(app.config.telemetry.baseline_turns);

    Ok(TelemetryCalculator::build_report(&TelemetryInput {
        turns,
        meta_tool_tokens_per_turn: meta_tool_tokens,
        promote_after_searches: app.config.telemetry.promote_after_searches,
        catalog: &app.catalog_items,
        events: &events,
        generated_at: Utc::now(),
    }))
}

pub fn run_doctor(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    config_root_override: Option<PathBuf>,
) -> Value {
    let mut checks = Vec::new();
    let mut all_ok = true;

    let version = env!("CARGO_PKG_VERSION");
    let config_root =
        config_root_override.unwrap_or_else(|| workspace.join(DEFAULT_CONFIG_ROOT_REL));

    // 1. Meta-tool definition token overhead check.
    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tokens = estimate_tokens_conservative(&defs_json);
    let meta_budget_ok = defs.len() == 3 && meta_tokens < 400;
    if !meta_budget_ok {
        all_ok = false;
    }
    checks.push(json!({
        "name": "meta_tool_budget",
        "ok": meta_budget_ok,
        "tool_count": defs.len(),
        "estimated_tokens": meta_tokens,
        "limit": 400
    }));

    // 2. Config validation + Lua policy sandbox check.
    let loaded = load_and_validate_config(&workspace, explicit_config);
    let (config_ok, config_detail, lua_ok, lua_detail, custom_meta_limit) = match loaded {
        Ok(cfg) => {
            let meta_limit = cfg.config.pinning.max_meta_tool_tokens;
            let lua_res = build_policy_engine(&cfg.config.lua_policy);
            let (l_ok, l_msg) = match lua_res {
                Ok(_) => (
                    true,
                    if cfg.config.lua_policy.script_path.is_some() && cfg.config.lua_policy.enabled
                    {
                        "Lua 5.4 policy script compiled inside sandbox".to_string()
                    } else {
                        "Lua 5.4 policy disabled (no script configured)".to_string()
                    },
                ),
                Err(err) => (false, err.message),
            };
            let msg = match cfg.path {
                Some(ref p) => format!("loaded {}", p.display()),
                None => "using built-in default configuration".to_string(),
            };
            (true, msg, l_ok, l_msg, meta_limit)
        }
        Err(err) => (
            false,
            format!("{}: {}", err.code.as_str(), err.message),
            false,
            "skipped due to invalid config".to_string(),
            400,
        ),
    };
    if !config_ok || !lua_ok || meta_tokens >= custom_meta_limit {
        all_ok = false;
    }
    checks.push(json!({
        "name": "config",
        "ok": config_ok,
        "detail": config_detail
    }));
    checks.push(json!({
        "name": "lua_sandbox",
        "ok": lua_ok,
        "detail": lua_detail
    }));

    // 3. Discovery roots inspection.
    let skills_dir = config_root.join("skills");
    let mcp_config_file = config_root.join("mcp_config.json");
    checks.push(json!({
        "name": "discovery_roots",
        "ok": true,
        "workspace_exists": workspace.is_dir(),
        "config_root": config_root.display().to_string(),
        "config_root_exists": config_root.is_dir(),
        "skills_dir_exists": skills_dir.is_dir(),
        "mcp_config_exists": mcp_config_file.is_file()
    }));

    json!({
        "ok": all_ok,
        "version": version,
        "workspace": workspace.display().to_string(),
        "checks": checks
    })
}
