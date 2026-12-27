use crate::runtime::{
    build_policy_engine, is_self_server, load_and_validate_config, load_raw_and_validate_config,
    resolve_oauth_auth_dir, AppRuntime, DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, AuthServerStatus, CatalogItem,
    CatalogItemKind, ErrorCode, IndexSummary, LazyCallInput, LazyCallOutput, LazyFindInput,
    LazyFindKind, LazyFindOutput, LazyInspectInput, LazyInspectOutput, ManagedInventory,
    McpServerConfig, McpTransportKind, McpTransportPort, OptimizationAction, OptimizationPlan,
    PinTier, ProjectionPlan, ProjectionScope, PromptAuditReport, PromptBudgetBreakdown,
    SnapshotManifest, SnapshotSummary, SyncDryRunReport, TelemetryReport, TelemetrySinkPort,
    TokenHogCategory, WorkspaceProfileConfig, INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    cache_scope_for_source, current_unix_ms, detect_workspace_markers, discover_direct_skill_dirs,
    discover_direct_skill_links, discover_plugin_skill_vault_targets, load_agy_plugin_metadata,
    measure_plugin_rules_bytes, read_disabled_plugins_from_config, scan_plugin_capabilities,
    CacheLookup, SchemaCache, ServerHealthStore,
};
use agy_lazy_router::{estimate_tokens_conservative, meta_tool_definitions, OAuthBroker};
use agy_lazy_telemetry::{
    OptimizationInput, PromptAuditCalculator, PromptAuditInput, TelemetryCalculator,
    TelemetryInput, TelemetryOptimizer,
};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let ignore_set: HashSet<&str> = app
        .config
        .mcp_proxy
        .ignore_servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let cb_threshold = app.config.mcp_proxy.circuit_breaker_threshold;
    let cb_cooldown_sec = app.config.mcp_proxy.circuit_breaker_cooldown_sec;
    let now_ms = current_unix_ms();

    let mut summary = IndexSummary::default();
    for server in targets {
        if ignore_set.contains(server.name.as_str()) {
            summary.skipped_ignored += 1;
            continue;
        }
        let scope = cache_scope_for_source(&server.source);
        let cache_dir = app.cache_dir_for_scope(&scope);
        let health = ServerHealthStore::new(cache_dir.clone());
        if !force {
            if let Some(open) = health.is_circuit_open(&server.name, now_ms) {
                tracing::info!(
                    server = %server.name,
                    consecutive_failures = open.consecutive_failures,
                    "skipping downstream MCP server with open circuit breaker (use --force to retry)"
                );
                summary.skipped_circuit_open += 1;
                continue;
            }
        }
        let cache = SchemaCache::new(cache_dir, ttl_sec);
        if !force
            && matches!(
                cache.lookup_scoped(server, &scope, now_ms),
                CacheLookup::Hit(_)
            )
        {
            summary.skipped_fresh += 1;
            continue;
        }

        match app
            .transport
            .list_tools(server, app.config.mcp_proxy.call_timeout_ms)
            .await
        {
            Ok(tools) => {
                cache.store_scoped(server, &scope, &tools, now_ms, None)?;
                let _ = health.record_success(&server.name);
                summary.probed_servers += 1;
                summary.discovered_tools += tools.len();
            }
            Err(err) => {
                let _ = health.record_failure(
                    &server.name,
                    &err.message,
                    now_ms,
                    cb_threshold,
                    cb_cooldown_sec,
                );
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
    let vault_link_dirs = if app.config.adapter.protection.vault_links {
        discover_direct_skill_links(config_root)
    } else {
        Vec::new()
    };

    let pre_disabled = read_disabled_plugins_from_config(config_root);
    let prev_disabled: BTreeSet<&str> = prev_inventory
        .map(|inv| inv.disabled_plugins.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let vault_plugin_skill_targets = if app.config.adapter.protection.vault_plugin_skills {
        let candidates: Vec<String> = plugin_capabilities
            .iter()
            .map(|c| c.plugin_name.clone())
            .filter(|name| {
                name != "agy-lazy"
                    && !(pre_disabled.contains(name.as_str())
                        && !prev_disabled.contains(name.as_str()))
            })
            .collect();
        discover_plugin_skill_vault_targets(
            config_root,
            &candidates,
            &app.config.adapter.protection.vault_plugin_skills_exclude,
        )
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
        vault_plugin_skill_targets,
        vault_link_dirs,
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

pub fn run_list_snapshots(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<Vec<SnapshotSummary>, AgyLazyError> {
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root, scope);
    adapter.list_snapshots()
}

pub fn run_restore_snapshot(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
    snapshot_id: &str,
) -> Result<SnapshotManifest, AgyLazyError> {
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root, scope);
    adapter.restore_snapshot(snapshot_id)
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
    include_schema: bool,
) -> Result<LazyFindOutput, AgyLazyError> {
    app.router.find(LazyFindInput {
        query,
        kind,
        source,
        limit,
        cursor,
        include_schema,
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
    id: Option<String>,
    args_json: &str,
    pipeline: Option<String>,
    select: Option<Vec<String>>,
    max_result_chars: Option<usize>,
    timeout_ms: u64,
) -> Result<LazyCallOutput, AgyLazyError> {
    let input = match (id, pipeline) {
        (None, Some(script)) => LazyCallInput {
            id: None,
            arguments: None,
            pipeline: Some(script),
            select,
            max_result_chars,
            timeout_ms,
        },
        (Some(call_id), None) => {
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
            LazyCallInput {
                id: Some(call_id),
                arguments: Some(arguments),
                pipeline: None,
                select,
                max_result_chars,
                timeout_ms,
            }
        }
        _ => {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                "call requires either <id> or --pipeline, never both or neither",
            ));
        }
    };
    Ok(app.router.call(input).await)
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

    // 4. Indexing circuit-breaker health summary (informational).
    let now_ms = current_unix_ms();
    let mut open_circuits: Vec<String> = Vec::new();
    let mut health_dirs = vec![workspace.join(crate::runtime::DEFAULT_CACHE_REL)];
    if let Some(global_root) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| PathBuf::from(h).join(".gemini").join("config"))
    {
        health_dirs.push(global_root.join(crate::runtime::DEFAULT_CACHE_REL));
    }
    for dir in health_dirs {
        for entry in ServerHealthStore::new(dir).list_unhealthy(now_ms) {
            if entry.circuit_open && !open_circuits.contains(&entry.server_name) {
                open_circuits.push(entry.server_name);
            }
        }
    }
    open_circuits.sort();
    checks.push(json!({
        "name": "server_health",
        "ok": true,
        "open_circuits": open_circuits
    }));

    json!({
        "ok": all_ok,
        "version": version,
        "workspace": workspace.display().to_string(),
        "checks": checks
    })
}

/// Computes a real Antigravity per-turn system-prompt and KV-Cache cost audit report.
pub fn run_audit(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
    turns_override: Option<u64>,
) -> Result<PromptAuditReport, AgyLazyError> {
    let config_root = app.resolve_config_root(scope, config_root_override)?;
    let adapter = app.adapter(config_root.clone(), scope);
    let inv_opt = adapter.load_inventory()?;
    let turns = turns_override
        .unwrap_or(app.config.telemetry.baseline_turns)
        .max(1);
    let now_ms = current_unix_ms();

    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tokens = estimate_tokens_conservative(&defs_json);

    let plugin_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
        .into_iter()
        .collect();
    let agy_lazy_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| inv.disabled_plugins.iter().cloned().collect())
        .unwrap_or_default();

    // All plugins that exist under config_root/plugins/.
    let mut all_plugin_names: Vec<String> = Vec::new();
    let plugins_dir = config_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    all_plugin_names.push(name.to_string());
                }
            }
        }
    }
    all_plugin_names.sort();

    // Enabled plugins currently injecting rules/ into the system prompt.
    let enabled_plugins: Vec<String> = all_plugin_names
        .iter()
        .filter(|name| !plugin_disabled.contains(name.as_str()))
        .cloned()
        .collect();
    let before_plugins: Vec<String> = all_plugin_names
        .iter()
        .filter(|name| {
            !plugin_disabled.contains(name.as_str()) || agy_lazy_disabled.contains(name.as_str())
        })
        .filter(|name| name.as_str() != "agy-lazy")
        .cloned()
        .collect();

    let active_rules = measure_plugin_rules_bytes(&config_root, &enabled_plugins);
    let before_rules = measure_plugin_rules_bytes(&config_root, &before_plugins);

    let after_rules_tokens: u64 = active_rules
        .iter()
        .map(|(_, _, b)| PromptAuditCalculator::estimate_bytes_tokens(*b))
        .fold(0u64, u64::saturating_add);
    let before_rules_tokens: u64 = before_rules
        .iter()
        .map(|(_, _, b)| PromptAuditCalculator::estimate_bytes_tokens(*b))
        .fold(0u64, u64::saturating_add);

    let mut hogs = Vec::new();
    for (pname, file_count, bytes) in &active_rules {
        if pname == "agy-lazy" {
            continue;
        }
        let tok = PromptAuditCalculator::estimate_bytes_tokens(*bytes);
        if tok > 0 {
            hogs.push(PromptAuditCalculator::hog(
                TokenHogCategory::PluginRules,
                pname.clone(),
                *file_count,
                tok,
                "active plugin rules/ injected verbatim every turn".to_string(),
            ));
        }
    }

    // Skill index tokens: before = all managed/discovered skills; after = only skills still on disk.
    let vaulted_skill_ids: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            let mut ids = BTreeSet::new();
            for v in &inv.vaulted_skills {
                let norm = v.source_rel_path.replace('\\', "/");
                if let Some(rest) = norm.strip_prefix("plugins/") {
                    if let Some(plugin) = rest.split('/').next() {
                        if norm.ends_with("/skills") {
                            ids.insert(format!("PLUGIN_ALL:{plugin}"));
                        } else {
                            ids.insert(format!("skill:{plugin}:{}", v.name));
                            if let Some(dir) = rest.split('/').nth(2) {
                                ids.insert(format!("PLUGIN_DIR:{plugin}:{dir}"));
                            }
                        }
                    }
                } else {
                    ids.insert(format!("skill:{}", v.name));
                }
            }
            ids
        })
        .unwrap_or_default();

    let scope_prefix = match scope {
        ProjectionScope::Global => "global",
        ProjectionScope::Workspace => "workspace",
    };
    let all_skills = inv_opt
        .as_ref()
        .map(|inv| inv.skills.as_slice())
        .unwrap_or(app.skills.as_slice());

    let mut before_skill_index_tokens = 0u64;
    let mut after_skill_index_tokens = 0u64;
    let mut remaining_by_plugin: std::collections::BTreeMap<String, (usize, u64)> =
        std::collections::BTreeMap::new();
    let mut remaining_direct_tokens = 0u64;
    let mut remaining_direct_count = 0usize;

    for skill in all_skills {
        let in_scope =
            skill.source == scope_prefix || skill.source.starts_with(&format!("{scope_prefix}:"));
        if !in_scope {
            continue;
        }
        let idx_tok = PromptAuditCalculator::estimate_skill_index_tokens(
            &skill.name,
            &skill.source,
            &skill.description,
        );
        let plugin_name = skill
            .source
            .strip_prefix(&format!("{scope_prefix}:plugin:"))
            .filter(|n| !n.is_empty());

        let is_pre_disabled = plugin_name
            .is_some_and(|p| plugin_disabled.contains(p) && !agy_lazy_disabled.contains(p));
        if is_pre_disabled {
            continue;
        }
        before_skill_index_tokens = before_skill_index_tokens.saturating_add(idx_tok);

        let is_disabled_now = plugin_name.is_some_and(|p| agy_lazy_disabled.contains(p));
        let is_vaulted = if let Some(p) = plugin_name {
            vaulted_skill_ids.contains(&format!("PLUGIN_ALL:{p}"))
                || vaulted_skill_ids.contains(&skill.id)
                || vaulted_skill_ids.contains(&format!("PLUGIN_DIR:{p}:{}", skill.name))
                || !config_root.join("plugins").join(p).join("skills").exists()
        } else {
            vaulted_skill_ids.contains(&skill.id)
        };

        if !is_disabled_now && !is_vaulted {
            after_skill_index_tokens = after_skill_index_tokens.saturating_add(idx_tok);
            if let Some(p) = plugin_name {
                let entry = remaining_by_plugin.entry(p.to_string()).or_insert((0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(idx_tok);
            } else {
                remaining_direct_count += 1;
                remaining_direct_tokens = remaining_direct_tokens.saturating_add(idx_tok);
            }
        }
    }

    for (pname, (cnt, tok)) in remaining_by_plugin {
        hogs.push(PromptAuditCalculator::hog(
            TokenHogCategory::PluginSkills,
            pname,
            cnt,
            tok,
            "active plugin skills still injecting index lines every turn".to_string(),
        ));
    }
    if remaining_direct_tokens > 0 {
        hogs.push(PromptAuditCalculator::hog(
            TokenHogCategory::DirectSkill,
            "skills".to_string(),
            remaining_direct_count,
            remaining_direct_tokens,
            "direct unvaulted skills injecting index lines every turn".to_string(),
        ));
    }

    // MCP schema tokens from discovered catalog (cached tool schemas).
    let mut mcp_tokens_by_server: std::collections::BTreeMap<String, (usize, u64)> =
        std::collections::BTreeMap::new();
    let mut before_mcp_tokens = 0u64;
    for item in &app.catalog_items {
        if item.kind != CatalogItemKind::McpTool {
            continue;
        }
        let in_scope =
            item.source == scope_prefix || item.source.starts_with(&format!("{scope_prefix}:"));
        if !in_scope {
            continue;
        }
        let schema_str = item
            .input_schema
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok())
            .unwrap_or_default();
        let tok = estimate_tokens_conservative(&format!(
            "{} {} {}",
            item.name, item.description, schema_str
        ));
        before_mcp_tokens = before_mcp_tokens.saturating_add(tok);
        let srv = item
            .server_name
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        let entry = mcp_tokens_by_server.entry(srv).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(tok);
    }

    // Any server still actively present in live top-level mcp_config.json (not disabled) counts toward after_mcp_tokens.
    let mut after_mcp_tokens = 0u64;
    let live_mcp_path = config_root.join("mcp_config.json");
    if let Ok(raw) = fs::read_to_string(&live_mcp_path) {
        if let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) {
            if let Some(Value::Object(servers)) = root.get("mcpServers") {
                for (name, spec) in servers {
                    if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    if let Some((cnt, tok)) = mcp_tokens_by_server.get(name) {
                        after_mcp_tokens = after_mcp_tokens.saturating_add(*tok);
                        hogs.push(PromptAuditCalculator::hog(
                            TokenHogCategory::McpServer,
                            name.clone(),
                            *cnt,
                            *tok,
                            "eagerly loaded top-level MCP server".to_string(),
                        ));
                    }
                }
            }
        }
    }

    let health_dir = match scope {
        ProjectionScope::Global => config_root.join(crate::runtime::DEFAULT_CACHE_REL),
        ProjectionScope::Workspace => app.cache_dir(),
    };
    let unhealthy_servers = ServerHealthStore::new(health_dir).list_unhealthy(now_ms);
    let mut warnings = Vec::new();
    if inv_opt.is_none() {
        warnings.push(
            "no active inventory.json found for this scope; run `agy-lazy sync` to apply projection"
                .to_string(),
        );
    }

    Ok(PromptAuditCalculator::build_report(PromptAuditInput {
        scope,
        turns,
        before_per_turn: PromptBudgetBreakdown {
            mcp_schema_tokens: before_mcp_tokens,
            skill_index_tokens: before_skill_index_tokens,
            rules_tokens: before_rules_tokens,
            meta_tool_tokens: 0,
            total_tokens: 0,
        },
        after_per_turn: PromptBudgetBreakdown {
            mcp_schema_tokens: after_mcp_tokens,
            skill_index_tokens: after_skill_index_tokens,
            rules_tokens: after_rules_tokens,
            meta_tool_tokens: meta_tokens,
            total_tokens: 0,
        },
        top_remaining_hogs: hogs,
        unhealthy_servers,
        warnings,
        generated_at: Some(Utc::now()),
    }))
}

/// Builds a session-boundary [`OptimizationPlan`] using Exponential-Decay LFU and,
/// when `apply` is `true`, updates `pinning.pinned` atomically in the config file
/// for the next session (never mutating an active MCP server).
pub fn run_optimize(
    app: &AppRuntime,
    explicit_config: Option<PathBuf>,
    apply: bool,
    half_life_days_override: Option<f64>,
) -> Result<OptimizationPlan, AgyLazyError> {
    let events = app.telemetry.load_events()?;
    let report = run_report(app, None)?;
    let protected_ids = BTreeSet::new();
    let half_life_days =
        half_life_days_override.unwrap_or(app.config.telemetry.decay_half_life_days);

    let plan = TelemetryOptimizer::build_plan(&OptimizationInput {
        catalog: &app.catalog_items,
        events: &events,
        protected_ids: &protected_ids,
        generated_at: Utc::now(),
        max_pinned_tokens: app.config.pinning.max_pinned_tokens,
        half_life_days,
        demote_after_idle_days: app.config.telemetry.demote_after_idle_days,
        promote_score_threshold: app.config.telemetry.promote_score_threshold,
        inversion_detected: report.inversion_detected,
        baseline_net_savings_ratio: report.net_savings_ratio,
    })?;

    if apply && !plan.recommendations.is_empty() {
        let mut loaded = load_raw_and_validate_config(&app.workspace, explicit_config)?;
        let target_path = loaded
            .path
            .unwrap_or_else(|| app.workspace.join(".agy-lazy").join("config.toml"));

        let demoted: BTreeSet<&str> = plan
            .recommendations
            .iter()
            .filter(|rec| rec.action == OptimizationAction::Demote)
            .map(|rec| rec.id.as_str())
            .collect();

        let mut next_pinned: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for existing in &loaded.config.pinning.pinned {
            if !demoted.contains(existing.as_str()) && seen.insert(existing.clone()) {
                next_pinned.push(existing.clone());
            }
        }
        for rec in &plan.recommendations {
            if rec.action == OptimizationAction::Promote && seen.insert(rec.id.clone()) {
                next_pinned.push(rec.id.clone());
            }
        }
        loaded.config.pinning.pinned = next_pinned;

        write_config_atomic(&target_path, &loaded.config)?;
    }

    Ok(plan)
}

/// Detects shallow workspace markers and resolves the effective domain profile(s).
pub fn run_profile_detect(app: &AppRuntime) -> Value {
    let markers = detect_workspace_markers(&app.workspace);
    let detected_profiles = derive_profiles_from_markers(&markers);
    let auto_detect = app
        .config
        .workspace_profile
        .as_ref()
        .is_none_or(|p| p.auto_detect);
    let configured_profile = app.active_profile.clone();
    let resolved_profile = configured_profile.clone().or_else(|| {
        if auto_detect {
            detected_profiles.first().cloned()
        } else {
            None
        }
    });

    json!({
        "workspace": app.workspace.display().to_string(),
        "workspace_markers": markers,
        "auto_detect": auto_detect,
        "configured_profile": configured_profile,
        "detected_profiles": detected_profiles,
        "resolved_profile": resolved_profile
    })
}

/// Writes `workspace_profile.active_profile` atomically to the workspace config file.
pub fn run_profile_set(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
    name: &str,
) -> Result<Value, AgyLazyError> {
    let normalized = name.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || !normalized
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("invalid profile name '{name}': must match [a-z0-9_-]+"),
        ));
    }

    let mut loaded = load_raw_and_validate_config(workspace, explicit_config)?;
    let target_path = loaded
        .path
        .unwrap_or_else(|| workspace.join(".agy-lazy").join("config.toml"));
    let mut profile_cfg = loaded
        .config
        .workspace_profile
        .unwrap_or_else(WorkspaceProfileConfig::default);
    profile_cfg.active_profile = Some(normalized.clone());
    loaded.config.workspace_profile = Some(profile_cfg);

    write_config_atomic(&target_path, &loaded.config)?;

    Ok(json!({
        "workspace": workspace.display().to_string(),
        "config_path": target_path.display().to_string(),
        "active_profile": normalized
    }))
}

/// Mirrors `policies/default-pinning.lua` marker-to-profile rules.
fn derive_profiles_from_markers(markers: &[String]) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for raw in markers {
        let m = raw
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string();
        if m == "cargo.toml" {
            matched.insert("rust-core".to_string());
        } else if m.starts_with("wrangler.") {
            matched.insert("cloudflare-worker".to_string());
        } else if matches!(
            m.as_str(),
            "firebase.json" | "apphosting.yaml" | ".firebaserc" | "firestore.rules"
        ) {
            matched.insert("firebase-app".to_string());
        } else if m.starts_with("build.gradle")
            || m.starts_with("settings.gradle")
            || m == "androidmanifest.xml"
        {
            matched.insert("android".to_string());
        } else if matches!(m.as_str(), ".stitch" | "design.md" | "design-tokens.json")
            || m.starts_with("figma.config.")
        {
            matched.insert("design".to_string());
        }
    }
    matched.into_iter().collect()
}

fn build_auth_broker(app: &AppRuntime) -> Result<Arc<OAuthBroker>, AgyLazyError> {
    if let Some(ref broker) = app.oauth_broker {
        return Ok(Arc::clone(broker));
    }
    let cfg = app.config.oauth_broker.clone().unwrap_or_default();
    let auth_dir = resolve_oauth_auth_dir(&app.workspace);
    Ok(Arc::new(OAuthBroker::new(auth_dir, cfg)?))
}

/// Returns secret-free `AuthServerStatus[]` for a named server or all stored servers.
pub fn run_auth_status(
    app: &AppRuntime,
    server: Option<String>,
) -> Result<Vec<AuthServerStatus>, AgyLazyError> {
    let broker = build_auth_broker(app)?;
    match server {
        Some(name) => Ok(vec![broker.status(&name)?]),
        None => broker.list_statuses(),
    }
}

/// Runs pure-Rust OAuth 2.1 + PKCE (`S256`) login, printing the authorization URL
/// to `stderr` without invoking any external browser opener crate.
pub async fn run_auth_login(
    app: &AppRuntime,
    server: &str,
    resource_url_override: Option<String>,
    client_id: Option<String>,
    scopes: Vec<String>,
) -> Result<AuthServerStatus, AgyLazyError> {
    let cfg = app.config.oauth_broker.clone().unwrap_or_default();
    if !cfg.enabled {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            "oauth_broker is disabled in configuration",
        ));
    }
    let resource_url = match resource_url_override {
        Some(url) if !url.trim().is_empty() => url,
        _ => app
            .servers
            .iter()
            .find(|s| s.name == server)
            .ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::RouterNotFound,
                    format!("MCP server '{server}' not found; pass --resource-url explicitly"),
                )
            })
            .and_then(|s| match &s.transport {
                McpTransportKind::StreamableHttp { url, .. } => Ok(url.clone()),
                McpTransportKind::Stdio { .. } => Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "MCP server '{server}' uses stdio transport; OAuth login requires Streamable HTTP or --resource-url"
                    ),
                )),
            })?,
    };

    let broker = build_auth_broker(app)?;
    broker
        .authorize_interactive(
            server,
            &resource_url,
            None,
            client_id.as_deref(),
            &scopes,
            |auth_url| {
                let _ = writeln!(
                    std::io::stderr(),
                    "Open this URL in your browser to authorize '{server}':\n{auth_url}"
                );
            },
        )
        .await
}

/// Deletes the stored OAuth token file for `server`.
pub fn run_auth_logout(app: &AppRuntime, server: &str) -> Result<Value, AgyLazyError> {
    let broker = build_auth_broker(app)?;
    let removed = broker.logout(server)?;
    Ok(json!({
        "server_name": server,
        "removed": removed
    }))
}

fn write_config_atomic(target: &Path, config: &AgyLazyConfig) -> Result<(), AgyLazyError> {
    let parent = target.parent().ok_or_else(|| {
        AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("config path '{}' has no parent directory", target.display()),
        )
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to create config dir '{}': {err}", parent.display()),
        )
    })?;

    let is_json = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let content = if is_json {
        let mut s = serde_json::to_string_pretty(config).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("failed to serialize config JSON: {err}"),
            )
        })?;
        s.push('\n');
        s
    } else {
        toml::to_string_pretty(config).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("failed to serialize config TOML: {err}"),
            )
        })?
    };

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AgyLazyError::new(ErrorCode::ConfigInvalid, "invalid config filename"))?;
    let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to create temp config '{}': {err}",
                    tmp_path.display()
                ),
            )
        })?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to write temp config '{}': {err}",
                tmp_path.display()
            ),
        ));
    }
    drop(file);

    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to replace config '{}': {err}", target.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_profiles_matches_default_lua_rules() {
        let markers = vec![
            "Cargo.toml".to_string(),
            "firebase.json".to_string(),
            "wrangler.toml".to_string(),
            "build.gradle.kts".to_string(),
            ".stitch".to_string(),
        ];
        assert_eq!(
            derive_profiles_from_markers(&markers),
            vec![
                "android",
                "cloudflare-worker",
                "design",
                "firebase-app",
                "rust-core"
            ]
        );
        assert!(derive_profiles_from_markers(&["package.json".to_string()]).is_empty());
    }

    #[test]
    fn profile_set_writes_atomically_and_rejects_invalid_name() {
        let tmp = tempfile::tempdir().unwrap();
        let err = run_profile_set(tmp.path(), None, "bad profile!").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);

        let res = run_profile_set(tmp.path(), None, "Rust-Core").unwrap();
        assert_eq!(res["active_profile"], "rust-core");

        let cfg_path = tmp.path().join(".agy-lazy").join("config.toml");
        assert!(cfg_path.is_file());
        let loaded = load_raw_and_validate_config(tmp.path(), None).unwrap();
        assert_eq!(
            loaded
                .config
                .workspace_profile
                .as_ref()
                .and_then(|p| p.active_profile.as_deref()),
            Some("rust-core")
        );
    }

    #[test]
    fn optimize_dry_run_produces_session_boundary_plan_without_mutating_config() {
        let tmp = tempfile::tempdir().unwrap();
        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();
        let plan = run_optimize(&app, None, false, Some(3.5)).unwrap();
        assert_eq!(plan.half_life_days, 3.5);
        assert_eq!(
            plan.apply_timing,
            agy_lazy_contracts::ApplyTiming::SessionBoundary
        );
        assert!(!tmp.path().join(".agy-lazy").join("config.toml").exists());
    }

    #[test]
    fn optimize_apply_updates_pinned_atomically_for_next_session() {
        use agy_lazy_contracts::TelemetryEvent;
        use chrono::Duration;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        let skill_hot = tmp.path().join(".agents").join("skills").join("hot-skill");
        let skill_stale = tmp
            .path()
            .join(".agents")
            .join("skills")
            .join("stale-skill");
        fs::create_dir_all(&skill_hot).unwrap();
        fs::create_dir_all(&skill_stale).unwrap();
        fs::write(
            skill_hot.join("SKILL.md"),
            "---\nname: hot-skill\ndescription: Frequently used skill.\n---\n\n# Hot\n",
        )
        .unwrap();
        fs::write(
            skill_stale.join("SKILL.md"),
            "---\nname: stale-skill\ndescription: Idle pinned skill.\n---\n\n# Stale\n",
        )
        .unwrap();

        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n\n[discovery]\ninclude_global = false\n\n[pinning]\ndefault_tier = \"lazy\"\npinned = [\"skill:stale-skill\"]\nexcluded = []\nmax_pinned_tokens = 2000\n",
        )
        .unwrap();

        let app = AppRuntime::load(tmp.path().to_path_buf(), None).unwrap();
        let now = Utc::now();
        // Seed old event so demotion guard opens (> 14 days span).
        app.telemetry
            .record_event(&TelemetryEvent::Call {
                timestamp: now - Duration::days(20),
                id: "skill:stale-skill".to_string(),
                latency_ms: 1,
                spawned_cold: false,
                ok: true,
            })
            .unwrap();
        for _ in 0..4 {
            app.telemetry
                .record_event(&TelemetryEvent::Call {
                    timestamp: now - Duration::hours(1),
                    id: "skill:hot-skill".to_string(),
                    latency_ms: 1,
                    spawned_cold: false,
                    ok: true,
                })
                .unwrap();
        }

        let plan = run_optimize(&app, None, true, None).unwrap();
        assert_eq!(
            plan.apply_timing,
            agy_lazy_contracts::ApplyTiming::SessionBoundary
        );
        assert!(plan.recommendations.len() >= 2);

        let updated = load_raw_and_validate_config(tmp.path(), None).unwrap();
        assert!(updated
            .config
            .pinning
            .pinned
            .contains(&"skill:hot-skill".to_string()));
        assert!(!updated
            .config
            .pinning
            .pinned
            .contains(&"skill:stale-skill".to_string()));
    }
}
