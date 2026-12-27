use crate::runtime::{
    build_policy_engine, is_self_server, load_and_validate_config, load_raw_and_validate_config,
    resolve_oauth_auth_dir, AppRuntime, DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, AuthServerStatus, CatalogItem,
    CatalogItemKind, ErrorCode, IndexSummary, LazyCallInput, LazyCallOutput, LazyFindInput,
    LazyFindKind, LazyFindOutput, LazyInspectInput, LazyInspectOutput, ManagedInventory,
    McpServerConfig, McpTransportKind, McpTransportPort, OptimizationAction, OptimizationPlan,
    PinTier, ProjectionPlan, ProjectionScope, SnapshotManifest, SnapshotSummary, SyncDryRunReport,
    TelemetryReport, TelemetrySinkPort, WorkspaceProfileConfig, INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    cache_scope_for_source, current_unix_ms, detect_workspace_markers, discover_direct_skill_dirs,
    discover_direct_skill_links, load_agy_plugin_metadata, read_disabled_plugins_from_config,
    scan_plugin_capabilities, CacheLookup, SchemaCache,
};
use agy_lazy_router::{estimate_tokens_conservative, meta_tool_definitions, OAuthBroker};
use agy_lazy_telemetry::{
    OptimizationInput, TelemetryCalculator, TelemetryInput, TelemetryOptimizer,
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
    let now_ms = current_unix_ms();

    let mut summary = IndexSummary::default();
    for server in targets {
        let scope = cache_scope_for_source(&server.source);
        let cache = SchemaCache::new(app.cache_dir_for_scope(&scope), ttl_sec);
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
    let vault_link_dirs = if app.config.adapter.protection.vault_links {
        discover_direct_skill_links(config_root)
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

    json!({
        "ok": all_ok,
        "version": version,
        "workspace": workspace.display().to_string(),
        "checks": checks
    })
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
