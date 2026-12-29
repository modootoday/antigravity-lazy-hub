use crate::runtime::{
    build_policy_engine, default_global_config_dir, default_global_config_path,
    default_workspace_config_path, load_and_validate_config, load_single_config_file,
    plugin_name_key, resolve_oauth_auth_dir, resolve_telemetry_path_for_scope, AppRuntime,
    DEFAULT_CACHE_REL, DEFAULT_CONFIG_ROOT_REL, DEFAULT_OFFLOAD_REL,
};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyConfig, AgyLazyError, AuthServerStatus, CatalogItem,
    CatalogItemKind, ErrorCode, IndexSummary, LazyCallInput, LazyCallOutput, LazyFindInput,
    LazyFindKind, LazyFindOutput, LazyInspectInput, LazyInspectOutput, ManagedInventory,
    McpServerConfig, McpTransportKind, McpTransportPort, OptimizationAction, OptimizationPlan,
    PinTier, ProjectionPlan, ProjectionScope, PromptAuditReport, PromptBudgetBreakdown,
    ProtectionReason, SnapshotManifest, SnapshotSummary, SyncDryRunReport, TelemetryReport,
    TokenHogCategory, WorkspaceProfileConfig, INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    cache_entry_key, cache_scope_for_source, current_unix_ms, detect_workspace_markers,
    discover_direct_skill_dirs, discover_direct_skill_links, discover_plugin_mcp_proxy_targets,
    discover_plugin_rule_demote_targets, discover_plugin_skill_vault_targets,
    is_plugin_manifest_disabled, is_self_server, load_agy_plugin_metadata,
    measure_plugin_rules_bytes, measure_plugin_rules_files, measure_rule_file_effective_bytes,
    parse_mcp_config_detailed, parse_skill_markdown, prune_orphaned_cache_files,
    read_disabled_plugins_from_config, scan_plugin_capabilities,
    strip_partial_auth_overlay_entries_json, AntigravityDiscovery, CacheLookup, DiscoveryOptions,
    SchemaCache, ServerHealthStore, INDEX_STAMP_FILENAME, PLUGIN_MCP_CONFIG_CANDIDATES,
    SERVER_HEALTH_FILENAME,
};
use agy_lazy_router::{estimate_tokens_conservative, meta_tool_definitions, OAuthBroker};
use agy_lazy_telemetry::{
    JsonlTelemetrySink, OptimizationInput, PromptAuditCalculator, PromptAuditInput,
    TelemetryCalculator, TelemetryInput, TelemetryOptimizer,
};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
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
    config_root_override: Option<&Path>,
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
    let mut last_err_msg: Option<String> = None;
    for server in targets {
        if ignore_set.contains(server.name.as_str()) {
            summary.skipped_ignored += 1;
            continue;
        }
        let scope = cache_scope_for_source(&server.source);
        let cache_dir = if let Some(override_root) = config_root_override {
            override_root.join(DEFAULT_CACHE_REL)
        } else {
            app.cache_dir_for_scope(&scope)
        };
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
                last_err_msg = Some(err.message);
                summary.failed_servers.push(server.name.clone());
            }
        }
    }

    if let Some(ref requested) = server_filter {
        if !summary.failed_servers.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::RouterTransportError,
                format!(
                    "failed to index downstream MCP server '{requested}': {}",
                    last_err_msg.unwrap_or_else(|| "probe failed".to_string())
                ),
            ));
        }
    }

    Ok(summary)
}

pub(crate) fn ensure_workspace_trusted_for_sync(
    app: &AppRuntime,
    scope: ProjectionScope,
) -> Result<(), AgyLazyError> {
    if scope == ProjectionScope::Workspace && !app.workspace_trusted {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "refusing to run workspace sync in untrusted workspace '{}'; run `agy-lazy trust --workspace \"{}\"` first",
                app.workspace.display(),
                app.workspace.display()
            ),
        ));
    }
    Ok(())
}

pub fn run_sync(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<SnapshotManifest, AgyLazyError> {
    ensure_workspace_trusted_for_sync(app, scope)?;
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

pub fn run_sync_dry_run(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<SyncDryRunReport, AgyLazyError> {
    ensure_workspace_trusted_for_sync(app, scope)?;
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

/// Computes the exact set of downstream MCP server names eligible for live `tools/list`
/// probing during `sync --index` (reconciled with `evaluate_protection` and sub-plugin proxy policy).
pub fn compute_sync_index_allowed_servers(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<BTreeSet<String>, AgyLazyError> {
    ensure_workspace_trusted_for_sync(app, scope)?;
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
    let protection = agy_lazy_adapter::evaluate_protection(&plan);

    let mut allowed: BTreeSet<String> = plan
        .inventory
        .servers
        .iter()
        .filter(|server| !protection.keep_server_names.contains(&server.name))
        .map(|server| server.name.clone())
        .collect();

    if plan.protection.proxy_plugin_mcp_servers {
        let scope_prefix = match scope {
            ProjectionScope::Global => "global",
            ProjectionScope::Workspace => "workspace",
        };
        let pre_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
            .into_iter()
            .map(|s| plugin_name_key(&s))
            .collect();
        let prev_disabled: BTreeSet<String> = prev_inventory
            .as_ref()
            .map(|inv| {
                inv.disabled_plugins
                    .iter()
                    .map(|s| plugin_name_key(s))
                    .collect()
            })
            .unwrap_or_default();
        let disabled_by_sync: BTreeSet<String> = protection
            .disable_plugins
            .iter()
            .map(|s| plugin_name_key(s))
            .collect();
        let protected_plugin_blocklist: BTreeSet<String> =
            protected_plugin_blocklist_from_eval(&protection)
                .into_iter()
                .map(|s| plugin_name_key(&s))
                .collect();
        let active_candidates: Vec<String> = plan
            .plugin_capabilities
            .iter()
            .map(|c| c.plugin_name.clone())
            .filter(|name| {
                let key = plugin_name_key(name);
                !name.eq_ignore_ascii_case("agy-lazy")
                    && !protected_plugin_blocklist.contains(&key)
                    && !(pre_disabled.contains(&key) && !prev_disabled.contains(&key))
            })
            .collect();

        let mut keep_servers: BTreeSet<String> = plan
            .pinned_servers
            .iter()
            .map(|s| s.name.clone())
            .chain(plan.protection.protected_servers.iter().cloned())
            .chain(
                plan.plugin_capabilities
                    .iter()
                    .flat_map(|cap| cap.oauth_managed_servers.iter().cloned()),
            )
            .collect();
        keep_servers.insert("agy-lazy".to_string());

        let plugins_with_auth = collect_plugins_with_auth(&config_root, &active_candidates);
        let prev_inv_servers = prev_inventory
            .as_ref()
            .map(|inv| inv.servers.as_slice())
            .unwrap_or(&[]);
        let all_scoped_servers: BTreeSet<String> = plan
            .inventory
            .servers
            .iter()
            .chain(prev_inv_servers.iter())
            .map(|s| s.name.clone())
            .collect();

        let targets = discover_plugin_mcp_proxy_targets(
            &config_root,
            scope_prefix,
            &active_candidates,
            &plan.protection.proxy_plugin_mcp_exclude,
            &all_scoped_servers,
            &keep_servers,
            &plugins_with_auth,
            prev_inv_servers,
        );
        for target in targets {
            if disabled_by_sync.contains(&plugin_name_key(&target.plugin_name)) {
                continue;
            }
            for srv in target.server_names {
                allowed.insert(srv);
            }
        }
    }

    Ok(allowed)
}

fn protected_plugin_blocklist_from_eval(
    protection: &agy_lazy_adapter::ProtectionEvaluation,
) -> BTreeSet<String> {
    protection
        .protected_plugins
        .iter()
        .filter(|rec| {
            rec.reasons.iter().any(|r| {
                matches!(
                    r,
                    ProtectionReason::SelfPlugin
                        | ProtectionReason::ExplicitPluginAllowlist
                        | ProtectionReason::OfficialMarketplace
                )
            })
        })
        .map(|rec| rec.plugin_name.clone())
        .collect()
}

fn collect_plugins_with_auth(config_root: &Path, active_candidates: &[String]) -> BTreeSet<String> {
    active_candidates
        .iter()
        .filter(|name| {
            let pdir = config_root.join("plugins").join(name);
            pdir.join("auth.json").is_file()
                || pdir.join(".antigravity-plugin/auth.json").is_file()
                || pdir.join("remote_auth.json").is_file()
                || pdir.join(".antigravity-plugin/remote_auth.json").is_file()
        })
        .cloned()
        .collect()
}

fn source_matches_scope(source: &str, scope: ProjectionScope) -> bool {
    let scope_prefix = match scope {
        ProjectionScope::Global => "global",
        ProjectionScope::Workspace => "workspace",
    };
    if source == scope_prefix || source.starts_with(&format!("{scope_prefix}:")) {
        return true;
    }
    if scope == ProjectionScope::Workspace && (source == "extra" || source.starts_with("extra:")) {
        return true;
    }
    false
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
        discover_direct_skill_dirs(
            config_root,
            app.config.adapter.protection.protect_executable_skills,
        )
    } else {
        Vec::new()
    };
    let vault_link_dirs = if app.config.adapter.protection.vault_links {
        discover_direct_skill_links(config_root)
    } else {
        Vec::new()
    };

    let pre_disabled: BTreeSet<String> = read_disabled_plugins_from_config(config_root)
        .into_iter()
        .map(|s| plugin_name_key(&s))
        .collect();
    let prev_disabled: BTreeSet<String> = prev_inventory
        .map(|inv| {
            inv.disabled_plugins
                .iter()
                .map(|s| plugin_name_key(s))
                .collect()
        })
        .unwrap_or_default();
    let active_candidates: Vec<String> = plugin_capabilities
        .iter()
        .map(|c| c.plugin_name.clone())
        .filter(|name| {
            let key = plugin_name_key(name);
            !name.eq_ignore_ascii_case("agy-lazy")
                && !(pre_disabled.contains(&key) && !prev_disabled.contains(&key))
        })
        .collect();
    let vault_plugin_skill_targets = if app.config.adapter.protection.vault_plugin_skills {
        discover_plugin_skill_vault_targets(
            config_root,
            &active_candidates,
            &app.config.adapter.protection.vault_plugin_skills_exclude,
            app.config.adapter.protection.protect_executable_skills,
        )
    } else {
        Vec::new()
    };

    let servers: Vec<McpServerConfig> = app
        .servers
        .iter()
        .filter(|server| !is_self_server(server) && source_matches_scope(&server.source, scope))
        .cloned()
        .collect();
    let skills: Vec<agy_lazy_contracts::SkillDescriptor> = app
        .skills
        .iter()
        .filter(|skill| source_matches_scope(&skill.source, scope))
        .cloned()
        .collect();

    let pinned_items: Vec<CatalogItem> = app
        .pinned_items()
        .into_iter()
        .filter(|item| source_matches_scope(&item.source, scope))
        .collect();
    let pinned_server_names: HashSet<&str> = pinned_items
        .iter()
        .filter(|item| item.kind == CatalogItemKind::McpTool)
        .filter_map(|item| item.server_name.as_deref())
        .collect();
    let pinned_servers: Vec<McpServerConfig> = servers
        .iter()
        .filter(|server| pinned_server_names.contains(server.name.as_str()))
        .cloned()
        .collect();

    let disable_plugins =
        collect_disabled_plugins(config_root, &servers, &pinned_items, prev_inventory);

    // RC10: Discover always_on plugin rules for reversible `trigger: model_decision` demotion
    // and verified-indexable sub-plugin MCP servers for reversible proxying.
    let demote_plugin_rule_targets = if app.config.adapter.protection.demote_plugin_rules {
        discover_plugin_rule_demote_targets(
            config_root,
            &active_candidates,
            &app.config.adapter.protection.demote_plugin_rules_exclude,
        )
    } else {
        Vec::new()
    };

    let scope_prefix = match scope {
        ProjectionScope::Global => "global",
        ProjectionScope::Workspace => "workspace",
    };
    let verified_cached_servers: BTreeSet<String> = app
        .catalog_items
        .iter()
        .filter(|item| item.kind == CatalogItemKind::McpTool)
        .filter(|item| source_matches_scope(&item.source, scope))
        .filter_map(|item| item.server_name.clone())
        .collect();
    let mut keep_servers: BTreeSet<String> = pinned_servers
        .iter()
        .map(|s| s.name.clone())
        .chain(
            app.config
                .adapter
                .protection
                .protected_servers
                .iter()
                .cloned(),
        )
        .chain(
            plugin_capabilities
                .iter()
                .flat_map(|cap| cap.oauth_managed_servers.iter().cloned()),
        )
        .collect();
    keep_servers.insert("agy-lazy".to_string());
    let baseline_static_tokens = prev_inventory
        .map(|inv| inv.baseline_static_tokens)
        .filter(|&tokens| tokens > 0)
        .unwrap_or_else(|| {
            let per_turn: u64 = app
                .catalog_items
                .iter()
                .filter(|item| {
                    item.tier != PinTier::Excluded && source_matches_scope(&item.source, scope)
                })
                .map(|item| item.estimated_tokens)
                .fold(0u64, u64::saturating_add);
            app.config
                .telemetry
                .baseline_turns
                .max(1)
                .saturating_mul(per_turn)
        });

    let meta_server = app.self_mcp_server_config();
    let mut plan = ProjectionPlan {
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
            skills,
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
        demote_plugin_rule_targets,
        proxy_plugin_mcp_targets: Vec::new(),
        vault_link_dirs,
    };

    if app.config.adapter.protection.proxy_plugin_mcp_servers {
        let protection_eval = agy_lazy_adapter::evaluate_protection(&plan);
        let protected_plugin_blocklist: BTreeSet<String> =
            protected_plugin_blocklist_from_eval(&protection_eval)
                .into_iter()
                .map(|s| plugin_name_key(&s))
                .collect();
        let proxy_active_candidates: Vec<String> = active_candidates
            .into_iter()
            .filter(|name| !protected_plugin_blocklist.contains(&plugin_name_key(name)))
            .collect();
        let plugins_with_auth = collect_plugins_with_auth(config_root, &proxy_active_candidates);
        let prev_inv_servers = prev_inventory
            .map(|inv| inv.servers.as_slice())
            .unwrap_or(&[]);
        plan.proxy_plugin_mcp_targets = discover_plugin_mcp_proxy_targets(
            config_root,
            scope_prefix,
            &proxy_active_candidates,
            &app.config.adapter.protection.proxy_plugin_mcp_exclude,
            &verified_cached_servers,
            &keep_servers,
            &plugins_with_auth,
            prev_inv_servers,
        );
    }

    Ok(plan)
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
    let pre_disabled: BTreeSet<String> = read_disabled_plugins_from_config(config_root)
        .into_iter()
        .map(|s| plugin_name_key(&s))
        .collect();
    let prev_disabled_names: Vec<&str> = prev_inventory
        .map(|inv| inv.disabled_plugins.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let prev_disabled_keys: BTreeSet<String> = prev_disabled_names
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();

    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    let plugins_dir = config_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let key = plugin_name_key(name);
                if pre_disabled.contains(&key) && !prev_disabled_keys.contains(&key) {
                    continue;
                }
                if is_plugin_manifest_disabled(&path) {
                    continue;
                }
                candidates.entry(key).or_insert_with(|| name.to_string());
            }
        }
    }
    for name in prev_disabled_names {
        let key = plugin_name_key(name);
        if let Ok(meta) = fs::symlink_metadata(plugins_dir.join(name)) {
            if is_symlink_or_reparse(&meta) {
                continue;
            }
        }
        candidates.entry(key).or_insert_with(|| name.to_string());
    }

    candidates
        .into_values()
        .filter(|plugin| !plugin.trim().is_empty() && !plugin.eq_ignore_ascii_case("agy-lazy"))
        .filter(|plugin| !plugin_has_pinned_item(plugin, servers, pinned_items))
        .collect()
}

fn plugin_has_pinned_item(
    plugin: &str,
    servers: &[McpServerConfig],
    pinned_items: &[CatalogItem],
) -> bool {
    let p_key = plugin_name_key(plugin);
    let source_suffix = format!(":plugin:{p_key}");
    let skill_prefix = format!("skill:{p_key}:");
    let plugin_servers: HashSet<&str> = servers
        .iter()
        .filter(|server| plugin_name_key(&server.source).ends_with(&source_suffix))
        .map(|server| server.name.as_str())
        .collect();

    pinned_items.iter().any(|item| {
        plugin_name_key(&item.source).ends_with(&source_suffix)
            || plugin_name_key(&item.id).starts_with(&skill_prefix)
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
    resource: Option<String>,
) -> Result<LazyInspectOutput, AgyLazyError> {
    app.router.inspect(LazyInspectInput {
        id,
        include_examples,
        max_chars,
        resource,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_call(
    app: &AppRuntime,
    id: Option<String>,
    args_json: &str,
    cwd: Option<String>,
    pipeline: Option<String>,
    select: Option<Vec<String>>,
    max_result_chars: Option<usize>,
    timeout_ms: u64,
) -> Result<LazyCallOutput, AgyLazyError> {
    let input = match (id, pipeline) {
        (None, Some(script)) => LazyCallInput {
            id: None,
            arguments: None,
            cwd,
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
                cwd,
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
    scope: ProjectionScope,
) -> Result<TelemetryReport, AgyLazyError> {
    let (events, _skipped) = app.telemetry_for_scope(scope).load_events_lenient()?;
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

/// Summary JSON emitted by `agy-lazy gc`.
#[derive(Debug, Clone, Serialize)]
pub struct GcReport {
    pub scope: String,
    pub dry_run: bool,
    pub adapter: agy_lazy_adapter::AdapterGcReport,
    pub offload_files_pruned: usize,
    pub offload_bytes_reclaimed: u64,
    pub cache_files_pruned: usize,
    pub health_entries_pruned: usize,
    pub telemetry_compacted: bool,
}

/// Reclaims expired snapshots/backups/blobs, offloads, orphaned schema cache files,
/// stale server health entries, and oversized telemetry JSONL logs.
pub fn run_gc(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
    dry_run: bool,
) -> Result<GcReport, AgyLazyError> {
    if scope == ProjectionScope::Workspace && !app.workspace_trusted {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "refusing to run workspace garbage collection in untrusted workspace '{}'; run `agy-lazy trust --workspace \"{}\"` first",
                app.workspace.display(),
                app.workspace.display()
            ),
        ));
    }
    let storage = app.config.storage.clone().unwrap_or_default();
    let config_root = app.resolve_config_root(scope, config_root_override.clone())?;
    let adapter = app.adapter(config_root.clone(), scope);
    let adapter_report = adapter.gc_storage(storage.history_max_snapshots, dry_run)?;

    let offload_dir = match scope {
        ProjectionScope::Global => {
            if config_root_override.is_none() && app.offload_dir_is_global {
                app.offload_dir.clone()
            } else {
                config_root.join(DEFAULT_OFFLOAD_REL)
            }
        }
        ProjectionScope::Workspace => {
            if app.offload_dir_is_global {
                app.workspace.join(DEFAULT_OFFLOAD_REL)
            } else {
                app.offload_dir.clone()
            }
        }
    };
    let (offload_files_pruned, offload_bytes_reclaimed) = sweep_offload_dir(
        &offload_dir,
        storage.offload_ttl_hours,
        storage.offload_max_bytes,
        dry_run,
    )?;

    let cache_dir = if let Some(override_root) = config_root_override {
        override_root.join(DEFAULT_CACHE_REL)
    } else {
        match scope {
            ProjectionScope::Global => config_root.join(DEFAULT_CACHE_REL),
            ProjectionScope::Workspace => app.cache_dir(),
        }
    };
    let mut valid_keys: BTreeSet<String> = BTreeSet::new();
    let mut known_servers: BTreeSet<String> = BTreeSet::new();
    for server in &app.servers {
        if source_matches_scope(&server.source, scope) {
            let cs = cache_scope_for_source(&server.source);
            valid_keys.insert(cache_entry_key(&cs, &server.name));
            known_servers.insert(server.name.clone());
        }
    }
    // If the caller passed an AppRuntime that included workspace discovery while GCing
    // global scope, union active global-only servers so a same-named workspace server
    // can never shadow a live global server and cause its cache/health files to be pruned.
    if scope == ProjectionScope::Global && app.include_workspace {
        let mut g_cfg = app.config.discovery.clone().unwrap_or_default();
        g_cfg.include_workspace = false;
        g_cfg.include_global = true;
        g_cfg.extra_mcp_configs.clear();
        g_cfg.extra_skill_dirs.clear();
        let g_opts = DiscoveryOptions {
            config: g_cfg,
            global_config_dir: Some(config_root.clone()),
            global_cache_dir: Some(cache_dir.clone()),
            ..DiscoveryOptions::default()
        };
        let g_inv = adapter.load_inventory()?;
        let g_bundle = AntigravityDiscovery::new(g_opts).discover_with_inventory(g_inv.as_ref())?;
        for server in g_bundle.servers {
            if !is_self_server(&server) && source_matches_scope(&server.source, scope) {
                let cs = cache_scope_for_source(&server.source);
                valid_keys.insert(cache_entry_key(&cs, &server.name));
                known_servers.insert(server.name);
            }
        }
    }

    let cache_files_pruned = if dry_run {
        count_orphaned_cache_files(&cache_dir, &valid_keys)
    } else {
        prune_orphaned_cache_files(&cache_dir, &valid_keys)?
    };
    let health = ServerHealthStore::new(cache_dir);
    let health_entries_pruned = if dry_run {
        let now_ms = current_unix_ms();
        health
            .list_unhealthy(now_ms)
            .into_iter()
            .filter(|e| !known_servers.contains(&e.server_name))
            .count()
    } else {
        health.prune_stale_servers(&known_servers)?
    };

    let sink = app.telemetry_for_scope(scope);
    let telemetry_compacted = if dry_run {
        fs::metadata(sink.path())
            .map(|m| m.len() > storage.telemetry_max_bytes)
            .unwrap_or(false)
    } else {
        sink.compact_if_oversized(storage.telemetry_max_bytes)?
    };

    Ok(GcReport {
        scope: scope.as_str().to_string(),
        dry_run,
        adapter: adapter_report,
        offload_files_pruned,
        offload_bytes_reclaimed,
        cache_files_pruned,
        health_entries_pruned,
        telemetry_compacted,
    })
}

fn count_orphaned_cache_files(cache_dir: &Path, valid_keys: &BTreeSet<String>) -> usize {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == SERVER_HEALTH_FILENAME || name == INDEX_STAMP_FILENAME || name.starts_with('.') {
            continue;
        }
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            continue;
        }
        if !valid_keys.contains(stem) {
            count += 1;
        }
    }
    count
}

fn sweep_offload_dir(
    offload_dir: &Path,
    ttl_hours: u64,
    max_bytes: u64,
    dry_run: bool,
) -> Result<(usize, u64), AgyLazyError> {
    match fs::symlink_metadata(offload_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(AgyLazyError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "refusing to sweep offload dir '{}': path is a symlink, reparse point, or not a directory",
                        offload_dir.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to inspect offload dir '{}': {err}",
                    offload_dir.display()
                ),
            ));
        }
    }
    let now = std::time::SystemTime::now();
    let ttl = std::time::Duration::from_secs(ttl_hours.saturating_mul(3600));
    let mut survivors: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut to_remove: Vec<(PathBuf, u64)> = Vec::new();

    let entries = fs::read_dir(offload_dir).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!(
                "failed to read offload dir '{}': {err}",
                offload_dir.display()
            ),
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterIoError,
                format!(
                    "failed to iterate offload dir '{}': {err}",
                    offload_dir.display()
                ),
            )
        })?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let size = meta.len();
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let expired = now.duration_since(modified).is_ok_and(|age| age > ttl);
        if expired {
            to_remove.push((path, size));
        } else {
            survivors.push((path, size, modified));
        }
    }

    survivors.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    let mut total_bytes: u64 = survivors
        .iter()
        .map(|(_, sz, _)| *sz)
        .fold(0u64, u64::saturating_add);
    for (path, size, _) in survivors {
        if total_bytes <= max_bytes {
            break;
        }
        total_bytes = total_bytes.saturating_sub(size);
        to_remove.push((path, size));
    }

    let mut pruned = 0usize;
    let mut reclaimed = 0u64;
    for (path, size) in to_remove {
        if !dry_run {
            fs::remove_file(&path).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterIoError,
                    format!("failed to remove offload file '{}': {err}", path.display()),
                )
            })?;
        }
        pruned += 1;
        reclaimed = reclaimed.saturating_add(size);
    }

    Ok((pruned, reclaimed))
}

pub fn run_doctor(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Value {
    let mut checks = Vec::new();
    let mut all_ok = true;

    let version = env!("CARGO_PKG_VERSION");
    let config_root = config_root_override
        .or_else(|| match scope {
            ProjectionScope::Global => default_global_config_dir(),
            ProjectionScope::Workspace => Some(workspace.join(DEFAULT_CONFIG_ROOT_REL)),
        })
        .unwrap_or_else(|| workspace.join(DEFAULT_CONFIG_ROOT_REL));

    // 1. Config validation + Lua policy sandbox check.
    let loaded = load_and_validate_config(&workspace, explicit_config);
    let (
        config_ok,
        config_detail,
        lua_ok,
        lua_detail,
        custom_meta_limit,
        adapter_cfg,
        telemetry_log_path,
    ) = match loaded {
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
            (
                true,
                msg,
                l_ok,
                l_msg,
                meta_limit,
                cfg.config.adapter,
                cfg.config.telemetry.log_path,
            )
        }
        Err(err) => (
            false,
            format!("{}: {}", err.code.as_str(), err.message),
            false,
            "skipped due to invalid config".to_string(),
            400,
            agy_lazy_contracts::AdapterConfig::default(),
            None,
        ),
    };
    if !config_ok || !lua_ok {
        all_ok = false;
    }

    // 2. Meta-tool definition token overhead check (using configured limit).
    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tokens = estimate_tokens_conservative(&defs_json);
    let meta_budget_ok = defs.len() == 3 && meta_tokens < custom_meta_limit;
    if !meta_budget_ok {
        all_ok = false;
    }
    checks.push(json!({
        "name": "meta_tool_budget",
        "ok": meta_budget_ok,
        "tool_count": defs.len(),
        "estimated_tokens": meta_tokens,
        "limit": custom_meta_limit
    }));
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
        "scope": scope.as_str(),
        "workspace_exists": workspace.is_dir(),
        "config_root": config_root.display().to_string(),
        "config_root_exists": config_root.is_dir(),
        "skills_dir_exists": skills_dir.is_dir(),
        "mcp_config_exists": mcp_config_file.is_file()
    }));

    // 4. Snapshot & vault SHA-256 integrity verification (when snapshot.json exists),
    // plus orphaned/malformed inventory.json validation.
    let adapter = agy_lazy_adapter::AntigravityAdapter::new_with_scope(
        config_root.clone(),
        &adapter_cfg,
        scope,
    );
    match adapter.verify_snapshot_integrity() {
        Ok((entries, vault_entries, vault_links)) => {
            let snap_exists = adapter
                .snapshot_dir()
                .join(agy_lazy_adapter::SNAPSHOT_MANIFEST_FILENAME)
                .is_file();
            let inv_exists = adapter
                .snapshot_dir()
                .join(agy_lazy_adapter::INVENTORY_FILENAME)
                .exists();
            match adapter.load_inventory() {
                Ok(_) if inv_exists && !snap_exists => {
                    all_ok = false;
                    checks.push(json!({
                        "name": "snapshot_integrity",
                        "ok": false,
                        "error": format!(
                            "{}: active inventory.json exists without snapshot.json; refusing to overwrite baseline",
                            ErrorCode::AdapterSnapshotInvalid.as_str()
                        )
                    }));
                }
                Ok(_) => {
                    checks.push(json!({
                        "name": "snapshot_integrity",
                        "ok": true,
                        "entries": entries,
                        "vault_entries": vault_entries,
                        "vault_links": vault_links
                    }));
                }
                Err(err) => {
                    all_ok = false;
                    checks.push(json!({
                        "name": "snapshot_integrity",
                        "ok": false,
                        "error": format!("{}: {}", err.code.as_str(), err.message)
                    }));
                }
            }
        }
        Err(err) => {
            all_ok = false;
            checks.push(json!({
                "name": "snapshot_integrity",
                "ok": false,
                "error": format!("{}: {}", err.code.as_str(), err.message)
            }));
        }
    }

    // 5. Indexing circuit-breaker health summary (informational).
    let now_ms = current_unix_ms();
    let mut open_circuits: Vec<String> = Vec::new();
    let mut health_dirs = vec![workspace.join(DEFAULT_CACHE_REL)];
    let global_health_root = if scope == ProjectionScope::Global {
        Some(config_root.clone())
    } else {
        default_global_config_dir()
    };
    if let Some(global_root) = global_health_root {
        let g_cache = global_root.join(DEFAULT_CACHE_REL);
        if !health_dirs.contains(&g_cache) {
            health_dirs.push(g_cache);
        }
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

    // 6. Telemetry log health check (size, valid events, skipped corrupt lines).
    let telemetry_path = resolve_telemetry_path_for_scope(&workspace, &telemetry_log_path, scope);
    let telemetry_exists = telemetry_path.is_file();
    let telemetry_size = fs::metadata(&telemetry_path).map(|m| m.len()).unwrap_or(0);
    let telemetry_check = if telemetry_exists {
        match JsonlTelemetrySink::new(telemetry_path.clone()).load_events_lenient() {
            Ok((events, skipped)) => json!({
                "name": "telemetry",
                "ok": true,
                "path": telemetry_path.display().to_string(),
                "exists": true,
                "size_bytes": telemetry_size,
                "event_count": events.len(),
                "skipped_corrupt_lines": skipped
            }),
            Err(err) => json!({
                "name": "telemetry",
                "ok": false,
                "path": telemetry_path.display().to_string(),
                "exists": true,
                "size_bytes": telemetry_size,
                "event_count": 0,
                "skipped_corrupt_lines": 0,
                "error": format!("{}: {}", err.code.as_str(), err.message)
            }),
        }
    } else {
        json!({
            "name": "telemetry",
            "ok": true,
            "path": telemetry_path.display().to_string(),
            "exists": false,
            "size_bytes": 0,
            "event_count": 0,
            "skipped_corrupt_lines": 0
        })
    };
    if telemetry_check.get("ok").and_then(Value::as_bool) == Some(false) {
        all_ok = false;
    }
    checks.push(telemetry_check);

    // 7. Installed Antigravity plugin version skew check against current CLI binary version.
    let global_config_root = if scope == ProjectionScope::Global {
        Some(config_root.clone())
    } else {
        default_global_config_dir()
    };
    let skew_check = match global_config_root
        .as_deref()
        .map(|root| root.join("plugins").join("agy-lazy"))
        .map(|plugin_dir| crate::upgrade::read_installed_plugin_version(&plugin_dir))
    {
        None | Some(Ok(None)) => json!({
            "name": "plugin_version_skew",
            "ok": true,
            "binary_version": version,
            "plugin_version": null,
            "skew_detected": false
        }),
        Some(Ok(Some(plugin_version))) => {
            let skew_detected = plugin_version != version;
            if skew_detected {
                all_ok = false;
                json!({
                    "name": "plugin_version_skew",
                    "ok": false,
                    "binary_version": version,
                    "plugin_version": plugin_version,
                    "skew_detected": true,
                    "hint": "run 'agy-lazy upgrade' to align binary and plugin versions"
                })
            } else {
                json!({
                    "name": "plugin_version_skew",
                    "ok": true,
                    "binary_version": version,
                    "plugin_version": plugin_version,
                    "skew_detected": false
                })
            }
        }
        Some(Err(err)) => {
            all_ok = false;
            json!({
                "name": "plugin_version_skew",
                "ok": false,
                "binary_version": version,
                "plugin_version": null,
                "skew_detected": true,
                "error": err,
                "hint": "run 'agy-lazy upgrade' to align binary and plugin versions"
            })
        }
    };
    checks.push(skew_check);

    json!({
        "ok": all_ok,
        "version": version,
        "scope": scope.as_str(),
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
    let config_root = app.resolve_config_root(scope, config_root_override.clone())?;
    let adapter = app.adapter(config_root.clone(), scope);
    let inv_opt = adapter.load_inventory()?;
    let turns = turns_override
        .unwrap_or(app.config.telemetry.baseline_turns)
        .max(1);
    let now_ms = current_unix_ms();

    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tokens = estimate_tokens_conservative(&defs_json);

    let mut plugin_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
        .into_iter()
        .collect();
    let agy_lazy_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| inv.disabled_plugins.iter().cloned().collect())
        .unwrap_or_default();

    // All plugins that exist under config_root/plugins/.
    let mut all_plugin_names: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let plugins_dir = config_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if is_symlink_or_reparse(&meta)
                    && path.join("skills").exists()
                    && !name.eq_ignore_ascii_case("agy-lazy")
                {
                    warnings.push(format!(
                        "skipped junction/symlink plugin '{name}' skills to protect external repo"
                    ));
                }
            }
            if path.is_dir() {
                if is_plugin_manifest_disabled(&path) {
                    plugin_disabled.insert(name.clone());
                }
                all_plugin_names.push(name);
            }
        }
    }
    all_plugin_names.sort();

    // Enabled plugins currently injecting rules/ into the system prompt.
    let enabled_plugins: Vec<String> = all_plugin_names
        .iter()
        .filter(|name| {
            !plugin_disabled.contains(name.as_str()) && !name.eq_ignore_ascii_case("agy-lazy")
        })
        .cloned()
        .collect();
    let before_plugins: Vec<String> = all_plugin_names
        .iter()
        .filter(|name| {
            !plugin_disabled.contains(name.as_str()) || agy_lazy_disabled.contains(name.as_str())
        })
        .filter(|name| !name.eq_ignore_ascii_case("agy-lazy"))
        .cloned()
        .collect();

    let active_rules = measure_plugin_rules_bytes(&config_root, &enabled_plugins);
    let mut before_rules_files: BTreeMap<String, BTreeMap<String, u64>> =
        measure_plugin_rules_files(&config_root, &before_plugins);

    // When snapshot backups exist for demoted plugin rules, substitute per-file effective
    // bytes from the pre-demotion backup so mixed demoted/undemoted plugins stay accurate.
    let snap_dir = adapter.snapshot_dir();
    let snap_path = snap_dir.join("snapshot.json");
    if let Ok(snap_bytes) = fs::read(&snap_path) {
        if let Ok(manifest) = serde_json::from_slice::<SnapshotManifest>(&snap_bytes) {
            for entry in &manifest.entries {
                if !entry.original_exists {
                    continue;
                }
                let norm = entry.relative_path.replace('\\', "/");
                let Some(rest) = norm.strip_prefix("plugins/") else {
                    continue;
                };
                let mut parts = rest.splitn(3, '/');
                let Some(pname) = parts.next() else {
                    continue;
                };
                let Some("rules") = parts.next() else {
                    continue;
                };
                let Some(rule_subpath) = parts.next() else {
                    continue;
                };
                if rule_subpath.is_empty() || !norm.to_ascii_lowercase().ends_with(".md") {
                    continue;
                }
                if !before_plugins.iter().any(|p| p == pname) {
                    continue;
                }
                let Some(ref backup_name) = entry.backup_file else {
                    continue;
                };
                if !is_valid_backup_filename(backup_name) {
                    warnings.push(format!(
                        "skipped unsafe rule backup filename '{backup_name}' for '{norm}'"
                    ));
                    continue;
                }
                let backup_path = snap_dir.join(backup_name);
                let Ok(meta) = fs::symlink_metadata(&backup_path) else {
                    continue;
                };
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                    warnings.push(format!(
                        "skipped symlink or non-file rule backup '{backup_name}' for '{norm}'"
                    ));
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(&backup_path) {
                    let (_, eff_bytes) =
                        measure_rule_file_effective_bytes(&config_root.join(&norm), &raw);
                    before_rules_files
                        .entry(pname.to_string())
                        .or_default()
                        .insert(norm, eff_bytes);
                }
            }
        }
    }

    let after_rules_tokens: u64 = active_rules
        .iter()
        .map(|(_, _, b)| PromptAuditCalculator::estimate_bytes_tokens(*b))
        .fold(0u64, u64::saturating_add);
    let before_rules_tokens: u64 = before_rules_files
        .values()
        .map(|files| {
            let total_bytes = files.values().copied().fold(0u64, u64::saturating_add);
            PromptAuditCalculator::estimate_bytes_tokens(total_bytes)
        })
        .fold(0u64, u64::saturating_add);

    let mut hogs = Vec::new();
    for (pname, file_count, bytes) in &active_rules {
        if pname.eq_ignore_ascii_case("agy-lazy") {
            continue;
        }
        let tok = PromptAuditCalculator::estimate_bytes_tokens(*bytes);
        if tok > 0 {
            hogs.push(PromptAuditCalculator::hog(
                TokenHogCategory::PluginRules,
                pname.clone(),
                *file_count,
                tok,
                "active plugin rules/ (effective always_on + model_decision index bytes)"
                    .to_string(),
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
            for link in &inv.vaulted_links {
                let norm = link.relative_path.replace('\\', "/");
                if let Some(dir) = norm.strip_prefix("skills/") {
                    let clean = dir.trim_end_matches('/');
                    if !clean.is_empty() {
                        ids.insert(format!("skill:{clean}"));
                    }
                }
                let target_dir = Path::new(&link.target_path);
                let Ok(t_meta) = fs::symlink_metadata(target_dir) else {
                    continue;
                };
                if is_symlink_or_reparse(&t_meta) || !t_meta.file_type().is_dir() {
                    continue;
                }
                let target_skill_md = target_dir.join("SKILL.md");
                let Ok(md_meta) = fs::symlink_metadata(&target_skill_md) else {
                    continue;
                };
                if is_symlink_or_reparse(&md_meta) || !md_meta.file_type().is_file() {
                    continue;
                }
                if let (Ok(canon_dir), Ok(canon_md)) = (
                    fs::canonicalize(target_dir),
                    fs::canonicalize(&target_skill_md),
                ) {
                    if canon_md.starts_with(&canon_dir) {
                        if let Ok(raw_bytes) = crate::runtime::read_file_bounded(
                            &canon_md,
                            crate::runtime::MAX_SKILL_RESOURCE_BYTES,
                        ) {
                            if let Ok(raw) = String::from_utf8(raw_bytes) {
                                if let Ok(fm) = parse_skill_markdown(&raw) {
                                    if let Some(fm_name) = fm.name {
                                        ids.insert(format!("skill:{fm_name}"));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ids
        })
        .unwrap_or_default();

    let scope_prefix = match scope {
        ProjectionScope::Global => "global",
        ProjectionScope::Workspace => "workspace",
    };
    // Merge inventory skills with live discovered skills (dedup by id) so post-sync additions
    // and removals are reflected accurately.
    let mut merged_skills: Vec<agy_lazy_contracts::SkillDescriptor> = Vec::new();
    let mut seen_skill_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(inv) = inv_opt.as_ref() {
        for skill in &inv.skills {
            if seen_skill_ids.insert(skill.id.clone()) {
                merged_skills.push(skill.clone());
            }
        }
    }
    for skill in &app.skills {
        if seen_skill_ids.insert(skill.id.clone()) {
            merged_skills.push(skill.clone());
        }
    }
    let all_skills = merged_skills.as_slice();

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
        if item.kind != CatalogItemKind::McpTool || item.tier == PinTier::Excluded {
            continue;
        }
        let in_scope =
            item.source == scope_prefix || item.source.starts_with(&format!("{scope_prefix}:"));
        if !in_scope {
            continue;
        }
        let plugin_name = item
            .source
            .strip_prefix(&format!("{scope_prefix}:plugin:"))
            .filter(|n| !n.is_empty());
        let is_pre_disabled = plugin_name
            .is_some_and(|p| plugin_disabled.contains(p) && !agy_lazy_disabled.contains(p));
        if is_pre_disabled {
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

    // Count active MCP servers from BOTH top-level `mcp_config.json` AND every enabled plugin's
    // `mcp_config.json` (excluding self servers and disabled plugins).
    let mut after_mcp_tokens = 0u64;
    let mut seen_active_servers: BTreeSet<String> = BTreeSet::new();
    let mut unindexed_servers: Vec<String> = Vec::new();
    let mut record_active_server = |name: &str, note: &str| {
        if !seen_active_servers.insert(name.to_string()) {
            return;
        }
        if let Some((cnt, tok)) = mcp_tokens_by_server.get(name) {
            after_mcp_tokens = after_mcp_tokens.saturating_add(*tok);
            hogs.push(PromptAuditCalculator::hog(
                TokenHogCategory::McpServer,
                name.to_string(),
                *cnt,
                *tok,
                note.to_string(),
            ));
        } else {
            unindexed_servers.push(name.to_string());
        }
    };

    let live_mcp_path = config_root.join("mcp_config.json");
    if let Ok(meta) = fs::symlink_metadata(&live_mcp_path) {
        if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() {
            if let Ok(raw) = fs::read_to_string(&live_mcp_path) {
                match parse_mcp_config_detailed(&raw, scope_prefix, None) {
                    Ok(parsed) => {
                        for srv in parsed {
                            if is_self_server(&srv.config) {
                                continue;
                            }
                            record_active_server(
                                &srv.config.name,
                                "eagerly loaded top-level MCP server",
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %live_mcp_path.display(),
                            error = %err.message,
                            "failed to parse top-level mcp_config.json while auditing active MCP servers"
                        );
                    }
                }
            }
        }
    }

    for pname in &enabled_plugins {
        if pname.eq_ignore_ascii_case("agy-lazy") {
            continue;
        }
        let pdir = plugins_dir.join(pname);
        let plugin_source = format!("{scope_prefix}:plugin:{pname}");
        for rel in PLUGIN_MCP_CONFIG_CANDIDATES {
            let mcp_file = pdir.join(rel);
            let Ok(meta) = fs::symlink_metadata(&mcp_file) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&mcp_file) {
                let effective = if mcp_file
                    .ends_with(Path::new("com.google.antigravity").join("mcp_config.json"))
                {
                    strip_partial_auth_overlay_entries_json(&raw)
                } else {
                    raw
                };
                if let Ok(parsed) =
                    parse_mcp_config_detailed(&effective, &plugin_source, Some(&pdir))
                {
                    for srv in parsed {
                        if is_self_server(&srv.config) {
                            continue;
                        }
                        record_active_server(
                            &srv.config.name,
                            &format!("active plugin '{pname}' MCP server (not proxied)"),
                        );
                    }
                }
            }
        }
        for manifest_rel in ["plugin.json", ".antigravity-plugin/plugin.json"] {
            let manifest_path = pdir.join(manifest_rel);
            let Ok(m_meta) = fs::symlink_metadata(&manifest_path) else {
                continue;
            };
            if is_symlink_or_reparse(&m_meta) || !m_meta.file_type().is_file() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let Some(inline_servers) = root.get("mcpServers") else {
                continue;
            };
            if inline_servers.is_null() {
                continue;
            }
            let wrapped = json!({ "mcpServers": inline_servers }).to_string();
            if let Ok(parsed) = parse_mcp_config_detailed(&wrapped, &plugin_source, Some(&pdir)) {
                for srv in parsed {
                    if is_self_server(&srv.config) {
                        continue;
                    }
                    record_active_server(
                        &srv.config.name,
                        &format!("active plugin '{pname}' inline MCP server (not proxied)"),
                    );
                }
            }
        }
    }

    if !unindexed_servers.is_empty() {
        unindexed_servers.sort();
        warnings.push(format!(
            "{} active MCP server(s) have 0 cached tool schemas (unindexed or auth-required): {}",
            unindexed_servers.len(),
            unindexed_servers.join(", ")
        ));
    }

    let health_dir = if let Some(override_root) = config_root_override {
        override_root.join(DEFAULT_CACHE_REL)
    } else {
        match scope {
            ProjectionScope::Global => config_root.join(DEFAULT_CACHE_REL),
            ProjectionScope::Workspace => app.cache_dir(),
        }
    };
    let unhealthy_servers = ServerHealthStore::new(health_dir).list_unhealthy(now_ms);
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

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400 != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_valid_backup_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
        && !name.contains(':')
}

/// Builds a session-boundary [`OptimizationPlan`] using Exponential-Decay LFU and,
/// when `apply` is `true`, updates `pinning.pinned` atomically in the config file
/// for the next session (never mutating an active MCP server).
///
/// Explicitly pinned IDs from `config.pinning.pinned` are protected from demotion unless
/// `demote_explicit` is `true`.
pub fn run_optimize(
    app: &AppRuntime,
    explicit_config: Option<PathBuf>,
    apply: bool,
    half_life_days_override: Option<f64>,
    scope: ProjectionScope,
    demote_explicit: bool,
) -> Result<OptimizationPlan, AgyLazyError> {
    let (events, _skipped) = app.telemetry_for_scope(scope).load_events_lenient()?;
    let report = run_report(app, None, scope)?;
    let protected_ids: BTreeSet<String> = if demote_explicit {
        BTreeSet::new()
    } else {
        app.config.pinning.pinned.iter().cloned().collect()
    };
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
        let target_path = match explicit_config {
            Some(path) => path,
            None => match scope {
                ProjectionScope::Global => default_global_config_path().unwrap_or_else(|| {
                    default_global_config_dir()
                        .unwrap_or_else(|| app.workspace.clone())
                        .join(".agy-lazy")
                        .join("config.toml")
                }),
                ProjectionScope::Workspace => default_workspace_config_path(&app.workspace)
                    .unwrap_or_else(|| app.workspace.join(".agy-lazy").join("config.toml")),
            },
        };
        let mut loaded = load_single_config_file(Some(target_path.clone()))?;

        let demoted: BTreeSet<&str> = plan
            .recommendations
            .iter()
            .filter(|rec| rec.action == OptimizationAction::Demote)
            .map(|rec| rec.id.as_str())
            .collect();

        let base_pinned = match scope {
            ProjectionScope::Workspace => &app.config.pinning.pinned,
            ProjectionScope::Global => &loaded.config.pinning.pinned,
        };
        let mut next_pinned: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for existing in base_pinned {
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

    let target_path = explicit_config
        .or_else(|| default_workspace_config_path(workspace))
        .unwrap_or_else(|| workspace.join(".agy-lazy").join("config.toml"));
    let mut loaded = load_single_config_file(Some(target_path.clone()))?;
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

fn config_parent_dir(target: &Path) -> &Path {
    target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn write_config_atomic(target: &Path, config: &AgyLazyConfig) -> Result<(), AgyLazyError> {
    let parent = config_parent_dir(target);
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

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|err| {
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

    crate::upgrade::rename_replace_with_retry(&tmp_path, target).map_err(|err| {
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
    use agy_lazy_contracts::TelemetrySinkPort;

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
        let loaded =
            load_single_config_file(Some(tmp.path().join(".agy-lazy").join("config.toml")))
                .unwrap();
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
        let plan = run_optimize(
            &app,
            None,
            false,
            Some(3.5),
            ProjectionScope::Workspace,
            false,
        )
        .unwrap();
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
            "schema_version = 1\n\n[discovery]\ninclude_global = false\n\n[pinning]\ndefault_tier = \"lazy\"\npinned = [\"skill:stale-skill\"]\nexcluded = []\nmax_pinned_tokens = 2000\n\n[telemetry]\nenabled = true\nlog_path = \"telemetry.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            tmp.path().to_path_buf(),
            Some(cfg_path.clone()),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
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

        let plan = run_optimize(
            &app,
            Some(cfg_path.clone()),
            true,
            None,
            ProjectionScope::Workspace,
            true,
        )
        .unwrap();
        assert_eq!(
            plan.apply_timing,
            agy_lazy_contracts::ApplyTiming::SessionBoundary
        );
        assert!(plan.recommendations.len() >= 2);

        let updated = load_single_config_file(Some(cfg_path)).unwrap();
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

    #[test]
    fn run_audit_substitutes_per_file_rule_backups_without_overwriting_undemoted_files() {
        use agy_lazy_contracts::{SnapshotEntry, SNAPSHOT_MANIFEST_VERSION};

        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("ws");
        let config_root = tmp.path().join("global-root");
        let rules_dir = config_root.join("plugins").join("mix-plug").join("rules");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let demoted_after = "---\ntrigger: model_decision\ndescription: Short pointer\n---\n";
        let demoted_path = rules_dir.join("demoted.md");
        fs::write(&demoted_path, demoted_after).unwrap();

        // AGENTS.md is always_on and NOT backed up / demoted in snapshot.json.
        let kept_body = "Always enforce strict safety checks.\n".repeat(30);
        let kept_path = rules_dir.join("AGENTS.md");
        fs::write(&kept_path, &kept_body).unwrap();

        let demoted_before = format!(
            "---\ntrigger: always_on\ndescription: Short pointer\n---\n\n{}",
            "Verbose rule instruction.\n".repeat(80)
        );
        let (_, orig_demoted_eff) =
            measure_rule_file_effective_bytes(&demoted_path, &demoted_before);
        let (_, post_demoted_eff) = measure_rule_file_effective_bytes(&demoted_path, demoted_after);
        let (_, kept_eff) = measure_rule_file_effective_bytes(&kept_path, &kept_body);

        let app = AppRuntime::load_with_overrides(workspace, None, None, Some(config_root.clone()))
            .unwrap();
        let snap_dir = app
            .adapter(config_root.clone(), ProjectionScope::Global)
            .snapshot_dir()
            .to_path_buf();
        fs::create_dir_all(&snap_dir).unwrap();

        let backup_name = "20261227T090000000Z__000_plugins_mix-plug_rules_demoted.md.bak";
        fs::write(snap_dir.join(backup_name), &demoted_before).unwrap();

        let manifest = SnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            snapshot_id: "20261227T090000000Z".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            entries: vec![SnapshotEntry {
                relative_path: "plugins/mix-plug/rules/demoted.md".to_string(),
                original_exists: true,
                sha256: Some("a".repeat(64)),
                backup_file: Some(backup_name.to_string()),
                backed_up_at: Utc::now(),
                unix_mode: None,
            }],
            vault_entries: vec![],
            vault_links: vec![],
        };
        fs::write(
            snap_dir.join("snapshot.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let report = run_audit(&app, ProjectionScope::Global, Some(config_root), None).unwrap();
        let expected_before =
            PromptAuditCalculator::estimate_bytes_tokens(orig_demoted_eff + kept_eff);
        let expected_after =
            PromptAuditCalculator::estimate_bytes_tokens(post_demoted_eff + kept_eff);
        assert_eq!(report.before_per_turn.rules_tokens, expected_before);
        assert_eq!(report.after_per_turn.rules_tokens, expected_after);
        assert!(report.before_per_turn.rules_tokens > report.after_per_turn.rules_tokens);
    }

    #[test]
    fn run_audit_counts_renamed_vaulted_link_as_vaulted() {
        use agy_lazy_contracts::{SkillDescriptor, VaultLinkEntry, VaultLinkKind};

        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("ws");
        let config_root = tmp.path().join("global-root");
        let target_dir = tmp.path().join("external-repo").join("real-skill");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&config_root).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(config_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            target_dir.join("SKILL.md"),
            "---\nname: renamed-skill\ndescription: External linked skill.\n---\n\n# Body\n",
        )
        .unwrap();

        let app = AppRuntime::load_with_overrides(workspace, None, None, Some(config_root.clone()))
            .unwrap();
        let snap_dir = app
            .adapter(config_root.clone(), ProjectionScope::Global)
            .snapshot_dir()
            .to_path_buf();
        fs::create_dir_all(&snap_dir).unwrap();

        let inventory = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 100,
            servers: vec![],
            skills: vec![SkillDescriptor {
                id: "skill:renamed-skill".to_string(),
                name: "renamed-skill".to_string(),
                source: "global".to_string(),
                summary: "External linked skill.".to_string(),
                description: "External linked skill.".to_string(),
                body: "# Body".to_string(),
                references: vec![],
                tags: vec![],
                estimated_tokens: 20,
            }],
            disabled_plugins: vec![],
            vaulted_skills: vec![],
            vaulted_links: vec![VaultLinkEntry {
                link_type: VaultLinkKind::Junction,
                relative_path: "skills/alias-folder".to_string(),
                target_path: target_dir.to_string_lossy().into_owned(),
                target_is_dir: Some(true),
                backed_up_at: Some(Utc::now()),
            }],
        };
        fs::write(
            snap_dir.join("inventory.json"),
            serde_json::to_vec_pretty(&inventory).unwrap(),
        )
        .unwrap();

        let report = run_audit(&app, ProjectionScope::Global, Some(config_root), None).unwrap();
        assert!(report.before_per_turn.skill_index_tokens > 0);
        assert_eq!(report.after_per_turn.skill_index_tokens, 0);
    }

    #[test]
    fn run_doctor_catches_orphaned_and_malformed_inventory() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("ws");
        let agents_dir = workspace.join(".agents");
        let snap_dir = agents_dir.join(".agy-lazy").join("snapshots");
        fs::create_dir_all(&snap_dir).unwrap();

        // 1. Orphaned valid inventory.json without snapshot.json.
        let orphan = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Workspace,
            baseline_static_tokens: 10,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec![],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        fs::write(
            snap_dir.join(agy_lazy_adapter::INVENTORY_FILENAME),
            serde_json::to_vec_pretty(&orphan).unwrap(),
        )
        .unwrap();

        let report = run_doctor(workspace.clone(), None, ProjectionScope::Workspace, None);
        assert_eq!(report["ok"], json!(false));
        let snap_check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "snapshot_integrity")
            .unwrap();
        assert_eq!(snap_check["ok"], json!(false));
        assert!(snap_check["error"]
            .as_str()
            .unwrap()
            .contains("inventory.json"));

        // 2. Malformed inventory.json.
        fs::write(
            snap_dir.join(agy_lazy_adapter::INVENTORY_FILENAME),
            b"{malformed",
        )
        .unwrap();
        let report2 = run_doctor(workspace, None, ProjectionScope::Workspace, None);
        assert_eq!(report2["ok"], json!(false));
        let snap_check2 = report2["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "snapshot_integrity")
            .unwrap();
        assert_eq!(snap_check2["ok"], json!(false));
    }

    #[test]
    fn build_projection_plan_never_proxies_precached_protected_plugin_servers() {
        use agy_lazy_contracts::McpToolDescriptor;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let excl_plugin = global_root.join("plugins").join("excl-plug");
        let proxy_plugin = global_root.join("plugins").join("proxy-plug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&excl_plugin).unwrap();
        fs::create_dir_all(&proxy_plugin).unwrap();
        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            excl_plugin.join("mcp_config.json"),
            r#"{"mcpServers":{"excl-srv":{"command":"mock-bin","args":[]}}}"#,
        )
        .unwrap();
        fs::write(
            proxy_plugin.join("mcp_config.json"),
            r#"{"mcpServers":{"proxy-srv":{"command":"mock-bin","args":[]}}}"#,
        )
        .unwrap();

        let excl_srv = McpServerConfig {
            name: "excl-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global:plugin:excl-plug".to_string(),
        };
        let proxy_srv = McpServerConfig {
            name: "proxy-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global:plugin:proxy-plug".to_string(),
        };

        let cache = SchemaCache::new(global_root.join(DEFAULT_CACHE_REL), 3600);
        let mk_tool = |srv: &str| McpToolDescriptor {
            id: format!("mcp:{srv}:op"),
            server_name: srv.to_string(),
            name: "op".to_string(),
            source: if srv == "excl-srv" {
                "global:plugin:excl-plug".to_string()
            } else {
                "global:plugin:proxy-plug".to_string()
            },
            summary: "Op".to_string(),
            description: "Op".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 15,
            ttl_ms: None,
            cache_scope: None,
        };
        cache
            .store_scoped(
                &excl_srv,
                "global",
                &[mk_tool("excl-srv")],
                current_unix_ms(),
                None,
            )
            .unwrap();
        cache
            .store_scoped(
                &proxy_srv,
                "global",
                &[mk_tool("proxy-srv")],
                current_unix_ms(),
                None,
            )
            .unwrap();

        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_workspace = false\ninclude_global = true\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nprotected_plugins = [\"excl-plug\"]\n",
        )
        .unwrap();

        let app =
            AppRuntime::load_with_overrides(ws, Some(cfg_path), None, Some(global_root.clone()))
                .unwrap();
        let allowed = compute_sync_index_allowed_servers(
            &app,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(allowed.contains("proxy-srv"));
        assert!(!allowed.contains("excl-srv"));

        let plan = build_projection_plan(&app, ProjectionScope::Global, &global_root, None, false)
            .unwrap();
        let proxied_servers: BTreeSet<String> = plan
            .proxy_plugin_mcp_targets
            .iter()
            .flat_map(|t| t.server_names.iter().cloned())
            .collect();
        assert!(proxied_servers.contains("proxy-srv"));
        assert!(
            !proxied_servers.contains("excl-srv"),
            "pre-cached protected-plugin server must never be proxied: {proxied_servers:?}"
        );
    }

    #[test]
    fn optimize_protects_explicit_pinned_unless_demote_explicit_is_set() {
        use agy_lazy_contracts::TelemetryEvent;
        use chrono::Duration;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join(".agy-lazy");
        let skill_dir = tmp.path().join(".agents").join("skills").join("keep-me");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: keep-me\ndescription: Explicitly pinned.\n---\n# Keep\n",
        )
        .unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[pinning]\ndefault_tier = \"lazy\"\npinned = [\"skill:keep-me\"]\nexcluded = []\nmax_pinned_tokens = 2000\n[telemetry]\nenabled = true\nlog_path = \"telemetry.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(tmp.path(), &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            tmp.path().to_path_buf(),
            Some(cfg_path.clone()),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        app.telemetry
            .record_event(&TelemetryEvent::Call {
                timestamp: Utc::now() - Duration::days(20),
                id: "skill:keep-me".to_string(),
                latency_ms: 1,
                spawned_cold: false,
                ok: true,
            })
            .unwrap();

        let protected_plan = run_optimize(
            &app,
            Some(cfg_path.clone()),
            false,
            None,
            ProjectionScope::Workspace,
            false,
        )
        .unwrap();
        assert!(
            !protected_plan
                .recommendations
                .iter()
                .any(|r| r.id == "skill:keep-me" && r.action == OptimizationAction::Demote),
            "explicitly pinned item must be protected by default: {protected_plan:?}"
        );

        let demote_plan = run_optimize(
            &app,
            Some(cfg_path),
            false,
            None,
            ProjectionScope::Workspace,
            true,
        )
        .unwrap();
        assert!(
            demote_plan
                .recommendations
                .iter()
                .any(|r| r.id == "skill:keep-me" && r.action == OptimizationAction::Demote),
            "expected demotion when demote_explicit = true: {demote_plan:?}"
        );
    }

    #[test]
    fn run_gc_dry_run_and_live_reclaim_offload_cache_health_and_telemetry() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let cfg_dir = ws.join(".agy-lazy");
        let offload_dir = cfg_dir.join("offload");
        let cache_dir = cfg_dir.join("cache");
        let snap_dir = ws.join(".agents").join(".agy-lazy").join("snapshots");
        fs::create_dir_all(&offload_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&snap_dir).unwrap();

        let offload_file = offload_dir.join("huge.json");
        fs::write(&offload_file, vec![b'a'; 1_200_000]).unwrap();
        let orphan_cache = cache_dir.join("deadbeef0000.json");
        fs::write(&orphan_cache, b"{}").unwrap();
        let health = ServerHealthStore::new(cache_dir.clone());
        health
            .record_failure("ghost-server", "boom", current_unix_ms(), 2, 1800)
            .unwrap();

        let tel_path = cfg_dir.join("telemetry.jsonl");
        let line = format!(
            "{}\n",
            serde_json::to_string(&json!({
                "event": "find",
                "timestamp": Utc::now().to_rfc3339(),
                "query": "x".repeat(200),
                "returned_ids": [],
                "estimated_tokens": 50
            }))
            .unwrap()
        );
        fs::write(&tel_path, line.repeat(300)).unwrap();
        assert!(fs::metadata(&tel_path).unwrap().len() > 65_536);

        let cfg_path = cfg_dir.join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = true\nlog_path = \"telemetry.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n[storage]\nhistory_max_snapshots = 1\noffload_ttl_hours = 24\noffload_max_bytes = 1048576\ntelemetry_max_bytes = 65536\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            ws.clone(),
            Some(cfg_path.clone()),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        let dry = run_gc(&app, ProjectionScope::Workspace, None, true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.offload_files_pruned, 1);
        assert_eq!(dry.offload_bytes_reclaimed, 1_200_000);
        assert_eq!(dry.cache_files_pruned, 1);
        assert_eq!(dry.health_entries_pruned, 1);
        assert!(dry.telemetry_compacted);
        assert!(offload_file.exists());
        assert!(orphan_cache.exists());

        let live = run_gc(&app, ProjectionScope::Workspace, None, false).unwrap();
        assert!(!live.dry_run);
        assert_eq!(live.offload_files_pruned, 1);
        assert_eq!(live.cache_files_pruned, 1);
        assert_eq!(live.health_entries_pruned, 1);
        assert!(live.telemetry_compacted);
        assert!(!offload_file.exists());
        assert!(!orphan_cache.exists());
        assert!(health.list_unhealthy(current_unix_ms()).is_empty());
        assert!(fs::metadata(&tel_path).unwrap().len() <= 65_536);

        // Doctor telemetry check reports valid event count + skipped corrupt lines.
        fs::write(&tel_path, format!("{line}{{bad-json\n")).unwrap();
        let doctor = run_doctor(ws, Some(cfg_path), ProjectionScope::Workspace, None);
        let tel_check = doctor["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "telemetry")
            .unwrap();
        assert_eq!(tel_check["ok"], json!(true));
        assert_eq!(tel_check["exists"], json!(true));
        assert_eq!(tel_check["event_count"], json!(1));
        assert_eq!(tel_check["skipped_corrupt_lines"], json!(1));
        assert!(tel_check["size_bytes"].as_u64().unwrap() > 0);
    }

    #[test]
    fn run_gc_scopes_offload_dir_and_refuses_non_directory_offload() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let ws_offload = ws.join(".agy-lazy").join("offload");
        let global_root = tmp.path().join("global");
        let global_offload = global_root.join(DEFAULT_OFFLOAD_REL);
        fs::create_dir_all(&ws_offload).unwrap();
        fs::create_dir_all(&global_offload).unwrap();
        fs::create_dir_all(ws.join(".agents").join(".agy-lazy").join("snapshots")).unwrap();
        fs::create_dir_all(global_root.join(".agy-lazy").join("snapshots")).unwrap();

        let ws_file = ws_offload.join("ws.json");
        fs::write(&ws_file, vec![b'w'; 1_200_000]).unwrap();
        let global_file = global_offload.join("global.json");
        fs::write(&global_file, vec![b'g'; 1_200_000]).unwrap();

        let cfg_path = ws.join(".agy-lazy").join("config.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nenabled = false\n[storage]\nhistory_max_snapshots = 1\noffload_ttl_hours = 24\noffload_max_bytes = 1048576\ntelemetry_max_bytes = 65536\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            ws.clone(),
            Some(cfg_path),
            None,
            Some(global_root.clone()),
            Some(trust_file),
        )
        .unwrap();
        let global_gc = run_gc(
            &app,
            ProjectionScope::Global,
            Some(global_root.clone()),
            false,
        )
        .unwrap();
        assert_eq!(global_gc.offload_files_pruned, 1);
        assert!(!global_file.exists());
        assert!(
            ws_file.exists(),
            "global gc must not sweep workspace offload"
        );

        // Regular file in place of offload dir fails closed with PolicyDenied.
        let file_offload = tmp.path().join("not-a-dir");
        fs::write(&file_offload, b"x").unwrap();
        let err = sweep_offload_dir(&file_offload, 24, 1_048_576, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        // Symlink in place of offload dir fails closed with PolicyDenied (when OS permits symlink creation).
        let target_dir = tmp.path().join("real-offload");
        let link_offload = tmp.path().join("link-offload");
        fs::create_dir_all(&target_dir).unwrap();
        #[cfg(unix)]
        let symlink_res = std::os::unix::fs::symlink(&target_dir, &link_offload);
        #[cfg(windows)]
        let symlink_res = std::os::windows::fs::symlink_dir(&target_dir, &link_offload);
        if symlink_res.is_ok() {
            let err = sweep_offload_dir(&link_offload, 24, 1_048_576, false).unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyDenied);
        }
    }

    #[test]
    fn run_doctor_reports_plugin_version_skew() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&global_root).unwrap();

        let find_skew = |report: &Value| {
            report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "plugin_version_skew")
                .unwrap()
                .clone()
        };

        // 1. Plugin not installed -> ok: true, plugin_version: null, skew_detected: false.
        let r_absent = run_doctor(
            ws.clone(),
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        );
        let c_absent = find_skew(&r_absent);
        assert_eq!(r_absent["ok"], json!(true));
        assert_eq!(c_absent["ok"], json!(true));
        assert_eq!(c_absent["binary_version"], json!(env!("CARGO_PKG_VERSION")));
        assert!(c_absent["plugin_version"].is_null());
        assert_eq!(c_absent["skew_detected"], json!(false));

        // 2. Plugin matching binary version -> ok: true, skew_detected: false.
        let manifest_dir = global_root
            .join("plugins")
            .join("agy-lazy")
            .join(".antigravity-plugin");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::write(
            manifest_dir.join("plugin.json"),
            serde_json::to_vec(&json!({ "version": env!("CARGO_PKG_VERSION") })).unwrap(),
        )
        .unwrap();
        let r_match = run_doctor(
            ws.clone(),
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        );
        let c_match = find_skew(&r_match);
        assert_eq!(r_match["ok"], json!(true));
        assert_eq!(c_match["ok"], json!(true));
        assert_eq!(c_match["plugin_version"], json!(env!("CARGO_PKG_VERSION")));
        assert_eq!(c_match["skew_detected"], json!(false));

        // 3. Plugin mismatched -> ok: false, skew_detected: true, hint present.
        fs::write(manifest_dir.join("plugin.json"), r#"{"version":"0.0.1"}"#).unwrap();
        let r_skew = run_doctor(
            ws.clone(),
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        );
        let c_skew = find_skew(&r_skew);
        assert_eq!(r_skew["ok"], json!(false));
        assert_eq!(c_skew["ok"], json!(false));
        assert_eq!(c_skew["plugin_version"], json!("0.0.1"));
        assert_eq!(c_skew["skew_detected"], json!(true));
        assert_eq!(
            c_skew["hint"],
            json!("run 'agy-lazy upgrade' to align binary and plugin versions")
        );

        // 4. Malformed plugin.json -> ok: false, skew_detected: true, hint present.
        fs::write(manifest_dir.join("plugin.json"), b"{bad").unwrap();
        let r_bad = run_doctor(ws, None, ProjectionScope::Global, Some(global_root));
        let c_bad = find_skew(&r_bad);
        assert_eq!(r_bad["ok"], json!(false));
        assert_eq!(c_bad["ok"], json!(false));
        assert!(c_bad["plugin_version"].is_null());
        assert_eq!(c_bad["skew_detected"], json!(true));
        assert_eq!(
            c_bad["hint"],
            json!("run 'agy-lazy upgrade' to align binary and plugin versions")
        );
    }

    #[test]
    fn run_gc_refuses_untrusted_workspace_and_respects_global_offload_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("untrusted-ws");
        let global_root = tmp.path().join("global");
        let global_offload = tmp.path().join("custom-global-offload");
        let ws_offload = ws.join(DEFAULT_OFFLOAD_REL);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&global_root).unwrap();
        fs::create_dir_all(&global_offload).unwrap();
        fs::create_dir_all(&ws_offload).unwrap();

        fs::write(global_offload.join("g.json"), vec![b'g'; 1_200_000]).unwrap();
        fs::write(ws_offload.join("w.json"), vec![b'w'; 1_200_000]).unwrap();

        let trust_file = tmp.path().join("trust.json");
        let mut app = AppRuntime::load_with_trust_file(
            ws.clone(),
            None,
            None,
            Some(global_root.clone()),
            Some(trust_file.clone()),
        )
        .unwrap();
        app.config.storage = Some(agy_lazy_contracts::StorageConfig {
            history_max_snapshots: 1,
            offload_ttl_hours: 24,
            offload_max_bytes: 1_048_576,
            telemetry_max_bytes: 65_536,
        });
        app.offload_dir = global_offload.clone();
        app.offload_dir_is_global = true;

        // Untrusted workspace GC must fail closed.
        let err = run_gc(&app, ProjectionScope::Workspace, None, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied);

        // Global GC with explicit --config-root override must sweep override offload dir,
        // NOT the user's real configured global offload dir.
        let override_root = tmp.path().join("override-global");
        let override_offload = override_root.join(DEFAULT_OFFLOAD_REL);
        fs::create_dir_all(&override_offload).unwrap();
        fs::write(override_offload.join("o.json"), vec![b'o'; 1_200_000]).unwrap();
        let o_gc = run_gc(&app, ProjectionScope::Global, Some(override_root), false).unwrap();
        assert_eq!(o_gc.offload_files_pruned, 1);
        assert!(!override_offload.join("o.json").exists());
        assert!(global_offload.join("g.json").exists());
        assert!(ws_offload.join("w.json").exists());

        // Global GC without override sweeps global configured offload dir.
        let g_gc = run_gc(&app, ProjectionScope::Global, None, false).unwrap();
        assert_eq!(g_gc.offload_files_pruned, 1);
        assert!(!global_offload.join("g.json").exists());
        assert!(ws_offload.join("w.json").exists());

        // Trusted workspace GC must NOT sweep global offload dir; it sweeps ws default offload dir.
        app.workspace_trusted = true;
        let w_gc = run_gc(&app, ProjectionScope::Workspace, None, false).unwrap();
        assert_eq!(w_gc.offload_files_pruned, 1);
        assert!(!ws_offload.join("w.json").exists());
    }

    #[test]
    fn run_doctor_health_dirs_honor_global_config_root_override() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let custom_global = tmp.path().join("custom-global");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&custom_global).unwrap();
        let health = ServerHealthStore::new(custom_global.join(DEFAULT_CACHE_REL));
        for _ in 0..3 {
            health
                .record_failure("custom-broken-srv", "down", current_unix_ms(), 2, 1800)
                .unwrap();
        }
        let report = run_doctor(ws, None, ProjectionScope::Global, Some(custom_global));
        let health_check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "server_health")
            .unwrap();
        assert!(health_check["open_circuits"]
            .as_array()
            .unwrap()
            .contains(&json!("custom-broken-srv")));
    }

    #[test]
    fn run_optimize_workspace_apply_preserves_effective_global_pins() {
        use agy_lazy_contracts::TelemetryEvent;
        use chrono::Duration;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let cfg_dir = ws.join(".agy-lazy");
        let skill_dir = ws.join(".agents").join("skills").join("ws-hot");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: ws-hot\ndescription: Hot ws skill.\n---\n# Hot\n",
        )
        .unwrap();
        let ws_cfg = cfg_dir.join("config.toml");
        fs::write(
            &ws_cfg,
            "schema_version = 1\n[discovery]\ninclude_global = false\n[pinning]\ndefault_tier = \"lazy\"\npinned = []\nexcluded = []\nmax_pinned_tokens = 2000\n[telemetry]\nenabled = true\nlog_path = \"telemetry.jsonl\"\nbaseline_turns = 5\nmin_net_savings_ratio = 0.3\n",
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();

        let mut app = AppRuntime::load_with_trust_file(
            ws,
            Some(ws_cfg.clone()),
            None,
            None,
            Some(trust_file),
        )
        .unwrap();
        // Simulate an effective merged global pin present in app.config but absent from ws_cfg.
        app.config.pinning.pinned = vec!["skill:global-keep".to_string()];

        for _ in 0..4 {
            app.telemetry
                .record_event(&TelemetryEvent::Call {
                    timestamp: Utc::now() - Duration::hours(1),
                    id: "skill:ws-hot".to_string(),
                    latency_ms: 1,
                    spawned_cold: false,
                    ok: true,
                })
                .unwrap();
        }
        run_optimize(
            &app,
            Some(ws_cfg.clone()),
            true,
            None,
            ProjectionScope::Workspace,
            false,
        )
        .unwrap();
        let saved = load_single_config_file(Some(ws_cfg)).unwrap();
        assert!(saved
            .config
            .pinning
            .pinned
            .contains(&"skill:global-keep".to_string()));
        assert!(saved
            .config
            .pinning
            .pinned
            .contains(&"skill:ws-hot".to_string()));
    }

    #[tokio::test]
    async fn run_index_returns_error_when_explicit_server_probe_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        fs::write(
            ws.join(".agents").join("mcp_config.json"),
            r#"{"mcpServers":{"bad-srv":{"command":"nonexistent-binary-agy-lazy-test","args":[]}}}"#,
        )
        .unwrap();
        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();
        let app = AppRuntime::load_with_trust_file(ws, None, None, None, Some(trust_file)).unwrap();
        let err = run_index(&app, Some("bad-srv".to_string()), true, None, None)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RouterTransportError);
        assert!(err.message.contains("bad-srv"));
    }

    #[test]
    fn write_config_atomic_handles_bare_relative_filename() {
        assert_eq!(config_parent_dir(Path::new("bare.toml")), Path::new("."));
        assert_eq!(
            config_parent_dir(Path::new("sub/cfg.toml")),
            Path::new("sub")
        );
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("written.toml");
        write_config_atomic(&target, &AgyLazyConfig::default()).expect("write config");
        assert!(target.is_file());
    }

    #[test]
    fn run_audit_excludes_pre_disabled_plugins_and_excluded_mcp_tools() {
        use agy_lazy_contracts::McpToolDescriptor;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(global_root.join("plugins").join("user-off")).unwrap();
        fs::write(
            global_root.join("config.json"),
            r#"{"plugins":{"user-off":{"enabled":false}}}"#,
        )
        .unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let mut app =
            AppRuntime::load_with_overrides(ws, None, None, Some(global_root.clone())).unwrap();
        let mk_item = |id: &str, src: &str, tier: PinTier| {
            let mut it = CatalogItem::from_mcp_tool(
                McpToolDescriptor {
                    id: id.to_string(),
                    server_name: "s".to_string(),
                    name: "op".to_string(),
                    source: src.to_string(),
                    summary: "desc".to_string(),
                    description: "A very verbose tool description for audit token accounting"
                        .to_string(),
                    input_schema: json!({"type":"object"}),
                    tags: vec![],
                    estimated_tokens: 50,
                    ttl_ms: None,
                    cache_scope: None,
                },
                tier,
            );
            it.tier = tier;
            it
        };
        app.catalog_items = vec![
            mk_item("mcp:off:op", "global:plugin:user-off", PinTier::Lazy),
            mk_item("mcp:excl:op", "global", PinTier::Excluded),
        ];

        let report = run_audit(&app, ProjectionScope::Global, Some(global_root), None).unwrap();
        assert_eq!(report.before_per_turn.mcp_schema_tokens, 0);
        assert_eq!(report.after_per_turn.mcp_schema_tokens, 0);
    }

    #[test]
    fn run_sync_and_dry_run_reject_untrusted_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("untrusted-ws");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        let trust_file = tmp.path().join("trust.json");
        let app = AppRuntime::load_with_trust_file(ws.clone(), None, None, None, Some(trust_file))
            .unwrap();
        assert!(!app.workspace_trusted);

        let err_sync = run_sync(&app, ProjectionScope::Workspace, None).unwrap_err();
        assert_eq!(err_sync.code, ErrorCode::PolicyDenied);
        let err_dry = run_sync_dry_run(&app, ProjectionScope::Workspace, None).unwrap_err();
        assert_eq!(err_dry.code, ErrorCode::PolicyDenied);
        let err_allowed =
            compute_sync_index_allowed_servers(&app, ProjectionScope::Workspace, None).unwrap_err();
        assert_eq!(err_allowed.code, ErrorCode::PolicyDenied);
    }

    #[test]
    fn run_gc_global_does_not_prune_shadowed_global_server_cache_or_health() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        fs::create_dir_all(global_root.join(".agy-lazy").join("cache")).unwrap();
        fs::write(
            ws.join(".agents").join("mcp_config.json"),
            r#"{"mcpServers":{"shared-srv":{"command":"node","args":["ws.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            global_root.join("mcp_config.json"),
            r#"{"mcpServers":{"shared-srv":{"command":"node","args":["global.js"]}}}"#,
        )
        .unwrap();
        let cache_dir = global_root.join(DEFAULT_CACHE_REL);
        let cache_key = cache_entry_key("global", "shared-srv");
        let active_cache = cache_dir.join(format!("{cache_key}.json"));
        let orphan_cache = cache_dir.join("global__stale-srv.json");
        fs::write(&active_cache, r#"{"tools":[]}"#).unwrap();
        fs::write(&orphan_cache, r#"{"tools":[]}"#).unwrap();
        let health = ServerHealthStore::new(cache_dir);
        let _ = health.record_failure("shared-srv", "transient", 1_000, 3, 60);
        let _ = health.record_failure("stale-srv", "gone", 1_000, 3, 60);

        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();

        // Even when loaded WITH workspace discovery enabled, global GC must preserve shared-srv.
        let app = AppRuntime::load_with_trust_file(
            ws.clone(),
            None,
            None,
            Some(global_root.clone()),
            Some(trust_file.clone()),
        )
        .unwrap();
        assert!(
            app.servers
                .iter()
                .any(|s| s.name == "shared-srv" && s.source == "workspace"),
            "precondition: workspace shadows global in merged app"
        );
        let report = run_gc(
            &app,
            ProjectionScope::Global,
            Some(global_root.clone()),
            false,
        )
        .unwrap();
        assert_eq!(report.cache_files_pruned, 1);
        assert_eq!(report.health_entries_pruned, 1);
        assert!(active_cache.exists());
        assert!(!orphan_cache.exists());

        // Global-only load option must keep global server unshadowed.
        let g_app = AppRuntime::load_with_options(
            ws,
            crate::runtime::AppRuntimeLoadOptions {
                global_config_root_override: Some(global_root),
                include_workspace: false,
                trust_file_override: Some(trust_file),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            g_app
                .servers
                .iter()
                .any(|s| s.name == "shared-srv" && s.source == "global"),
            "global-only load must retain global server"
        );
    }

    #[test]
    fn run_audit_strips_partial_auth_overlay_and_scans_inline_manifest_mcp_servers() {
        use agy_lazy_contracts::McpToolDescriptor;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let p_overlay = global_root.join("plugins").join("overlay-plug");
        let p_inline = global_root.join("plugins").join("inline-plug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(p_overlay.join("com.google.antigravity")).unwrap();
        fs::create_dir_all(p_inline.join(".antigravity-plugin")).unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(
            p_overlay.join("com.google.antigravity").join("mcp_config.json"),
            r#"{"mcpServers":{"partial-auth":{"authProviderType":"google"},"real-overlay":{"command":"node","args":["s.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            p_inline.join(".antigravity-plugin").join("plugin.json"),
            r#"{"name":"inline-plug","mcpServers":{"inline-srv":{"command":"node","args":["i.js"]}}}"#,
        )
        .unwrap();

        let mut app =
            AppRuntime::load_with_overrides(ws, None, None, Some(global_root.clone())).unwrap();
        let mk_item = |id: &str, srv: &str, src: &str| {
            CatalogItem::from_mcp_tool(
                McpToolDescriptor {
                    id: id.to_string(),
                    server_name: srv.to_string(),
                    name: "op".to_string(),
                    source: src.to_string(),
                    summary: "desc".to_string(),
                    description: "Detailed tool schema description for audit accounting"
                        .to_string(),
                    input_schema: json!({"type":"object"}),
                    tags: vec![],
                    estimated_tokens: 40,
                    ttl_ms: None,
                    cache_scope: None,
                },
                PinTier::Lazy,
            )
        };
        app.catalog_items = vec![
            mk_item(
                "mcp:real-overlay:op",
                "real-overlay",
                "global:plugin:overlay-plug",
            ),
            mk_item(
                "mcp:inline-srv:op",
                "inline-srv",
                "global:plugin:inline-plug",
            ),
        ];

        let report = run_audit(&app, ProjectionScope::Global, Some(global_root), None).unwrap();
        let hog_names: BTreeSet<&str> = report
            .top_remaining_hogs
            .iter()
            .map(|h| h.name.as_str())
            .collect();
        assert!(hog_names.contains("real-overlay"));
        assert!(hog_names.contains("inline-srv"));
        assert!(
            !hog_names.contains("partial-auth"),
            "partial auth overlay entry must be stripped before audit: {hog_names:?}"
        );
        assert!(report.after_per_turn.mcp_schema_tokens > 0);
    }

    #[test]
    fn collect_disabled_plugins_normalizes_case_and_skips_manifest_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let plugins_dir = root.join("plugins");
        let p_normal = plugins_dir.join("normal-plug");
        let p_manifest_off = plugins_dir.join("manifest-off");
        let p_cfg_off = plugins_dir.join("MixedCaseOff");
        fs::create_dir_all(&p_normal).unwrap();
        fs::create_dir_all(&p_manifest_off).unwrap();
        fs::create_dir_all(&p_cfg_off).unwrap();
        fs::write(
            p_manifest_off.join("plugin.json"),
            r#"{"name":"manifest-off","enabled":false}"#,
        )
        .unwrap();
        fs::write(
            root.join("config.json"),
            r#"{"plugins":{"mixedcaseoff":{"enabled":false}}}"#,
        )
        .unwrap();

        let disabled = collect_disabled_plugins(root, &[], &[], None);
        assert!(disabled.contains(&"normal-plug".to_string()));
        assert!(!disabled.contains(&"manifest-off".to_string()));
        if cfg!(any(windows, target_os = "macos")) {
            assert!(!disabled.contains(&"MixedCaseOff".to_string()));
        }
    }

    #[test]
    fn build_projection_plan_normalizes_mixed_case_protected_plugin_blocklist() {
        use agy_lazy_contracts::McpToolDescriptor;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let excl_plugin = global_root.join("plugins").join("MixedExclPlug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&excl_plugin).unwrap();
        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(
            excl_plugin.join("mcp_config.json"),
            r#"{"mcpServers":{"mixed-excl-srv":{"command":"mock-bin","args":[]}}}"#,
        )
        .unwrap();

        let excl_srv = McpServerConfig {
            name: "mixed-excl-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "mock-bin".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global:plugin:MixedExclPlug".to_string(),
        };
        let cache = SchemaCache::new(global_root.join(DEFAULT_CACHE_REL), 3600);
        cache
            .store_scoped(
                &excl_srv,
                "global",
                &[McpToolDescriptor {
                    id: "mcp:mixed-excl-srv:op".to_string(),
                    server_name: "mixed-excl-srv".to_string(),
                    name: "op".to_string(),
                    source: "global:plugin:MixedExclPlug".to_string(),
                    summary: "Op".to_string(),
                    description: "Op".to_string(),
                    input_schema: json!({"type": "object"}),
                    tags: vec![],
                    estimated_tokens: 15,
                    ttl_ms: None,
                    cache_scope: None,
                }],
                current_unix_ms(),
                None,
            )
            .unwrap();

        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[discovery]\ninclude_workspace = false\ninclude_global = true\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\n[adapter.protection]\nprotected_plugins = [\"mixedexclplug\"]\n",
        )
        .unwrap();

        let app =
            AppRuntime::load_with_overrides(ws, Some(cfg_path), None, Some(global_root.clone()))
                .unwrap();
        let plan = build_projection_plan(&app, ProjectionScope::Global, &global_root, None, false)
            .unwrap();
        let proxied_servers: BTreeSet<String> = plan
            .proxy_plugin_mcp_targets
            .iter()
            .flat_map(|t| t.server_names.iter().cloned())
            .collect();
        if cfg!(any(windows, target_os = "macos")) {
            assert!(
                !proxied_servers.contains("mixed-excl-srv"),
                "mixed-case protected plugin server must never be proxied: {proxied_servers:?}"
            );
        }
    }

    #[test]
    fn run_gc_global_propagates_global_discovery_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        fs::create_dir_all(global_root.join(".agy-lazy").join("cache")).unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let trust_file = tmp.path().join("trust.json");
        crate::trust::trust_workspace(&ws, &trust_file).unwrap();

        let app = AppRuntime::load_with_trust_file(
            ws,
            None,
            None,
            Some(global_root.clone()),
            Some(trust_file),
        )
        .unwrap();
        assert!(app.include_workspace);

        // Put an orphaned cache entry and corrupt global inventory.json after loading app.
        let orphan_cache = global_root
            .join(DEFAULT_CACHE_REL)
            .join("global__keep-me.json");
        fs::write(&orphan_cache, r#"{"tools":[]}"#).unwrap();
        let snap_dir = app
            .adapter(global_root.clone(), ProjectionScope::Global)
            .snapshot_dir()
            .to_path_buf();
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join("inventory.json"), "{not-valid-json").unwrap();

        let err = run_gc(&app, ProjectionScope::Global, Some(global_root), false).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdapterSnapshotInvalid);
        assert!(
            orphan_cache.exists(),
            "run_gc must fail closed before pruning cache when global inventory fails to parse"
        );
    }

    #[test]
    fn collect_disabled_plugins_dedupes_case_and_matches_pinned_case_insensitively() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let p_dir = root.join("plugins").join("MixedPin");
        fs::create_dir_all(&p_dir).unwrap();
        fs::write(root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        let prev_inv = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 0,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec!["mixedpin".to_string()],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        let disabled = collect_disabled_plugins(root, &[], &[], Some(&prev_inv));
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(
                disabled
                    .iter()
                    .filter(|p| p.eq_ignore_ascii_case("mixedpin"))
                    .count(),
                1,
                "candidates must be deduplicated by plugin_name_key: {disabled:?}"
            );
            let pinned_skill = CatalogItem {
                id: "skill:mixedpin:foo".to_string(),
                kind: CatalogItemKind::Skill,
                name: "foo".to_string(),
                source: "global:plugin:mixedpin".to_string(),
                server_name: None,
                summary: "s".to_string(),
                description: "d".to_string(),
                input_schema: None,
                skill_body: None,
                references: vec![],
                tags: vec![],
                estimated_tokens: 10,
                tier: PinTier::Pinned,
                search_hits: 0,
            };
            assert!(plugin_has_pinned_item("MixedPin", &[], &[pinned_skill]));
        }
    }

    #[test]
    fn collect_disabled_plugins_skips_symlink_and_junction_plugins_and_drops_from_prev_inventory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let plugins_dir = root.join("plugins");
        let real_plugin = plugins_dir.join("real-plugin");
        let external_target = tmp.path().join("external-linked-plugin");
        let link_plugin = plugins_dir.join("linked-plugin");
        fs::create_dir_all(&real_plugin).unwrap();
        fs::create_dir_all(&external_target).unwrap();
        fs::write(root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_plugin.to_string_lossy(),
                    &external_target.to_string_lossy(),
                ])
                .status()
                .expect("spawn mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&external_target, &link_plugin)
                .expect("create plugin symlink");
        }

        let prev_inv = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 0,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec!["linked-plugin".to_string(), "real-plugin".to_string()],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        let disabled = collect_disabled_plugins(root, &[], &[], Some(&prev_inv));
        assert!(
            disabled.iter().any(|p| p == "real-plugin"),
            "regular plugin must remain disabled: {disabled:?}"
        );
        assert!(
            !disabled.iter().any(|p| p == "linked-plugin"),
            "symlink/junction plugin must not be disabled or retained from prev_inventory: {disabled:?}"
        );
    }
}
