use crate::commands;
use crate::runtime::{AppRuntime, DEFAULT_CACHE_REL};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory, ProjectionScope,
    ProtectionReason, SnapshotManifest,
};
use agy_lazy_discovery::{
    is_plugin_manifest_disabled, load_agy_plugin_metadata, read_disabled_plugins_from_config,
    scan_plugin_capabilities, ServerHealthStore, PLUGIN_MCP_CONFIG_CANDIDATES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub(crate) struct AgyCmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
    pub exit_code: Option<i32>,
}

/// Zero-mutation, zero-spawn exact drift report powering `agy-lazy plugin status`
/// and the read-only `SessionStart` drift-check hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PluginDriftReport {
    pub initialized: bool,
    pub scope: ProjectionScope,
    pub config_root: String,
    pub has_drift: bool,
    pub new_disable_plugins: Vec<String>,
    pub new_vault_skills: Vec<String>,
    pub new_vault_plugin_skills: Vec<String>,
    pub new_demote_plugin_rules: Vec<String>,
    pub new_vault_links: Vec<String>,
    pub new_proxy_servers: Vec<String>,
    pub new_proxy_plugin_mcp_servers: Vec<String>,
    pub new_unindexed_plugin_mcp_servers: Vec<String>,
    pub unabsorbed_plugins: Vec<String>,
    pub summary: String,
}

fn agy_bin_path() -> std::ffi::OsString {
    std::env::var_os("AGY_BIN").unwrap_or_else(|| std::ffi::OsString::from("agy"))
}

pub(crate) fn run_agy_plugin(args: &[&str]) -> Result<AgyCmdOutput, AgyLazyError> {
    let bin = agy_bin_path();
    let output = Command::new(&bin)
        .arg("plugin")
        .args(args)
        .output()
        .map_err(|err| {
            AgyLazyError::new(
                ErrorCode::RouterSpawnFailed,
                format!(
                    "failed to execute '{}' plugin {}: {err}",
                    bin.to_string_lossy(),
                    args.join(" ")
                ),
            )
        })?;
    Ok(AgyCmdOutput {
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        success: output.status.success(),
        exit_code: output.status.code(),
    })
}

/// Extracts the bare plugin name from `plugin[@marketplace]` targets while leaving
/// URLs and filesystem paths intact.
pub(crate) fn extract_plugin_name(target: &str) -> &str {
    let trimmed = target.trim();
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('\\') {
        return trimmed;
    }
    match trimmed.split_once('@') {
        Some((name, _)) => name.trim(),
        None => trimmed,
    }
}

pub(crate) fn is_self_plugin_target(target: &str) -> bool {
    let name = extract_plugin_name(target);
    if name.eq_ignore_ascii_case("agy-lazy") {
        return true;
    }
    let trimmed = name.trim_end_matches(['/', '\\']).trim_end_matches(".git");
    let leaf = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    leaf.eq_ignore_ascii_case("agy-lazy") || leaf.eq_ignore_ascii_case("antigravity-lazy-hub")
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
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

fn read_active_mcp_server_names(mcp_path: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(meta) = fs::symlink_metadata(mcp_path) else {
        return names;
    };
    if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
        return names;
    }
    let Ok(raw) = fs::read_to_string(mcp_path) else {
        return names;
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return names;
    };
    let Some(servers) = root.get("mcpServers").and_then(Value::as_object) else {
        return names;
    };
    for (srv_name, spec_val) in servers {
        let Some(spec) = spec_val.as_object() else {
            continue;
        };
        if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        names.insert(srv_name.clone());
    }
    names
}

fn plugin_has_auth_bundle(plugin_dir: &Path) -> bool {
    plugin_dir.join("auth.json").is_file()
        || plugin_dir.join(".antigravity-plugin/auth.json").is_file()
        || plugin_dir.join("remote_auth.json").is_file()
        || plugin_dir
            .join(".antigravity-plugin/remote_auth.json")
            .is_file()
}

fn read_plugin_active_servers_with_auth(plugin_dir: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut active = BTreeSet::new();
    let mut auth_protected = BTreeSet::new();
    for &rel in PLUGIN_MCP_CONFIG_CANDIDATES {
        let mcp_path = plugin_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&mcp_path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&mcp_path) else {
            continue;
        };
        let Ok(root) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(servers) = root.get("mcpServers").and_then(Value::as_object) else {
            continue;
        };
        for (srv_name, spec_val) in servers {
            let Some(spec) = spec_val.as_object() else {
                continue;
            };
            if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let has_auth_provider = spec.get("authProviderType").is_some_and(|v| match v {
                Value::Null => false,
                Value::String(s) => !s.trim().is_empty(),
                _ => true,
            });
            if has_auth_provider {
                auth_protected.insert(srv_name.clone());
                continue;
            }
            if srv_name.eq_ignore_ascii_case("agy-lazy")
                || srv_name.eq_ignore_ascii_case("agy-lazy_hub")
            {
                continue;
            }
            active.insert(srv_name.clone());
        }
    }
    (active, auth_protected)
}

fn extract_plugin_from_rel_path(rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    let rest = norm.strip_prefix("plugins/")?;
    let name = rest.split('/').next()?;
    if name.trim().is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn read_snapshot_if_present(snapshot_dir: &Path) -> Option<SnapshotManifest> {
    let path = snapshot_dir.join("snapshot.json");
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn compute_plugin_drift(
    app: &AppRuntime,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<PluginDriftReport, AgyLazyError> {
    let config_root = app.resolve_config_root(scope, config_root_override.clone())?;
    let adapter = app.adapter(config_root.clone(), scope);
    let snapshot_dir = adapter.snapshot_dir().to_path_buf();
    let inv_opt: Option<ManagedInventory> = adapter.load_inventory()?;
    let snap_exists = snapshot_dir.join("snapshot.json").is_file();
    let initialized = snap_exists || inv_opt.is_some();

    let dry_run = commands::run_sync_dry_run(app, scope, config_root_override)?;
    let config_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
        .into_iter()
        .collect();
    let inv_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| inv.disabled_plugins.iter().cloned().collect())
        .unwrap_or_default();

    let new_disable_plugins: Vec<String> = dry_run
        .would_disable_plugins
        .iter()
        .filter(|name| {
            !inv_disabled.contains(name.as_str()) && !config_disabled.contains(name.as_str())
        })
        .cloned()
        .collect();

    let new_vault_skills = dry_run.would_vault_skills.clone();
    let new_vault_plugin_skills = dry_run.would_vault_plugin_skills.clone();
    let new_demote_plugin_rules = dry_run.would_demote_plugin_rules.clone();
    let new_vault_links: Vec<String> = dry_run
        .would_vault_links
        .iter()
        .map(|link| link.relative_path.clone())
        .collect();

    let live_global_servers = read_active_mcp_server_names(&config_root.join("mcp_config.json"));
    let new_proxy_servers: Vec<String> = dry_run
        .would_proxy_servers
        .iter()
        .filter(|name| live_global_servers.contains(name.as_str()))
        .cloned()
        .collect();

    let inv_server_names: BTreeSet<&str> = inv_opt
        .as_ref()
        .map(|inv| inv.servers.iter().map(|s| s.name.as_str()).collect())
        .unwrap_or_default();
    let hard_blocked_servers: BTreeSet<&str> = dry_run
        .whitelisted_servers
        .iter()
        .filter(|s| {
            s.reasons.iter().any(|r| {
                matches!(
                    r,
                    ProtectionReason::SelfPlugin
                        | ProtectionReason::AuthProvider
                        | ProtectionReason::OAuthManagedMcp
                        | ProtectionReason::ExplicitPluginAllowlist
                        | ProtectionReason::ExplicitServerAllowlist
                )
            })
        })
        .map(|s| s.server_name.as_str())
        .collect();
    let protected_server_names: BTreeSet<&str> = app
        .config
        .adapter
        .protection
        .protected_servers
        .iter()
        .map(String::as_str)
        .collect();
    let proxy_exclude_lower: BTreeSet<String> = app
        .config
        .adapter
        .protection
        .proxy_plugin_mcp_exclude
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let ignore_servers: BTreeSet<&str> = app
        .config
        .mcp_proxy
        .ignore_servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let now_ms = agy_lazy_discovery::current_unix_ms();
    let mut open_circuits = BTreeSet::new();
    for dir in [
        app.workspace.join(DEFAULT_CACHE_REL),
        config_root.join(DEFAULT_CACHE_REL),
    ] {
        for entry in ServerHealthStore::new(dir).list_unhealthy(now_ms) {
            if entry.circuit_open {
                open_circuits.insert(entry.server_name);
            }
        }
    }

    let mut live_plugin_active: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut new_unindexed_plugin_mcp_servers: BTreeSet<String> = BTreeSet::new();
    let mut unabsorbed_plugins: BTreeSet<String> = BTreeSet::new();

    let plugins_dir = config_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let plugin_dir = entry.path();
            let Some(plugin_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if plugin_name.eq_ignore_ascii_case("agy-lazy") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&plugin_dir) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            if config_disabled.contains(plugin_name) || is_plugin_manifest_disabled(&plugin_dir) {
                continue;
            }
            let (active, auth_protected) = read_plugin_active_servers_with_auth(&plugin_dir);
            if !active.is_empty() {
                live_plugin_active.insert(plugin_name.to_string(), active.clone());
            }

            if !app.config.adapter.protection.proxy_plugin_mcp_servers
                || is_reparse_or_symlink(&meta)
                || plugin_has_auth_bundle(&plugin_dir)
                || proxy_exclude_lower.contains(&plugin_name.to_ascii_lowercase())
            {
                continue;
            }
            for srv in active {
                if auth_protected.contains(&srv)
                    || inv_server_names.contains(srv.as_str())
                    || hard_blocked_servers.contains(srv.as_str())
                    || protected_server_names.contains(srv.as_str())
                    || ignore_servers.contains(srv.as_str())
                    || open_circuits.contains(&srv)
                {
                    continue;
                }
                new_unindexed_plugin_mcp_servers.insert(srv);
                unabsorbed_plugins.insert(plugin_name.to_string());
            }
        }
    }

    let new_proxy_plugin_mcp_servers: Vec<String> = dry_run
        .would_proxy_plugin_mcp_servers
        .iter()
        .filter(|plugin_name| {
            live_plugin_active
                .get(plugin_name.as_str())
                .is_some_and(|srvs| {
                    srvs.iter().any(|s| {
                        !protected_server_names.contains(s.as_str())
                            && !ignore_servers.contains(s.as_str())
                    })
                })
        })
        .cloned()
        .collect();

    for p in &new_disable_plugins {
        unabsorbed_plugins.insert(p.clone());
    }
    for p in &new_proxy_plugin_mcp_servers {
        unabsorbed_plugins.insert(p.clone());
    }
    for target in &new_vault_plugin_skills {
        if let Some(p) = extract_plugin_from_rel_path(target) {
            unabsorbed_plugins.insert(p);
        } else if let Some(p) = target.split('/').next().filter(|s| !s.trim().is_empty()) {
            unabsorbed_plugins.insert(p.trim().to_string());
        }
    }
    for target in &new_demote_plugin_rules {
        if let Some(p) = extract_plugin_from_rel_path(target) {
            unabsorbed_plugins.insert(p);
        }
    }

    let new_unindexed_vec: Vec<String> = new_unindexed_plugin_mcp_servers.into_iter().collect();
    let unabsorbed_vec: Vec<String> = unabsorbed_plugins.into_iter().collect();

    let has_drift = !new_disable_plugins.is_empty()
        || !new_vault_skills.is_empty()
        || !new_vault_plugin_skills.is_empty()
        || !new_demote_plugin_rules.is_empty()
        || !new_vault_links.is_empty()
        || !new_proxy_servers.is_empty()
        || !new_proxy_plugin_mcp_servers.is_empty()
        || !new_unindexed_vec.is_empty();

    let summary = if has_drift {
        let mut parts = Vec::new();
        if !unabsorbed_vec.is_empty() {
            parts.push(format!("plugins: {}", unabsorbed_vec.join(", ")));
        }
        if !new_vault_skills.is_empty() {
            parts.push(format!("{} direct skill(s)", new_vault_skills.len()));
        }
        if !new_vault_links.is_empty() {
            parts.push(format!("{} skill link(s)", new_vault_links.len()));
        }
        if !new_proxy_servers.is_empty() {
            parts.push(format!("{} MCP server(s)", new_proxy_servers.len()));
        }
        if !new_unindexed_vec.is_empty() {
            parts.push(format!(
                "{} unindexed plugin MCP server(s)",
                new_unindexed_vec.len()
            ));
        }
        parts.join(", ")
    } else {
        String::new()
    };

    Ok(PluginDriftReport {
        initialized,
        scope,
        config_root: config_root.display().to_string(),
        has_drift,
        new_disable_plugins,
        new_vault_skills,
        new_vault_plugin_skills,
        new_demote_plugin_rules,
        new_vault_links,
        new_proxy_servers,
        new_proxy_plugin_mcp_servers,
        new_unindexed_plugin_mcp_servers: new_unindexed_vec,
        unabsorbed_plugins: unabsorbed_vec,
        summary,
    })
}

fn absorb_after_plugin_change(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_index: bool,
) -> Result<(bool, SnapshotManifest), AgyLazyError> {
    let global_override = (scope == ProjectionScope::Global)
        .then(|| config_root.clone())
        .flatten();
    let rt = tokio::runtime::Handle::current();
    let mut app = AppRuntime::load_with_overrides(
        workspace.clone(),
        explicit_config.clone(),
        None,
        global_override.clone(),
    )?;
    let mut indexed = false;
    if !no_index {
        let _summary = tokio::task::block_in_place(|| {
            rt.block_on(commands::run_index(
                &app,
                None,
                false,
                None,
                config_root.as_deref(),
            ))
        })?;
        indexed = true;
        app = AppRuntime::load_with_overrides(workspace, explicit_config, None, global_override)?;
    }
    let manifest = commands::run_sync(&app, scope, config_root)?;
    Ok((indexed, manifest))
}

pub(crate) async fn run_plugin_install(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    target: String,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_sync: bool,
    no_index: bool,
) -> Result<Value, AgyLazyError> {
    let out = run_agy_plugin(&["install", target.trim()])?;
    if !out.success {
        let mut msg = format!(
            "agy plugin install '{}' failed (exit {:?}): {}",
            target.trim(),
            out.exit_code,
            if !out.stderr.is_empty() {
                &out.stderr
            } else {
                &out.stdout
            }
        );
        if cfg!(windows)
            && is_self_plugin_target(&target)
            && (out.stderr.contains("in use") || out.stderr.contains("Access is denied"))
        {
            msg.push_str(
                " — hint: update agy-lazy in-place on Windows via `irm https://raw.githubusercontent.com/modootoday/antigravity-lazy-hub/main/wrappers/shell/install.ps1 | iex`",
            );
        }
        return Err(AgyLazyError::new(ErrorCode::RouterTransportError, msg));
    }

    if no_sync {
        return Ok(json!({
            "ok": true,
            "action": "install",
            "target": target.trim(),
            "scope": scope.as_str(),
            "indexed": false,
            "synced": false,
            "agy_stdout": out.stdout,
        }));
    }

    let (indexed, manifest) =
        absorb_after_plugin_change(workspace, explicit_config, scope, config_root, no_index)?;
    Ok(json!({
        "ok": true,
        "action": "install",
        "target": target.trim(),
        "scope": scope.as_str(),
        "indexed": indexed,
        "synced": true,
        "snapshot_id": manifest.snapshot_id,
        "entries": manifest.entries.len(),
        "vault_entries": manifest.vault_entries.len(),
        "vault_links": manifest.vault_links.len(),
        "agy_stdout": out.stdout,
    }))
}

pub(crate) fn run_plugin_uninstall(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    target: String,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_sync: bool,
    force: bool,
) -> Result<Value, AgyLazyError> {
    let global_override = (scope == ProjectionScope::Global)
        .then(|| config_root.clone())
        .flatten();
    let app = AppRuntime::load_with_overrides(
        workspace.clone(),
        explicit_config.clone(),
        None,
        global_override.clone(),
    )?;
    let resolved_root = app.resolve_config_root(scope, config_root.clone())?;
    let adapter = app.adapter(resolved_root, scope);
    let snap_dir = adapter.snapshot_dir().to_path_buf();

    if is_self_plugin_target(&target)
        && !force
        && (snap_dir.join("snapshot.json").is_file() || snap_dir.join("inventory.json").is_file())
    {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            format!(
                "refusing to uninstall 'agy-lazy' while an active snapshot exists; run `agy-lazy restore --scope {}` first (or pass --force)",
                scope.as_str()
            ),
        ));
    }

    let out = run_agy_plugin(&["uninstall", target.trim()])?;
    if !out.success {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!(
                "agy plugin uninstall '{}' failed (exit {:?}): {}",
                target.trim(),
                out.exit_code,
                if !out.stderr.is_empty() {
                    &out.stderr
                } else {
                    &out.stdout
                }
            ),
        ));
    }

    let mut synced = false;
    let mut snapshot_id: Option<String> = None;
    if !no_sync && !is_self_plugin_target(&target) && snap_dir.join("inventory.json").is_file() {
        let refreshed =
            AppRuntime::load_with_overrides(workspace, explicit_config, None, global_override)?;
        let manifest = commands::run_sync(&refreshed, scope, config_root)?;
        synced = true;
        snapshot_id = Some(manifest.snapshot_id);
    }

    Ok(json!({
        "ok": true,
        "action": "uninstall",
        "target": target.trim(),
        "scope": scope.as_str(),
        "synced": synced,
        "snapshot_id": snapshot_id,
        "agy_stdout": out.stdout,
    }))
}

pub(crate) fn run_plugin_list(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
) -> Result<Value, AgyLazyError> {
    let use_external_meta = config_root.is_none() && scope == ProjectionScope::Global;
    let global_override = (scope == ProjectionScope::Global)
        .then(|| config_root.clone())
        .flatten();
    let app = AppRuntime::load_with_overrides(workspace, explicit_config, None, global_override)?;
    let resolved_root = app.resolve_config_root(scope, config_root.clone())?;
    let adapter = app.adapter(resolved_root.clone(), scope);
    let snap_dir = adapter.snapshot_dir().to_path_buf();
    let inv_opt = adapter.load_inventory()?;
    let snap_opt = read_snapshot_if_present(&snap_dir);
    let drift = compute_plugin_drift(&app, scope, config_root)?;

    let external_meta = if use_external_meta {
        load_agy_plugin_metadata()
    } else {
        BTreeMap::new()
    };
    let capabilities = scan_plugin_capabilities(&resolved_root, &external_meta)?;
    let cap_map: BTreeMap<String, _> = capabilities
        .into_iter()
        .map(|c| (c.plugin_name.clone(), c))
        .collect();
    let config_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&resolved_root)
        .into_iter()
        .collect();
    let inv_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| inv.disabled_plugins.iter().cloned().collect())
        .unwrap_or_default();
    let vaulted_plugins: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            inv.vaulted_skills
                .iter()
                .filter_map(|v| extract_plugin_from_rel_path(&v.source_rel_path))
                .collect()
        })
        .unwrap_or_default();
    let entry_plugins: BTreeSet<String> = snap_opt
        .as_ref()
        .map(|s| {
            s.entries
                .iter()
                .filter_map(|e| extract_plugin_from_rel_path(&e.relative_path))
                .collect()
        })
        .unwrap_or_default();
    let unabsorbed_set: BTreeSet<&str> = drift
        .unabsorbed_plugins
        .iter()
        .map(String::as_str)
        .collect();

    let mut plugin_names = BTreeSet::new();
    let plugins_dir = resolved_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    plugin_names.insert(name.to_string());
                }
            }
        }
    }

    let mut plugins = Vec::with_capacity(plugin_names.len());
    for name in plugin_names {
        let plugin_dir = plugins_dir.join(&name);
        let disabled_in_cfg = config_disabled.contains(&name);
        let manifest_disabled = is_plugin_manifest_disabled(&plugin_dir);
        let state = if name.eq_ignore_ascii_case("agy-lazy") {
            "self"
        } else if inv_disabled.contains(&name) {
            "absorbed_disabled"
        } else if disabled_in_cfg || manifest_disabled {
            "user_disabled"
        } else if unabsorbed_set.contains(name.as_str()) {
            "unabsorbed"
        } else if vaulted_plugins.contains(&name) || entry_plugins.contains(&name) {
            "absorbed_surgical"
        } else {
            "protected"
        };
        let cap = cap_map.get(&name);
        let ext = external_meta.get(&name);
        plugins.push(json!({
            "name": name,
            "agy_lazy_state": state,
            "enabled": !disabled_in_cfg && !manifest_disabled,
            "marketplace": ext.and_then(|m| m.marketplace.clone()).or_else(|| cap.and_then(|c| c.marketplace.clone())),
            "skill_count": cap.map(|c| c.skill_count).unwrap_or(0),
            "mcp_server_count": cap.map(|c| c.mcp_server_count).unwrap_or(0),
            "has_hooks": cap.is_some_and(|c| c.has_hooks),
            "has_rules": cap.is_some_and(|c| c.has_rules),
            "has_agents": cap.is_some_and(|c| c.has_agents),
        }));
    }

    Ok(json!({
        "scope": scope.as_str(),
        "config_root": resolved_root.display().to_string(),
        "initialized": drift.initialized,
        "plugins": plugins,
        "drift": drift,
    }))
}

pub(crate) fn run_plugin_enable(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    target: String,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_sync: bool,
) -> Result<Value, AgyLazyError> {
    let out = run_agy_plugin(&["enable", target.trim()])?;
    if !out.success {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!(
                "agy plugin enable '{}' failed (exit {:?}): {}",
                target.trim(),
                out.exit_code,
                if !out.stderr.is_empty() {
                    &out.stderr
                } else {
                    &out.stdout
                }
            ),
        ));
    }

    let mut note: Option<String> = None;
    if !no_sync {
        let global_override = (scope == ProjectionScope::Global)
            .then(|| config_root.clone())
            .flatten();
        let app =
            AppRuntime::load_with_overrides(workspace, explicit_config, None, global_override)?;
        let resolved_root = app.resolve_config_root(scope, config_root)?;
        let adapter = app.adapter(resolved_root, scope);
        if let Ok(Some(inv)) = adapter.load_inventory() {
            let plugin_name = extract_plugin_name(&target);
            if inv
                .disabled_plugins
                .iter()
                .any(|p| p.eq_ignore_ascii_case(plugin_name))
            {
                note = Some(format!(
                    "'{plugin_name}' is currently managed in agy-lazy disabled_plugins; add it to adapter.protection.protected_plugins before the next `agy-lazy sync` to keep it natively enabled"
                ));
            }
        }
    }

    Ok(json!({
        "ok": true,
        "action": "enable",
        "target": target.trim(),
        "scope": scope.as_str(),
        "note": note,
        "agy_stdout": out.stdout,
    }))
}

pub(crate) fn run_plugin_disable(target: String) -> Result<Value, AgyLazyError> {
    let plugin_name = extract_plugin_name(&target);
    if plugin_name.eq_ignore_ascii_case("agy-lazy") {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "self-plugin 'agy-lazy' must never be disabled",
        ));
    }
    let out = run_agy_plugin(&["disable", target.trim()])?;
    if !out.success {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!(
                "agy plugin disable '{}' failed (exit {:?}): {}",
                target.trim(),
                out.exit_code,
                if !out.stderr.is_empty() {
                    &out.stderr
                } else {
                    &out.stdout
                }
            ),
        ));
    }
    Ok(json!({
        "ok": true,
        "action": "disable",
        "target": target.trim(),
        "agy_stdout": out.stdout,
    }))
}

pub(crate) fn run_plugin_import(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    source: Option<String>,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_sync: bool,
    no_index: bool,
) -> Result<Value, AgyLazyError> {
    let mut args = vec!["import"];
    if let Some(ref src) = source {
        args.push(src.trim());
    }
    let out = run_agy_plugin(&args)?;
    if !out.success {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!(
                "agy plugin import failed (exit {:?}): {}",
                out.exit_code,
                if !out.stderr.is_empty() {
                    &out.stderr
                } else {
                    &out.stdout
                }
            ),
        ));
    }

    if no_sync {
        return Ok(json!({
            "ok": true,
            "action": "import",
            "source": source,
            "scope": scope.as_str(),
            "indexed": false,
            "synced": false,
            "agy_stdout": out.stdout,
        }));
    }

    let (indexed, manifest) =
        absorb_after_plugin_change(workspace, explicit_config, scope, config_root, no_index)?;
    Ok(json!({
        "ok": true,
        "action": "import",
        "source": source,
        "scope": scope.as_str(),
        "indexed": indexed,
        "synced": true,
        "snapshot_id": manifest.snapshot_id,
        "entries": manifest.entries.len(),
        "vault_entries": manifest.vault_entries.len(),
        "vault_links": manifest.vault_links.len(),
        "agy_stdout": out.stdout,
    }))
}

pub(crate) fn run_plugin_validate(
    target: Option<String>,
    strict: bool,
    json_flag: bool,
) -> Result<String, AgyLazyError> {
    let mut args = vec!["validate"];
    if let Some(ref t) = target {
        args.push(t.trim());
    }
    if strict {
        args.push("--strict");
    }
    if json_flag {
        args.push("--json");
    }
    let out = run_agy_plugin(&args)?;
    if !out.success {
        return Err(AgyLazyError::new(
            ErrorCode::RouterTransportError,
            format!(
                "agy plugin validate failed (exit {:?}): {}",
                out.exit_code,
                if !out.stderr.is_empty() {
                    &out.stderr
                } else {
                    &out.stdout
                }
            ),
        ));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::ProjectionScope;
    use tempfile::TempDir;

    #[test]
    fn extract_name_and_self_plugin_detection_cover_urls_and_marketplaces() {
        assert_eq!(extract_plugin_name("firebase@official"), "firebase");
        assert_eq!(extract_plugin_name("  arks  "), "arks");
        assert_eq!(
            extract_plugin_name("https://github.com/modootoday/antigravity-lazy-hub"),
            "https://github.com/modootoday/antigravity-lazy-hub"
        );
        assert!(is_self_plugin_target("agy-lazy"));
        assert!(is_self_plugin_target("AGY-LAZY@local"));
        assert!(is_self_plugin_target(
            "https://github.com/modootoday/antigravity-lazy-hub.git"
        ));
        assert!(!is_self_plugin_target(
            "firebase@antigravity-plugins-official"
        ));
        assert!(!is_self_plugin_target("my-other-plugin"));
    }

    #[test]
    fn disable_self_plugin_fails_closed() {
        let err = run_plugin_disable("agy-lazy".to_string()).expect_err("must deny self disable");
        assert_eq!(err.code, ErrorCode::PolicyDenied);
    }

    #[test]
    fn drift_report_is_false_after_sync_and_true_when_new_plugin_added() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let p1 = global_root.join("plugins").join("existing");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(p1.join("skills").join("s1")).unwrap();
        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(p1.join("plugin.json"), r#"{"name":"existing"}"#).unwrap();
        fs::write(p1.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            p1.join("skills").join("s1").join("SKILL.md"),
            "---\nname: s1\ndescription: Skill one.\n---\n# S1\nBody\n",
        )
        .unwrap();

        let app = AppRuntime::load_with_overrides(
            workspace.clone(),
            None,
            None,
            Some(global_root.clone()),
        )
        .unwrap();
        // Before sync: drift must be true.
        let before =
            compute_plugin_drift(&app, ProjectionScope::Global, Some(global_root.clone())).unwrap();
        assert!(before.has_drift, "expected drift before sync: {before:?}");
        assert!(before.unabsorbed_plugins.contains(&"existing".to_string()));

        // Run sync -> drift must drop to false!
        commands::run_sync(&app, ProjectionScope::Global, Some(global_root.clone())).unwrap();
        let app_after = AppRuntime::load_with_overrides(
            workspace.clone(),
            None,
            None,
            Some(global_root.clone()),
        )
        .unwrap();
        let after = compute_plugin_drift(
            &app_after,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(
            !after.has_drift,
            "expected zero drift after sync, got: {after:?}"
        );
        assert!(after.initialized);

        // Add a brand-new external plugin with rules -> drift must become true!
        let p2 = global_root.join("plugins").join("new-ext");
        fs::create_dir_all(p2.join("rules")).unwrap();
        fs::write(p2.join("plugin.json"), r#"{"name":"new-ext"}"#).unwrap();
        fs::write(
            p2.join("rules").join("guide.md"),
            "# New Ext\nAlways do X.\n",
        )
        .unwrap();

        let app_new = AppRuntime::load_with_overrides(
            workspace.clone(),
            None,
            None,
            Some(global_root.clone()),
        )
        .unwrap();
        let with_new =
            compute_plugin_drift(&app_new, ProjectionScope::Global, Some(global_root.clone()))
                .unwrap();
        assert!(
            with_new.has_drift,
            "expected drift after installing new-ext: {with_new:?}"
        );
        assert!(with_new.unabsorbed_plugins.contains(&"new-ext".to_string()));

        // Add a plugin with an unindexed MCP server -> drift must also detect it!
        let p3 = global_root.join("plugins").join("new-mcp");
        fs::create_dir_all(&p3).unwrap();
        fs::write(p3.join("plugin.json"), r#"{"name":"new-mcp"}"#).unwrap();
        fs::write(p3.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            p3.join("mcp_config.json"),
            r#"{"mcpServers":{"fresh-srv":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();

        let app_mcp =
            AppRuntime::load_with_overrides(workspace, None, None, Some(global_root.clone()))
                .unwrap();
        let with_mcp =
            compute_plugin_drift(&app_mcp, ProjectionScope::Global, Some(global_root)).unwrap();
        assert!(with_mcp.has_drift);
        assert!(with_mcp
            .new_unindexed_plugin_mcp_servers
            .contains(&"fresh-srv".to_string()));
        assert!(with_mcp.unabsorbed_plugins.contains(&"new-mcp".to_string()));
    }
}
