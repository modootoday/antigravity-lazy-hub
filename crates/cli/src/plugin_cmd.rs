use crate::commands;
use crate::runtime::{
    default_global_config_dir, load_raw_and_validate_config, AppRuntime, DEFAULT_CACHE_REL,
    DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_adapter::{evaluate_protection, AntigravityAdapter};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory, McpServerConfig,
    McpTransportKind, ProjectionPlan, ProjectionScope, ProtectionReason, SnapshotManifest,
    INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    cache_scope_for_source, current_unix_ms, discover_direct_skill_dirs,
    discover_direct_skill_links, discover_plugin_rule_demote_targets,
    discover_plugin_skill_vault_targets, is_plugin_manifest_disabled, is_self_server,
    load_agy_plugin_metadata, parse_mcp_config_detailed, read_disabled_plugins_from_config,
    scan_plugin_capabilities, CacheLookup, SchemaCache, ServerHealthStore,
    PLUGIN_MCP_CONFIG_CANDIDATES,
};
use chrono::Utc;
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

/// Zero-mutation, zero-spawn, zero-hydration exact drift report powering
/// `agy-lazy plugin status` and the read-only `SessionStart` drift-check hook.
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

fn resolve_config_root_fast(
    workspace: &Path,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<PathBuf, AgyLazyError> {
    if let Some(root) = config_root_override {
        return Ok(root);
    }
    match scope {
        ProjectionScope::Workspace => Ok(workspace.join(DEFAULT_CONFIG_ROOT_REL)),
        ProjectionScope::Global => default_global_config_dir().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::ConfigInvalid,
                "could not determine home directory for global scope (HOME/USERPROFILE unset)",
            )
        }),
    }
}

fn extract_pinned_sets(pinned: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut pinned_skills = BTreeSet::new();
    let mut pinned_servers = BTreeSet::new();
    for raw in pinned {
        let entry = raw.trim();
        if let Some(rest) = entry.strip_prefix("skill:") {
            let leaf = rest.rsplit(':').next().unwrap_or(rest).trim();
            if !leaf.is_empty() && leaf != "*" {
                pinned_skills.insert(leaf.to_ascii_lowercase());
            }
        } else if let Some(rest) = entry.strip_prefix("mcp:") {
            let srv = rest.split(':').next().unwrap_or("").trim();
            if !srv.is_empty() && srv != "*" {
                pinned_servers.insert(srv.to_string());
            }
        }
    }
    (pinned_skills, pinned_servers)
}

fn read_skill_frontmatter_name_fast(skill_dir: &Path) -> Option<String> {
    let md_path = skill_dir.join("SKILL.md");
    let raw = fs::read_to_string(md_path).ok()?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let normalized = trimmed.replace("\r\n", "\n");
    let rest = normalized.strip_prefix("---\n")?;
    for line in rest.lines() {
        let t = line.trim();
        if t == "---" || t == "..." {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim() == "name" {
                let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn plugin_has_auth_bundle(plugin_dir: &Path) -> bool {
    plugin_dir.join("auth.json").is_file()
        || plugin_dir.join(".antigravity-plugin/auth.json").is_file()
        || plugin_dir.join("remote_auth.json").is_file()
        || plugin_dir
            .join(".antigravity-plugin/remote_auth.json")
            .is_file()
}

fn read_active_mcp_servers_from_file(
    mcp_path: &Path,
    source: &str,
    plugin_dir: Option<&Path>,
) -> Vec<McpServerConfig> {
    let Ok(meta) = fs::symlink_metadata(mcp_path) else {
        return Vec::new();
    };
    if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(mcp_path) else {
        return Vec::new();
    };
    let effective =
        if mcp_path.ends_with(Path::new("com.google.antigravity").join("mcp_config.json")) {
            // Avoid parse errors on auth-provider-only overlay files.
            let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
                return Vec::new();
            };
            if let Some(servers) = val.get_mut("mcpServers").and_then(Value::as_object_mut) {
                servers.retain(|_, spec| {
                    spec.as_object().is_none_or(|obj| {
                        obj.contains_key("command")
                            || obj.contains_key("url")
                            || obj.contains_key("serverUrl")
                            || obj.get("authProviderType").is_none()
                    })
                });
            }
            serde_json::to_string(&val).unwrap_or(raw)
        } else {
            raw
        };
    parse_mcp_config_detailed(&effective, source, plugin_dir)
        .map(|entries| {
            entries
                .into_iter()
                .map(|e| e.config)
                .filter(|s| !is_self_server(s))
                .collect()
        })
        .unwrap_or_default()
}

fn read_plugin_active_servers_with_auth(
    plugin_dir: &Path,
    plugin_source: &str,
) -> (BTreeMap<String, McpServerConfig>, BTreeSet<String>) {
    let mut active = BTreeMap::new();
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
            }
        }
        for srv in read_active_mcp_servers_from_file(&mcp_path, plugin_source, Some(plugin_dir)) {
            if !auth_protected.contains(&srv.name) {
                active.entry(srv.name.clone()).or_insert(srv);
            }
        }
    }
    for name in &auth_protected {
        active.remove(name);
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

fn placeholder_meta_server() -> McpServerConfig {
    McpServerConfig {
        name: "agy-lazy".to_string(),
        transport: McpTransportKind::Stdio {
            command: "agy-lazy".to_string(),
            args: vec!["serve".to_string()],
            env: BTreeMap::new(),
        },
        source: "agy-lazy".to_string(),
    }
}

/// True `< 100ms` zero-spawn, zero-hydration drift detector.
/// Never invokes `agy plugin list --json`, never hydrates vault blobs, and never builds
/// BM25F/TDWA vectors or Lua VMs.
pub(crate) fn run_plugin_status_fast(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<PluginDriftReport, AgyLazyError> {
    let loaded = load_raw_and_validate_config(workspace, explicit_config)?;
    let config = loaded.config;
    let config_root = resolve_config_root_fast(workspace, scope, config_root_override)?;
    let adapter = AntigravityAdapter::new_with_scope(config_root.clone(), &config.adapter, scope);
    let snapshot_dir = adapter.snapshot_dir().to_path_buf();
    let inv_opt: Option<ManagedInventory> = adapter.load_inventory()?;
    let snap_exists = snapshot_dir.join("snapshot.json").is_file();
    let initialized = snap_exists || inv_opt.is_some();

    let scope_prefix = match scope {
        ProjectionScope::Global => "global",
        ProjectionScope::Workspace => "workspace",
    };

    // Local disk capability scan only (zero external CLI spawns).
    let plugin_capabilities = scan_plugin_capabilities(&config_root, &BTreeMap::new())?;
    let config_disabled_lower: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let inv_disabled_lower: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            inv.disabled_plugins
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    let active_candidates: Vec<String> = plugin_capabilities
        .iter()
        .map(|c| c.plugin_name.clone())
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            !name.eq_ignore_ascii_case("agy-lazy")
                && !(config_disabled_lower.contains(&lower) && !inv_disabled_lower.contains(&lower))
        })
        .collect();

    let (pinned_skills, pinned_servers) = extract_pinned_sets(&config.pinning.pinned);
    let protected_server_names: BTreeSet<&str> = config
        .adapter
        .protection
        .protected_servers
        .iter()
        .map(String::as_str)
        .collect();
    let proxy_exclude_lower: BTreeSet<String> = config
        .adapter
        .protection
        .proxy_plugin_mcp_exclude
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let ignore_servers: BTreeSet<&str> = config
        .mcp_proxy
        .ignore_servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    // Collect live servers for protection evaluation (global mcp_config.json + plugin configs).
    let mut live_global_servers: Vec<McpServerConfig> = Vec::new();
    let global_mcp_path = config_root.join("mcp_config.json");
    if global_mcp_path.is_file() {
        live_global_servers =
            read_active_mcp_servers_from_file(&global_mcp_path, scope_prefix, None);
    }

    let mut all_eval_servers: Vec<McpServerConfig> = live_global_servers.clone();
    let mut live_server_to_plugin: BTreeMap<String, (String, McpServerConfig)> = BTreeMap::new();
    let mut plugins_with_auth: BTreeSet<String> = BTreeSet::new();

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
            let lower = plugin_name.to_ascii_lowercase();
            if config_disabled_lower.contains(&lower) || is_plugin_manifest_disabled(&plugin_dir) {
                continue;
            }
            let plugin_source = format!("{scope_prefix}:plugin:{plugin_name}");
            let has_auth = plugin_has_auth_bundle(&plugin_dir);
            if has_auth {
                plugins_with_auth.insert(lower.clone());
            }
            let (active_map, auth_protected) =
                read_plugin_active_servers_with_auth(&plugin_dir, &plugin_source);
            for (srv_name, srv_cfg) in active_map {
                all_eval_servers.push(srv_cfg.clone());
                if !has_auth
                    && !is_reparse_or_symlink(&meta)
                    && !auth_protected.contains(&srv_name)
                    && !proxy_exclude_lower.contains(&lower)
                {
                    live_server_to_plugin
                        .entry(srv_name)
                        .or_insert_with(|| (plugin_name.to_string(), srv_cfg));
                }
            }
        }
    }

    let dummy_inventory = ManagedInventory {
        schema_version: INVENTORY_SCHEMA_VERSION,
        created_at: Utc::now(),
        scope,
        baseline_static_tokens: 0,
        servers: all_eval_servers,
        skills: Vec::new(),
        disabled_plugins: inv_opt
            .as_ref()
            .map(|inv| inv.disabled_plugins.clone())
            .unwrap_or_default(),
        vaulted_skills: Vec::new(),
        vaulted_links: Vec::new(),
    };
    let eval_plan = ProjectionPlan {
        scope,
        pinned_items: Vec::new(),
        pinned_servers: Vec::new(),
        disable_plugins: Vec::new(),
        meta_server: placeholder_meta_server(),
        inventory: dummy_inventory,
        protection: config.adapter.protection.clone(),
        plugin_capabilities,
        protected_plugins: Vec::new(),
        whitelisted_servers: Vec::new(),
        vault_skill_dirs: Vec::new(),
        vault_plugin_skill_targets: Vec::new(),
        demote_plugin_rule_targets: Vec::new(),
        proxy_plugin_mcp_targets: Vec::new(),
        vault_link_dirs: Vec::new(),
    };
    let evaluation = evaluate_protection(&eval_plan);

    let new_disable_plugins: Vec<String> = evaluation
        .disable_plugins
        .iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            !inv_disabled_lower.contains(&lower) && !config_disabled_lower.contains(&lower)
        })
        .cloned()
        .collect();
    let disabling_lower: BTreeSet<String> = evaluation
        .disable_plugins
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // Direct skills not explicitly pinned.
    let new_vault_skills: Vec<String> = if config.adapter.protection.vault_direct_skills {
        discover_direct_skill_dirs(&config_root)
            .into_iter()
            .filter(|dir| {
                let dir_name = dir.to_ascii_lowercase();
                if pinned_skills.contains(&dir_name) {
                    return false;
                }
                if let Some(fm_name) =
                    read_skill_frontmatter_name_fast(&config_root.join("skills").join(dir))
                {
                    if pinned_skills.contains(&fm_name.to_ascii_lowercase()) {
                        return false;
                    }
                }
                true
            })
            .collect()
    } else {
        Vec::new()
    };

    // Direct skill links not explicitly pinned.
    let new_vault_links: Vec<String> = if config.adapter.protection.vault_links {
        discover_direct_skill_links(&config_root)
            .into_iter()
            .filter(|rel| {
                let leaf = rel
                    .replace('\\', "/")
                    .rsplit('/')
                    .next()
                    .unwrap_or(rel)
                    .to_ascii_lowercase();
                !pinned_skills.contains(&leaf)
            })
            .collect()
    } else {
        Vec::new()
    };

    // Sub-plugin skills on active non-disabled plugins (skipping pinned skills).
    let new_vault_plugin_skills: Vec<String> = if config.adapter.protection.vault_plugin_skills {
        discover_plugin_skill_vault_targets(
            &config_root,
            &active_candidates,
            &config.adapter.protection.vault_plugin_skills_exclude,
        )
        .into_iter()
        .filter(|t| !disabling_lower.contains(&t.plugin_name.to_ascii_lowercase()))
        .filter(|t| match t.skill_dir.as_deref() {
            Some(dir) => {
                if pinned_skills.contains(&dir.to_ascii_lowercase()) {
                    return false;
                }
                let sdir = config_root
                    .join("plugins")
                    .join(&t.plugin_name)
                    .join("skills")
                    .join(dir);
                if let Some(fm_name) = read_skill_frontmatter_name_fast(&sdir) {
                    if pinned_skills.contains(&fm_name.to_ascii_lowercase()) {
                        return false;
                    }
                }
                true
            }
            None => true,
        })
        .map(|t| match t.skill_dir {
            Some(dir) => format!("{}/{dir}", t.plugin_name),
            None => format!("{}/*", t.plugin_name),
        })
        .collect()
    } else {
        Vec::new()
    };

    // Always-on (non-AGENTS.md / non-GEMINI.md) plugin rules on active non-disabled plugins.
    let new_demote_plugin_rules: Vec<String> = if config.adapter.protection.demote_plugin_rules {
        discover_plugin_rule_demote_targets(
            &config_root,
            &active_candidates,
            &config.adapter.protection.demote_plugin_rules_exclude,
        )
        .into_iter()
        .filter(|t| !disabling_lower.contains(&t.plugin_name.to_ascii_lowercase()))
        .map(|t| t.rel_path)
        .collect()
    } else {
        Vec::new()
    };

    // Live root mcp_config.json servers not kept natively.
    let new_proxy_servers: Vec<String> = live_global_servers
        .iter()
        .map(|s| &s.name)
        .filter(|name| {
            !evaluation.keep_server_names.contains(name.as_str())
                && !pinned_servers.contains(name.as_str())
                && !protected_server_names.contains(name.as_str())
                && !ignore_servers.contains(name.as_str())
        })
        .cloned()
        .collect();

    let hard_blocked_servers: BTreeSet<&str> = evaluation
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

    let inv_server_names: BTreeSet<&str> = inv_opt
        .as_ref()
        .map(|inv| inv.servers.iter().map(|s| s.name.as_str()).collect())
        .unwrap_or_default();

    let ttl_sec = config
        .discovery
        .as_ref()
        .map(|d| d.schema_cache_ttl_sec)
        .unwrap_or(3600);
    let now_ms = current_unix_ms();
    let cache_dir = match scope {
        ProjectionScope::Global => config_root.join(DEFAULT_CACHE_REL),
        ProjectionScope::Workspace => workspace.join(DEFAULT_CACHE_REL),
    };
    let schema_cache = SchemaCache::new(cache_dir.clone(), ttl_sec);
    let mut open_circuits = BTreeSet::new();
    for dir in [
        workspace.join(DEFAULT_CACHE_REL),
        config_root.join(DEFAULT_CACHE_REL),
    ] {
        for entry in ServerHealthStore::new(dir).list_unhealthy(now_ms) {
            if entry.circuit_open {
                open_circuits.insert(entry.server_name);
            }
        }
    }

    let mut new_proxy_plugin_mcp_servers: Vec<String> = Vec::new();
    let mut new_unindexed_plugin_mcp_servers: Vec<String> = Vec::new();
    let mut unabsorbed_plugins: BTreeSet<String> = BTreeSet::new();

    if config.adapter.protection.proxy_plugin_mcp_servers {
        for (srv_name, (plugin_name, srv_cfg)) in live_server_to_plugin {
            if plugins_with_auth.contains(&plugin_name.to_ascii_lowercase())
                || disabling_lower.contains(&plugin_name.to_ascii_lowercase())
                || hard_blocked_servers.contains(srv_name.as_str())
                || pinned_servers.contains(srv_name.as_str())
                || protected_server_names.contains(srv_name.as_str())
                || ignore_servers.contains(srv_name.as_str())
            {
                continue;
            }
            let cache_scope = cache_scope_for_source(&srv_cfg.source);
            let is_cached = matches!(
                schema_cache.lookup_scoped(&srv_cfg, &cache_scope, now_ms),
                CacheLookup::Hit(ref tools) | CacheLookup::Stale(ref tools) if !tools.is_empty()
            );
            if is_cached {
                new_proxy_plugin_mcp_servers.push(srv_name);
                unabsorbed_plugins.insert(plugin_name);
            } else if !inv_server_names.contains(srv_name.as_str())
                && !open_circuits.contains(&srv_name)
            {
                new_unindexed_plugin_mcp_servers.push(srv_name);
                unabsorbed_plugins.insert(plugin_name);
            }
        }
    }

    for p in &new_disable_plugins {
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

    let unabsorbed_vec: Vec<String> = unabsorbed_plugins.into_iter().collect();
    let has_drift = !new_disable_plugins.is_empty()
        || !new_vault_skills.is_empty()
        || !new_vault_plugin_skills.is_empty()
        || !new_demote_plugin_rules.is_empty()
        || !new_vault_links.is_empty()
        || !new_proxy_servers.is_empty()
        || !new_proxy_plugin_mcp_servers.is_empty()
        || !new_unindexed_plugin_mcp_servers.is_empty();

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
        if !new_proxy_plugin_mcp_servers.is_empty() {
            parts.push(format!(
                "{} plugin MCP server(s)",
                new_proxy_plugin_mcp_servers.len()
            ));
        }
        if !new_unindexed_plugin_mcp_servers.is_empty() {
            parts.push(format!(
                "{} unindexed plugin MCP server(s)",
                new_unindexed_plugin_mcp_servers.len()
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
        new_unindexed_plugin_mcp_servers,
        unabsorbed_plugins: unabsorbed_vec,
        summary,
    })
}

async fn absorb_after_plugin_change(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root: Option<PathBuf>,
    no_index: bool,
) -> Result<(bool, Vec<String>, SnapshotManifest), AgyLazyError> {
    let global_override = (scope == ProjectionScope::Global)
        .then(|| config_root.clone())
        .flatten();
    let mut app = AppRuntime::load_with_overrides(
        workspace.clone(),
        explicit_config.clone(),
        None,
        global_override.clone(),
    )?;
    let mut indexed = false;
    let mut failed_servers = Vec::new();
    if !no_index {
        let summary = commands::run_index(&app, None, false, None, config_root.as_deref()).await?;
        indexed = true;
        failed_servers = summary.failed_servers;
        app = AppRuntime::load_with_overrides(workspace, explicit_config, None, global_override)?;
    }
    let manifest = commands::run_sync(&app, scope, config_root)?;
    Ok((indexed, failed_servers, manifest))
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
            "failed_servers": [],
            "agy_stdout": out.stdout,
        }));
    }

    let (indexed, failed_servers, manifest) =
        absorb_after_plugin_change(workspace, explicit_config, scope, config_root, no_index)
            .await?;
    Ok(json!({
        "ok": true,
        "action": "install",
        "target": target.trim(),
        "scope": scope.as_str(),
        "indexed": indexed,
        "synced": true,
        "failed_servers": failed_servers,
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
    let loaded = load_raw_and_validate_config(&workspace, explicit_config)?;
    let resolved_root = resolve_config_root_fast(&workspace, scope, config_root)?;
    let adapter = AntigravityAdapter::new_with_scope(resolved_root, &loaded.config.adapter, scope);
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

    let mut pruned = false;
    if !no_sync && !is_self_plugin_target(&target) {
        let plugin_name = extract_plugin_name(&target);
        pruned = adapter.prune_plugin(plugin_name)?;
    }

    Ok(json!({
        "ok": true,
        "action": "uninstall",
        "target": target.trim(),
        "scope": scope.as_str(),
        "pruned": pruned,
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
    let loaded = load_raw_and_validate_config(&workspace, explicit_config.clone())?;
    let resolved_root = resolve_config_root_fast(&workspace, scope, config_root.clone())?;
    let adapter =
        AntigravityAdapter::new_with_scope(resolved_root.clone(), &loaded.config.adapter, scope);
    let snap_dir = adapter.snapshot_dir().to_path_buf();
    let inv_opt = adapter.load_inventory()?;
    let snap_opt = read_snapshot_if_present(&snap_dir);
    let drift = run_plugin_status_fast(&workspace, explicit_config, scope, config_root)?;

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
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let inv_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            inv.disabled_plugins
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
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
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_dir() || is_reparse_or_symlink(&meta) {
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        plugin_names.insert(name.to_string());
                    }
                }
            }
        }
    }

    let mut plugins = Vec::with_capacity(plugin_names.len());
    for name in plugin_names {
        let plugin_dir = plugins_dir.join(&name);
        let lower = name.to_ascii_lowercase();
        let disabled_in_cfg = config_disabled.contains(&lower);
        let manifest_disabled = is_plugin_manifest_disabled(&plugin_dir);
        let state = if name.eq_ignore_ascii_case("agy-lazy") {
            "self"
        } else if inv_disabled.contains(&lower) {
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
        let loaded = load_raw_and_validate_config(&workspace, explicit_config)?;
        let resolved_root = resolve_config_root_fast(&workspace, scope, config_root)?;
        let adapter =
            AntigravityAdapter::new_with_scope(resolved_root, &loaded.config.adapter, scope);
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
    if is_self_plugin_target(&target) {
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

pub(crate) async fn run_plugin_import(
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
            "failed_servers": [],
            "agy_stdout": out.stdout,
        }));
    }

    let (indexed, failed_servers, manifest) =
        absorb_after_plugin_change(workspace, explicit_config, scope, config_root, no_index)
            .await?;
    Ok(json!({
        "ok": true,
        "action": "import",
        "source": source,
        "scope": scope.as_str(),
        "indexed": indexed,
        "synced": true,
        "failed_servers": failed_servers,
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
    use agy_lazy_contracts::{McpToolDescriptor, ProjectionScope};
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
        assert!(is_self_plugin_target("./plugins/agy-lazy"));
        assert!(is_self_plugin_target(
            "https://github.com/modootoday/antigravity-lazy-hub.git"
        ));
        assert!(!is_self_plugin_target(
            "firebase@antigravity-plugins-official"
        ));
        assert!(!is_self_plugin_target("my-other-plugin"));
    }

    #[test]
    fn disable_self_plugin_fails_closed_for_name_path_and_url() {
        for target in [
            "agy-lazy",
            "./plugins/agy-lazy",
            "https://github.com/modootoday/antigravity-lazy-hub",
        ] {
            let err = run_plugin_disable(target.to_string()).expect_err("must deny self disable");
            assert_eq!(err.code, ErrorCode::PolicyDenied);
        }
    }

    #[test]
    fn drift_report_is_zero_spawn_false_after_sync_and_maps_server_to_parent_plugin() {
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

        let before = run_plugin_status_fast(
            &workspace,
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(before.has_drift, "expected drift before sync: {before:?}");
        assert!(before.unabsorbed_plugins.contains(&"existing".to_string()));

        let app = AppRuntime::load_with_overrides(
            workspace.clone(),
            None,
            None,
            Some(global_root.clone()),
        )
        .unwrap();
        commands::run_sync(&app, ProjectionScope::Global, Some(global_root.clone())).unwrap();

        let after = run_plugin_status_fast(
            &workspace,
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(
            !after.has_drift,
            "expected zero drift after sync: {after:?}"
        );
        assert!(after.initialized);

        // Plugin `my-ext` exposes server `ext-srv` (different name!) — cached & unproxied!
        let p2 = global_root.join("plugins").join("my-ext");
        fs::create_dir_all(&p2).unwrap();
        fs::write(p2.join("plugin.json"), r#"{"name":"my-ext"}"#).unwrap();
        fs::write(p2.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            p2.join("mcp_config.json"),
            r#"{"mcpServers":{"ext-srv":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();

        let srv = McpServerConfig {
            name: "ext-srv".to_string(),
            transport: McpTransportKind::Stdio {
                command: "echo".to_string(),
                args: vec!["hi".to_string()],
                env: BTreeMap::new(),
            },
            source: "global:plugin:my-ext".to_string(),
        };
        let cache = SchemaCache::new(global_root.join(DEFAULT_CACHE_REL), 3600);
        cache
            .store_scoped(
                &srv,
                &cache_scope_for_source(&srv.source),
                &[McpToolDescriptor {
                    id: "mcp:ext-srv:ping".to_string(),
                    server_name: "ext-srv".to_string(),
                    name: "ping".to_string(),
                    source: "global:plugin:my-ext".to_string(),
                    summary: "ping".to_string(),
                    description: "ping".to_string(),
                    input_schema: json!({"type":"object"}),
                    tags: vec![],
                    estimated_tokens: 10,
                    ttl_ms: None,
                    cache_scope: None,
                }],
                current_unix_ms(),
                None,
            )
            .unwrap();

        let with_cached_srv = run_plugin_status_fast(
            &workspace,
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(with_cached_srv.has_drift);
        assert!(with_cached_srv
            .new_proxy_plugin_mcp_servers
            .contains(&"ext-srv".to_string()));
        assert!(with_cached_srv
            .unabsorbed_plugins
            .contains(&"my-ext".to_string()));
        assert!(!with_cached_srv
            .unabsorbed_plugins
            .contains(&"ext-srv".to_string()));

        // Plugin `new-mcp` with unindexed server `fresh-srv` -> detected as unindexed!
        let p3 = global_root.join("plugins").join("new-mcp");
        fs::create_dir_all(&p3).unwrap();
        fs::write(p3.join("plugin.json"), r#"{"name":"new-mcp"}"#).unwrap();
        fs::write(p3.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            p3.join("mcp_config.json"),
            r#"{"mcpServers":{"fresh-srv":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();
        let with_unindexed =
            run_plugin_status_fast(&workspace, None, ProjectionScope::Global, Some(global_root))
                .unwrap();
        assert!(with_unindexed
            .new_unindexed_plugin_mcp_servers
            .contains(&"fresh-srv".to_string()));
        assert!(with_unindexed
            .unabsorbed_plugins
            .contains(&"new-mcp".to_string()));
    }
}
