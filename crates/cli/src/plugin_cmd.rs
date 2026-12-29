use crate::commands;
use crate::runtime::{
    default_global_config_dir, load_and_validate_config, load_raw_and_validate_config,
    plugin_name_key, AppRuntime, DEFAULT_CACHE_REL, DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_adapter::{evaluate_protection, AntigravityAdapter};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyError, ErrorCode, ManagedInventory, McpServerConfig,
    McpTransportKind, OfficialMarketplacePolicy, ProjectionPlan, ProjectionScope, ProtectionReason,
    SnapshotManifest, INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_discovery::{
    cache_scope_for_source, current_unix_ms, discover_direct_skill_dirs,
    discover_direct_skill_links, discover_plugin_rule_demote_targets,
    discover_plugin_skill_vault_targets, is_plugin_manifest_disabled, is_self_server,
    load_agy_plugin_metadata, parse_mcp_config_detailed, read_disabled_plugins_from_config,
    scan_plugin_capabilities, strip_partial_auth_overlay_entries_json, CacheLookup,
    PluginExternalMeta, SchemaCache, ServerHealthStore, PLUGIN_MCP_CONFIG_CANDIDATES,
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

fn has_cmd_metacharacters(arg: &str) -> bool {
    arg.chars().any(|c| {
        matches!(
            c,
            '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n' | '\0'
        )
    })
}

fn is_cmd_script(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

fn resolve_agy_bin_with_pathext(
    bin: &std::ffi::OsStr,
    path_var: Option<&std::ffi::OsStr>,
    pathext_var: Option<&std::ffi::OsStr>,
) -> PathBuf {
    let bin_path = PathBuf::from(bin);
    if bin_path.components().count() > 1 || bin_path.extension().is_some() {
        return bin_path;
    }
    let Some(path_var) = path_var else {
        return bin_path;
    };
    let exts: Vec<String> = pathext_var
        .map(|s| {
            s.to_string_lossy()
                .split(';')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(|e| {
                    if e.starts_with('.') {
                        e.to_string()
                    } else {
                        format!(".{e}")
                    }
                })
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| {
            vec![
                ".COM".to_string(),
                ".EXE".to_string(),
                ".BAT".to_string(),
                ".CMD".to_string(),
            ]
        });
    let base_name = bin.to_string_lossy();
    for dir in std::env::split_paths(path_var) {
        for ext in &exts {
            let candidate = dir.join(format!("{base_name}{ext}"));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    bin_path
}

fn validate_cmd_wrapper_args(bin: &Path, args: &[&str]) -> Result<(), AgyLazyError> {
    if is_cmd_script(bin) {
        for arg in args {
            if has_cmd_metacharacters(arg) {
                return Err(AgyLazyError::new(
                    ErrorCode::ConfigInvalid,
                    format!(
                        "refusing to pass shell metacharacters to batch wrapper '{}'",
                        bin.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn run_agy_plugin(args: &[&str]) -> Result<AgyCmdOutput, AgyLazyError> {
    let raw_bin = agy_bin_path();
    let bin = if cfg!(windows) {
        resolve_agy_bin_with_pathext(
            &raw_bin,
            std::env::var_os("PATH").as_deref(),
            std::env::var_os("PATHEXT").as_deref(),
        )
    } else {
        PathBuf::from(raw_bin)
    };
    if cfg!(windows) {
        validate_cmd_wrapper_args(&bin, args)?;
    }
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

/// Non-destructively merges remote `agy plugin list --json` metadata into local metadata,
/// preserving non-`None` local fields and handling case-variant keys on Windows/macOS.
fn merge_external_meta_nondestructive(
    target: &mut BTreeMap<String, PluginExternalMeta>,
    remote: BTreeMap<String, PluginExternalMeta>,
) {
    for (name, meta) in remote {
        let existing_key = if target.contains_key(&name) {
            Some(name.clone())
        } else if cfg!(any(windows, target_os = "macos")) {
            target
                .keys()
                .find(|k| k.eq_ignore_ascii_case(&name))
                .cloned()
        } else {
            None
        };
        if let Some(key) = existing_key {
            if let Some(entry) = target.get_mut(&key) {
                if entry.marketplace.is_none() {
                    entry.marketplace = meta.marketplace;
                }
                if entry.enabled.is_none() {
                    entry.enabled = meta.enabled;
                }
            }
        } else {
            target.insert(name, meta);
        }
    }
}

/// Validates a positional plugin target argument before forwarding to `agy plugin`.
/// Rejects empty strings, ASCII control characters, and leading `-` flags to prevent argument injection.
fn validate_plugin_target_arg<'a>(raw: &'a str, label: &str) -> Result<&'a str, AgyLazyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("{label} must not be empty"),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("{label} must not contain control characters"),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(AgyLazyError::new(
            ErrorCode::ConfigInvalid,
            format!("{label} must not start with '-' (got '{trimmed}')"),
        ));
    }
    Ok(trimmed)
}

fn is_plain_plugin_dir_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.contains('\0')
}

/// Extracts a safe plain directory name suitable for `adapter.prune_plugin` from either
/// a bare `plugin[@marketplace]` target or a filesystem path / repository URL.
fn extract_prune_plugin_name(target: &str) -> Option<String> {
    let name = extract_plugin_name(target);
    if is_plain_plugin_dir_name(name) {
        return Some(name.to_string());
    }
    let trimmed = name.trim_end_matches(['/', '\\']).trim_end_matches(".git");
    let leaf = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    is_plain_plugin_dir_name(leaf).then(|| leaf.to_string())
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

struct PinnedMatchers {
    plugin_skills: BTreeSet<(String, String)>,
    plugin_wildcards: BTreeSet<String>,
    pinned_servers: BTreeSet<String>,
}

fn extract_pinned_matchers(pinned: &[String]) -> PinnedMatchers {
    let mut plugin_skills = BTreeSet::new();
    let mut plugin_wildcards = BTreeSet::new();
    let mut pinned_servers = BTreeSet::new();
    for raw in pinned {
        let entry = raw.trim();
        if let Some(rest) = entry.strip_prefix("skill:") {
            let parts: Vec<&str> = rest.split(':').map(str::trim).collect();
            if parts.len() >= 2 {
                let plugin = parts[0];
                let skill = parts[1..].join(":");
                if !plugin.is_empty() && !skill.is_empty() {
                    if skill == "*" {
                        plugin_wildcards.insert(plugin.to_ascii_lowercase());
                    } else {
                        plugin_skills
                            .insert((plugin.to_ascii_lowercase(), skill.to_ascii_lowercase()));
                    }
                }
            }
        } else if let Some(rest) = entry.strip_prefix("mcp:") {
            let srv = rest.split(':').next().unwrap_or("").trim();
            if !srv.is_empty() && srv != "*" {
                pinned_servers.insert(srv.to_string());
            }
        }
    }
    PinnedMatchers {
        plugin_skills,
        plugin_wildcards,
        pinned_servers,
    }
}

fn strip_yaml_value(raw: &str) -> String {
    let v = raw.trim();
    if v.is_empty() || v.starts_with('#') {
        return String::new();
    }
    if let Some(rest) = v.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return out.trim().to_string();
                }
            } else {
                out.push(ch);
            }
        }
        return out.trim().to_string();
    }
    if let Some(rest) = v.strip_prefix('"') {
        if let Some(end_idx) = rest.find('"') {
            return rest[..end_idx].trim().to_string();
        }
    }
    let without_comment = match (v.find(" #"), v.find("\t#")) {
        (Some(a), Some(b)) => &v[..a.min(b)],
        (Some(a), None) => &v[..a],
        (None, Some(b)) => &v[..b],
        (None, None) => v,
    };
    without_comment
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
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
        // Require top-level key so indented `name:` fields (e.g. under `metadata:`) never match.
        if line.starts_with([' ', '\t']) {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim() == "name" {
                let val = strip_yaml_value(v);
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Zero-spawn local reader for marketplace/source metadata in `plugins.json` and `config.json`.
/// Never reads or logs credentials/secret fields.
fn read_local_plugin_external_meta(config_root: &Path) -> BTreeMap<String, PluginExternalMeta> {
    let mut out = BTreeMap::new();
    let mut record = |name: &str, obj: &serde_json::Map<String, Value>| {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let marketplace = obj
            .get("marketplace")
            .or_else(|| obj.get("source"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let enabled = obj.get("enabled").and_then(Value::as_bool);
        if marketplace.is_some() || enabled.is_some() {
            let entry = out
                .entry(trimmed.to_string())
                .or_insert(PluginExternalMeta {
                    marketplace: None,
                    enabled: None,
                });
            if entry.marketplace.is_none() {
                entry.marketplace = marketplace;
            }
            if entry.enabled.is_none() {
                entry.enabled = enabled;
            }
        }
    };

    let plugins_json = config_root.join("plugins.json");
    if let Ok(raw) = fs::read_to_string(&plugins_json) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = val
                .as_array()
                .or_else(|| val.get("plugins").and_then(Value::as_array))
            {
                for item in arr {
                    if let Some(obj) = item.as_object() {
                        if let Some(name) = obj.get("name").and_then(Value::as_str) {
                            record(name, obj);
                        }
                    }
                }
            } else if let Some(map) = val.get("plugins").and_then(Value::as_object) {
                for (name, v) in map {
                    if let Some(obj) = v.as_object() {
                        record(name, obj);
                    }
                }
            }
        }
    }

    let config_json = config_root.join("config.json");
    if let Ok(raw) = fs::read_to_string(&config_json) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(map) = val.get("plugins").and_then(Value::as_object) {
                for (name, v) in map {
                    if let Some(obj) = v.as_object() {
                        record(name, obj);
                    }
                }
            }
        }
    }
    out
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
            strip_partial_auth_overlay_entries_json(&raw)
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
            let is_disabled = spec.get("disabled").and_then(Value::as_bool) == Some(true);
            let has_auth_provider = spec.get("authProviderType").is_some_and(|v| match v {
                Value::Null => false,
                Value::String(s) => !s.trim().is_empty(),
                _ => true,
            });
            if is_disabled || has_auth_provider {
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

/// Fast zero-mutation, zero-hydration drift detector.
/// Strictly zero-spawn under default `capabilities_only` (falls back to `agy plugin list --json`
/// only under `official_marketplace_policy = "all"` when local marketplace metadata is missing).
pub(crate) fn run_plugin_status_fast(
    workspace: &Path,
    explicit_config: Option<PathBuf>,
    scope: ProjectionScope,
    config_root_override: Option<PathBuf>,
) -> Result<PluginDriftReport, AgyLazyError> {
    let loaded = load_raw_and_validate_config(workspace, explicit_config)?;
    let config = loaded.config;
    let has_config_root_override = config_root_override.is_some();
    let use_external_meta = !has_config_root_override && scope == ProjectionScope::Global;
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

    // Local disk capability scan first (zero external CLI spawns for default `CapabilitiesOnly`).
    let mut external_meta = read_local_plugin_external_meta(&config_root);
    let mut plugin_capabilities = scan_plugin_capabilities(&config_root, &external_meta)?;
    if config.adapter.protection.official_marketplace_policy == OfficialMarketplacePolicy::All
        && use_external_meta
        && plugin_capabilities.iter().any(|c| c.marketplace.is_none())
    {
        merge_external_meta_nondestructive(&mut external_meta, load_agy_plugin_metadata());
        plugin_capabilities = scan_plugin_capabilities(&config_root, &external_meta)?;
    }
    let config_disabled_lower: BTreeSet<String> = read_disabled_plugins_from_config(&config_root)
        .into_iter()
        .map(|s| plugin_name_key(&s))
        .collect();
    let inv_disabled_lower: BTreeSet<String> = inv_opt
        .as_ref()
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
            let p_key = plugin_name_key(name);
            !name.eq_ignore_ascii_case("agy-lazy")
                && !(config_disabled_lower.contains(&p_key) && !inv_disabled_lower.contains(&p_key))
        })
        .collect();

    let pinned = extract_pinned_matchers(&config.pinning.pinned);
    let pinned_servers = &pinned.pinned_servers;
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
        .map(|s| plugin_name_key(s))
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
        let mut sorted_entries: Vec<_> = entries.flatten().collect();
        sorted_entries.sort_by_key(|e| e.file_name());
        for entry in sorted_entries {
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
            let lower = plugin_name_key(plugin_name);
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
                if !is_reparse_or_symlink(&meta) {
                    all_eval_servers.push(srv_cfg.clone());
                }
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
            // Read-only scan of inline `mcpServers` in `plugin.json` / `.antigravity-plugin/plugin.json`
            // for protection evaluation (not added to `live_server_to_plugin` since inline manifests
            // are never surgically rewritten).
            for manifest_rel in ["plugin.json", ".antigravity-plugin/plugin.json"] {
                let manifest_path = plugin_dir.join(manifest_rel);
                let Ok(m_meta) = fs::symlink_metadata(&manifest_path) else {
                    continue;
                };
                if is_reparse_or_symlink(&m_meta) || !m_meta.file_type().is_file() {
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
                if let Ok(entries) =
                    parse_mcp_config_detailed(&wrapped, &plugin_source, Some(&plugin_dir))
                {
                    for entry in entries {
                        if !is_self_server(&entry.config) {
                            all_eval_servers.push(entry.config);
                        }
                    }
                }
            }
        }
    }

    let mut disable_candidates: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let key = plugin_name_key(name);
                if config_disabled_lower.contains(&key) && !inv_disabled_lower.contains(&key) {
                    continue;
                }
                if is_plugin_manifest_disabled(&path) {
                    continue;
                }
                disable_candidates
                    .entry(key)
                    .or_insert_with(|| name.to_string());
            }
        }
    }
    if let Some(ref inv) = inv_opt {
        for name in &inv.disabled_plugins {
            let key = plugin_name_key(name);
            if let Ok(meta) = fs::symlink_metadata(plugins_dir.join(name)) {
                if is_reparse_or_symlink(&meta) {
                    continue;
                }
            }
            disable_candidates
                .entry(key)
                .or_insert_with(|| name.clone());
        }
    }
    let plugin_has_pinned_fast = |plugin: &str| -> bool {
        let p_lower = plugin.to_ascii_lowercase();
        if pinned.plugin_wildcards.contains(&p_lower)
            || pinned.plugin_skills.iter().any(|(p, _)| p == &p_lower)
        {
            return true;
        }
        let source_suffix = format!(":plugin:{}", plugin_name_key(plugin));
        all_eval_servers.iter().any(|s| {
            let s_src = plugin_name_key(&s.source);
            s_src.ends_with(&source_suffix) && pinned_servers.contains(&s.name)
        })
    };
    let disable_plugins: Vec<String> = disable_candidates
        .into_values()
        .filter(|plugin| !plugin.trim().is_empty() && !plugin.eq_ignore_ascii_case("agy-lazy"))
        .filter(|plugin| !plugin_has_pinned_fast(plugin))
        .collect();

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
        disable_plugins,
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
            let lower = plugin_name_key(name);
            !inv_disabled_lower.contains(&lower) && !config_disabled_lower.contains(&lower)
        })
        .cloned()
        .collect();
    let disabling_lower: BTreeSet<String> = evaluation
        .disable_plugins
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();

    // Direct skills (matches `sync` / `dry_run_sync`: vaults all discovered direct skills).
    let new_vault_skills: Vec<String> = if config.adapter.protection.vault_direct_skills {
        discover_direct_skill_dirs(
            &config_root,
            config.adapter.protection.protect_executable_skills,
        )
    } else {
        Vec::new()
    };

    // Direct skill links (matches `sync` / `dry_run_sync`: vaults all discovered direct links).
    let new_vault_links: Vec<String> = if config.adapter.protection.vault_links {
        discover_direct_skill_links(&config_root)
    } else {
        Vec::new()
    };

    // Sub-plugin skills on active non-disabled plugins (skipping pinned plugin skills to match `vault.rs`).
    let new_vault_plugin_skills: Vec<String> = if config.adapter.protection.vault_plugin_skills {
        discover_plugin_skill_vault_targets(
            &config_root,
            &active_candidates,
            &config.adapter.protection.vault_plugin_skills_exclude,
            config.adapter.protection.protect_executable_skills,
        )
        .into_iter()
        .filter(|t| !disabling_lower.contains(&plugin_name_key(&t.plugin_name)))
        .filter(|t| {
            let p_lower = t.plugin_name.to_ascii_lowercase();
            if pinned.plugin_wildcards.contains(&p_lower) {
                return false;
            }
            match t.skill_dir.as_deref() {
                Some(dir) => {
                    if pinned
                        .plugin_skills
                        .contains(&(p_lower.clone(), dir.to_ascii_lowercase()))
                    {
                        return false;
                    }
                    let sdir = config_root
                        .join("plugins")
                        .join(&t.plugin_name)
                        .join("skills")
                        .join(dir);
                    if let Some(fm_name) = read_skill_frontmatter_name_fast(&sdir) {
                        if pinned
                            .plugin_skills
                            .contains(&(p_lower, fm_name.to_ascii_lowercase()))
                        {
                            return false;
                        }
                    }
                    true
                }
                None => !pinned.plugin_skills.iter().any(|(p, _)| p == &p_lower),
            }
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
        .filter(|t| !disabling_lower.contains(&plugin_name_key(&t.plugin_name)))
        .map(|t| t.rel_path)
        .collect()
    } else {
        Vec::new()
    };

    // Live root mcp_config.json servers not kept natively (matches `sync`: does not apply `ignore_servers`).
    let new_proxy_servers: Vec<String> = live_global_servers
        .iter()
        .map(|s| &s.name)
        .filter(|name| {
            !evaluation.keep_server_names.contains(name.as_str())
                && !pinned_servers.contains(name.as_str())
                && !protected_server_names.contains(name.as_str())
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
                        | ProtectionReason::OfficialMarketplace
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
    let cache_dir = if has_config_root_override {
        config_root.join(DEFAULT_CACHE_REL)
    } else {
        match scope {
            ProjectionScope::Global => config_root.join(DEFAULT_CACHE_REL),
            ProjectionScope::Workspace => workspace.join(DEFAULT_CACHE_REL),
        }
    };
    let schema_cache = SchemaCache::new(cache_dir.clone(), ttl_sec);
    let mut open_circuits = BTreeSet::new();
    for entry in ServerHealthStore::new(cache_dir).list_unhealthy(now_ms) {
        if entry.circuit_open {
            open_circuits.insert(entry.server_name);
        }
    }

    let mut new_proxy_plugin_mcp_servers: Vec<String> = Vec::new();
    let mut new_unindexed_plugin_mcp_servers: Vec<String> = Vec::new();
    let mut unabsorbed_plugins: BTreeSet<String> = BTreeSet::new();

    if config.adapter.protection.proxy_plugin_mcp_servers {
        for (srv_name, (plugin_name, srv_cfg)) in live_server_to_plugin {
            if plugins_with_auth.contains(&plugin_name_key(&plugin_name))
                || disabling_lower.contains(&plugin_name_key(&plugin_name))
                || hard_blocked_servers.contains(srv_name.as_str())
                || pinned_servers.contains(srv_name.as_str())
                || protected_server_names.contains(srv_name.as_str())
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
            } else if !ignore_servers.contains(srv_name.as_str())
                && !inv_server_names.contains(srv_name.as_str())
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
    let mut app = AppRuntime::load_with_options(
        workspace.clone(),
        crate::runtime::AppRuntimeLoadOptions::for_scope(
            explicit_config.clone(),
            scope,
            config_root.clone(),
        ),
    )?;
    commands::ensure_workspace_trusted_for_sync(&app, scope)?;
    let mut indexed = false;
    let mut failed_servers = Vec::new();
    if !no_index {
        let allowed =
            commands::compute_sync_index_allowed_servers(&app, scope, config_root.clone())?;
        let summary =
            commands::run_index(&app, None, false, Some(&allowed), config_root.as_deref()).await?;
        indexed = true;
        failed_servers = summary.failed_servers;
        app = AppRuntime::load_with_options(
            workspace,
            crate::runtime::AppRuntimeLoadOptions::for_scope(
                explicit_config,
                scope,
                config_root.clone(),
            ),
        )?;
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
    let target = validate_plugin_target_arg(&target, "plugin target")?.to_string();
    let out = run_agy_plugin(&["install", target.as_str()])?;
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
    let target = validate_plugin_target_arg(&target, "plugin target")?.to_string();
    let loaded = load_and_validate_config(&workspace, explicit_config)?;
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

    let out = run_agy_plugin(&["uninstall", target.as_str()])?;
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
        if let Some(plugin_name) = extract_prune_plugin_name(&target) {
            pruned = adapter.prune_plugin(&plugin_name)?;
        }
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
        .map(|c| (plugin_name_key(&c.plugin_name), c))
        .collect();
    let external_meta_keyed: BTreeMap<String, _> = external_meta
        .into_iter()
        .map(|(k, v)| (plugin_name_key(&k), v))
        .collect();
    let config_disabled: BTreeSet<String> = read_disabled_plugins_from_config(&resolved_root)
        .into_iter()
        .map(|s| plugin_name_key(&s))
        .collect();
    let inv_disabled: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            inv.disabled_plugins
                .iter()
                .map(|s| plugin_name_key(s))
                .collect()
        })
        .unwrap_or_default();
    let vaulted_plugins: BTreeSet<String> = inv_opt
        .as_ref()
        .map(|inv| {
            inv.vaulted_skills
                .iter()
                .filter_map(|v| extract_plugin_from_rel_path(&v.source_rel_path))
                .map(|s| plugin_name_key(&s))
                .collect()
        })
        .unwrap_or_default();
    let entry_plugins: BTreeSet<String> = snap_opt
        .as_ref()
        .map(|s| {
            s.entries
                .iter()
                .filter_map(|e| extract_plugin_from_rel_path(&e.relative_path))
                .map(|p| plugin_name_key(&p))
                .collect()
        })
        .unwrap_or_default();
    let unabsorbed_set: BTreeSet<String> = drift
        .unabsorbed_plugins
        .iter()
        .map(|s| plugin_name_key(s))
        .collect();

    let mut plugin_names = BTreeSet::new();
    let plugins_dir = resolved_root.join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path) {
                let is_valid_dir = if is_reparse_or_symlink(&meta) {
                    path.is_dir()
                } else {
                    meta.file_type().is_dir()
                };
                if is_valid_dir {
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
        let lower = plugin_name_key(&name);
        let disabled_in_cfg = config_disabled.contains(&lower);
        let manifest_disabled = is_plugin_manifest_disabled(&plugin_dir);
        let state = if name.eq_ignore_ascii_case("agy-lazy") {
            "self"
        } else if inv_disabled.contains(&lower) {
            "absorbed_disabled"
        } else if disabled_in_cfg || manifest_disabled {
            "user_disabled"
        } else if unabsorbed_set.contains(&lower) {
            "unabsorbed"
        } else if vaulted_plugins.contains(&lower) || entry_plugins.contains(&lower) {
            "absorbed_surgical"
        } else {
            "protected"
        };
        let cap = cap_map.get(&lower);
        let ext = external_meta_keyed.get(&lower);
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
    let target = validate_plugin_target_arg(&target, "plugin target")?.to_string();
    let validated_adapter = if !no_sync {
        let loaded = load_and_validate_config(&workspace, explicit_config)?;
        let resolved_root = resolve_config_root_fast(&workspace, scope, config_root)?;
        Some(AntigravityAdapter::new_with_scope(
            resolved_root,
            &loaded.config.adapter,
            scope,
        ))
    } else {
        None
    };

    let out = run_agy_plugin(&["enable", target.as_str()])?;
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
    if let Some(adapter) = validated_adapter {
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
    let target = validate_plugin_target_arg(&target, "plugin target")?.to_string();
    if is_self_plugin_target(&target) {
        return Err(AgyLazyError::new(
            ErrorCode::PolicyDenied,
            "self-plugin 'agy-lazy' must never be disabled",
        ));
    }
    let out = run_agy_plugin(&["disable", target.as_str()])?;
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
    let validated_source = match source.as_deref() {
        Some(src) => Some(validate_plugin_target_arg(src, "import source")?.to_string()),
        None => None,
    };
    if let Some(ref src) = validated_source {
        args.push(src.as_str());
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
    let validated_target = match target.as_deref() {
        Some(t) => Some(validate_plugin_target_arg(t, "validate target")?.to_string()),
        None => None,
    };
    if let Some(ref t) = validated_target {
        args.push(t.as_str());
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

    #[tokio::test]
    async fn plugin_subcommands_reject_empty_and_flag_prefixed_targets() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().to_path_buf();
        for bad in ["", "   ", "--all", "-f", "bad\nname"] {
            assert_eq!(
                run_plugin_disable(bad.to_string()).unwrap_err().code,
                ErrorCode::ConfigInvalid
            );
            assert_eq!(
                run_plugin_uninstall(
                    ws.clone(),
                    None,
                    bad.to_string(),
                    ProjectionScope::Global,
                    Some(tmp.path().join("g")),
                    true,
                    false
                )
                .unwrap_err()
                .code,
                ErrorCode::ConfigInvalid
            );
            assert_eq!(
                run_plugin_enable(
                    ws.clone(),
                    None,
                    bad.to_string(),
                    ProjectionScope::Global,
                    Some(tmp.path().join("g")),
                    true
                )
                .unwrap_err()
                .code,
                ErrorCode::ConfigInvalid
            );
            assert_eq!(
                run_plugin_validate(Some(bad.to_string()), false, false)
                    .unwrap_err()
                    .code,
                ErrorCode::ConfigInvalid
            );
            assert_eq!(
                run_plugin_install(
                    ws.clone(),
                    None,
                    bad.to_string(),
                    ProjectionScope::Global,
                    Some(tmp.path().join("g")),
                    true,
                    true
                )
                .await
                .unwrap_err()
                .code,
                ErrorCode::ConfigInvalid
            );
            assert_eq!(
                run_plugin_import(
                    ws.clone(),
                    None,
                    Some(bad.to_string()),
                    ProjectionScope::Global,
                    Some(tmp.path().join("g")),
                    true,
                    true
                )
                .await
                .unwrap_err()
                .code,
                ErrorCode::ConfigInvalid
            );
        }
        assert_eq!(
            extract_prune_plugin_name("./plugins/my-plug").as_deref(),
            Some("my-plug")
        );
        assert_eq!(
            extract_prune_plugin_name("https://github.com/org/my-plug.git").as_deref(),
            Some("my-plug")
        );
        assert_eq!(
            extract_prune_plugin_name("plug@market").as_deref(),
            Some("plug")
        );
    }

    #[test]
    fn fast_status_pinning_disabled_overlay_and_auth_bundle_match_sync() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(workspace.join(".agy-lazy")).unwrap();
        fs::write(
            workspace.join(".agy-lazy").join("config.toml"),
            "schema_version = 1\n\n[pinning]\ndefault_tier = \"lazy\"\npinned = [\"skill:pluginA:deploy\", \"skill:flat-plug:flat-skill\"]\nexcluded = []\nmax_pinned_tokens = 2000\n",
        )
        .unwrap();

        // Direct skill named `deploy` must STILL be reported (sync vaults all direct skills).
        fs::create_dir_all(global_root.join("skills").join("deploy")).unwrap();
        fs::write(
            global_root.join("skills").join("deploy").join("SKILL.md"),
            "---\nname: deploy\ndescription: Direct deploy.\n---\nBody\n",
        )
        .unwrap();

        // pluginA/deploy is pinned; pluginB/deploy is NOT pinned.
        let pa = global_root.join("plugins").join("pluginA");
        fs::create_dir_all(pa.join("skills").join("deploy")).unwrap();
        fs::write(pa.join("plugin.json"), r#"{"name":"pluginA"}"#).unwrap();
        fs::write(pa.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            pa.join("skills").join("deploy").join("SKILL.md"),
            "---\nname: deploy\nmetadata:\n  name: ignored\ndescription: A.\n---\nBody\n",
        )
        .unwrap();

        let pb = global_root.join("plugins").join("pluginB");
        fs::create_dir_all(pb.join("skills").join("deploy")).unwrap();
        fs::write(pb.join("plugin.json"), r#"{"name":"pluginB"}"#).unwrap();
        fs::write(pb.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            pb.join("skills").join("deploy").join("SKILL.md"),
            "---\nname: deploy # trailing comment\ndescription: B.\n---\nBody\n",
        )
        .unwrap();

        // Flat-root plugin with pinned skill must be skipped just like `vault.rs`.
        let pf = global_root.join("plugins").join("flat-plug");
        fs::create_dir_all(pf.join("skills")).unwrap();
        fs::write(pf.join("plugin.json"), r#"{"name":"flat-plug"}"#).unwrap();
        fs::write(pf.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            pf.join("skills").join("SKILL.md"),
            "---\nname: flat-skill\ndescription: Flat.\n---\nBody\n",
        )
        .unwrap();

        // Plugin with `"disabled": true` in secondary candidate file must protect `dup-srv`.
        let pd = global_root.join("plugins").join("sec-disabled");
        fs::create_dir_all(pd.join(".antigravity-plugin")).unwrap();
        fs::write(pd.join("plugin.json"), r#"{"name":"sec-disabled"}"#).unwrap();
        fs::write(pd.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
        fs::write(
            pd.join("mcp_config.json"),
            r#"{"mcpServers":{"dup-srv":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();
        fs::write(
            pd.join(".antigravity-plugin").join("mcp_config.json"),
            r#"{"mcpServers":{"dup-srv":{"disabled":true}}}"#,
        )
        .unwrap();

        // Plugin storing remote_auth.json under `.antigravity-plugin/` must be recognized as auth-bundled.
        let pauth = global_root.join("plugins").join("nested-auth");
        fs::create_dir_all(pauth.join(".antigravity-plugin")).unwrap();
        fs::write(pauth.join("plugin.json"), r#"{"name":"nested-auth"}"#).unwrap();
        fs::write(
            pauth.join(".antigravity-plugin").join("remote_auth.json"),
            r#"{"providers":{"google":{}}}"#,
        )
        .unwrap();

        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let report = run_plugin_status_fast(
            &workspace,
            None,
            ProjectionScope::Global,
            Some(global_root.clone()),
        )
        .unwrap();
        assert!(report.new_vault_skills.contains(&"deploy".to_string()));
        assert!(!report
            .new_vault_plugin_skills
            .contains(&"pluginA/deploy".to_string()));
        assert!(report
            .new_vault_plugin_skills
            .contains(&"pluginB/deploy".to_string()));
        assert!(!report
            .new_vault_plugin_skills
            .contains(&"flat-plug/*".to_string()));
        assert!(!report
            .new_unindexed_plugin_mcp_servers
            .contains(&"dup-srv".to_string()));
        assert!(!report
            .new_disable_plugins
            .contains(&"nested-auth".to_string()));

        // Verify `prune_plugin` removes only `enabled: false` while preserving sibling keys.
        let adapter = AntigravityAdapter::new_with_scope(
            global_root.clone(),
            &agy_lazy_contracts::AdapterConfig::default(),
            ProjectionScope::Global,
        );
        let snap_dir = adapter.snapshot_dir().to_path_buf();
        fs::create_dir_all(&snap_dir).unwrap();
        let inv = ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Global,
            baseline_static_tokens: 0,
            servers: vec![],
            skills: vec![],
            disabled_plugins: vec!["old-plug".to_string()],
            vaulted_skills: vec![],
            vaulted_links: vec![],
        };
        fs::write(
            snap_dir.join("inventory.json"),
            serde_json::to_vec(&inv).unwrap(),
        )
        .unwrap();
        fs::write(
            global_root.join("config.json"),
            r#"{"plugins":{"old-plug":{"enabled":false,"customSetting":42}}}"#,
        )
        .unwrap();
        assert!(adapter.prune_plugin("old-plug").unwrap());
        let after_cfg: Value =
            serde_json::from_slice(&fs::read(global_root.join("config.json")).unwrap()).unwrap();
        assert_eq!(after_cfg["plugins"]["old-plug"]["customSetting"], 42);
        assert!(after_cfg["plugins"]["old-plug"].get("enabled").is_none());

        // Verify `strip_yaml_value` handles indentation, quotes, and comments.
        let test_skill = tmp.path().join("fm-test");
        fs::create_dir_all(&test_skill).unwrap();
        fs::write(
            test_skill.join("SKILL.md"),
            "---\nmetadata:\n  name: wrong\nname: real-name # comment\n---\n",
        )
        .unwrap();
        assert_eq!(
            read_skill_frontmatter_name_fast(&test_skill).as_deref(),
            Some("real-name")
        );

        // RC16 polish checks: control chars (\t, \x1b, \x7f), YAML comments/escaped quotes,
        // and non-destructive external_meta merge.
        for ctrl in ["a\tb", "a\x1bb", "a\x7fb"] {
            assert_eq!(
                validate_plugin_target_arg(ctrl, "plugin target")
                    .unwrap_err()
                    .code,
                ErrorCode::ConfigInvalid
            );
        }
        assert_eq!(strip_yaml_value("# comment only"), "");
        assert_eq!(strip_yaml_value("'it''s-a-skill'"), "it's-a-skill");

        let mut local_meta = BTreeMap::new();
        local_meta.insert(
            "official-plug".to_string(),
            PluginExternalMeta {
                marketplace: Some("antigravity-plugins-official".to_string()),
                enabled: Some(true),
            },
        );
        let mut remote_meta = BTreeMap::new();
        remote_meta.insert(
            "official-plug".to_string(),
            PluginExternalMeta {
                marketplace: None,
                enabled: None,
            },
        );
        merge_external_meta_nondestructive(&mut local_meta, remote_meta);
        assert_eq!(
            local_meta["official-plug"].marketplace.as_deref(),
            Some("antigravity-plugins-official")
        );
        assert_eq!(local_meta["official-plug"].enabled, Some(true));
    }

    #[test]
    fn pathext_resolution_and_cmd_metacharacter_rejection() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        // Extensionless POSIX shim (common in npm/pnpm/yarn/bun bins) must NOT shadow `agy.CMD`.
        fs::write(bin_dir.join("agy"), "#!/bin/sh\necho shim\n").unwrap();
        let cmd_path = bin_dir.join("agy.CMD");
        fs::write(&cmd_path, "@echo off\r\n").unwrap();

        let path_var = std::env::join_paths([&bin_dir]).unwrap();
        let resolved = resolve_agy_bin_with_pathext(
            std::ffi::OsStr::new("agy"),
            Some(&path_var),
            Some(std::ffi::OsStr::new(".COM;.EXE;.BAT;.CMD")),
        );
        assert_eq!(resolved, cmd_path);
        assert!(is_cmd_script(&resolved));
        assert!(validate_cmd_wrapper_args(&resolved, &["install", "my-plugin@official"]).is_ok());
        for bad in [
            "a&calc", "a|b", "a>out", "a<in", "a^b", "%PATH%", "!VAR!", "a\"b",
        ] {
            assert_eq!(
                validate_cmd_wrapper_args(&resolved, &["install", bad])
                    .unwrap_err()
                    .code,
                ErrorCode::ConfigInvalid,
                "bad={bad:?}"
            );
        }
        assert!(validate_cmd_wrapper_args(Path::new("/usr/bin/agy"), &["a&b"]).is_ok());
    }

    #[test]
    fn plugin_uninstall_and_enable_enforce_untrusted_workspace_snapshot_dir() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("untrusted-ws");
        let cfg_dir = ws.join(".agy-lazy");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \"../../escape\"\n",
        )
        .unwrap();

        let err_uninstall = run_plugin_uninstall(
            ws.clone(),
            None,
            "some-plugin".to_string(),
            ProjectionScope::Workspace,
            Some(tmp.path().join("agents")),
            true,
            false,
        )
        .unwrap_err();
        assert_eq!(err_uninstall.code, ErrorCode::PolicyDenied);

        let err_enable = run_plugin_enable(
            ws,
            None,
            "some-plugin".to_string(),
            ProjectionScope::Workspace,
            Some(tmp.path().join("agents")),
            false,
        )
        .unwrap_err();
        assert_eq!(err_enable.code, ErrorCode::PolicyDenied);
    }

    #[test]
    fn plugin_list_skips_dangling_and_file_symlinks() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let plugins_dir = global_root.join("plugins");
        let real_plugin = plugins_dir.join("real-plug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&real_plugin).unwrap();
        fs::write(real_plugin.join("plugin.json"), r#"{"name":"real-plug"}"#).unwrap();
        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        let target_file = tmp.path().join("not-a-dir.txt");
        fs::write(&target_file, b"hi").unwrap();
        fs::write(plugins_dir.join("plain-file"), b"hi").unwrap();

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&target_file, plugins_dir.join("file-link"));
            let _ = std::os::unix::fs::symlink(
                tmp.path().join("does-not-exist"),
                plugins_dir.join("dangling-link"),
            );
        }
        #[cfg(windows)]
        {
            let _ = std::os::windows::fs::symlink_file(&target_file, plugins_dir.join("file-link"));
            let _ = std::os::windows::fs::symlink_dir(
                tmp.path().join("does-not-exist"),
                plugins_dir.join("dangling-link"),
            );
        }

        let listed = run_plugin_list(ws, None, ProjectionScope::Global, Some(global_root)).unwrap();
        let names: Vec<&str> = listed["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["real-plug"]);
    }

    #[test]
    fn plugin_status_fast_reports_disable_only_drift() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let bare_plugin = global_root.join("plugins").join("bare-plug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&bare_plugin).unwrap();
        fs::write(bare_plugin.join("plugin.json"), r#"{"name":"bare-plug"}"#).unwrap();
        fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let report =
            run_plugin_status_fast(&ws, None, ProjectionScope::Global, Some(global_root)).unwrap();
        assert!(report.has_drift, "disable-only drift must be reported");
        assert_eq!(report.new_disable_plugins, vec!["bare-plug"]);
        assert!(report.unabsorbed_plugins.contains(&"bare-plug".to_string()));
    }

    #[test]
    fn plugin_status_fast_hard_blocks_official_marketplace_policy_all_servers() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let global_root = tmp.path().join("global");
        let official = global_root.join("plugins").join("off-plug");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&official).unwrap();
        fs::write(
            official.join("plugin.json"),
            r#"{"name":"off-plug","marketplace":"antigravity-plugins-official"}"#,
        )
        .unwrap();
        fs::write(
            official.join("mcp_config.json"),
            r#"{"mcpServers":{"off-srv":{"command":"node","args":["s.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            global_root.join("config.json"),
            r#"{"plugins":{"off-plug":{"marketplace":"antigravity-plugins-official","enabled":true}}}"#,
        )
        .unwrap();
        fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

        let cfg_path = tmp.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            "schema_version = 1\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \".agy-lazy/snapshots\"\nverify_checksums_on_restore = true\n[adapter.protection]\nofficial_marketplace_policy = \"all\"\nproxy_plugin_mcp_servers = true\n",
        )
        .unwrap();

        let report = run_plugin_status_fast(
            &ws,
            Some(cfg_path),
            ProjectionScope::Global,
            Some(global_root),
        )
        .unwrap();
        assert!(
            !report.new_disable_plugins.contains(&"off-plug".to_string()),
            "official marketplace plugin must not be disabled under policy=all: {report:?}"
        );
        assert!(
            !report
                .new_unindexed_plugin_mcp_servers
                .contains(&"off-srv".to_string()),
            "official marketplace server must be hard-blocked under policy=all: {report:?}"
        );
        assert!(
            !report
                .new_proxy_plugin_mcp_servers
                .contains(&"off-srv".to_string()),
            "official marketplace server must not be proxied under policy=all: {report:?}"
        );
    }
}
