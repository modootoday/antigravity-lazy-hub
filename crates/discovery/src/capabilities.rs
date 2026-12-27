use crate::frontmatter::parse_err;
use crate::manifest::parse_mcp_config_detailed;
use agy_lazy_contracts::{AgyLazyError, PluginCapabilitySummary};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Official and partner Antigravity plugin marketplaces protected from automatic disabling.
pub const OFFICIAL_MARKETPLACES: &[&str] = &[
    "antigravity-plugins-official",
    "antigravity-plugins-partners",
];

/// External metadata retrieved for an installed Antigravity plugin (e.g. from `agy plugin list --json`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginExternalMeta {
    pub marketplace: Option<String>,
    pub enabled: Option<bool>,
}

/// Returns `true` when `marketplace` matches one of `OFFICIAL_MARKETPLACES`.
pub fn is_official_marketplace(marketplace: Option<&str>) -> bool {
    let Some(raw) = marketplace else {
        return false;
    };
    let trimmed = raw.trim();
    OFFICIAL_MARKETPLACES
        .iter()
        .any(|official| official.eq_ignore_ascii_case(trimmed))
}

/// Queries `agy plugin list --json` read-only and parses plugin marketplace/enabled metadata.
///
/// Returns an empty map if `agy` is unavailable, exits non-zero, or returns unexpected JSON.
pub fn load_agy_plugin_metadata() -> BTreeMap<String, PluginExternalMeta> {
    let output = match Command::new("agy")
        .args(["plugin", "list", "--json"])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return BTreeMap::new(),
    };
    let Ok(raw) = String::from_utf8(output.stdout) else {
        return BTreeMap::new();
    };
    parse_agy_plugin_list_json(&raw)
}

/// Parses JSON output from `agy plugin list --json`, accepting either a top-level array or
/// an object with a `"plugins"` array.
pub fn parse_agy_plugin_list_json(raw: &str) -> BTreeMap<String, PluginExternalMeta> {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return BTreeMap::new();
    };
    let items = match value {
        Value::Array(arr) => arr,
        Value::Object(mut obj) => match obj.remove("plugins") {
            Some(Value::Array(arr)) => arr,
            _ => return BTreeMap::new(),
        },
        _ => return BTreeMap::new(),
    };

    let mut map = BTreeMap::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let marketplace = obj
            .get("marketplace")
            .or_else(|| obj.get("source"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let enabled = obj.get("enabled").and_then(Value::as_bool);
        map.insert(
            name.to_string(),
            PluginExternalMeta {
                marketplace,
                enabled,
            },
        );
    }
    map
}

/// Scans `<config_root>/plugins/*/` for hooks, rules, agents, sidecars, themes, OAuth/managed MCP
/// servers, skill/server counts, and marketplace provenance without mutating disk state.
///
/// Malformed third-party `plugin.json` or `mcp_config.json` files emit warnings to `stderr`
/// and are skipped without aborting the scan.
pub fn scan_plugin_capabilities(
    config_root: &Path,
    external_meta: &BTreeMap<String, PluginExternalMeta>,
) -> Result<Vec<PluginCapabilitySummary>, AgyLazyError> {
    let plugins_dir = config_root.join("plugins");
    if !plugins_dir.is_dir() {
        return Ok(Vec::new());
    }

    let config_disabled = read_disabled_plugins_from_config(config_root);
    let mut subdirs = sorted_child_dirs(&plugins_dir)?;
    subdirs.sort();

    let mut summaries = Vec::with_capacity(subdirs.len());
    for plugin_dir in subdirs {
        let Some(plugin_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if config_disabled.contains(plugin_name)
            || external_meta.get(plugin_name).and_then(|m| m.enabled) == Some(false)
            || is_plugin_manifest_disabled(&plugin_dir)
        {
            continue;
        }

        let plugin_json = read_optional_json_object(&plugin_dir.join("plugin.json"));
        let marketplace = external_meta
            .get(plugin_name)
            .and_then(|m| m.marketplace.clone())
            .or_else(|| {
                plugin_json.as_ref().and_then(|obj| {
                    obj.get("marketplace")
                        .or_else(|| obj.get("source"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
            });

        let has_hooks =
            plugin_dir.join("hooks.json").is_file() || dir_is_non_empty(&plugin_dir.join("hooks"));
        let has_rules =
            plugin_dir.join("rules.md").is_file() || dir_is_non_empty(&plugin_dir.join("rules"));
        let has_agents = dir_is_non_empty(&plugin_dir.join("agents"));
        let has_sidecars = plugin_dir.join("sidecars").is_dir()
            || plugin_json
                .as_ref()
                .is_some_and(|obj| json_field_is_active(obj.get("sidecar")));
        let has_themes = plugin_dir.join("themes").is_dir()
            || plugin_json
                .as_ref()
                .is_some_and(|obj| json_field_is_active(obj.get("themes")));

        let skill_count = count_plugin_skills(&plugin_dir.join("skills"));

        let mut mcp_server_count = 0usize;
        let mut oauth_managed_servers = Vec::new();
        let mcp_path = plugin_dir.join("mcp_config.json");
        if mcp_path.is_file() {
            match fs::read_to_string(&mcp_path) {
                Ok(raw) => {
                    let source = format!("global:plugin:{plugin_name}");
                    match parse_mcp_config_detailed(&raw, &source, Some(&plugin_dir)) {
                        Ok(parsed) => {
                            mcp_server_count = parsed.len();
                            oauth_managed_servers = parsed
                                .into_iter()
                                .filter(|p| p.oauth_managed)
                                .map(|p| p.config.name)
                                .collect();
                            oauth_managed_servers.sort();
                        }
                        Err(err) => {
                            eprintln!(
                                "agy-lazy: warning: skipping malformed '{}': {}",
                                mcp_path.display(),
                                err.message
                            );
                        }
                    }
                }
                Err(err) => {
                    eprintln!(
                        "agy-lazy: warning: failed to read '{}': {err}",
                        mcp_path.display()
                    );
                }
            }
        }

        summaries.push(PluginCapabilitySummary {
            plugin_name: plugin_name.to_string(),
            marketplace,
            has_hooks,
            has_rules,
            has_agents,
            has_sidecars,
            has_themes,
            oauth_managed_servers,
            has_auth_providers: false,
            auth_providers: Vec::new(),
            skill_count,
            mcp_server_count,
        });
    }

    Ok(summaries)
}

/// Returns sorted plain directory names directly under `<config_root>/skills/` that contain `SKILL.md`.
pub fn discover_direct_skill_dirs(config_root: &Path) -> Vec<String> {
    let skills_dir = config_root.join("skills");
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return Vec::new();
    };

    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_plain_dir_name(&name) {
            continue;
        }
        if entry.path().join("SKILL.md").is_file() {
            dirs.push(name);
        }
    }
    dirs.sort();
    dirs
}

/// Reads `<scope_dir>/config.json` and returns plugin names explicitly disabled via
/// `plugins.<name>.enabled == false`. Returns an empty set on missing file, read error, or
/// malformed JSON (emitting a warning to `stderr` on read/parse errors).
pub fn read_disabled_plugins_from_config(scope_dir: &Path) -> BTreeSet<String> {
    let mut disabled = BTreeSet::new();
    let config_path = scope_dir.join("config.json");
    let Some(root) = read_optional_json_object(&config_path) else {
        return disabled;
    };
    let Some(plugins_val) = root.get("plugins") else {
        return disabled;
    };
    let Some(plugins) = plugins_val.as_object() else {
        eprintln!(
            "agy-lazy: warning: '{}' field 'plugins' must be a JSON object; ignoring",
            config_path.display()
        );
        return disabled;
    };
    for (name, val) in plugins {
        if val
            .as_object()
            .and_then(|obj| obj.get("enabled"))
            .and_then(Value::as_bool)
            == Some(false)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                disabled.insert(trimmed.to_string());
            }
        }
    }
    disabled
}

/// Reads `<plugin_dir>/plugin.json` and returns `true` when the manifest explicitly marks
/// the plugin as disabled (`"disabled": true` or `"enabled": false`).
pub(crate) fn is_plugin_manifest_disabled(plugin_dir: &Path) -> bool {
    let Some(obj) = read_optional_json_object(&plugin_dir.join("plugin.json")) else {
        return false;
    };
    obj.get("disabled").and_then(Value::as_bool) == Some(true)
        || obj.get("enabled").and_then(Value::as_bool) == Some(false)
}

fn read_optional_json_object(path: &Path) -> Option<serde_json::Map<String, Value>> {
    if !path.is_file() {
        return None;
    }
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!(
                "agy-lazy: warning: failed to read '{}': {err}",
                path.display()
            );
            return None;
        }
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => Some(map),
        Ok(_) => {
            eprintln!(
                "agy-lazy: warning: '{}' root must be a JSON object; ignoring",
                path.display()
            );
            None
        }
        Err(err) => {
            eprintln!(
                "agy-lazy: warning: skipping malformed '{}': {err}",
                path.display()
            );
            None
        }
    }
}

fn json_field_is_active(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
        Some(Value::Number(_)) => true,
    }
}

fn dir_is_non_empty(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    fs::read_dir(path)
        .ok()
        .and_then(|mut iter| iter.next())
        .is_some()
}

fn count_plugin_skills(skills_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(skills_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("SKILL.md").is_file() {
            count += 1;
        }
    }
    count
}

fn sorted_child_dirs(parent: &Path) -> Result<Vec<PathBuf>, AgyLazyError> {
    let mut dirs = Vec::new();
    let entries = fs::read_dir(parent)
        .map_err(|err| parse_err(format!("failed to read '{}': {err}", parent.display())))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|err| parse_err(format!("failed to iterate '{}': {err}", parent.display())))?;
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn is_plain_dir_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.contains('\0')
}
