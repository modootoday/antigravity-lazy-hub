use crate::frontmatter::parse_err;
use crate::manifest::parse_mcp_config_detailed;
use agy_lazy_contracts::{
    AgyLazyError, McpServerConfig, PluginCapabilitySummary, PluginMcpProxyTarget,
    PluginRuleDemoteTarget, PluginSkillVaultTarget,
};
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

/// Shallow root workspace markers grounded in installed Antigravity plugins and repository layout.
const WORKSPACE_MARKERS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "tsconfig.json",
    "wrangler.toml",
    "wrangler.json",
    "wrangler.jsonc",
    "firebase.json",
    "apphosting.yaml",
    ".firebaserc",
    "firestore.rules",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "AndroidManifest.xml",
    ".stitch",
    "DESIGN.md",
    "app.yaml",
    "cloudbuild.yaml",
    ".gcloudignore",
    ".arks",
    ".spec",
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

        let plugin_json = read_plugin_manifest(&plugin_dir);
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

        let mut auth_provider_set = BTreeSet::new();
        for rel in ["auth.json", "remote_auth.json"] {
            collect_provider_keys(&plugin_dir.join(rel), &mut auth_provider_set);
        }

        let mut mcp_server_count = 0usize;
        let mut oauth_managed_servers = Vec::new();
        let mcp_path = plugin_dir.join("mcp_config.json");
        if mcp_path.is_file() {
            match fs::read_to_string(&mcp_path) {
                Ok(raw) => {
                    collect_mcp_auth_provider_types_from_str(&raw, &mut auth_provider_set);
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

        collect_mcp_auth_provider_types(
            &plugin_dir
                .join("com.google.antigravity")
                .join("mcp_config.json"),
            &mut auth_provider_set,
        );

        let auth_providers: Vec<String> = auth_provider_set.into_iter().collect();
        let has_auth_providers = !auth_providers.is_empty();

        summaries.push(PluginCapabilitySummary {
            plugin_name: plugin_name.to_string(),
            marketplace,
            has_hooks,
            has_rules,
            has_agents,
            has_sidecars,
            has_themes,
            oauth_managed_servers,
            has_auth_providers,
            auth_providers,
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

/// Returns sorted plain directory names directly under `<config_root>/skills/` that are
/// symlinks or Windows NTFS reparse points/junctions, including dangling links.
pub fn discover_direct_skill_links(config_root: &Path) -> Vec<String> {
    let skills_dir = config_root.join("skills");
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return Vec::new();
    };

    let mut links = Vec::new();
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_plain_dir_name(&name) {
            continue;
        }
        links.push(name);
    }
    links.sort();
    links
}

/// Performs a shallow root inspection of `workspace` (no recursive crawl) and returns sorted,
/// deduplicated workspace marker names.
pub fn detect_workspace_markers(workspace: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(workspace) else {
        return Vec::new();
    };

    let mut markers = BTreeSet::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if WORKSPACE_MARKERS.contains(&name.as_str()) {
            markers.insert(name);
        }
    }
    markers.into_iter().collect()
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

/// Reads `<plugin_dir>/plugin.json` (falling back to `.antigravity-plugin/plugin.json`) and
/// returns `true` when the manifest explicitly marks the plugin as disabled
/// (`"disabled": true` or `"enabled": false`).
pub fn is_plugin_manifest_disabled(plugin_dir: &Path) -> bool {
    let Some(obj) = read_plugin_manifest(plugin_dir) else {
        return false;
    };
    obj.get("disabled").and_then(Value::as_bool) == Some(true)
        || obj.get("enabled").and_then(Value::as_bool) == Some(false)
}

fn read_plugin_manifest(plugin_dir: &Path) -> Option<serde_json::Map<String, Value>> {
    let primary = plugin_dir.join("plugin.json");
    if primary.is_file() {
        return read_optional_json_object(&primary);
    }
    let fallback = plugin_dir.join(".antigravity-plugin").join("plugin.json");
    if fallback.is_file() {
        return read_optional_json_object(&fallback);
    }
    None
}

/// Extracts only provider key names from `$.providers` without reading or storing secret values.
fn collect_provider_keys(path: &Path, out: &mut BTreeSet<String>) {
    let Some(root) = read_optional_json_object(path) else {
        return;
    };
    let Some(providers) = root.get("providers").and_then(Value::as_object) else {
        return;
    };
    for name in providers.keys() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            out.insert(trimmed.to_string());
        }
    }
}

fn collect_mcp_auth_provider_types(path: &Path, out: &mut BTreeSet<String>) {
    let Some(root) = read_optional_json_object(path) else {
        return;
    };
    extract_mcp_auth_provider_types(&root, out);
}

fn collect_mcp_auth_provider_types_from_str(raw: &str, out: &mut BTreeSet<String>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    extract_mcp_auth_provider_types(&root, out);
}

/// Extracts only `mcpServers.<name>.authProviderType` strings without storing headers or env vars.
fn extract_mcp_auth_provider_types(
    root: &serde_json::Map<String, Value>,
    out: &mut BTreeSet<String>,
) {
    let Some(servers) = root.get("mcpServers").and_then(Value::as_object) else {
        return;
    };
    for server_val in servers.values() {
        let Some(server) = server_val.as_object() else {
            continue;
        };
        if server.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if let Some(provider_type) = server
            .get("authProviderType")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.insert(provider_type.to_string());
        }
    }
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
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
    let mut count = usize::from(skills_dir.join("SKILL.md").is_file());
    let Ok(entries) = fs::read_dir(skills_dir) else {
        return count;
    };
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

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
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

/// Discovers non-symlink skill targets inside enabled candidate plugins for surgical
/// sub-plugin skill vaulting (`plugins/<P>/skills/<dir>/SKILL.md` or flat-root
/// `plugins/<P>/skills/SKILL.md`). Never emits targets for `"agy-lazy"` or excluded plugins.
pub fn discover_plugin_skill_vault_targets(
    config_root: &Path,
    candidate_plugins: &[String],
    exclude_plugins: &[String],
) -> Vec<PluginSkillVaultTarget> {
    let excluded: BTreeSet<&str> = exclude_plugins.iter().map(|s| s.trim()).collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(plugin_name)
            || !seen_plugins.insert(plugin_name.to_string())
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        let skills_dir = plugin_dir.join("skills");
        let Ok(skills_meta) = fs::symlink_metadata(&skills_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&skills_meta) || !skills_meta.file_type().is_dir() {
            continue;
        }

        // Flat-root plugin skills directory (e.g. `android-cli-plugin/skills/SKILL.md`).
        let flat_skill_md = skills_dir.join("SKILL.md");
        if fs::symlink_metadata(&flat_skill_md)
            .is_ok_and(|m| !is_reparse_or_symlink(&m) && m.file_type().is_file())
        {
            targets.push(PluginSkillVaultTarget {
                plugin_name: plugin_name.to_string(),
                skill_dir: None,
            });
            continue;
        }

        let Ok(entries) = fs::read_dir(&skills_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let Some(skill_dir) = name_os.to_str() else {
                continue;
            };
            if !is_plain_dir_name(skill_dir) {
                continue;
            }
            let child_path = entry.path();
            let Ok(child_meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if is_reparse_or_symlink(&child_meta) || !child_meta.file_type().is_dir() {
                continue;
            }
            let child_skill_md = child_path.join("SKILL.md");
            if fs::symlink_metadata(&child_skill_md)
                .is_ok_and(|m| !is_reparse_or_symlink(&m) && m.file_type().is_file())
            {
                targets.push(PluginSkillVaultTarget {
                    plugin_name: plugin_name.to_string(),
                    skill_dir: Some(skill_dir.to_string()),
                });
            }
        }
    }

    targets.sort();
    targets
}

/// Measures markdown files inside `plugins/<P>/rules/` for each enabled plugin
/// without following symlinks/reparse points. Rules declaring `trigger: model_decision`
/// are counted at their real 1-line conditional pointer byte cost instead of full body size.
/// Returns sorted `(plugin_name, file_count, total_effective_bytes)`.
pub fn measure_plugin_rules_bytes(
    config_root: &Path,
    enabled_plugins: &[String],
) -> Vec<(String, usize, u64)> {
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();
    for raw_name in enabled_plugins {
        let plugin_name = raw_name.trim();
        if !is_plain_dir_name(plugin_name) || !seen.insert(plugin_name.to_string()) {
            continue;
        }
        let rules_dir = config_root.join("plugins").join(plugin_name).join("rules");
        let Ok(meta) = fs::symlink_metadata(&rules_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) || !meta.file_type().is_dir() {
            continue;
        }
        let mut count = 0usize;
        let mut bytes = 0u64;
        sum_rule_files_recursive(&rules_dir, &mut count, &mut bytes);
        if bytes > 0 {
            results.push((plugin_name.to_string(), count, bytes));
        }
    }
    results.sort_by(|a, b| a.0.cmp(&b.0));
    results
}

/// Computes `(is_model_decision, effective_bytes)` for a rule markdown file.
/// Rules with leading YAML frontmatter `trigger: model_decision` inject only a single
/// conditional pointer line (`- file:///...: <description>`) per turn.
pub fn measure_rule_file_effective_bytes(path: &Path, raw: &str) -> (bool, u64) {
    let (trigger, description) = extract_rule_frontmatter(raw);
    if trigger.as_deref() == Some("model_decision") {
        let desc = description.as_deref().filter(|d| !d.is_empty());
        let line_len = match desc {
            Some(d) => format!("- file:///{}: {d}", path.display()).len() as u64,
            None => 120u64,
        };
        (true, line_len)
    } else {
        (false, raw.len() as u64)
    }
}

fn extract_rule_frontmatter(raw: &str) -> (Option<String>, Option<String>) {
    let normalized = raw.replace("\r\n", "\n");
    let Some(rest) = normalized.strip_prefix("---\n") else {
        return (None, None);
    };
    let mut trigger = None;
    let mut description = None;
    for line in rest.lines() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            break;
        }
        if line.starts_with([' ', '\t']) || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            match key {
                "trigger" if !val.is_empty() => trigger = Some(val.to_string()),
                "description" if !val.is_empty() => description = Some(val.to_string()),
                _ => {}
            }
        }
    }
    (trigger, description)
}

fn sum_rule_files_recursive(dir: &Path, count: &mut usize, bytes: &mut u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            sum_rule_files_recursive(&path, count, bytes);
        } else if meta.file_type().is_file() {
            *count += 1;
            let effective = if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                match fs::read_to_string(&path) {
                    Ok(raw) => measure_rule_file_effective_bytes(&path, &raw).1,
                    Err(_) => meta.len(),
                }
            } else {
                meta.len()
            };
            *bytes = bytes.saturating_add(effective);
        }
    }
}

/// Discovers non-junction, non-`"agy-lazy"`, enabled plugin `rules/*.md` files that are
/// still `always_on` (explicit or implicit frontmatter-less) for reversible demotion to
/// `trigger: model_decision`.
pub fn discover_plugin_rule_demote_targets(
    config_root: &Path,
    candidate_plugins: &[String],
    exclude_plugins: &[String],
) -> Vec<PluginRuleDemoteTarget> {
    let excluded: BTreeSet<&str> = exclude_plugins.iter().map(|s| s.trim()).collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(plugin_name)
            || !seen_plugins.insert(plugin_name.to_string())
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        let rules_dir = plugin_dir.join("rules");
        let Ok(rules_meta) = fs::symlink_metadata(&rules_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&rules_meta) || !rules_meta.file_type().is_dir() {
            continue;
        }
        collect_demotable_rules_recursive(&rules_dir, config_root, plugin_name, &mut targets);
    }

    targets.sort();
    targets
}

fn collect_demotable_rules_recursive(
    dir: &Path,
    config_root: &Path,
    plugin_name: &str,
    out: &mut Vec<PluginRuleDemoteTarget>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_demotable_rules_recursive(&path, config_root, plugin_name, out);
        } else if meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let (trigger, _) = extract_rule_frontmatter(&raw);
            if trigger.as_deref() == Some("model_decision") {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(config_root) {
                let rel_path = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(PluginRuleDemoteTarget {
                    plugin_name: plugin_name.to_string(),
                    rel_path,
                });
            }
        }
    }
}

/// Discovers verified-indexable sub-plugin MCP servers eligible for reversible proxying
/// while keeping their parent plugin enabled. Only servers with `>= 1` verified tool cached
/// in `SchemaCache` (`verified_cached_servers`) and NOT in `keep_servers`, `exclude_plugins`,
/// `plugins_with_auth`, or junction plugins are emitted.
pub fn discover_plugin_mcp_proxy_targets(
    config_root: &Path,
    candidate_plugins: &[String],
    exclude_plugins: &[String],
    verified_cached_servers: &BTreeSet<String>,
    keep_servers: &BTreeSet<String>,
    plugins_with_auth: &BTreeSet<String>,
    inventory_servers: &[McpServerConfig],
) -> Vec<PluginMcpProxyTarget> {
    let excluded: BTreeSet<&str> = exclude_plugins.iter().map(|s| s.trim()).collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(plugin_name)
            || plugins_with_auth.contains(plugin_name)
            || !seen_plugins.insert(plugin_name.to_string())
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_reparse_or_symlink(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        // Extra safety check: skip if auth.json exists directly on disk.
        if plugin_dir.join("auth.json").is_file()
            || plugin_dir.join(".antigravity-plugin/auth.json").is_file()
        {
            continue;
        }

        let suffix = format!(":plugin:{plugin_name}");
        for rel in ["mcp_config.json", ".antigravity-plugin/mcp_config.json"] {
            let mcp_file = plugin_dir.join(rel);
            let Ok(meta) = fs::symlink_metadata(&mcp_file) else {
                continue;
            };
            if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
                continue;
            }
            let mut server_names = BTreeSet::new();
            if let Ok(raw) = fs::read_to_string(&mcp_file) {
                if let Ok(parsed) = parse_mcp_config_detailed(
                    &raw,
                    &format!("global:plugin:{plugin_name}"),
                    Some(&plugin_dir),
                ) {
                    for srv in parsed {
                        let name = &srv.config.name;
                        if name.eq_ignore_ascii_case("agy-lazy")
                            || name.eq_ignore_ascii_case("agy-lazy_hub")
                            || keep_servers.contains(name)
                            || !verified_cached_servers.contains(name)
                        {
                            continue;
                        }
                        server_names.insert(name.clone());
                    }
                }
            }
            // Also include previously proxied servers recorded in inventory so re-sync stays idempotent.
            for srv in inventory_servers {
                if srv.source.ends_with(&suffix)
                    && !srv.name.eq_ignore_ascii_case("agy-lazy")
                    && !srv.name.eq_ignore_ascii_case("agy-lazy_hub")
                    && !keep_servers.contains(&srv.name)
                    && verified_cached_servers.contains(&srv.name)
                {
                    server_names.insert(srv.name.clone());
                }
            }
            if !server_names.is_empty() {
                targets.push(PluginMcpProxyTarget {
                    plugin_name: plugin_name.to_string(),
                    mcp_config_rel_path: format!("plugins/{plugin_name}/{rel}"),
                    server_names: server_names.into_iter().collect(),
                });
            }
        }
    }

    targets.sort();
    targets
}
