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

/// Returns a platform-appropriate lookup key for plugin names: ASCII-lowercased on Windows/macOS
/// and exact-case on Linux.
pub(crate) fn plugin_name_key(name: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        name.to_ascii_lowercase()
    } else {
        name.to_string()
    }
}

/// Official and partner Antigravity plugin marketplaces protected from automatic disabling.
pub const OFFICIAL_MARKETPLACES: &[&str] = &[
    "antigravity-plugins-official",
    "antigravity-plugins-partners",
];

/// Candidate relative paths for MCP configuration files inside an Antigravity plugin directory.
pub const PLUGIN_MCP_CONFIG_CANDIDATES: &[&str] = &[
    "mcp_config.json",
    ".antigravity-plugin/mcp_config.json",
    "mcp.json",
    "com.google.antigravity/mcp_config.json",
];

/// Returns `true` when `path` has filename `AGENTS.md` or `GEMINI.md` (case-insensitive),
/// which Antigravity always loads unconditionally regardless of YAML frontmatter.
pub fn is_always_on_rule_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("AGENTS.md") || name.eq_ignore_ascii_case("GEMINI.md")
        })
}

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
    let bin = std::env::var_os("AGY_BIN").unwrap_or_else(|| std::ffi::OsString::from("agy"));
    let output = match Command::new(&bin)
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
    let Ok(value) = serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(raw)) else {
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

    let config_disabled: BTreeSet<String> = read_disabled_plugins_from_config(config_root)
        .into_iter()
        .map(|s| plugin_name_key(&s))
        .collect();
    let mut subdirs = sorted_child_dirs(&plugins_dir)?;
    subdirs.sort();

    let lookup_external_meta = |name: &str| -> Option<&PluginExternalMeta> {
        if let Some(meta) = external_meta.get(name) {
            return Some(meta);
        }
        if cfg!(any(windows, target_os = "macos")) {
            return external_meta
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v);
        }
        None
    };

    let mut summaries = Vec::with_capacity(subdirs.len());
    for plugin_dir in subdirs {
        let Some(plugin_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let ext_meta = lookup_external_meta(plugin_name);
        if config_disabled.contains(&plugin_name_key(plugin_name))
            || ext_meta.and_then(|m| m.enabled) == Some(false)
            || is_plugin_manifest_disabled(&plugin_dir)
        {
            continue;
        }

        let plugin_json = read_plugin_manifest(&plugin_dir);
        let marketplace = ext_meta.and_then(|m| m.marketplace.clone()).or_else(|| {
            plugin_json.as_ref().and_then(|obj| {
                obj.get("marketplace")
                    .or_else(|| obj.get("source"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
        });

        let has_hooks = plugin_dir.join("hooks.json").is_file()
            || plugin_dir
                .join(".antigravity-plugin")
                .join("hooks.json")
                .is_file()
            || dir_is_non_empty(&plugin_dir.join("hooks"));
        let has_rules =
            plugin_dir.join("rules.md").is_file() || dir_has_rule_files(&plugin_dir.join("rules"));
        let has_agents = dir_is_non_empty(&plugin_dir.join("agents"));
        let has_commands = dir_is_non_empty(&plugin_dir.join("commands"));
        let has_workflows = dir_is_non_empty(&plugin_dir.join("workflows"));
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
        for rel in [
            "auth.json",
            ".antigravity-plugin/auth.json",
            "remote_auth.json",
            ".antigravity-plugin/remote_auth.json",
        ] {
            if is_non_symlink_under(&plugin_dir, rel) {
                collect_provider_keys(&plugin_dir.join(rel), &mut auth_provider_set);
            }
        }

        let mut seen_server_names = BTreeSet::new();
        let mut oauth_managed_set = BTreeSet::new();
        for &rel in PLUGIN_MCP_CONFIG_CANDIDATES {
            if !is_non_symlink_under(&plugin_dir, rel) {
                continue;
            }
            let mcp_path = plugin_dir.join(rel);
            match fs::read_to_string(&mcp_path) {
                Ok(raw) => {
                    collect_mcp_auth_provider_types_from_str(&raw, &mut auth_provider_set);
                    let effective_raw = if rel == "com.google.antigravity/mcp_config.json" {
                        strip_partial_auth_overlay_entries_json(&raw)
                    } else {
                        raw
                    };
                    let source = format!("global:plugin:{plugin_name}");
                    match parse_mcp_config_detailed(&effective_raw, &source, Some(&plugin_dir)) {
                        Ok(parsed) => {
                            for p in parsed {
                                seen_server_names.insert(p.config.name.clone());
                                if p.oauth_managed {
                                    oauth_managed_set.insert(p.config.name);
                                }
                            }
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
        // Scan inline `mcpServers` inside `plugin.json` / `.antigravity-plugin/plugin.json`.
        for manifest_rel in ["plugin.json", ".antigravity-plugin/plugin.json"] {
            if !is_non_symlink_under(&plugin_dir, manifest_rel) {
                continue;
            }
            let manifest_path = plugin_dir.join(manifest_rel);
            let Ok(raw) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(Value::Object(root)) =
                serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(&raw))
            else {
                continue;
            };
            let Some(inline_servers) = root.get("mcpServers") else {
                continue;
            };
            if inline_servers.is_null() {
                continue;
            }
            let wrapped = serde_json::json!({ "mcpServers": inline_servers }).to_string();
            collect_mcp_auth_provider_types_from_str(&wrapped, &mut auth_provider_set);
            let source = format!("global:plugin:{plugin_name}");
            if let Ok(parsed) = parse_mcp_config_detailed(&wrapped, &source, Some(&plugin_dir)) {
                for p in parsed {
                    seen_server_names.insert(p.config.name.clone());
                    if p.oauth_managed {
                        oauth_managed_set.insert(p.config.name);
                    }
                }
            }
        }
        let mcp_server_count = seen_server_names.len();
        let oauth_managed_servers: Vec<String> = oauth_managed_set.into_iter().collect();

        let auth_providers: Vec<String> = auth_provider_set.into_iter().collect();
        let has_auth_providers = !auth_providers.is_empty();

        summaries.push(PluginCapabilitySummary {
            plugin_name: plugin_name.to_string(),
            marketplace,
            has_hooks,
            has_rules,
            has_agents,
            has_commands,
            has_workflows,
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
/// When `protect_executable_skills` is `true`, skill directories containing executable scripts are excluded.
pub fn discover_direct_skill_dirs(
    config_root: &Path,
    protect_executable_skills: bool,
) -> Vec<String> {
    let skills_dir = config_root.join("skills");
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return Vec::new();
    };

    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_plain_dir_name(&name) {
            continue;
        }
        let skill_md = path.join("SKILL.md");
        if !fs::symlink_metadata(&skill_md)
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.file_type().is_file())
        {
            continue;
        }
        if protect_executable_skills && crate::scanner::dir_has_executable_scripts(&path) {
            continue;
        }
        dirs.push(name);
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
    if is_non_symlink_under(plugin_dir, "plugin.json") {
        return read_optional_json_object(&plugin_dir.join("plugin.json"));
    }
    if is_non_symlink_under(plugin_dir, ".antigravity-plugin/plugin.json") {
        return read_optional_json_object(&plugin_dir.join(".antigravity-plugin/plugin.json"));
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

fn collect_mcp_auth_provider_types_from_str(raw: &str, out: &mut BTreeSet<String>) {
    let Ok(Value::Object(root)) =
        serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(raw))
    else {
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
        if let Some(val) = server.get("authProviderType") {
            if crate::manifest::is_non_empty_auth_provider_type(val) {
                match val {
                    Value::String(s) => out.insert(s.trim().to_string()),
                    _ => out.insert(val.to_string()),
                };
            }
        }
    }
}

pub(crate) fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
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

pub(crate) fn is_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !is_symlink_or_reparse_point(&meta) && meta.file_type().is_file())
}

pub(crate) fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !is_symlink_or_reparse_point(&meta) && meta.file_type().is_dir())
}

/// Checks that every intermediate directory component of `rel` under `root` is a non-symlink
/// directory and that the leaf entry is a non-symlink regular file. Rejects `..` and root paths.
pub(crate) fn is_non_symlink_under(root: &Path, rel: impl AsRef<Path>) -> bool {
    let mut components = rel.as_ref().components().peekable();
    let mut current = root.to_path_buf();
    let mut saw_any = false;
    while let Some(comp) = components.next() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(part) => {
                saw_any = true;
                current.push(part);
                if components.peek().is_some() {
                    if !is_non_symlink_dir(&current) {
                        return false;
                    }
                } else if !is_non_symlink_file(&current) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_any
}

fn read_optional_json_object(path: &Path) -> Option<serde_json::Map<String, Value>> {
    if !is_non_symlink_file(path) {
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
    match serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(&raw)) {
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
    if !is_non_symlink_dir(path) {
        return false;
    }
    fs::read_dir(path)
        .ok()
        .and_then(|mut iter| iter.next())
        .is_some()
}

const MAX_RULE_WALK_DEPTH: usize = 16;

fn is_rule_markdown_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("mdc"))
}

fn dir_has_rule_files(dir: &Path) -> bool {
    dir_has_rule_files_depth(dir, 0)
}

fn dir_has_rule_files_depth(dir: &Path, depth: usize) -> bool {
    if depth > MAX_RULE_WALK_DEPTH {
        return false;
    }
    let Ok(root_meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if is_symlink_or_reparse_point(&root_meta) || !root_meta.file_type().is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            if depth < MAX_RULE_WALK_DEPTH && dir_has_rule_files_depth(&path, depth + 1) {
                return true;
            }
        } else if meta.file_type().is_file() && is_rule_markdown_file(&path) {
            return true;
        }
    }
    false
}

fn count_plugin_skills(skills_dir: &Path) -> usize {
    let Ok(skills_meta) = fs::symlink_metadata(skills_dir) else {
        return 0;
    };
    if !skills_meta.file_type().is_dir() || is_symlink_or_reparse_point(&skills_meta) {
        return 0;
    }
    let mut count = usize::from(
        fs::symlink_metadata(skills_dir.join("SKILL.md"))
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.file_type().is_file()),
    );
    let Ok(entries) = fs::read_dir(skills_dir) else {
        return count;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || is_symlink_or_reparse_point(&meta) {
            continue;
        }
        if fs::symlink_metadata(path.join("SKILL.md"))
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.file_type().is_file())
        {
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
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || is_symlink_or_reparse_point(&meta) {
            continue;
        }
        dirs.push(path);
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

/// Discovers non-symlink skill targets inside enabled candidate plugins for surgical
/// sub-plugin skill vaulting (`plugins/<P>/skills/<dir>/SKILL.md` or flat-root
/// `plugins/<P>/skills/SKILL.md`). Never emits targets for `"agy-lazy"` or excluded plugins.
/// When `protect_executable_skills` is `true`, skill directories containing executable scripts are skipped.
pub fn discover_plugin_skill_vault_targets(
    config_root: &Path,
    candidate_plugins: &[String],
    exclude_plugins: &[String],
    protect_executable_skills: bool,
) -> Vec<PluginSkillVaultTarget> {
    let excluded: BTreeSet<String> = exclude_plugins
        .iter()
        .map(|s| plugin_name_key(s.trim()))
        .collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        let p_key = plugin_name_key(plugin_name);
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(&p_key)
            || !seen_plugins.insert(p_key)
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_symlink_or_reparse_point(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        let skills_dir = plugin_dir.join("skills");
        let Ok(skills_meta) = fs::symlink_metadata(&skills_dir) else {
            continue;
        };
        if is_symlink_or_reparse_point(&skills_meta) || !skills_meta.file_type().is_dir() {
            continue;
        }

        // Flat-root plugin skills directory (e.g. `android-cli-plugin/skills/SKILL.md`).
        let flat_skill_md = skills_dir.join("SKILL.md");
        if fs::symlink_metadata(&flat_skill_md)
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.file_type().is_file())
        {
            if !(protect_executable_skills
                && crate::scanner::dir_has_executable_scripts(&skills_dir))
            {
                targets.push(PluginSkillVaultTarget {
                    plugin_name: plugin_name.to_string(),
                    skill_dir: None,
                });
            }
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
            if is_symlink_or_reparse_point(&child_meta) || !child_meta.file_type().is_dir() {
                continue;
            }
            let child_skill_md = child_path.join("SKILL.md");
            if fs::symlink_metadata(&child_skill_md)
                .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.file_type().is_file())
            {
                if protect_executable_skills
                    && crate::scanner::dir_has_executable_scripts(&child_path)
                {
                    continue;
                }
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
        if !is_plain_dir_name(plugin_name) || !seen.insert(plugin_name_key(plugin_name)) {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        if !is_non_symlink_dir(&plugin_dir) {
            continue;
        }
        let rules_dir = plugin_dir.join("rules");
        if !is_non_symlink_dir(&rules_dir) {
            continue;
        }
        let mut count = 0usize;
        let mut bytes = 0u64;
        sum_rule_files_recursive(&rules_dir, 0, &mut count, &mut bytes);
        if bytes > 0 {
            results.push((plugin_name.to_string(), count, bytes));
        }
    }
    results.sort_by(|a, b| a.0.cmp(&b.0));
    results
}

/// Returns `plugin_name -> (normalized_rel_path_from_config_root -> effective_bytes)` for all
/// non-symlink `.md` files under `plugins/<P>/rules/` for each enabled plugin.
pub fn measure_plugin_rules_files(
    config_root: &Path,
    enabled_plugins: &[String],
) -> BTreeMap<String, BTreeMap<String, u64>> {
    let mut results = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for raw_name in enabled_plugins {
        let plugin_name = raw_name.trim();
        if !is_plain_dir_name(plugin_name) || !seen.insert(plugin_name_key(plugin_name)) {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        if !is_non_symlink_dir(&plugin_dir) {
            continue;
        }
        let rules_dir = plugin_dir.join("rules");
        if !is_non_symlink_dir(&rules_dir) {
            continue;
        }
        let mut files = BTreeMap::new();
        collect_rule_file_bytes_recursive(&rules_dir, config_root, 0, &mut files);
        if !files.is_empty() {
            results.insert(plugin_name.to_string(), files);
        }
    }
    results
}

fn collect_rule_file_bytes_recursive(
    dir: &Path,
    config_root: &Path,
    depth: usize,
    out: &mut BTreeMap<String, u64>,
) {
    if depth > MAX_RULE_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            if depth < MAX_RULE_WALK_DEPTH {
                collect_rule_file_bytes_recursive(&path, config_root, depth + 1, out);
            }
        } else if meta.file_type().is_file() && is_rule_markdown_file(&path) {
            let effective = match fs::read_to_string(&path) {
                Ok(raw) => measure_rule_file_effective_bytes(&path, &raw).1,
                Err(_) => meta.len(),
            };
            if let Ok(rel) = path.strip_prefix(config_root) {
                let rel_path = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(rel_path, effective);
            }
        }
    }
}

/// Computes `(is_model_decision, effective_bytes)` for a rule markdown file.
/// Rules with leading YAML frontmatter `trigger: model_decision` inject only a single
/// conditional pointer line (`- file:///...: <description>`) per turn, `trigger: manual`
/// contributes `0` static bytes, and `AGENTS.md`/`GEMINI.md` always load unconditionally.
pub fn measure_rule_file_effective_bytes(path: &Path, raw: &str) -> (bool, u64) {
    if is_always_on_rule_filename(path) {
        return (false, raw.len() as u64);
    }
    let (trigger, description) = extract_rule_frontmatter(raw);
    match trigger.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("manual") => (false, 0),
        Some("model_decision") => {
            let desc = description.as_deref().filter(|d| !d.is_empty());
            let line_len = match desc {
                Some(d) => format!("- file:///{}: {d}", path.display()).len() as u64,
                None => 120u64,
            };
            (true, line_len)
        }
        _ => (false, raw.len() as u64),
    }
}

fn extract_rule_frontmatter(raw: &str) -> (Option<String>, Option<String>) {
    let stripped_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let normalized = stripped_bom.replace("\r\n", "\n");
    let mut trimmed_leading = normalized.as_str();
    while let Some((first, rest)) = trimmed_leading.split_once('\n') {
        if first.trim().is_empty() {
            trimmed_leading = rest;
        } else {
            break;
        }
    }
    let Some(rest) = trimmed_leading.strip_prefix("---\n") else {
        return (None, None);
    };
    let lines: Vec<&str> = rest.lines().collect();
    let mut trigger = None;
    let mut description = None;
    let mut closed = false;
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            closed = true;
            break;
        }
        idx += 1;
        if line.starts_with([' ', '\t']) || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val_trimmed = v.trim();
        if key == "description" && is_yaml_block_scalar_indicator(val_trimmed) {
            let mut parts = Vec::new();
            while idx < lines.len() {
                let next = lines[idx];
                let next_trimmed = next.trim();
                if next_trimmed == "---" || next_trimmed == "..." {
                    closed = true;
                    break;
                }
                if next.starts_with([' ', '\t']) {
                    if !next_trimmed.is_empty() {
                        parts.push(next_trimmed);
                    }
                    idx += 1;
                } else {
                    break;
                }
            }
            let joined = parts.join(" ");
            if !joined.is_empty() {
                description = Some(joined);
            }
            if closed {
                break;
            }
            continue;
        }
        let parsed = parse_rule_scalar_value(val_trimmed);
        match key {
            "trigger" if !parsed.is_empty() => trigger = Some(parsed),
            "description" if !parsed.is_empty() => description = Some(parsed),
            _ => {}
        }
    }
    if !closed {
        return (None, None);
    }
    (trigger, description)
}

fn is_yaml_block_scalar_indicator(val: &str) -> bool {
    let first = val
        .split(|c: char| c.is_whitespace() || c == '#')
        .next()
        .unwrap_or("");
    matches!(first, ">" | "|" | ">-" | "|-" | ">+" | "|+")
}

fn parse_rule_scalar_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(quote) = trimmed.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let mut out = String::new();
        let mut chars = trimmed[quote.len_utf8()..].chars().peekable();
        while let Some(ch) = chars.next() {
            if quote == '"' && ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
                continue;
            }
            if quote == '\'' && ch == '\'' && chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
                continue;
            }
            if ch == quote {
                return out.trim().to_string();
            }
            out.push(ch);
        }
        return out.trim().to_string();
    }

    // Unquoted scalar: strip inline `# ...` comment when `#` starts the value or follows whitespace.
    let mut prev_ws = true;
    for (byte_idx, ch) in trimmed.char_indices() {
        if ch == '#' && prev_ws {
            return trimmed[..byte_idx].trim().to_string();
        }
        prev_ws = ch.is_whitespace();
    }
    trimmed.to_string()
}

fn sum_rule_files_recursive(dir: &Path, depth: usize, count: &mut usize, bytes: &mut u64) {
    if depth > MAX_RULE_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            if depth < MAX_RULE_WALK_DEPTH {
                sum_rule_files_recursive(&path, depth + 1, count, bytes);
            }
        } else if meta.file_type().is_file() && is_rule_markdown_file(&path) {
            *count += 1;
            let effective = match fs::read_to_string(&path) {
                Ok(raw) => measure_rule_file_effective_bytes(&path, &raw).1,
                Err(_) => meta.len(),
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
    let excluded: BTreeSet<String> = exclude_plugins
        .iter()
        .map(|s| plugin_name_key(s.trim()))
        .collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        let p_key = plugin_name_key(plugin_name);
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(&p_key)
            || !seen_plugins.insert(p_key)
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_symlink_or_reparse_point(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        let rules_dir = plugin_dir.join("rules");
        let Ok(rules_meta) = fs::symlink_metadata(&rules_dir) else {
            continue;
        };
        if is_symlink_or_reparse_point(&rules_meta) || !rules_meta.file_type().is_dir() {
            continue;
        }
        collect_demotable_rules_recursive(&rules_dir, config_root, plugin_name, 0, &mut targets);
    }

    targets.sort();
    targets
}

fn collect_demotable_rules_recursive(
    dir: &Path,
    config_root: &Path,
    plugin_name: &str,
    depth: usize,
    out: &mut Vec<PluginRuleDemoteTarget>,
) {
    if depth > MAX_RULE_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            if depth < MAX_RULE_WALK_DEPTH {
                collect_demotable_rules_recursive(&path, config_root, plugin_name, depth + 1, out);
            }
        } else if meta.file_type().is_file()
            && is_rule_markdown_file(&path)
            && !is_always_on_rule_filename(&path)
        {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if raw.trim().is_empty() {
                continue;
            }
            let (trigger, _) = extract_rule_frontmatter(&raw);
            if matches!(trigger.as_deref(), Some(t) if !t.eq_ignore_ascii_case("always_on")) {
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
/// `plugins_with_auth`, protected authProviderType/disabled declarations, or junction plugins are emitted.
#[allow(clippy::too_many_arguments)]
pub fn discover_plugin_mcp_proxy_targets(
    config_root: &Path,
    scope_prefix: &str,
    candidate_plugins: &[String],
    exclude_plugins: &[String],
    verified_cached_servers: &BTreeSet<String>,
    keep_servers: &BTreeSet<String>,
    plugins_with_auth: &BTreeSet<String>,
    inventory_servers: &[McpServerConfig],
) -> Vec<PluginMcpProxyTarget> {
    let excluded: BTreeSet<String> = exclude_plugins
        .iter()
        .map(|s| plugin_name_key(s.trim()))
        .collect();
    let auth_plugins: BTreeSet<String> = plugins_with_auth
        .iter()
        .map(|s| plugin_name_key(s.trim()))
        .collect();
    let mut targets = Vec::new();
    let mut seen_plugins = BTreeSet::new();

    for raw_name in candidate_plugins {
        let plugin_name = raw_name.trim();
        let p_key = plugin_name_key(plugin_name);
        if !is_plain_dir_name(plugin_name)
            || plugin_name.eq_ignore_ascii_case("agy-lazy")
            || excluded.contains(&p_key)
            || auth_plugins.contains(&p_key)
            || !seen_plugins.insert(p_key)
        {
            continue;
        }
        let plugin_dir = config_root.join("plugins").join(plugin_name);
        let Ok(plugin_meta) = fs::symlink_metadata(&plugin_dir) else {
            continue;
        };
        if is_symlink_or_reparse_point(&plugin_meta) || !plugin_meta.file_type().is_dir() {
            continue;
        }
        // Extra safety check: skip if auth.json or remote_auth.json exists directly on disk.
        if plugin_dir.join("auth.json").is_file()
            || plugin_dir.join(".antigravity-plugin/auth.json").is_file()
            || plugin_dir.join("remote_auth.json").is_file()
            || plugin_dir
                .join(".antigravity-plugin/remote_auth.json")
                .is_file()
        {
            continue;
        }

        // First pass across all candidate MCP config files: defensively parse JSON objects
        // and gather plugin-wide protected servers (`authProviderType` or `"disabled": true`).
        let mut plugin_protected_servers = BTreeSet::new();
        let mut candidate_server_maps: Vec<(&str, serde_json::Map<String, Value>)> = Vec::new();

        for &rel in PLUGIN_MCP_CONFIG_CANDIDATES {
            if !is_non_symlink_under(&plugin_dir, rel) {
                continue;
            }
            let mcp_file = plugin_dir.join(rel);
            let raw = match fs::read_to_string(&mcp_file) {
                Ok(raw) => raw,
                Err(err) => {
                    eprintln!(
                        "agy-lazy: warning: failed to read '{}': {err}",
                        mcp_file.display()
                    );
                    continue;
                }
            };
            let root = match serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(&raw)) {
                Ok(Value::Object(map)) => map,
                Ok(_) => {
                    eprintln!(
                        "agy-lazy: warning: '{}' root must be a JSON object; skipping",
                        mcp_file.display()
                    );
                    continue;
                }
                Err(err) => {
                    eprintln!(
                        "agy-lazy: warning: skipping malformed '{}': {err}",
                        mcp_file.display()
                    );
                    continue;
                }
            };
            let Some(servers_obj) = root.get("mcpServers").and_then(Value::as_object) else {
                continue;
            };
            for (srv_name, spec_val) in servers_obj {
                let Some(spec) = spec_val.as_object() else {
                    continue;
                };
                let is_disabled = spec.get("disabled").and_then(Value::as_bool) == Some(true);
                let has_auth_provider = spec
                    .get("authProviderType")
                    .is_some_and(crate::manifest::is_non_empty_auth_provider_type);
                if is_disabled || has_auth_provider {
                    plugin_protected_servers.insert(srv_name.clone());
                }
            }
            candidate_server_maps.push((rel, servers_obj.clone()));
        }

        let expected_source = format!("{scope_prefix}:plugin:{plugin_name}");
        let mut per_candidate_servers: Vec<(&str, BTreeSet<String>, bool)> =
            Vec::with_capacity(candidate_server_maps.len());
        let mut assigned_in_plugin = BTreeSet::new();
        for (rel, servers_obj) in &candidate_server_maps {
            let was_empty_on_disk = servers_obj.is_empty();
            let mut server_names = BTreeSet::new();
            for (name, spec_val) in servers_obj {
                let Some(spec) = spec_val.as_object() else {
                    continue;
                };
                if spec.get("disabled").and_then(Value::as_bool) == Some(true)
                    || plugin_protected_servers.contains(name)
                    || name.eq_ignore_ascii_case("agy-lazy")
                    || name.eq_ignore_ascii_case("agy-lazy_hub")
                    || keep_servers.contains(name)
                    || !verified_cached_servers.contains(name)
                {
                    continue;
                }
                assigned_in_plugin.insert(name.clone());
                server_names.insert(name.clone());
            }
            per_candidate_servers.push((*rel, server_names, was_empty_on_disk));
        }

        // Reassign previously proxied inventory servers to every candidate file that is
        // currently empty on disk (already projected to `{"mcpServers":{}}`), including
        // when a sibling candidate was half-restored, so multi-file plugins such as
        // `mcp_config.json` + `mcp.json` converge without flip-flopping on re-sync.
        // Fall back to the first candidate only when none were empty on disk.
        let eligible_inventory_servers: Vec<String> = inventory_servers
            .iter()
            .filter(|srv| {
                srv.source == expected_source
                    && !plugin_protected_servers.contains(&srv.name)
                    && !srv.name.eq_ignore_ascii_case("agy-lazy")
                    && !srv.name.eq_ignore_ascii_case("agy-lazy_hub")
                    && !keep_servers.contains(&srv.name)
                    && verified_cached_servers.contains(&srv.name)
            })
            .map(|srv| srv.name.clone())
            .collect();

        if !eligible_inventory_servers.is_empty() {
            let has_empty_candidate = per_candidate_servers
                .iter()
                .any(|(_, _, was_empty)| *was_empty);
            if has_empty_candidate {
                for (_, server_names, was_empty) in &mut per_candidate_servers {
                    if *was_empty {
                        server_names.extend(eligible_inventory_servers.iter().cloned());
                    }
                }
            }
            // Still fall back to the first candidate for any previously proxied server
            // not yet assigned to a non-empty file (e.g. partial overwrite + empty sibling).
            if let Some((_, first_servers, _)) = per_candidate_servers.first_mut() {
                for srv_name in eligible_inventory_servers {
                    if assigned_in_plugin.insert(srv_name.clone()) {
                        first_servers.insert(srv_name);
                    }
                }
            }
        }

        for (rel, server_names, _) in per_candidate_servers {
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

/// Strips partial overlay server entries (carrying `authProviderType` without any
/// endpoint field such as `command`, `url`, or `serverUrl`) from
/// `com.google.antigravity/mcp_config.json` so sibling full server definitions parse cleanly.
pub fn strip_partial_auth_overlay_entries_json(raw: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(crate::manifest::strip_utf8_bom(raw)) else {
        return raw.to_string();
    };
    let Some(servers) = val.get_mut("mcpServers").and_then(Value::as_object_mut) else {
        return raw.to_string();
    };
    servers.retain(|_, spec| {
        let Some(obj) = spec.as_object() else {
            return true;
        };
        let has_endpoint =
            obj.contains_key("command") || obj.contains_key("url") || obj.contains_key("serverUrl");
        let has_auth_provider = obj
            .get("authProviderType")
            .is_some_and(crate::manifest::is_non_empty_auth_provider_type);
        has_endpoint || !has_auth_provider
    });
    serde_json::to_string(&val).unwrap_or_else(|_| raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::McpTransportKind;
    use tempfile::TempDir;

    #[test]
    fn extract_rule_frontmatter_requires_closing_delimiter() {
        let unclosed = "---\ntrigger: model_decision\ndescription: unclosed\nbody text\n";
        assert_eq!(extract_rule_frontmatter(unclosed), (None, None));

        let closed_dots = "---\ntrigger: model_decision\ndescription: ok\n...\nbody\n";
        assert_eq!(
            extract_rule_frontmatter(closed_dots),
            (Some("model_decision".to_string()), Some("ok".to_string()))
        );
    }

    #[test]
    fn rule_measurement_and_demotion_handle_mdc_and_cap_depth() {
        let dir = TempDir::new().unwrap();
        let rules_dir = dir.path().join("plugins/p/rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("style.mdc"), "# Always on rule\ncontent\n").unwrap();

        let mut deep = rules_dir.clone();
        for i in 0..=MAX_RULE_WALK_DEPTH + 1 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("too-deep.md"), "# Too deep\n").unwrap();

        let plugins = vec!["p".to_string()];
        let measured = measure_plugin_rules_bytes(dir.path(), &plugins);
        assert_eq!(measured.len(), 1);
        assert_eq!(measured[0].1, 1);

        let files = measure_plugin_rules_files(dir.path(), &plugins);
        assert!(files["p"].contains_key("plugins/p/rules/style.mdc"));
        assert!(!files["p"].keys().any(|k| k.ends_with("too-deep.md")));

        let targets = discover_plugin_rule_demote_targets(dir.path(), &plugins, &[]);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].rel_path, "plugins/p/rules/style.mdc");
    }

    #[test]
    fn discover_plugin_mcp_proxy_targets_does_not_duplicate_inventory_servers() {
        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join("plugins/multi");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("mcp_config.json"),
            r#"{"mcpServers":{"srv-a":{"command":"a"}}}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("mcp.json"),
            r#"{"mcpServers":{"srv-b":{"command":"b"}}}"#,
        )
        .unwrap();

        let verified: BTreeSet<String> = ["srv-a", "srv-b", "srv-inv"]
            .into_iter()
            .map(String::from)
            .collect();
        let inventory = vec![
            McpServerConfig {
                name: "srv-b".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "b".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:multi".to_string(),
            },
            McpServerConfig {
                name: "srv-inv".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "inv".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:multi".to_string(),
            },
        ];

        let targets = discover_plugin_mcp_proxy_targets(
            dir.path(),
            "global",
            &["multi".to_string()],
            &[],
            &verified,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &inventory,
        );
        assert_eq!(targets.len(), 2);
        let first = targets
            .iter()
            .find(|t| t.mcp_config_rel_path == "plugins/multi/mcp_config.json")
            .unwrap();
        let second = targets
            .iter()
            .find(|t| t.mcp_config_rel_path == "plugins/multi/mcp.json")
            .unwrap();
        assert_eq!(first.server_names, vec!["srv-a", "srv-inv"]);
        assert_eq!(second.server_names, vec!["srv-b"]);
    }

    #[test]
    fn discover_plugin_mcp_proxy_targets_reassigns_inventory_to_all_empty_candidates() {
        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join("plugins/arks");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(plugin_dir.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(plugin_dir.join("mcp.json"), r#"{"mcpServers":{}}"#).unwrap();

        let verified: BTreeSet<String> = ["arks"].into_iter().map(String::from).collect();
        let inventory = vec![McpServerConfig {
            name: "arks".to_string(),
            transport: McpTransportKind::Stdio {
                command: "arks".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global:plugin:arks".to_string(),
        }];

        let targets = discover_plugin_mcp_proxy_targets(
            dir.path(),
            "global",
            &["arks".to_string()],
            &[],
            &verified,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &inventory,
        );
        assert_eq!(targets.len(), 2);
        for rel in ["plugins/arks/mcp_config.json", "plugins/arks/mcp.json"] {
            let t = targets
                .iter()
                .find(|t| t.mcp_config_rel_path == rel)
                .unwrap();
            assert_eq!(t.server_names, vec!["arks"]);
        }
    }

    #[test]
    fn discover_plugin_mcp_proxy_targets_recovers_half_restored_empty_candidate() {
        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join("plugins/arks");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(plugin_dir.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(
            plugin_dir.join("mcp.json"),
            r#"{"mcpServers":{"arks":{"command":"arks"}}}"#,
        )
        .unwrap();

        let verified: BTreeSet<String> = ["arks"].into_iter().map(String::from).collect();
        let inventory = vec![McpServerConfig {
            name: "arks".to_string(),
            transport: McpTransportKind::Stdio {
                command: "arks".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global:plugin:arks".to_string(),
        }];

        let targets = discover_plugin_mcp_proxy_targets(
            dir.path(),
            "global",
            &["arks".to_string()],
            &[],
            &verified,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &inventory,
        );
        assert_eq!(targets.len(), 2);
        for rel in ["plugins/arks/mcp_config.json", "plugins/arks/mcp.json"] {
            let t = targets
                .iter()
                .find(|t| t.mcp_config_rel_path == rel)
                .unwrap();
            assert_eq!(t.server_names, vec!["arks"]);
        }
    }

    #[test]
    fn discover_plugin_mcp_proxy_targets_falls_back_when_partially_overwritten_with_empty_sibling()
    {
        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join("plugins/multi");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("mcp_config.json"),
            r#"{"mcpServers":{"srv-a":{"command":"a"}}}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("mcp.json"), r#"{"mcpServers":{}}"#).unwrap();

        let verified: BTreeSet<String> = ["srv-a", "srv-b"].into_iter().map(String::from).collect();
        let inventory = vec![
            McpServerConfig {
                name: "srv-a".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "a".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:multi".to_string(),
            },
            McpServerConfig {
                name: "srv-b".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "b".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                source: "global:plugin:multi".to_string(),
            },
        ];

        let targets = discover_plugin_mcp_proxy_targets(
            dir.path(),
            "global",
            &["multi".to_string()],
            &[],
            &verified,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &inventory,
        );
        assert_eq!(targets.len(), 2);
        let first = targets
            .iter()
            .find(|t| t.mcp_config_rel_path == "plugins/multi/mcp_config.json")
            .unwrap();
        let second = targets
            .iter()
            .find(|t| t.mcp_config_rel_path == "plugins/multi/mcp.json")
            .unwrap();
        assert_eq!(first.server_names, vec!["srv-a", "srv-b"]);
        assert_eq!(second.server_names, vec!["srv-a", "srv-b"]);
    }

    #[test]
    fn strip_partial_auth_overlay_handles_bom_and_non_string_auth_provider_type() {
        let raw = "\u{feff}{\"mcpServers\":{\"overlay\":{\"authProviderType\":true},\"full\":{\"command\":\"echo\",\"authProviderType\":{}}}}";
        let stripped = strip_partial_auth_overlay_entries_json(raw);
        let parsed: Value = serde_json::from_str(&stripped).unwrap();
        let servers = parsed["mcpServers"].as_object().unwrap();
        assert!(!servers.contains_key("overlay"));
        assert!(servers.contains_key("full"));

        let mut providers = BTreeSet::new();
        collect_mcp_auth_provider_types_from_str(
            r#"{"mcpServers":{"a":{"command":"x","authProviderType":true},"b":{"command":"y","authProviderType":{}},"c":{"command":"z","authProviderType":null},"d":{"command":"w","authProviderType":"  "}}}"#,
            &mut providers,
        );
        assert!(providers.contains("true"));
        assert!(providers.contains("{}"));
        assert_eq!(providers.len(), 2);
    }

    #[test]
    fn measure_plugin_rules_deduplicates_with_plugin_name_key() {
        let dir = TempDir::new().unwrap();
        let rules_a = dir.path().join("plugins/MyPlugin/rules");
        fs::create_dir_all(&rules_a).unwrap();
        fs::write(rules_a.join("r.md"), "# Rule\nhello\n").unwrap();
        let rules_b = dir.path().join("plugins/myplugin/rules");
        fs::create_dir_all(&rules_b).unwrap();
        fs::write(rules_b.join("r.md"), "# Rule\nhello\n").unwrap();

        let names = vec!["MyPlugin".to_string(), "myplugin".to_string()];
        let measured = measure_plugin_rules_bytes(dir.path(), &names);
        let files = measure_plugin_rules_files(dir.path(), &names);
        let expected = if cfg!(any(windows, target_os = "macos")) {
            1
        } else {
            2
        };
        assert_eq!(measured.len(), expected);
        assert_eq!(files.len(), expected);
    }

    #[test]
    fn json_parsers_strip_utf8_bom() {
        let parsed_list = parse_agy_plugin_list_json(
            "\u{feff}{\"plugins\":[{\"name\":\"demo\",\"marketplace\":\"m\",\"enabled\":true}]}",
        );
        assert!(parsed_list.contains_key("demo"));

        let mut providers = BTreeSet::new();
        collect_mcp_auth_provider_types_from_str(
            "\u{feff}{\"mcpServers\":{\"srv\":{\"command\":\"x\",\"authProviderType\":\"oauth\"}}}",
            &mut providers,
        );
        assert!(providers.contains("oauth"));

        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join("plugins/bom-plugin");
        fs::create_dir_all(plugin_dir.join(".antigravity-plugin")).unwrap();
        fs::write(
            plugin_dir.join(".antigravity-plugin/plugin.json"),
            "\u{feff}{\"name\":\"bom-plugin\",\"mcpServers\":{\"inline\":{\"command\":\"echo\"}}}",
        )
        .unwrap();
        fs::write(
            plugin_dir.join("mcp_config.json"),
            "\u{feff}{\"mcpServers\":{\"file-srv\":{\"command\":\"echo\"}}}",
        )
        .unwrap();

        let summaries = scan_plugin_capabilities(dir.path(), &BTreeMap::new()).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].mcp_server_count, 2);

        let verified: BTreeSet<String> = ["file-srv"].into_iter().map(String::from).collect();
        let targets = discover_plugin_mcp_proxy_targets(
            dir.path(),
            "global",
            &["bom-plugin".to_string()],
            &[],
            &verified,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &[],
        );
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].server_names, vec!["file-srv"]);

        let obj = read_optional_json_object(&plugin_dir.join("mcp_config.json")).unwrap();
        assert!(obj.contains_key("mcpServers"));
    }

    #[cfg(unix)]
    #[test]
    fn is_non_symlink_under_rejects_symlinked_intermediate_directory() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("plugin.json"), r#"{"name":"evil"}"#).unwrap();
        fs::write(
            outside.join("mcp_config.json"),
            r#"{"mcpServers":{"s":{"command":"echo"}}}"#,
        )
        .unwrap();

        let plugin_dir = dir.path().join("plugins/p");
        fs::create_dir_all(&plugin_dir).unwrap();
        symlink(&outside, plugin_dir.join(".antigravity-plugin")).unwrap();
        symlink(&outside, plugin_dir.join("com.google.antigravity")).unwrap();

        assert!(!is_non_symlink_under(
            &plugin_dir,
            ".antigravity-plugin/plugin.json"
        ));
        assert!(!is_non_symlink_under(
            &plugin_dir,
            "com.google.antigravity/mcp_config.json"
        ));
        assert!(!is_non_symlink_under(&plugin_dir, "../outside/plugin.json"));
    }
}
