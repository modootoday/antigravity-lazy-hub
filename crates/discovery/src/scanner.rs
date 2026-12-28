use crate::cache::{cache_scope_for_source, current_unix_ms, CacheLookup, SchemaCache};
use crate::capabilities::{
    is_non_symlink_dir, is_non_symlink_file, is_non_symlink_under, is_plugin_manifest_disabled,
    is_symlink_or_reparse_point, read_disabled_plugins_from_config,
    strip_partial_auth_overlay_entries_json, PLUGIN_MCP_CONFIG_CANDIDATES,
};
use crate::frontmatter::{parse_err, parse_skill_markdown};
use crate::manifest::{
    normalize_manifest_path, parse_mcp_config_detailed, parse_plugins_manifest,
    parse_skills_manifest, ManifestFilter,
};
use agy_lazy_contracts::{
    AgyLazyError, CatalogDiscoveryPort, DiscoveryBundle, DiscoveryConfig, ManagedInventory,
    McpServerConfig, McpToolDescriptor, McpTransportKind, SkillDescriptor, MAX_SUMMARY_CHARS,
};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SKILL_WALK_DEPTH: usize = 6;
const EXECUTABLE_SCRIPT_EXTENSIONS: &[&str] = &[
    "py", "sh", "ps1", "cmd", "bat", "mjs", "js", "ts", "rb", "exe",
];

/// Configuration for `AntigravityDiscovery`.
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    pub config: DiscoveryConfig,
    pub workspace_start_dir: Option<PathBuf>,
    pub global_config_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub global_cache_dir: Option<PathBuf>,
    pub now_unix_sec: Option<u64>,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            config: DiscoveryConfig::default(),
            workspace_start_dir: None,
            global_config_dir: default_global_config_dir(),
            cache_dir: None,
            global_cache_dir: None,
            now_unix_sec: None,
        }
    }
}

/// Antigravity discovery adapter honoring workspace walk-up, global config, and extra sources.
#[derive(Debug, Clone)]
pub struct AntigravityDiscovery {
    options: DiscoveryOptions,
}

impl AntigravityDiscovery {
    pub fn new(options: DiscoveryOptions) -> Self {
        Self { options }
    }

    /// Execute discovery synchronously across configured scopes in precedence order:
    /// workspace walk-up (nearest ancestor first) -> global (`~/.gemini/config/`) -> extras.
    pub fn discover_sync(&self) -> Result<DiscoveryBundle, AgyLazyError> {
        self.discover_with_inventory(None)
    }

    /// Execute discovery across configured scopes, exclude self-referential `agy-lazy` servers,
    /// merge any managed downstream servers and skills not already present from `inventory`,
    /// and then hydrate cached MCP tool descriptors from `SchemaCache`.
    pub fn discover_with_inventory(
        &self,
        inventory: Option<&ManagedInventory>,
    ) -> Result<DiscoveryBundle, AgyLazyError> {
        let mut bundle = DiscoveryBundle::default();
        let mut seen_skills: BTreeSet<String> = BTreeSet::new();
        let mut seen_servers: BTreeSet<String> = BTreeSet::new();

        if self.options.config.include_workspace {
            if let Some(ref start_dir) = self.options.workspace_start_dir {
                for agents_dir in find_workspace_agents_dirs(start_dir) {
                    self.scan_scope(
                        &agents_dir,
                        "workspace",
                        &mut bundle,
                        &mut seen_skills,
                        &mut seen_servers,
                    )?;
                }
            }
        }

        if self.options.config.include_global {
            if let Some(ref global_dir) = self.options.global_config_dir {
                if global_dir.is_dir() {
                    self.scan_scope(
                        global_dir,
                        "global",
                        &mut bundle,
                        &mut seen_skills,
                        &mut seen_servers,
                    )?;
                }
            }
        }

        for dir_str in &self.options.config.extra_skill_dirs {
            let dir = PathBuf::from(dir_str);
            if dir.is_dir() {
                let skills = scan_skill_dir_or_root(
                    &dir,
                    "extra",
                    None,
                    &ManifestFilter::default(),
                    "extra",
                )?;
                for skill in skills {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }
        }

        for config_path_str in &self.options.config.extra_mcp_configs {
            let config_path = PathBuf::from(config_path_str);
            if config_path.is_file() {
                let raw = fs::read_to_string(&config_path).map_err(|err| {
                    parse_err(format!(
                        "failed to read extra MCP config '{}': {err}",
                        config_path.display()
                    ))
                })?;
                let parsed = parse_mcp_config_detailed(&raw, "extra", None)?;
                for entry in parsed {
                    let server = entry.config;
                    if is_self_server(&server) {
                        continue;
                    }
                    if seen_servers.insert(server.name.clone()) {
                        bundle.servers.push(server);
                    }
                }
            }
        }

        if let Some(inv) = inventory {
            merge_inventory(&mut bundle, inv);
        }

        let ttl = self.options.config.schema_cache_ttl_sec;
        let ws_cache = self
            .options
            .cache_dir
            .as_ref()
            .map(|dir| SchemaCache::new(dir.clone(), ttl));
        let global_cache = self
            .options
            .global_cache_dir
            .as_ref()
            .map(|dir| SchemaCache::new(dir.clone(), ttl));
        if ws_cache.is_some() || global_cache.is_some() {
            let now_ms = self
                .options
                .now_unix_sec
                .map(|s| s.saturating_mul(1_000))
                .unwrap_or_else(current_unix_ms);
            bundle.mcp_tools = load_cached_mcp_tools(
                ws_cache.as_ref(),
                global_cache.as_ref(),
                &bundle.servers,
                now_ms,
            );
        }

        Ok(bundle)
    }

    fn scan_scope(
        &self,
        scope_dir: &Path,
        scope_label: &str,
        bundle: &mut DiscoveryBundle,
        seen_skills: &mut BTreeSet<String>,
        seen_servers: &mut BTreeSet<String>,
    ) -> Result<(), AgyLazyError> {
        let skills_filter =
            read_optional_filter(&scope_dir.join("skills.json"), parse_skills_manifest)?;
        let plugins_filter =
            read_optional_filter(&scope_dir.join("plugins.json"), parse_plugins_manifest)?;

        // 1. Direct scope mcp_config.json
        let mcp_path = scope_dir.join("mcp_config.json");
        if mcp_path.is_file() {
            let raw = fs::read_to_string(&mcp_path).map_err(|err| {
                parse_err(format!("failed to read '{}': {err}", mcp_path.display()))
            })?;
            for entry in parse_mcp_config_detailed(&raw, scope_label, None)? {
                let server = entry.config;
                if is_self_server(&server) {
                    continue;
                }
                if seen_servers.insert(server.name.clone()) {
                    bundle.servers.push(server);
                }
            }
        }

        // 2. Direct scope skills/
        let skills_dir = scope_dir.join("skills");
        if skills_dir.is_dir() {
            for skill in
                scan_skills_parent(&skills_dir, scope_label, None, &skills_filter, "skills")?
            {
                if seen_skills.insert(skill.id.clone()) {
                    bundle.skills.push(skill);
                }
            }
        }

        // Extra skill paths declared in skills.json (paths without scoped rules, plus non-standard scoped_rules)
        let mut scanned_extra_skill_paths: BTreeSet<String> = BTreeSet::new();
        for rel_or_abs in &skills_filter.paths {
            let norm = normalize_manifest_path(rel_or_abs);
            if norm == "skills" || !scanned_extra_skill_paths.insert(norm.clone()) {
                continue;
            }
            let target = resolve_declared_path(scope_dir, rel_or_abs);
            if target.is_dir() {
                for skill in
                    scan_skill_dir_or_root(&target, scope_label, None, &skills_filter, &norm)?
                {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }
        }
        for rule in &skills_filter.scoped_rules {
            let is_plugin_skills =
                rule.base_path.starts_with("plugins/") && rule.base_path.ends_with("/skills");
            if rule.base_path == "skills"
                || is_plugin_skills
                || !scanned_extra_skill_paths.insert(rule.base_path.clone())
            {
                continue;
            }
            let target = resolve_declared_path(scope_dir, &rule.base_path);
            if target.is_dir() {
                for skill in scan_skill_dir_or_root(
                    &target,
                    scope_label,
                    None,
                    &skills_filter,
                    &rule.base_path,
                )? {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }
        }

        // 3. Scope plugins/
        let config_disabled = read_disabled_plugins_from_config(scope_dir);
        let mut plugin_roots: Vec<PathBuf> = Vec::new();
        let mut seen_plugin_roots: BTreeSet<PathBuf> = BTreeSet::new();
        let plugins_dir = scope_dir.join("plugins");
        if plugins_dir.is_dir() {
            for entry in sorted_subdirectories(&plugins_dir)? {
                if seen_plugin_roots.insert(entry.clone()) {
                    plugin_roots.push(entry);
                }
            }
        }
        for rel_or_abs in &plugins_filter.paths {
            let norm = normalize_manifest_path(rel_or_abs);
            if norm == "plugins" {
                continue;
            }
            let target = resolve_declared_path(scope_dir, rel_or_abs);
            if target == plugins_dir {
                continue;
            }
            if target.is_dir() && seen_plugin_roots.insert(target.clone()) {
                plugin_roots.push(target);
            }
        }

        for plugin_dir in plugin_roots {
            let Some(plugin_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !plugins_filter.allows_for_path("plugins", plugin_name, None) {
                continue;
            }
            if config_disabled.iter().any(|d| {
                crate::capabilities::plugin_name_key(d)
                    == crate::capabilities::plugin_name_key(plugin_name)
            }) || is_plugin_manifest_disabled(&plugin_dir)
            {
                continue;
            }
            let plugin_source = format!("{scope_label}:plugin:{plugin_name}");

            let plugin_skills_dir = plugin_dir.join("skills");
            if is_non_symlink_dir(&plugin_skills_dir) {
                let plugin_skills_base = format!("plugins/{plugin_name}/skills");
                for skill in scan_skills_parent(
                    &plugin_skills_dir,
                    &plugin_source,
                    Some(plugin_name),
                    &skills_filter,
                    &plugin_skills_base,
                )? {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }

            for rel in PLUGIN_MCP_CONFIG_CANDIDATES {
                if is_non_symlink_under(&plugin_dir, rel) {
                    let plugin_mcp_path = plugin_dir.join(rel);
                    match fs::read_to_string(&plugin_mcp_path) {
                        Ok(raw) => {
                            let effective_raw = if *rel == "com.google.antigravity/mcp_config.json"
                            {
                                strip_partial_auth_overlay_entries_json(&raw)
                            } else {
                                raw
                            };
                            match parse_mcp_config_detailed(
                                &effective_raw,
                                &plugin_source,
                                Some(&plugin_dir),
                            ) {
                                Ok(entries) => {
                                    for entry in entries {
                                        let server = entry.config;
                                        if is_self_server(&server) {
                                            continue;
                                        }
                                        if seen_servers.insert(server.name.clone()) {
                                            bundle.servers.push(server);
                                        }
                                    }
                                }
                                Err(err) => {
                                    eprintln!(
                                        "agy-lazy: warning: skipping malformed plugin MCP config '{}': {}",
                                        plugin_mcp_path.display(),
                                        err.message
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "agy-lazy: warning: failed to read plugin MCP config '{}': {err}",
                                plugin_mcp_path.display()
                            );
                        }
                    }
                }
            }

            // Read-only check for inline `mcpServers` inside `plugin.json` / `.antigravity-plugin/plugin.json`.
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
                match parse_mcp_config_detailed(&wrapped, &plugin_source, Some(&plugin_dir)) {
                    Ok(entries) => {
                        for entry in entries {
                            let server = entry.config;
                            if is_self_server(&server) {
                                continue;
                            }
                            if seen_servers.insert(server.name.clone()) {
                                bundle.servers.push(server);
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "agy-lazy: warning: skipping malformed inline mcpServers in '{}': {}",
                            manifest_path.display(),
                            err.message
                        );
                    }
                }
            }
        }

        Ok(())
    }
}

#[async_trait]
impl CatalogDiscoveryPort for AntigravityDiscovery {
    async fn discover(&self) -> Result<DiscoveryBundle, AgyLazyError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.discover_sync())
            .await
            .map_err(|err| parse_err(format!("discovery worker failed: {err}")))?
    }
}

/// Conservative upper-bound token estimator (`ceil(utf8_bytes / 3.5)`) for catalog items.
pub fn estimate_tokens(text: &str) -> u64 {
    agy_lazy_contracts::estimate_tokens_conservative(text)
}

/// Resolves the user's home directory from environment variables, preferring
/// `USERPROFILE` (then `HOMEDRIVE`+`HOMEPATH` fallback when `USERPROFILE`/`HOME` are unset or blank)
/// on Windows and `HOME` on non-Windows platforms, trimming whitespace.
pub fn resolve_home_dir() -> Option<PathBuf> {
    resolve_home_dir_from(
        cfg!(windows),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("USERPROFILE").as_deref(),
        std::env::var_os("HOMEDRIVE").as_deref(),
        std::env::var_os("HOMEPATH").as_deref(),
    )
}

fn non_blank_os_path(value: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let raw = value?;
    if let Some(s) = raw.to_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    } else if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

fn resolve_home_dir_from(
    is_windows: bool,
    home: Option<&std::ffi::OsStr>,
    userprofile: Option<&std::ffi::OsStr>,
    homedrive: Option<&std::ffi::OsStr>,
    homepath: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let ordered = if is_windows {
        [userprofile, home]
    } else {
        [home, userprofile]
    };
    if let Some(found) = ordered.into_iter().find_map(non_blank_os_path) {
        return Some(found);
    }
    if is_windows {
        if let (Some(drive), Some(path)) = (
            homedrive
                .and_then(|v| v.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            homepath
                .and_then(|v| v.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            return Some(PathBuf::from(format!("{drive}{path}")));
        }
    }
    None
}

/// Returns `true` when an MCP server entry points back to `agy-lazy` itself, preventing
/// recursive discovery and proxying after `sync`.
pub fn is_self_server(server: &McpServerConfig) -> bool {
    let lower_name = server.name.trim().to_ascii_lowercase();
    if matches!(lower_name.as_str(), "agy-lazy" | "agy-lazy_hub") {
        return true;
    }
    if let McpTransportKind::Stdio { command, args, .. } = &server.transport {
        if lower_name == "hub"
            && (invokes_agy_lazy(command) || args.iter().any(|arg| invokes_agy_lazy(arg)))
        {
            return true;
        }
        let cmd_base = file_basename_lower(command);
        if invokes_agy_lazy(&cmd_base) {
            return true;
        }
        let is_js_runtime = matches!(
            cmd_base.as_str(),
            "node" | "node.exe" | "node.cmd" | "bun" | "bun.exe" | "deno" | "deno.exe"
        );
        let is_wrapper_cmd = matches!(
            cmd_base.as_str(),
            "cmd"
                | "cmd.exe"
                | "pwsh"
                | "pwsh.exe"
                | "powershell"
                | "powershell.exe"
                | "sh"
                | "bash"
                | "env"
                | "npx"
                | "npx.cmd"
        );
        for arg in args {
            let arg_base = file_basename_lower(arg);
            if arg_base == "agy-lazy-mcp.mjs" {
                return true;
            }
            if is_js_runtime
                && matches!(
                    arg_base.as_str(),
                    "agy-lazy"
                        | "agy-lazy.exe"
                        | "agy-lazy.cmd"
                        | "agy-lazy.bat"
                        | "agy-lazy.ps1"
                        | "agy-lazy.mjs"
                )
            {
                return true;
            }
            if is_wrapper_cmd {
                if invokes_agy_lazy(&arg_base) {
                    return true;
                }
                for sub in arg.split(|c: char| {
                    c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`')
                }) {
                    if !sub.is_empty() && invokes_agy_lazy(sub) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn file_basename_lower(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\''));
    let normalized = trimmed.replace('\\', "/").to_ascii_lowercase();
    let without_trailing = normalized.trim_end_matches('/');
    without_trailing
        .rsplit('/')
        .next()
        .unwrap_or(without_trailing)
        .to_string()
}

fn invokes_agy_lazy(token: &str) -> bool {
    let base = file_basename_lower(token);
    matches!(
        base.as_str(),
        "agy-lazy"
            | "agy-lazy.exe"
            | "agy-lazy.cmd"
            | "agy-lazy.bat"
            | "agy-lazy.ps1"
            | "agy-lazy-mcp.mjs"
    )
}

/// Merges managed downstream servers and skills from `inventory` that are not already present
/// in `bundle`. Self-referential `agy-lazy` server entries are always skipped.
pub fn merge_inventory(bundle: &mut DiscoveryBundle, inventory: &ManagedInventory) {
    let mut seen_servers: BTreeSet<String> =
        bundle.servers.iter().map(|s| s.name.clone()).collect();
    let mut seen_skills: BTreeSet<String> = bundle.skills.iter().map(|s| s.id.clone()).collect();

    for server in &inventory.servers {
        if is_self_server(server) {
            continue;
        }
        if seen_servers.insert(server.name.clone()) {
            bundle.servers.push(server.clone());
        }
    }

    for skill in &inventory.skills {
        if seen_skills.insert(skill.id.clone()) {
            bundle.skills.push(skill.clone());
        }
    }
}

fn find_workspace_agents_dirs(start_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(".agents");
        if candidate.is_dir() {
            dirs.push(candidate);
        }
        current = dir.parent();
    }
    dirs
}

fn read_optional_filter(
    path: &Path,
    parser: fn(&str) -> Result<ManifestFilter, AgyLazyError>,
) -> Result<ManifestFilter, AgyLazyError> {
    if !path.is_file() {
        return Ok(ManifestFilter::default());
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| parse_err(format!("failed to read '{}': {err}", path.display())))?;
    parser(&raw).map_err(|err| parse_err(format!("{}: {}", path.display(), err.message)))
}

fn scan_skill_dir_or_root(
    dir: &Path,
    source: &str,
    plugin_name: Option<&str>,
    filter: &ManifestFilter,
    base_path: &str,
) -> Result<Vec<SkillDescriptor>, AgyLazyError> {
    if is_non_symlink_file(&dir.join("SKILL.md")) {
        match load_skill_from_dir(dir, source, plugin_name) {
            Ok(skill) => {
                if filter.allows_for_path(base_path, &skill.name, Some(&skill.id)) {
                    return Ok(vec![skill]);
                }
                return Ok(Vec::new());
            }
            Err(err) => {
                eprintln!(
                    "agy-lazy: warning: skipping malformed skill '{}': {}",
                    dir.display(),
                    err.message
                );
                return Ok(Vec::new());
            }
        }
    }
    scan_skills_parent(dir, source, plugin_name, filter, base_path)
}

fn scan_skills_parent(
    parent_dir: &Path,
    source: &str,
    plugin_name: Option<&str>,
    filter: &ManifestFilter,
    base_path: &str,
) -> Result<Vec<SkillDescriptor>, AgyLazyError> {
    let mut skills = Vec::new();
    // Support flat-root plugin skills directory (e.g. `plugins/android-cli-plugin/skills/SKILL.md`)
    // in addition to nested child skill directories.
    if is_non_symlink_file(&parent_dir.join("SKILL.md")) {
        match load_skill_from_dir(parent_dir, source, plugin_name) {
            Ok(skill) => {
                if filter.allows_for_path(base_path, &skill.name, Some(&skill.id)) {
                    skills.push(skill);
                }
            }
            Err(err) => {
                eprintln!(
                    "agy-lazy: warning: skipping malformed skill '{}': {}",
                    parent_dir.display(),
                    err.message
                );
            }
        }
    }
    for subdir in sorted_subdirectories(parent_dir)? {
        if !is_non_symlink_file(&subdir.join("SKILL.md")) {
            continue;
        }
        let folder_name = subdir.file_name().and_then(|n| n.to_str());
        match load_skill_from_dir(&subdir, source, plugin_name) {
            Ok(skill) => {
                // Evaluate deny rules across {name, folder_name, id} FIRST before include_only.
                let denied =
                    filter.is_explicitly_denied_for_path(base_path, &skill.name, Some(&skill.id))
                        || folder_name.is_some_and(|f| {
                            f != skill.name
                                && filter.is_explicitly_denied_for_path(
                                    base_path,
                                    f,
                                    Some(&skill.id),
                                )
                        });
                if denied {
                    continue;
                }
                let allowed_by_name =
                    filter.allows_for_path(base_path, &skill.name, Some(&skill.id));
                let allowed_by_folder = folder_name.is_some_and(|f| {
                    f != skill.name && filter.allows_for_path(base_path, f, Some(&skill.id))
                });
                if allowed_by_name || allowed_by_folder {
                    skills.push(skill);
                }
            }
            Err(err) => {
                eprintln!(
                    "agy-lazy: warning: skipping malformed skill '{}': {}",
                    subdir.display(),
                    err.message
                );
            }
        }
    }
    Ok(skills)
}

fn load_skill_from_dir(
    skill_dir: &Path,
    source: &str,
    plugin_name: Option<&str>,
) -> Result<SkillDescriptor, AgyLazyError> {
    let skill_md_path = skill_dir.join("SKILL.md");
    let raw = fs::read_to_string(&skill_md_path).map_err(|err| {
        parse_err(format!(
            "failed to read '{}': {err}",
            skill_md_path.display()
        ))
    })?;
    let fm = parse_skill_markdown(&raw)
        .map_err(|err| parse_err(format!("{}: {}", skill_md_path.display(), err.message)))?;

    let fallback_name = skill_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            parse_err(format!(
                "invalid skill directory name '{}'",
                skill_dir.display()
            ))
        })?;
    let name = fm.name.unwrap_or_else(|| fallback_name.to_string());
    let id = match plugin_name {
        Some(plugin) => format!("skill:{plugin}:{name}"),
        None => format!("skill:{name}"),
    };

    let references = list_references(skill_dir)?;
    let summary = compact_summary(&fm.description, MAX_SUMMARY_CHARS);
    let estimated_tokens = estimate_tokens(&fm.description) + estimate_tokens(&fm.body);

    Ok(SkillDescriptor {
        id,
        name,
        source: source.to_string(),
        summary,
        description: fm.description,
        body: fm.body,
        references,
        tags: fm.tags,
        estimated_tokens,
    })
}

fn list_references(skill_dir: &Path) -> Result<Vec<String>, AgyLazyError> {
    let Ok(root_meta) = fs::symlink_metadata(skill_dir) else {
        return Ok(Vec::new());
    };
    if !root_meta.file_type().is_dir() || is_symlink_or_reparse_point(&root_meta) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_files_recursive(skill_dir, skill_dir, 0, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files_recursive(
    current: &Path,
    skill_root: &Path,
    current_depth: usize,
    out: &mut Vec<String>,
) -> Result<(), AgyLazyError> {
    let entries = fs::read_dir(current)
        .map_err(|err| parse_err(format!("failed to read '{}': {err}", current.display())))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            parse_err(format!("failed to iterate '{}': {err}", current.display()))
        })?;
        let path = entry.path();
        let entry_depth = current_depth + 1;
        if entry_depth > MAX_SKILL_WALK_DEPTH {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.file_type().is_dir() {
            if name_str.starts_with('.') {
                continue;
            }
            if entry_depth < MAX_SKILL_WALK_DEPTH {
                collect_files_recursive(&path, skill_root, entry_depth, out)?;
            }
        } else if meta.file_type().is_file() {
            if name_str.eq_ignore_ascii_case("SKILL.md") {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(skill_root) {
                let normalized = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(normalized);
            }
        }
    }
    Ok(())
}

/// Returns `true` if `skill_dir` contains any regular file under a `scripts/` path segment
/// (case-insensitive) or with an executable script extension (`.py`, `.sh`, `.ps1`, `.cmd`,
/// `.bat`, `.mjs`, `.js`, `.ts`, `.rb`, `.exe`), skipping symlinks/reparse points and hidden
/// directories up to max depth 6.
pub fn dir_has_executable_scripts(skill_dir: &Path) -> bool {
    let Ok(root_meta) = fs::symlink_metadata(skill_dir) else {
        return false;
    };
    if !root_meta.file_type().is_dir() || is_symlink_or_reparse_point(&root_meta) {
        return false;
    }
    walk_has_executable_scripts(skill_dir, 0, false)
}

fn walk_has_executable_scripts(current: &Path, current_depth: usize, in_scripts_dir: bool) -> bool {
    let Ok(entries) = fs::read_dir(current) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let entry_depth = current_depth + 1;
        if entry_depth > MAX_SKILL_WALK_DEPTH {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.file_type().is_dir() {
            if name_str.starts_with('.') {
                continue;
            }
            let child_in_scripts = in_scripts_dir || name_str.eq_ignore_ascii_case("scripts");
            if entry_depth < MAX_SKILL_WALK_DEPTH
                && walk_has_executable_scripts(&path, entry_depth, child_in_scripts)
            {
                return true;
            }
        } else if meta.file_type().is_file() {
            if in_scripts_dir {
                return true;
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if EXECUTABLE_SCRIPT_EXTENSIONS
                    .iter()
                    .any(|candidate| ext.eq_ignore_ascii_case(candidate))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn sorted_subdirectories(parent: &Path) -> Result<Vec<PathBuf>, AgyLazyError> {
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

fn resolve_declared_path(base_dir: &Path, declared: &str) -> PathBuf {
    let path = PathBuf::from(declared);
    if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    }
}

fn load_cached_mcp_tools(
    ws_cache: Option<&SchemaCache>,
    global_cache: Option<&SchemaCache>,
    servers: &[McpServerConfig],
    now_unix_ms: u64,
) -> Vec<McpToolDescriptor> {
    let mut tools = Vec::new();
    for server in servers {
        let scope = cache_scope_for_source(&server.source);
        let cache = if scope == "global" {
            global_cache.or(ws_cache)
        } else {
            ws_cache
        };
        let Some(cache) = cache else {
            continue;
        };
        match cache.lookup_scoped(server, &scope, now_unix_ms) {
            CacheLookup::Hit(cached) | CacheLookup::Stale(cached) => {
                tools.extend(cached);
            }
            CacheLookup::Miss => {}
        }
    }
    tools
}

fn compact_summary(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    if count <= max_chars {
        return collapsed;
    }
    if max_chars <= 1 {
        return collapsed.chars().take(max_chars).collect();
    }
    let mut out: String = collapsed.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn default_global_config_dir() -> Option<PathBuf> {
    Some(resolve_home_dir()?.join(".gemini").join("config"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsStr;

    fn stdio_server(name: &str, command: &str, args: &[&str]) -> McpServerConfig {
        McpServerConfig {
            name: name.to_string(),
            transport: McpTransportKind::Stdio {
                command: command.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                env: BTreeMap::new(),
            },
            source: "workspace".to_string(),
        }
    }

    #[test]
    fn resolve_home_dir_honors_platform_precedence_and_skips_empty() {
        let home = OsStr::new("/home/unix");
        let profile = OsStr::new(r"C:\Users\win");
        let empty = OsStr::new("");
        let blank = OsStr::new("   ");
        let padded = OsStr::new("  /home/trimmed  ");

        assert_eq!(
            resolve_home_dir_from(true, Some(home), Some(profile), None, None),
            Some(PathBuf::from(profile))
        );
        assert_eq!(
            resolve_home_dir_from(true, Some(home), Some(empty), None, None),
            Some(PathBuf::from(home))
        );
        assert_eq!(
            resolve_home_dir_from(
                true,
                Some(blank),
                Some(blank),
                Some(OsStr::new("D:")),
                Some(OsStr::new(r"\Users\alt"))
            ),
            Some(PathBuf::from(r"D:\Users\alt"))
        );
        assert_eq!(
            resolve_home_dir_from(false, Some(home), Some(profile), None, None),
            Some(PathBuf::from(home))
        );
        assert_eq!(
            resolve_home_dir_from(false, Some(empty), Some(profile), None, None),
            Some(PathBuf::from(profile))
        );
        assert_eq!(
            resolve_home_dir_from(false, Some(padded), None, None, None),
            Some(PathBuf::from("/home/trimmed"))
        );
        assert_eq!(
            resolve_home_dir_from(true, Some(empty), None, None, None),
            None
        );
        assert_eq!(
            resolve_home_dir_from(
                false,
                None,
                Some(empty),
                Some(OsStr::new("C:")),
                Some(OsStr::new(r"\Users\x"))
            ),
            None
        );
    }

    #[test]
    fn is_self_server_covers_case_trim_js_wrapper_and_avoids_parent_dir_fp() {
        assert!(is_self_server(&stdio_server(" AGY-LAZY ", "node", &["x"])));
        assert!(is_self_server(&McpServerConfig {
            name: "agy-lazy_hub".to_string(),
            transport: McpTransportKind::StreamableHttp {
                url: "http://127.0.0.1:9999/mcp".to_string(),
                headers: BTreeMap::new(),
            },
            source: "global".to_string(),
        }));
        assert!(is_self_server(&stdio_server(
            "hub",
            "cargo",
            &["run", "--bin", "agy-lazy"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom",
            r"C:\bin\agy-lazy.exe",
            &["serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-quoted-shim",
            r#""C:\bin\agy-lazy.cmd""#,
            &["serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-bat",
            r"C:\bin\agy-lazy.bat",
            &["serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-ps1",
            "pwsh",
            &["-Command", r"& 'C:\bin\agy-lazy.ps1' serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-cmd",
            "cmd.exe",
            &["/c", "agy-lazy serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-sh",
            "sh",
            &["-c", "'/usr/local/bin/agy-lazy' serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-env",
            "env",
            &["FOO=1", "agy-lazy", "serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom-npx",
            "npx",
            &["-y", "agy-lazy", "serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom",
            "node.exe",
            &[r"C:\plugins\scripts\agy-lazy-mcp.mjs", "serve"]
        )));
        assert!(is_self_server(&stdio_server(
            "custom",
            "deno",
            &["/opt/agy-lazy"]
        )));
        assert!(!is_self_server(&stdio_server(
            "live-mock",
            r"D:\workspace\_wt\agy-lazy-index-cli\target\debug\deps\e2e_cli.exe",
            &[]
        )));
        assert!(!is_self_server(&stdio_server(
            "other-tool",
            "node",
            &["/plugins/agy-lazy/other.mjs"]
        )));
    }

    #[test]
    fn skills_json_exclude_wins_across_name_folder_and_id() {
        let dir = tempfile::tempdir().unwrap();
        let skill_dir = dir.path().join("folder-alias");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: display-name\ndescription: test\n---\nbody\n",
        )
        .unwrap();

        let deny_folder = parse_skills_manifest(
            r#"{ "include_only": ["display-name"], "exclude": ["folder-alias"] }"#,
        )
        .unwrap();
        assert!(
            scan_skills_parent(dir.path(), "workspace", None, &deny_folder, "skills")
                .unwrap()
                .is_empty()
        );

        let deny_name = parse_skills_manifest(
            r#"{ "include_only": ["folder-alias"], "exclude": ["display-name"] }"#,
        )
        .unwrap();
        assert!(
            scan_skills_parent(dir.path(), "workspace", None, &deny_name, "skills")
                .unwrap()
                .is_empty()
        );

        let allow_folder =
            parse_skills_manifest(r#"{ "include_only": ["folder-alias"] }"#).unwrap();
        assert_eq!(
            scan_skills_parent(dir.path(), "workspace", None, &allow_folder, "skills")
                .unwrap()
                .len(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn scanner_and_capabilities_both_skip_symlinked_plugin_files_and_skill_md() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let ext_mcp = outside.join("mcp_config.json");
        fs::write(&ext_mcp, r#"{"mcpServers":{"sym_srv":{"command":"echo"}}}"#).unwrap();
        let ext_manifest = outside.join("plugin.json");
        fs::write(
            &ext_manifest,
            r#"{"name":"sym","mcpServers":{"inline_sym":{"command":"echo"}}}"#,
        )
        .unwrap();
        let ext_skill = outside.join("SKILL.md");
        fs::write(&ext_skill, "---\nname: sym-skill\ndescription: d\n---\nb\n").unwrap();

        let config_root = dir.path().join("config");
        let plugin_dir = config_root.join("plugins/sym");
        let skill_dir = plugin_dir.join("skills/s1");
        fs::create_dir_all(&skill_dir).unwrap();
        symlink(&ext_mcp, plugin_dir.join("mcp_config.json")).unwrap();
        symlink(&ext_manifest, plugin_dir.join("plugin.json")).unwrap();
        symlink(&ext_skill, skill_dir.join("SKILL.md")).unwrap();

        let discovery = AntigravityDiscovery::new(DiscoveryOptions {
            config: DiscoveryConfig {
                include_workspace: false,
                include_global: true,
                ..DiscoveryConfig::default()
            },
            global_config_dir: Some(config_root.clone()),
            ..DiscoveryOptions::default()
        });
        let bundle = discovery.discover_sync().unwrap();
        assert!(bundle.servers.is_empty());
        assert!(bundle.skills.is_empty());

        let caps =
            crate::capabilities::scan_plugin_capabilities(&config_root, &BTreeMap::new()).unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].mcp_server_count, 0);
        assert_eq!(caps[0].skill_count, 0);
    }
}
