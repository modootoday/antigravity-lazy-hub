use crate::cache::{cache_scope_for_source, current_unix_ms, CacheLookup, SchemaCache};
use crate::capabilities::{
    is_plugin_manifest_disabled, read_disabled_plugins_from_config, PLUGIN_MCP_CONFIG_CANDIDATES,
};
use crate::frontmatter::{parse_err, parse_skill_markdown};
use crate::manifest::{
    parse_mcp_config_detailed, parse_plugins_manifest, parse_skills_manifest, ManifestFilter,
};
use agy_lazy_contracts::{
    AgyLazyError, CatalogDiscoveryPort, DiscoveryBundle, DiscoveryConfig, ManagedInventory,
    McpServerConfig, McpToolDescriptor, McpTransportKind, SkillDescriptor, MAX_SUMMARY_CHARS,
};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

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
                let skills =
                    scan_skill_dir_or_root(&dir, "extra", None, &ManifestFilter::default())?;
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
            for skill in scan_skills_parent(&skills_dir, scope_label, None, &skills_filter)? {
                if seen_skills.insert(skill.id.clone()) {
                    bundle.skills.push(skill);
                }
            }
        }

        // Extra skill paths declared in skills.json
        for rel_or_abs in &skills_filter.paths {
            let target = resolve_declared_path(scope_dir, rel_or_abs);
            if target.is_dir() {
                for skill in scan_skill_dir_or_root(&target, scope_label, None, &skills_filter)? {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }
        }

        // 3. Scope plugins/
        let config_disabled = read_disabled_plugins_from_config(scope_dir);
        let mut plugin_roots: Vec<PathBuf> = Vec::new();
        let plugins_dir = scope_dir.join("plugins");
        if plugins_dir.is_dir() {
            for entry in sorted_subdirectories(&plugins_dir)? {
                plugin_roots.push(entry);
            }
        }
        for rel_or_abs in &plugins_filter.paths {
            let target = resolve_declared_path(scope_dir, rel_or_abs);
            if target.is_dir() {
                plugin_roots.push(target);
            }
        }

        for plugin_dir in plugin_roots {
            let Some(plugin_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !plugins_filter.allows(plugin_name, None) {
                continue;
            }
            if config_disabled.contains(plugin_name) || is_plugin_manifest_disabled(&plugin_dir) {
                continue;
            }
            let plugin_source = format!("{scope_label}:plugin:{plugin_name}");

            let plugin_skills_dir = plugin_dir.join("skills");
            if plugin_skills_dir.is_dir() {
                for skill in scan_skills_parent(
                    &plugin_skills_dir,
                    &plugin_source,
                    Some(plugin_name),
                    &skills_filter,
                )? {
                    if seen_skills.insert(skill.id.clone()) {
                        bundle.skills.push(skill);
                    }
                }
            }

            for rel in PLUGIN_MCP_CONFIG_CANDIDATES {
                let plugin_mcp_path = plugin_dir.join(rel);
                if plugin_mcp_path.is_file() {
                    match fs::read_to_string(&plugin_mcp_path) {
                        Ok(raw) => {
                            let effective_raw = if *rel == "com.google.antigravity/mcp_config.json"
                            {
                                strip_partial_auth_overlay_entries(&raw)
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
                let manifest_path = plugin_dir.join(manifest_rel);
                if !manifest_path.is_file() {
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

/// Deterministic token estimator (`ceil(chars / 4)`) for catalog items.
pub fn estimate_tokens(text: &str) -> u64 {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        chars.div_ceil(4) as u64
    }
}

/// Returns `true` when an MCP server entry points back to `agy-lazy` itself, preventing
/// recursive discovery and proxying after `sync`.
pub fn is_self_server(server: &McpServerConfig) -> bool {
    let name = server.name.trim();
    if matches!(name, "agy-lazy" | "agy-lazy_hub") {
        return true;
    }
    if name == "hub" {
        if let McpTransportKind::Stdio { command, args, .. } = &server.transport {
            if invokes_agy_lazy(command) || args.iter().any(|arg| invokes_agy_lazy(arg)) {
                return true;
            }
        }
    }
    false
}

fn invokes_agy_lazy(token: &str) -> bool {
    let normalized = token.replace('\\', "/").to_ascii_lowercase();
    let base = normalized.rsplit('/').next().unwrap_or(normalized.as_str());
    base == "agy-lazy"
        || base == "agy-lazy.exe"
        || base == "agy-lazy-mcp.mjs"
        || normalized.ends_with("/agy-lazy-mcp.mjs")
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
) -> Result<Vec<SkillDescriptor>, AgyLazyError> {
    if dir.join("SKILL.md").is_file() {
        match load_skill_from_dir(dir, source, plugin_name) {
            Ok(skill) => {
                if filter.allows(&skill.name, Some(&skill.id)) {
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
    scan_skills_parent(dir, source, plugin_name, filter)
}

fn scan_skills_parent(
    parent_dir: &Path,
    source: &str,
    plugin_name: Option<&str>,
    filter: &ManifestFilter,
) -> Result<Vec<SkillDescriptor>, AgyLazyError> {
    let mut skills = Vec::new();
    // Support flat-root plugin skills directory (e.g. `plugins/android-cli-plugin/skills/SKILL.md`)
    // in addition to nested child skill directories.
    if parent_dir.join("SKILL.md").is_file() {
        match load_skill_from_dir(parent_dir, source, plugin_name) {
            Ok(skill) => {
                if filter.allows(&skill.name, Some(&skill.id)) {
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
        if !subdir.join("SKILL.md").is_file() {
            continue;
        }
        match load_skill_from_dir(&subdir, source, plugin_name) {
            Ok(skill) => {
                if filter.allows(&skill.name, Some(&skill.id)) {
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
    let refs_dir = skill_dir.join("references");
    if !refs_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    collect_files_recursive(&refs_dir, skill_dir, &mut visited, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files_recursive(
    current: &Path,
    skill_root: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<String>,
) -> Result<(), AgyLazyError> {
    let canonical = fs::canonicalize(current).unwrap_or_else(|_| current.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(());
    }
    let entries = fs::read_dir(current)
        .map_err(|err| parse_err(format!("failed to read '{}': {err}", current.display())))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            parse_err(format!("failed to iterate '{}': {err}", current.display()))
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, skill_root, visited, out)?;
        } else if path.is_file() {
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

fn sorted_subdirectories(parent: &Path) -> Result<Vec<PathBuf>, AgyLazyError> {
    let mut dirs = Vec::new();
    let mut visited = HashSet::new();
    let entries = fs::read_dir(parent)
        .map_err(|err| parse_err(format!("failed to read '{}': {err}", parent.display())))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|err| parse_err(format!("failed to iterate '{}': {err}", parent.display())))?;
        let path = entry.path();
        if path.is_dir() {
            let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if visited.insert(canonical) {
                dirs.push(path);
            }
        }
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
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".gemini").join("config"))
}

fn strip_partial_auth_overlay_entries(raw: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return raw.to_string();
    };
    let Some(servers) = val
        .get_mut("mcpServers")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return raw.to_string();
    };
    servers.retain(|_, spec| {
        let Some(obj) = spec.as_object() else {
            return true;
        };
        let has_endpoint =
            obj.contains_key("command") || obj.contains_key("url") || obj.contains_key("serverUrl");
        let has_auth_provider = obj.get("authProviderType").is_some_and(|v| match v {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.trim().is_empty(),
            _ => true,
        });
        has_endpoint || !has_auth_provider
    });
    serde_json::to_string(&val).unwrap_or_else(|_| raw.to_string())
}
