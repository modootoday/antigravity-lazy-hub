use crate::protection::extract_source_plugin;
use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, CatalogItemKind, ErrorCode, ManagedInventory, McpServerConfig,
    McpTransportKind, PinTier, ProjectionPlan,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Renders the slimmed JSON payload for a single projected target file using official
/// Google Antigravity schemas.
pub(crate) fn render_projected_file(
    relative_path: &str,
    plan: &ProjectionPlan,
    existing_bytes: Option<&[u8]>,
    effective_keep_servers: &[McpServerConfig],
    effective_disable_plugins: &[String],
    include_meta_server: bool,
) -> Result<Vec<u8>, AgyLazyError> {
    let normalized = relative_path.replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(normalized.as_str());

    let pinned_only: Vec<&CatalogItem> = plan
        .pinned_items
        .iter()
        .filter(|item| item.tier == PinTier::Pinned)
        .collect();

    let value = match file_name {
        "mcp_config.json" => render_mcp_config(
            &plan.meta_server,
            effective_keep_servers,
            existing_bytes,
            include_meta_server,
        ),
        "skills.json" => render_skills_config(&pinned_only, &plan.inventory),
        "plugins.json" => render_plugins_config(&pinned_only, &plan.pinned_servers),
        "config.json" => merge_global_config(existing_bytes, effective_disable_plugins)?,
        _ => json!({
            "managedBy": plan.meta_server.name,
            "pinned": pinned_only.iter().map(|i| i.id.as_str()).collect::<Vec<_>>()
        }),
    };

    let mut bytes = serde_json::to_vec_pretty(&value).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to serialize projection for '{relative_path}': {err}"),
        )
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Validates `plan.disable_plugins` entries, failing closed if `"agy-lazy"` (with or without
/// surrounding whitespace) is targeted for disabling.
pub(crate) fn validate_disable_plugins(disable_plugins: &[String]) -> Result<(), AgyLazyError> {
    for plugin in disable_plugins {
        let trimmed = plugin.trim();
        if trimmed.is_empty() {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                "disable_plugins entry must not be empty",
            ));
        }
        if trimmed == "agy-lazy" {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                "self-plugin 'agy-lazy' must never be disabled",
            ));
        }
    }
    Ok(())
}

/// Renders official `mcp_config.json` containing preserved pre-existing `disabled: true`
/// entries, retained top-level (pinned + whitelisted) servers, and optionally the unified
/// `meta_server`. `meta_server` is omitted on global scope when `plugins/agy-lazy/mcp_config.json`
/// is already installed to avoid duplicate registration.
fn render_mcp_config(
    meta_server: &McpServerConfig,
    keep_servers: &[McpServerConfig],
    existing_bytes: Option<&[u8]>,
    include_meta_server: bool,
) -> Value {
    let mut servers = Map::new();
    if let Some(bytes) = existing_bytes {
        if let Ok(Value::Object(root_obj)) = serde_json::from_slice::<Value>(bytes) {
            if let Some(Value::Object(existing_servers)) = root_obj.get("mcpServers") {
                for (name, spec) in existing_servers {
                    if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                        servers.insert(name.clone(), spec.clone());
                    }
                }
            }
        }
    }
    for server in keep_servers {
        servers.insert(server.name.clone(), encode_mcp_server(server));
    }
    if include_meta_server {
        servers.insert(meta_server.name.clone(), encode_mcp_server(meta_server));
    }

    let mut root = Map::new();
    root.insert("mcpServers".to_string(), Value::Object(servers));
    Value::Object(root)
}

fn encode_mcp_server(server: &McpServerConfig) -> Value {
    let mut entry = Map::new();
    match &server.transport {
        McpTransportKind::Stdio { command, args, env } => {
            entry.insert("command".to_string(), Value::String(command.clone()));
            entry.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
            if !env.is_empty() {
                let env_obj: Map<String, Value> = env
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect();
                entry.insert("env".to_string(), Value::Object(env_obj));
            }
        }
        McpTransportKind::StreamableHttp { url, headers } => {
            entry.insert("url".to_string(), Value::String(url.clone()));
            if !headers.is_empty() {
                let hdr_obj: Map<String, Value> = headers
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect();
                entry.insert("headers".to_string(), Value::Object(hdr_obj));
            }
        }
    }
    Value::Object(entry)
}

/// Renders official `skills.json`:
/// `{ "entries": [{ "path": "<parent-dir>", "include_only": ["<skill-folder>", ...] }] }`
///
/// Deduplicates by skill name, preferring plugin-scoped `plugins/<p>/skills` over bare `skills`.
pub(crate) fn render_skills_config(pinned: &[&CatalogItem], inventory: &ManagedInventory) -> Value {
    let inventory_sources: HashMap<&str, &str> = inventory
        .skills
        .iter()
        .map(|s| (s.id.as_str(), s.source.as_str()))
        .collect();

    // Key: lowercased skill name -> (priority, parent_dir, folder_name)
    // Priority: 2 = plugin-scoped (`plugins/<p>/skills`), 1 = other explicit path, 0 = bare `skills`.
    let mut chosen: BTreeMap<String, (u8, String, String)> = BTreeMap::new();
    for item in pinned.iter().filter(|i| i.kind == CatalogItemKind::Skill) {
        let source = if item.source.is_empty() || item.source == "extra" {
            inventory_sources
                .get(item.id.as_str())
                .copied()
                .filter(|s| !s.is_empty())
                .unwrap_or(item.source.as_str())
        } else {
            item.source.as_str()
        };
        let (parent_dir, folder_name) = derive_skill_location(source, &item.name);
        let priority = skill_location_priority(source, &parent_dir);
        let key = item.name.trim().to_ascii_lowercase();

        let should_replace = match chosen.get(&key) {
            None => true,
            Some((existing_prio, existing_parent, _)) => {
                priority > *existing_prio
                    || (priority == *existing_prio && parent_dir < *existing_parent)
            }
        };
        if should_replace {
            chosen.insert(key, (priority, parent_dir, folder_name));
        }
    }

    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, parent_dir, folder_name) in chosen.into_values() {
        grouped.entry(parent_dir).or_default().insert(folder_name);
    }

    let entries: Vec<Value> = grouped
        .into_iter()
        .map(|(path, folders)| {
            let include_only: Vec<Value> = folders.into_iter().map(Value::String).collect();
            json!({
                "path": path,
                "include_only": include_only
            })
        })
        .collect();

    json!({ "entries": entries })
}

fn skill_location_priority(source: &str, parent_dir: &str) -> u8 {
    let norm_parent = parent_dir.replace('\\', "/");
    if extract_source_plugin(source.trim()).is_some()
        || (norm_parent.starts_with("plugins/") && norm_parent.ends_with("/skills"))
    {
        2
    } else if norm_parent == "skills" {
        0
    } else {
        1
    }
}

fn derive_skill_location(source: &str, skill_name: &str) -> (String, String) {
    let trimmed = source.trim();
    if let Some(plugin) = trimmed
        .strip_prefix("workspace:plugin:")
        .or_else(|| trimmed.strip_prefix("global:plugin:"))
    {
        return (format!("plugins/{plugin}/skills"), skill_name.to_string());
    }

    let normalized = trimmed.replace('\\', "/");
    if let Some(skill_dir) = normalized
        .strip_suffix("/SKILL.md")
        .or_else(|| normalized.strip_suffix("/skill.md"))
    {
        let skill_dir = skill_dir.trim_end_matches('/');
        if let Some((parent, folder)) = skill_dir.rsplit_once('/') {
            let parent = if parent.is_empty() { "/" } else { parent };
            let folder = if folder.is_empty() {
                skill_name
            } else {
                folder
            };
            return (parent.to_string(), folder.to_string());
        }
    }

    if normalized.contains('/') {
        let parent = normalized.trim_end_matches('/');
        if !parent.is_empty() {
            return (parent.to_string(), skill_name.to_string());
        }
    }

    ("skills".to_string(), skill_name.to_string())
}

/// Renders official `plugins.json`: `{ "entries": [...] }` (`{ "entries": [] }` when none pinned).
fn render_plugins_config(pinned: &[&CatalogItem], keep_servers: &[McpServerConfig]) -> Value {
    let mut pinned_plugins: BTreeSet<String> = BTreeSet::new();

    for item in pinned {
        if let Some(plugin) = extract_source_plugin(&item.source) {
            pinned_plugins.insert(plugin.to_string());
        }
    }
    for server in keep_servers {
        if let Some(plugin) = extract_source_plugin(&server.source) {
            pinned_plugins.insert(plugin.to_string());
        }
    }

    let entries: Vec<Value> = if pinned_plugins.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "path": "plugins",
            "include_only": pinned_plugins.into_iter().collect::<Vec<_>>()
        })]
    };

    json!({ "entries": entries })
}

/// Non-destructively merges `plugins.<name>.enabled = false` into an existing global `config.json`
/// object while preserving all unrelated top-level and plugin keys.
fn merge_global_config(
    existing_bytes: Option<&[u8]>,
    disable_plugins: &[String],
) -> Result<Value, AgyLazyError> {
    validate_disable_plugins(disable_plugins)?;

    let mut root_obj = match existing_bytes {
        Some(bytes) => {
            let parsed: Value = serde_json::from_slice(bytes).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("existing config.json is not valid JSON: {err}"),
                )
            })?;
            match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        "existing config.json root must be a JSON object",
                    ));
                }
            }
        }
        None => Map::new(),
    };

    if !disable_plugins.is_empty() {
        let plugins_entry = root_obj
            .entry("plugins".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let plugins_obj = plugins_entry.as_object_mut().ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                "existing config.json field 'plugins' must be a JSON object",
            )
        })?;

        for plugin in disable_plugins {
            let plugin_key = plugin.trim();
            let entry = plugins_obj
                .entry(plugin_key.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let plugin_obj = entry.as_object_mut().ok_or_else(|| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!(
                        "existing config.json field 'plugins.{plugin_key}' must be a JSON object"
                    ),
                )
            })?;
            plugin_obj.insert("enabled".to_string(), Value::Bool(false));
        }
    }

    Ok(Value::Object(root_obj))
}
