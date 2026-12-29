use crate::protection::{extract_source_plugin, plugin_name_key};
use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, CatalogItemKind, ErrorCode, ManagedInventory, McpServerConfig,
    McpTransportKind, PinTier, ProjectionPlan, ProtectionReason, WhitelistedServerRecord,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Strips an optional leading UTF-8 BOM (`0xEF 0xBB 0xBF`) before JSON parsing.
pub(crate) fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

fn is_valid_frontmatter_block(lines: &[&str]) -> bool {
    let mut saw_key_value = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if !saw_key_value {
                return false;
            }
            continue;
        }
        let Some((key, _)) = line.split_once(':') else {
            return false;
        };
        let key_trimmed = key.trim();
        if key_trimmed.is_empty()
            || !key_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
        saw_key_value = true;
    }
    saw_key_value
}

/// Renders a reversible `trigger: model_decision` rule markdown projection while preserving
/// the full rule body verbatim. Idempotent when the file already declares `model_decision`.
pub(crate) fn render_demoted_rule_markdown(original_bytes: &[u8], plugin_name: &str) -> Vec<u8> {
    let Ok(raw) = std::str::from_utf8(original_bytes) else {
        return original_bytes.to_vec();
    };
    let without_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if without_bom.trim().is_empty() {
        return original_bytes.to_vec();
    }
    let use_crlf = without_bom.contains("\r\n");
    let nl = if use_crlf { "\r\n" } else { "\n" };
    let normalized = without_bom.replace("\r\n", "\n");
    let mut trimmed_leading = normalized.as_str();
    while let Some((first, rest)) = trimmed_leading.split_once('\n') {
        if first.trim().is_empty() {
            trimmed_leading = rest;
        } else {
            break;
        }
    }

    if let Some(after_open) = trimmed_leading.strip_prefix("---\n") {
        let mut lines: Vec<&str> = Vec::new();
        let mut found_end = false;
        let mut rest_offset = 0usize;
        for line in after_open.split_inclusive('\n') {
            rest_offset += line.len();
            let trimmed = line.trim();
            if trimmed == "---" || trimmed == "..." {
                found_end = true;
                break;
            }
            lines.push(line.trim_end_matches('\n'));
        }
        if found_end && is_valid_frontmatter_block(&lines) {
            let mut has_trigger = false;
            let mut has_desc = false;
            let mut skip_continuations = false;
            let mut new_fm: Vec<String> = Vec::with_capacity(lines.len() + 2);
            for line in &lines {
                if skip_continuations && line.trim().is_empty() {
                    continue;
                }
                if !line.starts_with([' ', '\t']) {
                    skip_continuations = false;
                    if let Some((k, v)) = line.split_once(':') {
                        match k.trim() {
                            "trigger" => {
                                has_trigger = true;
                                let stripped = strip_yaml_inline_comment(v);
                                let val = unquote_yaml_scalar(stripped);
                                if val == "model_decision" {
                                    return original_bytes.to_vec();
                                }
                                new_fm.push("trigger: model_decision".to_string());
                                skip_continuations = true;
                                continue;
                            }
                            "description" => {
                                let stripped = strip_yaml_inline_comment(v);
                                let is_block_scalar = matches!(stripped, ">" | "|" | ">-" | "|-");
                                if is_block_scalar {
                                    has_desc = true;
                                } else {
                                    let val = unquote_yaml_scalar(stripped);
                                    if val.trim().is_empty() {
                                        // Replace empty description with synthesized description below.
                                        skip_continuations = true;
                                        continue;
                                    }
                                    has_desc = true;
                                }
                            }
                            _ => {}
                        }
                    }
                } else if skip_continuations {
                    continue;
                }
                new_fm.push((*line).to_string());
            }
            if !has_trigger {
                new_fm.insert(0, "trigger: model_decision".to_string());
            }
            let body = &after_open[rest_offset..];
            if !has_desc {
                let desc = synthesize_rule_description(body, plugin_name);
                new_fm.push(format!("description: \"{desc}\""));
            }
            let mut out = format!(
                "---{nl}{}{nl}---{nl}{}",
                new_fm.join(nl),
                body.replace('\n', nl)
            );
            if !normalized.ends_with('\n') && out.ends_with(nl) {
                out.truncate(out.len() - nl.len());
            }
            return out.into_bytes();
        }
    }

    let desc = synthesize_rule_description(&normalized, plugin_name);
    let header =
        format!("---{nl}trigger: model_decision{nl}description: \"{desc}\"{nl}---{nl}{nl}");
    let body_bytes = original_bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(original_bytes);
    let mut out = Vec::with_capacity(header.len() + body_bytes.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body_bytes);
    out
}

/// Strips an unquoted trailing YAML `# ...` comment while preserving `#` inside quotes.
fn strip_yaml_inline_comment(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "";
    }
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return trimmed[..i].trim_end();
                }
                _ => {}
            }
        }
        i += 1;
    }
    trimmed
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn synthesize_rule_description(body: &str, plugin_name: &str) -> String {
    let heading = body
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("# ").map(str::trim))
        .filter(|h| !h.is_empty());
    let base = match heading {
        Some(h) => format!("{h} (read when working with {plugin_name})"),
        None => format!("Guidelines for plugin {plugin_name} (read when relevant)"),
    };
    base.chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\r' | '\n'))
        .take(180)
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Removes ONLY the verified-indexable `proxy_server_names` from a plugin's `mcp_config.json`
/// while preserving all remaining servers (e.g., OAuth/unindexed) and unrelated top-level keys.
pub(crate) fn render_proxied_plugin_mcp_config(
    original_bytes: &[u8],
    proxy_server_names: &[String],
) -> Result<Vec<u8>, AgyLazyError> {
    let mut root: Map<String, Value> =
        match serde_json::from_slice::<Value>(strip_utf8_bom(original_bytes)) {
            Ok(Value::Object(map)) => map,
            Ok(_) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "plugin mcp_config.json root must be a JSON object",
                ));
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("plugin mcp_config.json is not valid JSON: {err}"),
                ));
            }
        };

    let remove_set: BTreeSet<&str> = proxy_server_names.iter().map(String::as_str).collect();
    let mut removed_any = false;
    if let Some(Value::Object(servers)) = root.get_mut("mcpServers") {
        let before = servers.len();
        servers.retain(|name, spec| {
            let is_disabled = spec.get("disabled").and_then(Value::as_bool) == Some(true);
            !remove_set.contains(name.as_str()) || is_disabled
        });
        removed_any = servers.len() < before;
    }
    if !removed_any {
        return Ok(original_bytes.to_vec());
    }

    let mut out = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to serialize projected plugin mcp_config.json: {err}"),
        )
    })?;
    out.push(b'\n');
    Ok(out)
}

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
        )?,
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
        if trimmed.eq_ignore_ascii_case("agy-lazy") {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                "self-plugin 'agy-lazy' must never be disabled",
            ));
        }
    }
    Ok(())
}

/// Renders official `mcp_config.json` containing preserved unrelated top-level keys,
/// pre-existing `disabled: true` entries, retained top-level (pinned + whitelisted) servers,
/// and optionally the unified `meta_server`. `meta_server` is omitted on global scope when
/// `plugins/agy-lazy/mcp_config.json` is already installed to avoid duplicate registration.
fn render_mcp_config(
    meta_server: &McpServerConfig,
    keep_servers: &[McpServerConfig],
    existing_bytes: Option<&[u8]>,
    include_meta_server: bool,
) -> Result<Value, AgyLazyError> {
    let mut root = match existing_bytes {
        Some(bytes) => {
            let parsed: Value = serde_json::from_slice(strip_utf8_bom(bytes)).map_err(|err| {
                AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("existing mcp_config.json is not valid JSON: {err}"),
                )
            })?;
            match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(AgyLazyError::new(
                        ErrorCode::AdapterSnapshotInvalid,
                        "existing mcp_config.json root must be a JSON object",
                    ));
                }
            }
        }
        None => Map::new(),
    };

    let mut servers = Map::new();
    if let Some(Value::Object(existing_servers)) = root.get("mcpServers") {
        for (name, spec) in existing_servers {
            if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                servers.insert(name.clone(), spec.clone());
            }
        }
    }
    for server in keep_servers {
        if servers.contains_key(&server.name) {
            continue;
        }
        servers.insert(server.name.clone(), encode_mcp_server(server));
    }
    if include_meta_server {
        servers.insert(meta_server.name.clone(), encode_mcp_server(meta_server));
    }

    root.insert("mcpServers".to_string(), Value::Object(servers));
    Ok(Value::Object(root))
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

/// Reconciles live `config.json` against the original baseline during an active re-sync:
/// restores every plugin in `prev_disabled_plugins` to its baseline `enabled` property (or
/// removes a synthesized `enabled`-only object) while preserving all unrelated live user edits.
pub(crate) fn reconcile_global_config_baseline(
    live_bytes: Option<&[u8]>,
    baseline_bytes: Option<&[u8]>,
    prev_disabled_plugins: &[String],
) -> Result<Option<Vec<u8>>, AgyLazyError> {
    let Some(live) = live_bytes else {
        return Ok(None);
    };
    if prev_disabled_plugins.is_empty() {
        return Ok(Some(live.to_vec()));
    }

    let mut live_root: Map<String, Value> =
        match serde_json::from_slice::<Value>(strip_utf8_bom(live)) {
            Ok(Value::Object(map)) => map,
            Ok(_) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    "existing config.json root must be a JSON object",
                ));
            }
            Err(err) => {
                return Err(AgyLazyError::new(
                    ErrorCode::AdapterSnapshotInvalid,
                    format!("existing config.json is not valid JSON: {err}"),
                ));
            }
        };

    let baseline_plugins = baseline_bytes
        .and_then(|bytes| serde_json::from_slice::<Value>(strip_utf8_bom(bytes)).ok())
        .and_then(|val| val.get("plugins").and_then(Value::as_object).cloned());

    if let Some(live_plugins) = live_root.get_mut("plugins").and_then(Value::as_object_mut) {
        for plugin in prev_disabled_plugins {
            let key = plugin.trim();
            // Do not revert a plugin back to `enabled: false` if the live user changed it to `enabled: true`.
            let live_is_false = live_plugins
                .get(key)
                .and_then(Value::as_object)
                .and_then(|obj| obj.get("enabled"))
                .and_then(Value::as_bool)
                == Some(false);
            if !live_is_false {
                continue;
            }
            let base_entry = baseline_plugins.as_ref().and_then(|bp| bp.get(key));
            match base_entry.and_then(Value::as_object) {
                Some(base_obj) => {
                    if let Some(live_obj) = live_plugins.get_mut(key).and_then(Value::as_object_mut)
                    {
                        match base_obj.get("enabled") {
                            Some(orig_enabled) => {
                                live_obj.insert("enabled".to_string(), orig_enabled.clone());
                            }
                            None => {
                                live_obj.remove("enabled");
                            }
                        }
                    }
                }
                None => {
                    let remove_whole = live_plugins
                        .get(key)
                        .and_then(Value::as_object)
                        .is_some_and(|obj| obj.len() == 1 && obj.contains_key("enabled"));
                    if remove_whole {
                        live_plugins.remove(key);
                    } else if let Some(live_obj) =
                        live_plugins.get_mut(key).and_then(Value::as_object_mut)
                    {
                        live_obj.remove("enabled");
                    }
                }
            }
        }
    }

    let mut out = serde_json::to_vec_pretty(&Value::Object(live_root)).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to serialize reconciled config.json: {err}"),
        )
    })?;
    out.push(b'\n');
    Ok(Some(out))
}

/// Ensures pre-existing `disabled: true` servers from `baseline_bytes` are preserved alongside
/// `live_bytes` `disabled: true` entries during an active re-sync (live wins on conflict),
/// preserving unrelated top-level keys from `live_bytes` and failing closed on invalid JSON.
pub(crate) fn merge_disabled_mcp_servers(
    live_bytes: Option<&[u8]>,
    baseline_bytes: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, AgyLazyError> {
    let mut live_root: Option<Map<String, Value>> = None;
    let mut merged = Map::new();

    if let Some(bytes) = baseline_bytes {
        let parsed: Value = serde_json::from_slice(strip_utf8_bom(bytes)).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("baseline mcp_config.json is not valid JSON: {err}"),
            )
        })?;
        let Value::Object(root) = parsed else {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                "baseline mcp_config.json root must be a JSON object",
            ));
        };
        if let Some(Value::Object(servers)) = root.get("mcpServers") {
            for (name, spec) in servers {
                if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                    merged.insert(name.clone(), spec.clone());
                }
            }
        }
    }

    if let Some(bytes) = live_bytes {
        let parsed: Value = serde_json::from_slice(strip_utf8_bom(bytes)).map_err(|err| {
            AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                format!("existing mcp_config.json is not valid JSON: {err}"),
            )
        })?;
        let Value::Object(root) = parsed else {
            return Err(AgyLazyError::new(
                ErrorCode::AdapterSnapshotInvalid,
                "existing mcp_config.json root must be a JSON object",
            ));
        };
        if let Some(Value::Object(servers)) = root.get("mcpServers") {
            for (name, spec) in servers {
                if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
                    merged.insert(name.clone(), spec.clone());
                }
            }
        }
        live_root = Some(root);
    }

    if merged.is_empty() {
        return Ok(live_bytes.map(|b| b.to_vec()));
    }
    let mut root = live_root.unwrap_or_default();
    root.insert("mcpServers".to_string(), Value::Object(merged));
    let mut out = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed to serialize merged mcp_config.json: {err}"),
        )
    })?;
    out.push(b'\n');
    Ok(Some(out))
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
            let parsed: Value = serde_json::from_slice(strip_utf8_bom(bytes)).map_err(|err| {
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

const CATALOG_INDEX_MAX_CHARS: usize = 2200;
const CATALOG_INDEX_MCP_BUDGET_WITH_SKILLS: usize = 480;

/// Renders a compact, deterministic `always_on` catalog hint rule (`<= 2,200 chars`)
/// so the LLM knows which lazy-loaded plugin domains and proxied MCP servers are
/// available behind `lazy_find` without restoring full static prompt bloat.
pub(crate) fn render_catalog_index_markdown(
    plan: &ProjectionPlan,
    keep_server_names: &BTreeSet<String>,
    whitelisted_servers: &[WhitelistedServerRecord],
    effective_disable_plugins: &[String],
) -> Vec<u8> {
    let mut omit_skill_ids: BTreeSet<&str> = BTreeSet::new();
    let mut omit_skill_keys: BTreeSet<(Option<String>, String)> = BTreeSet::new();
    for item in &plan.pinned_items {
        if item.kind == CatalogItemKind::Skill
            && matches!(item.tier, PinTier::Pinned | PinTier::Excluded)
        {
            omit_skill_ids.insert(item.id.as_str());
            let owner = extract_source_plugin(&item.source).map(str::to_string);
            omit_skill_keys.insert((owner, item.name.trim().to_string()));
        }
    }

    let mut skills_by_owner: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in &plan.inventory.skills {
        let name = item.name.trim();
        if name.is_empty() || omit_skill_ids.contains(item.id.as_str()) {
            continue;
        }
        let owner_opt = extract_source_plugin(&item.source);
        if omit_skill_keys.contains(&(owner_opt.map(str::to_string), name.to_string())) {
            continue;
        }
        let owner = owner_opt.unwrap_or("direct").to_string();
        skills_by_owner
            .entry(owner)
            .or_default()
            .insert(name.to_string());
    }
    for vaulted in &plan.inventory.vaulted_skills {
        let name = vaulted.name.trim();
        if name.is_empty() {
            continue;
        }
        let norm = vaulted.source_rel_path.replace('\\', "/");
        let owner_opt = norm
            .strip_prefix("plugins/")
            .and_then(|rest| rest.split('/').next())
            .filter(|s| !s.trim().is_empty());
        let expected_id = match owner_opt {
            Some(p) => format!("skill:{p}:{name}"),
            None => format!("skill:{name}"),
        };
        if omit_skill_ids.contains(expected_id.as_str())
            || omit_skill_keys.contains(&(owner_opt.map(str::to_string), name.to_string()))
        {
            continue;
        }
        let owner = owner_opt.unwrap_or("direct").to_string();
        skills_by_owner
            .entry(owner)
            .or_default()
            .insert(name.to_string());
    }
    for link in &plan.inventory.vaulted_links {
        let leaf = link
            .relative_path
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if leaf.is_empty() {
            continue;
        }
        let expected_id = format!("skill:{leaf}");
        if omit_skill_ids.contains(expected_id.as_str())
            || omit_skill_keys.contains(&(None, leaf.clone()))
        {
            continue;
        }
        skills_by_owner
            .entry("direct".to_string())
            .or_default()
            .insert(leaf);
    }

    let whitelisted_names: BTreeSet<&str> = whitelisted_servers
        .iter()
        .map(|w| w.server_name.as_str())
        .collect();
    let explicit_server_keep: BTreeSet<&str> = plan
        .pinned_servers
        .iter()
        .map(|s| s.name.as_str())
        .chain(plan.protection.protected_servers.iter().map(String::as_str))
        .chain(whitelisted_servers.iter().filter_map(|w| {
            w.reasons
                .iter()
                .any(|r| {
                    matches!(
                        r,
                        ProtectionReason::SelfPlugin
                            | ProtectionReason::ExplicitPluginAllowlist
                            | ProtectionReason::OfficialMarketplace
                            | ProtectionReason::OAuthManagedMcp
                            | ProtectionReason::AuthProvider
                            | ProtectionReason::ExplicitServerAllowlist
                    )
                })
                .then_some(w.server_name.as_str())
        }))
        .collect();
    let is_self_or_explicitly_kept = |name: &str| -> bool {
        name.is_empty()
            || name.eq_ignore_ascii_case("agy-lazy")
            || name.eq_ignore_ascii_case("agy-lazy_hub")
            || name == plan.meta_server.name
            || explicit_server_keep.contains(name)
    };
    let is_kept_or_whitelisted = |name: &str| -> bool {
        is_self_or_explicitly_kept(name)
            || keep_server_names.contains(name)
            || whitelisted_names.contains(name)
    };

    let mut proxied_servers: BTreeSet<String> = BTreeSet::new();
    for srv in &plan.inventory.servers {
        let name = srv.name.trim();
        if !is_kept_or_whitelisted(name) {
            proxied_servers.insert(name.to_string());
        }
    }
    if plan.protection.proxy_plugin_mcp_servers {
        let disabled: BTreeSet<String> = effective_disable_plugins
            .iter()
            .map(|s| plugin_name_key(s))
            .collect();
        for target in &plan.proxy_plugin_mcp_targets {
            if target.plugin_name.eq_ignore_ascii_case("agy-lazy")
                || disabled.contains(&plugin_name_key(&target.plugin_name))
            {
                continue;
            }
            for srv_name in &target.server_names {
                let name = srv_name.trim();
                if !is_self_or_explicitly_kept(name) {
                    proxied_servers.insert(name.to_string());
                }
            }
        }
    }

    let mut out = String::from(
        "---\ntrigger: always_on\ndescription: Auto-generated compact map of lazy-loaded skills and proxied MCP servers managed by agy-lazy.\n---\n\n# `agy-lazy` Available Lazy Catalog\n\nCall `lazy_find` (with concise English keywords) before handling any matching domain below:\n",
    );

    if !proxied_servers.is_empty() {
        let remaining_total = CATALOG_INDEX_MAX_CHARS.saturating_sub(out.chars().count());
        let mcp_budget = if skills_by_owner.is_empty() {
            remaining_total
        } else {
            remaining_total.min(CATALOG_INDEX_MCP_BUDGET_WITH_SKILLS)
        };
        let list: Vec<&str> = proxied_servers.iter().map(String::as_str).collect();
        out.push_str(&format_proxied_mcp_line(&list, mcp_budget));
    }

    if !skills_by_owner.is_empty() {
        let owners: Vec<(String, BTreeSet<String>)> = skills_by_owner.into_iter().collect();
        let remaining = CATALOG_INDEX_MAX_CHARS.saturating_sub(out.chars().count());
        let mut chosen_section: Option<String> = None;

        for preview_limit in [6usize, 4, 3, 2, 1] {
            let candidate = format_skills_by_source_expanded(&owners, preview_limit);
            if candidate.chars().count() <= remaining {
                chosen_section = Some(candidate);
                break;
            }
        }

        let section =
            chosen_section.unwrap_or_else(|| format_skills_by_source_compact(&owners, remaining));
        out.push_str(&section);
    }

    out.into_bytes()
}

fn format_proxied_mcp_line(servers: &[&str], max_chars: usize) -> String {
    let prefix = "- **Proxied MCPs:** ";
    let full = format!("{prefix}{}\n", servers.join(", "));
    if full.chars().count() <= max_chars {
        return full;
    }
    for count in (1..servers.len()).rev() {
        let omitted = servers.len() - count;
        let candidate = format!("{prefix}{}, +{omitted} more\n", servers[..count].join(", "));
        if candidate.chars().count() <= max_chars {
            return candidate;
        }
    }
    let summary = format!("{prefix}{} server(s)\n", servers.len());
    if summary.chars().count() <= max_chars {
        summary
    } else {
        String::new()
    }
}

fn format_skills_by_source_expanded(
    owners: &[(String, BTreeSet<String>)],
    preview_limit: usize,
) -> String {
    let mut section = String::from("- **Skills by source:**\n");
    for (owner, names) in owners {
        let names_vec: Vec<&str> = names.iter().map(String::as_str).collect();
        if names_vec.len() > preview_limit {
            section.push_str(&format!(
                "  - `{owner}`: {}, +{} more\n",
                names_vec[..preview_limit].join(", "),
                names_vec.len() - preview_limit
            ));
        } else {
            section.push_str(&format!("  - `{owner}`: {}\n", names_vec.join(", ")));
        }
    }
    section
}

fn format_skills_by_source_compact(
    owners: &[(String, BTreeSet<String>)],
    max_chars: usize,
) -> String {
    let prefix = "- **Skills by source:** ";
    let tokens: Vec<String> = owners
        .iter()
        .map(|(owner, names)| format!("`{owner}`({})", names.len()))
        .collect();
    let full = format!("{prefix}{}\n", tokens.join(", "));
    if full.chars().count() <= max_chars {
        return full;
    }
    for count in (1..tokens.len()).rev() {
        let omitted = tokens.len() - count;
        let candidate = format!(
            "{prefix}{}, +{omitted} more sources\n",
            tokens[..count].join(", ")
        );
        if candidate.chars().count() <= max_chars {
            return candidate;
        }
    }
    let summary = format!("{prefix}{} source(s)\n", tokens.len());
    if summary.chars().count() <= max_chars {
        summary
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{McpServerConfig, McpTransportKind};

    #[test]
    fn render_demoted_rule_markdown_drops_multiline_trigger_and_empty_desc_continuations() {
        let input = "\
---
trigger: >-
  always_on
  extra
description:
  stale indented line
globs: \"**/*.rs\"
---
# Body Heading
Rule body content.
";
        let out = render_demoted_rule_markdown(input.as_bytes(), "demo-plugin");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("trigger: model_decision\n"));
        assert!(!text.contains("always_on"));
        assert!(!text.contains("  extra"));
        assert!(!text.contains("stale indented line"));
        assert!(text.contains("globs: \"**/*.rs\"\n"));
        assert!(text.contains("description: \""));
    }

    #[test]
    fn render_demoted_rule_markdown_drops_continuations_across_blank_lines() {
        let input = "\
---
trigger: >-
  always_on

  continued after blank
description: \"\"

  stale desc continuation
globs: \"**/*.ts\"
---
# Body Heading
Rule body content.
";
        let out = render_demoted_rule_markdown(input.as_bytes(), "demo-plugin");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("trigger: model_decision\n"), "{text}");
        assert!(!text.contains("always_on"), "{text}");
        assert!(!text.contains("continued after blank"), "{text}");
        assert!(!text.contains("stale desc continuation"), "{text}");
        assert!(text.contains("globs: \"**/*.ts\"\n"), "{text}");
        assert!(text.contains("description: \""), "{text}");
    }

    #[test]
    fn render_mcp_config_preserves_disabled_keep_server() {
        let existing =
            br#"{"mcpServers":{"alpha":{"command":"npx","args":["-y","alpha"],"disabled":true}}}"#;
        let alpha = McpServerConfig {
            name: "alpha".to_string(),
            transport: McpTransportKind::Stdio {
                command: "npx".to_string(),
                args: vec!["-y".to_string(), "alpha".to_string()],
                env: std::collections::BTreeMap::new(),
            },
            source: "global".to_string(),
        };
        let meta = McpServerConfig {
            name: "agy-lazy".to_string(),
            transport: McpTransportKind::Stdio {
                command: "agy-lazy".to_string(),
                args: vec!["mcp".to_string()],
                env: std::collections::BTreeMap::new(),
            },
            source: "self".to_string(),
        };
        let rendered = render_mcp_config(&meta, &[alpha], Some(existing), true).unwrap();
        let servers = rendered
            .get("mcpServers")
            .and_then(Value::as_object)
            .unwrap();
        assert_eq!(
            servers
                .get("alpha")
                .and_then(|v| v.get("disabled"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(servers.contains_key("agy-lazy"));
    }
}
