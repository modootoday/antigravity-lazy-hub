use agy_lazy_contracts::{
    AgyLazyError, CatalogItem, CatalogItemKind, ErrorCode, McpServerConfig, McpTransportKind,
    PinTier,
};
use serde_json::{json, Map, Value};

/// Renders the slimmed JSON payload for a single projected target file.
/// Only the unified `meta_server` entry and items classified as `PinTier::Pinned` are emitted.
pub(crate) fn render_projected_file(
    relative_path: &str,
    pinned: &[CatalogItem],
    meta_server: &McpServerConfig,
) -> Result<Vec<u8>, AgyLazyError> {
    let normalized = relative_path.replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(normalized.as_str());

    let pinned_only: Vec<&CatalogItem> = pinned
        .iter()
        .filter(|item| item.tier == PinTier::Pinned)
        .collect();

    let value = match file_name {
        "mcp_config.json" => render_mcp_config(meta_server),
        "skills.json" => render_skills_config(&pinned_only),
        "plugins.json" => render_plugins_config(&pinned_only, meta_server),
        _ => json!({
            "managedBy": meta_server.name,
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

fn render_mcp_config(meta_server: &McpServerConfig) -> Value {
    let mut entry = Map::new();
    match &meta_server.transport {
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

    let mut servers = Map::new();
    servers.insert(meta_server.name.clone(), Value::Object(entry));

    let mut root = Map::new();
    root.insert("mcpServers".to_string(), Value::Object(servers));
    Value::Object(root)
}

fn render_skills_config(pinned: &[&CatalogItem]) -> Value {
    let skills: Vec<Value> = pinned
        .iter()
        .filter(|item| item.kind == CatalogItemKind::Skill)
        .map(|item| {
            json!({
                "id": item.id,
                "name": item.name,
                "source": item.source,
                "description": item.description
            })
        })
        .collect();
    json!({ "skills": skills })
}

fn render_plugins_config(pinned: &[&CatalogItem], meta_server: &McpServerConfig) -> Value {
    let pinned_ids: Vec<&str> = pinned.iter().map(|i| i.id.as_str()).collect();
    json!({
        "plugins": [
            {
                "name": meta_server.name,
                "pinned": pinned_ids
            }
        ]
    })
}
