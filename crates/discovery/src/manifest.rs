use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, McpServerConfig, McpTransportKind};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Filter rules parsed from `skills.json` or `plugins.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ManifestFilter {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub include_only: Option<Vec<String>>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

impl ManifestFilter {
    /// Returns `true` when an entry matching `name` (or optional canonical `id`) is permitted.
    ///
    /// Precedence:
    /// 1. `enabled == Some(false)` denies all entries in this scope.
    /// 2. `exclude` denies matching entries even when listed in `include_only`.
    /// 3. `include_only == Some(list)` permits only entries present in `list`.
    pub fn allows(&self, name: &str, id: Option<&str>) -> bool {
        if self.enabled == Some(false) {
            return false;
        }
        let matches = |list: &[String]| {
            list.iter()
                .any(|item| item == name || id.is_some_and(|full_id| item == full_id))
        };
        if matches(&self.exclude) {
            return false;
        }
        if let Some(ref only) = self.include_only {
            return matches(only);
        }
        true
    }
}

/// Parse an Antigravity `skills.json` manifest.
pub fn parse_skills_manifest(raw: &str) -> Result<ManifestFilter, AgyLazyError> {
    serde_json::from_str::<ManifestFilter>(raw)
        .map_err(|err| parse_err(format!("invalid skills.json manifest: {err}")))
}

/// Parse an Antigravity `plugins.json` manifest.
pub fn parse_plugins_manifest(raw: &str) -> Result<ManifestFilter, AgyLazyError> {
    serde_json::from_str::<ManifestFilter>(raw)
        .map_err(|err| parse_err(format!("invalid plugins.json manifest: {err}")))
}

/// Parse an Antigravity `mcp_config.json` document into canonical `McpServerConfig` entries.
///
/// Supports strictly Stdio (`command`, optional `args`, `env`) and Streamable HTTP
/// (`url`, optional `headers`) transports. Legacy HTTP+SSE fields such as `serverUrl`
/// are rejected per [[sot:agy-lazy/agy-adapter-contract]].
pub fn parse_mcp_config(raw: &str, source: &str) -> Result<Vec<McpServerConfig>, AgyLazyError> {
    let root: Value = serde_json::from_str(raw)
        .map_err(|err| parse_err(format!("invalid mcp_config.json: {err}")))?;

    let root_obj = root
        .as_object()
        .ok_or_else(|| parse_err("mcp_config.json root must be a JSON object"))?;

    let servers_val = root_obj
        .get("mcpServers")
        .ok_or_else(|| parse_err("mcp_config.json is missing required 'mcpServers' object"))?;

    let servers_obj = servers_val
        .as_object()
        .ok_or_else(|| parse_err("mcp_config.json 'mcpServers' must be a JSON object"))?;

    let mut servers = Vec::with_capacity(servers_obj.len());
    for (name, spec_val) in servers_obj {
        if name.trim().is_empty() {
            return Err(parse_err("mcp_config.json contains an empty server name"));
        }
        let spec = spec_val.as_object().ok_or_else(|| {
            parse_err(format!(
                "mcp_config.json server '{name}' definition must be a JSON object"
            ))
        })?;

        if spec.contains_key("serverUrl") {
            return Err(parse_err(format!(
                "mcp_config.json server '{name}' uses unsupported legacy field 'serverUrl'; use 'url' for Streamable HTTP"
            )));
        }

        let has_command = spec.contains_key("command");
        let has_url = spec.contains_key("url");

        let transport = match (has_command, has_url) {
            (true, true) => {
                return Err(parse_err(format!(
                    "mcp_config.json server '{name}' cannot specify both 'command' and 'url'"
                )));
            }
            (false, false) => {
                return Err(parse_err(format!(
                    "mcp_config.json server '{name}' must specify either 'command' (Stdio) or 'url' (Streamable HTTP)"
                )));
            }
            (true, false) => {
                let command = require_non_empty_string(spec.get("command"), name, "command")?;
                let args = parse_string_vec(spec.get("args"), name, "args")?;
                let env = parse_string_map(spec.get("env"), name, "env")?;
                McpTransportKind::Stdio { command, args, env }
            }
            (false, true) => {
                let url = require_non_empty_string(spec.get("url"), name, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(parse_err(format!(
                        "mcp_config.json server '{name}' url must start with http:// or https://"
                    )));
                }
                let headers = parse_string_map(spec.get("headers"), name, "headers")?;
                McpTransportKind::StreamableHttp { url, headers }
            }
        };

        servers.push(McpServerConfig {
            name: name.clone(),
            transport,
            source: source.to_string(),
        });
    }

    servers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(servers)
}

fn require_non_empty_string(
    value: Option<&Value>,
    server_name: &str,
    field: &str,
) -> Result<String, AgyLazyError> {
    let text = value.and_then(Value::as_str).ok_or_else(|| {
        parse_err(format!(
            "mcp_config.json server '{server_name}' field '{field}' must be a string"
        ))
    })?;
    if text.trim().is_empty() {
        return Err(parse_err(format!(
            "mcp_config.json server '{server_name}' field '{field}' must not be empty"
        )));
    }
    Ok(text.to_string())
}

fn parse_string_vec(
    value: Option<&Value>,
    server_name: &str,
    field: &str,
) -> Result<Vec<String>, AgyLazyError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or_else(|| {
        parse_err(format!(
            "mcp_config.json server '{server_name}' field '{field}' must be an array of strings"
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            parse_err(format!(
                "mcp_config.json server '{server_name}' field '{field}' must contain only strings"
            ))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_string_map(
    value: Option<&Value>,
    server_name: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, AgyLazyError> {
    let Some(val) = value else {
        return Ok(BTreeMap::new());
    };
    let obj = val.as_object().ok_or_else(|| {
        parse_err(format!(
            "mcp_config.json server '{server_name}' field '{field}' must be an object of string values"
        ))
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            parse_err(format!(
                "mcp_config.json server '{server_name}' field '{field}.{k}' must be a string"
            ))
        })?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}
