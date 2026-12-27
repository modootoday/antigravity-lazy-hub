use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, McpServerConfig, McpTransportKind};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Parsed MCP server entry along with whether it carries OAuth/managed MCP markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMcpServer {
    pub config: McpServerConfig,
    pub oauth_managed: bool,
}

/// Filter rules parsed from `skills.json` or `plugins.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "RawManifestFilter")]
pub struct ManifestFilter {
    pub enabled: Option<bool>,
    pub include_only: Option<Vec<String>>,
    pub exclude: Vec<String>,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawManifestEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawManifestFilter {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    include_only: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    entries: Vec<RawManifestEntry>,
}

impl From<RawManifestFilter> for ManifestFilter {
    fn from(raw: RawManifestFilter) -> Self {
        let mut exclude = raw.exclude;
        let mut paths = raw.paths;

        for entry in raw.entries {
            let name = entry
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let path = entry
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if entry.enabled == Some(false) {
                if let Some(n) = name {
                    if !exclude.iter().any(|e| e == n) {
                        exclude.push(n.to_string());
                    }
                }
                if let Some(p) = path {
                    paths.retain(|existing| existing != p);
                }
            } else if let Some(p) = path {
                if !paths.iter().any(|existing| existing == p) {
                    paths.push(p.to_string());
                }
            }
        }

        Self {
            enabled: raw.enabled,
            include_only: raw.include_only,
            exclude,
            paths,
        }
    }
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
pub fn parse_mcp_config(raw: &str, source: &str) -> Result<Vec<McpServerConfig>, AgyLazyError> {
    Ok(parse_mcp_config_detailed(raw, source, None)?
        .into_iter()
        .map(|entry| entry.config)
        .collect())
}

/// Parse an Antigravity `mcp_config.json` document with optional `${PLUGIN_ROOT}` expansion
/// and OAuth/managed MCP marker detection.
///
/// Accepts Stdio (`command`, optional `args`, `env`) and Streamable HTTP (`url` or `serverUrl`,
/// optional `headers`). Unknown Antigravity-specific keys (`timeoutSeconds`, `tools`, `variables`,
/// `oauth`, `authProviderType`, `disabled`, etc.) are ignored cleanly. Servers with
/// `disabled: true` are skipped.
pub fn parse_mcp_config_detailed(
    raw: &str,
    source: &str,
    plugin_root: Option<&Path>,
) -> Result<Vec<ParsedMcpServer>, AgyLazyError> {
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

        if spec.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }

        let has_command = spec.contains_key("command");
        let has_url = spec.contains_key("url");
        let has_server_url = spec.contains_key("serverUrl");

        let has_oauth_obj = spec.get("oauth").is_some_and(Value::is_object);
        let has_auth_provider = spec
            .get("authProviderType")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());

        let (transport, oauth_managed) = match (has_command, has_url, has_server_url) {
            (true, true, _) | (true, _, true) => {
                return Err(parse_err(format!(
                    "mcp_config.json server '{name}' cannot specify both 'command' and 'url'/'serverUrl'"
                )));
            }
            (false, true, true) => {
                return Err(parse_err(format!(
                    "mcp_config.json server '{name}' cannot specify both 'url' and 'serverUrl'"
                )));
            }
            (false, false, false) => {
                return Err(parse_err(format!(
                    "mcp_config.json server '{name}' must specify either 'command' (Stdio) or 'url'/'serverUrl' (Streamable HTTP)"
                )));
            }
            (true, false, false) => {
                let raw_cmd = require_non_empty_string(spec.get("command"), name, "command")?;
                let command = expand_plugin_root(&raw_cmd, plugin_root);
                let args = parse_string_vec(spec.get("args"), name, "args")?
                    .into_iter()
                    .map(|a| expand_plugin_root(&a, plugin_root))
                    .collect();
                let env = parse_string_map(spec.get("env"), name, "env")?
                    .into_iter()
                    .map(|(k, v)| (k, expand_plugin_root(&v, plugin_root)))
                    .collect();
                let oauth_managed = has_oauth_obj || has_auth_provider;
                (
                    McpTransportKind::Stdio { command, args, env },
                    oauth_managed,
                )
            }
            (false, _url_present, server_url_present) => {
                let field = if server_url_present {
                    "serverUrl"
                } else {
                    "url"
                };
                let raw_url = require_non_empty_string(spec.get(field), name, field)?;
                let url = expand_plugin_root(&raw_url, plugin_root);
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(parse_err(format!(
                        "mcp_config.json server '{name}' {field} must start with http:// or https://"
                    )));
                }
                let headers = parse_string_map(spec.get("headers"), name, "headers")?;
                let remote_https_no_auth = is_remote_https_without_static_auth(&url, &headers);
                let oauth_managed = server_url_present
                    || has_oauth_obj
                    || has_auth_provider
                    || remote_https_no_auth;
                (
                    McpTransportKind::StreamableHttp { url, headers },
                    oauth_managed,
                )
            }
        };

        servers.push(ParsedMcpServer {
            config: McpServerConfig {
                name: name.clone(),
                transport,
                source: source.to_string(),
            },
            oauth_managed,
        });
    }

    servers.sort_by(|a, b| a.config.name.cmp(&b.config.name));
    Ok(servers)
}

/// Expands `${PLUGIN_ROOT}` occurrences with `plugin_root` while leaving all other
/// `${...}` placeholders untouched.
fn expand_plugin_root(input: &str, plugin_root: Option<&Path>) -> String {
    let Some(root) = plugin_root else {
        return input.to_string();
    };
    if !input.contains("${PLUGIN_ROOT}") {
        return input.to_string();
    }
    let root_str = root.to_string_lossy();
    input.replace("${PLUGIN_ROOT}", root_str.as_ref())
}

fn is_remote_https_without_static_auth(url: &str, headers: &BTreeMap<String, String>) -> bool {
    if !url.starts_with("https://") || has_explicit_static_auth(headers) {
        return false;
    }
    let Some(host) = extract_url_host(url) else {
        return false;
    };
    !is_loopback_host(host)
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    matches!(lower.as_str(), "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

fn has_explicit_static_auth(headers: &BTreeMap<String, String>) -> bool {
    headers.iter().any(|(k, v)| {
        if v.trim().is_empty() {
            return false;
        }
        let lower = k.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "authorization" | "x-api-key" | "api-key" | "x-auth-token"
        )
    })
}

fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        return Some(&host_port[..=end]);
    }
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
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
