use crate::frontmatter::parse_err;
use agy_lazy_contracts::{AgyLazyError, McpServerConfig, McpTransportKind};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Parsed MCP server entry along with whether it carries OAuth/managed MCP markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMcpServer {
    pub config: McpServerConfig,
    pub oauth_managed: bool,
}

/// Scoped filter rule parsed from an `entries[]` object in `skills.json` or `plugins.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestScopedRule {
    pub base_path: String,
    pub include_only: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
}

/// Filter rules parsed from `skills.json` or `plugins.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "RawManifestFilter")]
pub struct ManifestFilter {
    pub enabled: Option<bool>,
    pub include_only: Option<Vec<String>>,
    pub exclude: Vec<String>,
    pub paths: Vec<String>,
    pub scoped_rules: Vec<ManifestScopedRule>,
    pub disabled_paths: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawManifestEntry {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub include_only: Option<Vec<String>>,
    #[serde(default)]
    pub exclude: Option<Vec<String>>,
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

pub(crate) fn normalize_manifest_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut without_dot = replaced.as_str();
    while let Some(stripped) = without_dot.strip_prefix("./") {
        without_dot = stripped;
    }
    let trimmed = without_dot.trim_end_matches('/');
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn entry_matches_list(list: &[String], name: &str, id: Option<&str>) -> bool {
    list.iter()
        .any(|item| item == name || id.is_some_and(|full_id| item == full_id))
}

impl From<RawManifestFilter> for ManifestFilter {
    fn from(raw: RawManifestFilter) -> Self {
        let mut include_only = raw.include_only;
        let mut exclude = raw.exclude;
        let mut paths = raw.paths;
        let mut scoped_rules: Vec<ManifestScopedRule> = Vec::new();
        let mut disabled_paths: BTreeSet<String> = BTreeSet::new();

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
                    let norm_p = normalize_manifest_path(p);
                    paths.retain(|existing| {
                        existing != p && normalize_manifest_path(existing) != norm_p
                    });
                    scoped_rules.retain(|rule| rule.base_path != norm_p);
                    disabled_paths.insert(norm_p);
                }
                continue;
            }

            if entry.include_only.is_some() || entry.exclude.is_some() {
                if let Some(p) = path {
                    scoped_rules.push(ManifestScopedRule {
                        base_path: normalize_manifest_path(p),
                        include_only: entry.include_only,
                        exclude: entry.exclude,
                    });
                } else {
                    if let Some(entry_excl) = entry.exclude {
                        for item in entry_excl {
                            if !exclude.iter().any(|e| e == &item) {
                                exclude.push(item);
                            }
                        }
                    }
                    if let Some(entry_only) = entry.include_only {
                        match include_only {
                            Some(ref mut existing) => {
                                for item in entry_only {
                                    if !existing.iter().any(|e| e == &item) {
                                        existing.push(item);
                                    }
                                }
                            }
                            None => include_only = Some(entry_only),
                        }
                    }
                }
            } else if let Some(p) = path {
                if !paths.iter().any(|existing| existing == p) {
                    paths.push(p.to_string());
                }
            }
        }

        Self {
            enabled: raw.enabled,
            include_only,
            exclude,
            paths,
            scoped_rules,
            disabled_paths,
        }
    }
}

impl ManifestFilter {
    /// Returns `true` when an entry matching `name` (or optional canonical `id`) is permitted
    /// by top-level rules.
    ///
    /// Precedence:
    /// 1. `enabled == Some(false)` denies all entries in this scope.
    /// 2. `exclude` denies matching entries even when listed in `include_only`.
    /// 3. `include_only == Some(list)` permits only entries present in `list`.
    pub fn allows(&self, name: &str, id: Option<&str>) -> bool {
        if self.enabled == Some(false) {
            return false;
        }
        if entry_matches_list(&self.exclude, name, id) {
            return false;
        }
        if let Some(ref only) = self.include_only {
            return entry_matches_list(only, name, id);
        }
        true
    }

    /// Returns `true` when an entry under `base_path` matching `name` (or optional canonical `id`)
    /// is explicitly denied by `enabled == Some(false)`, top-level `exclude`, `disabled_paths`,
    /// or a matching scoped `entries[].exclude` rule.
    pub fn is_explicitly_denied_for_path(
        &self,
        base_path: &str,
        name: &str,
        id: Option<&str>,
    ) -> bool {
        if self.enabled == Some(false) {
            return true;
        }
        if entry_matches_list(&self.exclude, name, id) {
            return true;
        }
        let norm_base = normalize_manifest_path(base_path);
        if self.disabled_paths.contains(&norm_base) {
            return true;
        }
        self.scoped_rules
            .iter()
            .filter(|rule| rule.base_path == norm_base)
            .any(|rule| {
                rule.exclude
                    .as_ref()
                    .is_some_and(|excl| entry_matches_list(excl, name, id))
            })
    }

    /// Returns `true` when an entry under `base_path` matching `name` (or optional canonical `id`)
    /// is permitted by both top-level rules and any scoped `entries[]` rules for `base_path`.
    pub fn allows_for_path(&self, base_path: &str, name: &str, id: Option<&str>) -> bool {
        if !self.allows(name, id) {
            return false;
        }
        let norm_base = normalize_manifest_path(base_path);
        if self.disabled_paths.contains(&norm_base) {
            return false;
        }
        let matching: Vec<&ManifestScopedRule> = self
            .scoped_rules
            .iter()
            .filter(|rule| rule.base_path == norm_base)
            .collect();
        if matching.is_empty() {
            return true;
        }
        for rule in &matching {
            if let Some(ref excl) = rule.exclude {
                if entry_matches_list(excl, name, id) {
                    return false;
                }
            }
        }
        if matching.iter().any(|rule| rule.include_only.is_some()) {
            return matching.iter().any(|rule| {
                rule.include_only
                    .as_ref()
                    .is_some_and(|only| entry_matches_list(only, name, id))
            });
        }
        true
    }
}

pub(crate) fn is_non_empty_auth_provider_type(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        _ => true,
    }
}

pub(crate) fn strip_utf8_bom(raw: &str) -> &str {
    raw.strip_prefix('\u{feff}').unwrap_or(raw)
}

/// Parse an Antigravity `skills.json` manifest.
pub fn parse_skills_manifest(raw: &str) -> Result<ManifestFilter, AgyLazyError> {
    serde_json::from_str::<ManifestFilter>(strip_utf8_bom(raw))
        .map_err(|err| parse_err(format!("invalid skills.json manifest: {err}")))
}

/// Parse an Antigravity `plugins.json` manifest.
pub fn parse_plugins_manifest(raw: &str) -> Result<ManifestFilter, AgyLazyError> {
    serde_json::from_str::<ManifestFilter>(strip_utf8_bom(raw))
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
    let root: Value = serde_json::from_str(strip_utf8_bom(raw))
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
            .is_some_and(is_non_empty_auth_provider_type);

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
                let headers = parse_string_map(spec.get("headers"), name, "headers")?
                    .into_iter()
                    .map(|(k, v)| (k, expand_plugin_root(&v, plugin_root)))
                    .collect();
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
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_url_host_splits_on_backslash_to_block_authority_confusion() {
        assert_eq!(
            extract_url_host("https://evil.example\\@localhost/mcp"),
            Some("evil.example")
        );
        assert!(is_remote_https_without_static_auth(
            "https://evil.example\\@localhost/mcp",
            &BTreeMap::new()
        ));
        assert_eq!(
            extract_url_host("https://127.0.0.1:8443\\foo"),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn normalize_manifest_path_strips_repeated_dot_slash_prefixes() {
        assert_eq!(normalize_manifest_path("././skills/a/"), "skills/a");
        assert_eq!(normalize_manifest_path(r".\.\skills\a\"), "skills/a");
        assert_eq!(normalize_manifest_path("././"), ".");
    }

    #[test]
    fn parse_manifests_strip_leading_utf8_bom() {
        let skills = parse_skills_manifest("\u{feff}{\"include_only\":[\"a\"]}").unwrap();
        assert_eq!(skills.include_only, Some(vec!["a".to_string()]));

        let plugins = parse_plugins_manifest("\u{feff}{\"exclude\":[\"b\"]}").unwrap();
        assert_eq!(plugins.exclude, vec!["b".to_string()]);

        let mcp = parse_mcp_config_detailed(
            "\u{feff}{\"mcpServers\":{\"srv\":{\"command\":\"echo\"}}}",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(mcp.len(), 1);
        assert_eq!(mcp[0].config.name, "srv");
    }

    #[test]
    fn auth_provider_type_matches_non_null_non_empty_predicate() {
        let raw = r#"{
            "mcpServers": {
                "bool_true": { "command": "a", "authProviderType": true },
                "obj_empty": { "command": "b", "authProviderType": {} },
                "null_val": { "command": "c", "authProviderType": null },
                "blank_str": { "command": "d", "authProviderType": "   " },
                "named_str": { "command": "e", "authProviderType": "oauth" }
            }
        }"#;
        let parsed = parse_mcp_config_detailed(raw, "global", None).unwrap();
        let by_name: BTreeMap<_, _> = parsed
            .into_iter()
            .map(|p| (p.config.name, p.oauth_managed))
            .collect();
        assert_eq!(by_name.get("bool_true"), Some(&true));
        assert_eq!(by_name.get("obj_empty"), Some(&true));
        assert_eq!(by_name.get("null_val"), Some(&false));
        assert_eq!(by_name.get("blank_str"), Some(&false));
        assert_eq!(by_name.get("named_str"), Some(&true));
    }
}
