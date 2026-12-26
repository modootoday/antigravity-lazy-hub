use serde::{Deserialize, Serialize};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_schema_cache_ttl_sec() -> u64 {
    3600
}

fn default_max_meta_tool_tokens() -> u64 {
    400
}

fn default_promote_after_searches() -> u64 {
    3
}

/// Canonical configuration matching `schemas/config.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyLazyConfig {
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DiscoveryConfig>,
    pub pinning: PinningConfig,
    pub lua_policy: LuaPolicyConfig,
    pub mcp_proxy: McpProxyConfig,
    pub adapter: AdapterConfig,
    pub telemetry: TelemetryConfig,
}

impl Default for AgyLazyConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            discovery: Some(DiscoveryConfig::default()),
            pinning: PinningConfig::default(),
            lua_policy: LuaPolicyConfig::default(),
            mcp_proxy: McpProxyConfig::default(),
            adapter: AdapterConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

/// Discovery source settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default = "default_true")]
    pub include_workspace: bool,
    #[serde(default = "default_true")]
    pub include_global: bool,
    #[serde(default)]
    pub extra_skill_dirs: Vec<String>,
    #[serde(default)]
    pub extra_mcp_configs: Vec<String>,
    #[serde(default = "default_schema_cache_ttl_sec")]
    pub schema_cache_ttl_sec: u64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            include_workspace: true,
            include_global: true,
            extra_skill_dirs: Vec::new(),
            extra_mcp_configs: Vec::new(),
            schema_cache_ttl_sec: default_schema_cache_ttl_sec(),
        }
    }
}

/// Allowed default tier in `pinning.default_tier`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultPinTier {
    #[default]
    Lazy,
    Excluded,
}

/// Three-tier pinning budget settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinningConfig {
    pub default_tier: DefaultPinTier,
    pub pinned: Vec<String>,
    pub excluded: Vec<String>,
    pub max_pinned_tokens: u64,
    #[serde(default = "default_max_meta_tool_tokens")]
    pub max_meta_tool_tokens: u64,
}

impl Default for PinningConfig {
    fn default() -> Self {
        Self {
            default_tier: DefaultPinTier::Lazy,
            pinned: Vec::new(),
            excluded: Vec::new(),
            max_pinned_tokens: 2000,
            max_meta_tool_tokens: default_max_meta_tool_tokens(),
        }
    }
}

/// Sandboxed Lua 5.4 policy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaPolicyConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_path: Option<String>,
    pub instruction_limit: u64,
    pub memory_limit_bytes: u64,
}

impl Default for LuaPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            script_path: None,
            instruction_limit: 100_000,
            memory_limit_bytes: 4_194_304,
        }
    }
}

/// Lazy downstream MCP proxy limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpProxyConfig {
    pub idle_timeout_sec: u64,
    pub call_timeout_ms: u64,
    pub max_concurrent_servers: u32,
}

impl Default for McpProxyConfig {
    fn default() -> Self {
        Self {
            idle_timeout_sec: 300,
            call_timeout_ms: 30_000,
            max_concurrent_servers: 8,
        }
    }
}

/// Fixed Antigravity adapter mode (`const: "projection"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterMode {
    #[default]
    Projection,
}

/// Protection, official marketplace whitelist, and direct skill vaulting settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterProtectionConfig {
    #[serde(default = "default_true")]
    pub protect_hooks_rules_agents: bool,
    #[serde(default = "default_true")]
    pub whitelist_official_marketplace: bool,
    #[serde(default = "default_true")]
    pub vault_direct_skills: bool,
    #[serde(default)]
    pub protected_plugins: Vec<String>,
    #[serde(default)]
    pub protected_servers: Vec<String>,
}

impl Default for AdapterProtectionConfig {
    fn default() -> Self {
        Self {
            protect_hooks_rules_agents: true,
            whitelist_official_marketplace: true,
            vault_direct_skills: true,
            protected_plugins: Vec::new(),
            protected_servers: Vec::new(),
        }
    }
}

/// Non-destructive Antigravity projection adapter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterConfig {
    pub mode: AdapterMode,
    pub snapshot_dir: String,
    #[serde(default = "default_true")]
    pub verify_checksums_on_restore: bool,
    #[serde(default)]
    pub protection: AdapterProtectionConfig,
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            mode: AdapterMode::Projection,
            snapshot_dir: ".agy-lazy/snapshots".to_string(),
            verify_checksums_on_restore: true,
            protection: AdapterProtectionConfig::default(),
        }
    }
}

/// Telemetry & token-inversion detection settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    pub baseline_turns: u64,
    pub min_net_savings_ratio: f64,
    #[serde(default = "default_promote_after_searches")]
    pub promote_after_searches: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: None,
            baseline_turns: 5,
            min_net_savings_ratio: 0.3,
            promote_after_searches: default_promote_after_searches(),
        }
    }
}
