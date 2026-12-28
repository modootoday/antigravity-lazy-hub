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

fn default_decay_half_life_days() -> f64 {
    7.0
}

fn default_demote_after_idle_days() -> f64 {
    14.0
}

fn default_promote_score_threshold() -> f64 {
    3.0
}

fn default_bm25f_name() -> f64 {
    3.0
}

fn default_bm25f_tags() -> f64 {
    2.5
}

fn default_bm25f_summary() -> f64 {
    1.5
}

fn default_bm25f_args() -> f64 {
    1.0
}

fn default_rrf_k() -> u32 {
    60
}

fn default_max_result_chars() -> usize {
    16_384
}

fn default_oauth_callback_timeout_sec() -> u64 {
    120
}

fn default_oauth_refresh_skew_sec() -> u64 {
    60
}

fn default_cb_threshold() -> u32 {
    2
}

fn default_cb_cooldown_sec() -> u64 {
    1800
}

fn default_history_max_snapshots() -> usize {
    10
}

fn default_offload_ttl_hours() -> u64 {
    24
}

fn default_offload_max_bytes() -> u64 {
    52_428_800
}

fn default_telemetry_max_bytes() -> u64 {
    10_485_760
}

/// Canonical configuration matching `schemas/config.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgyLazyConfig {
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DiscoveryConfig>,
    pub pinning: PinningConfig,
    pub lua_policy: LuaPolicyConfig,
    pub mcp_proxy: McpProxyConfig,
    pub adapter: AdapterConfig,
    pub telemetry: TelemetryConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retrieval: Option<RetrievalConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_guard: Option<OutputGuardConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth_broker: Option<OAuthBrokerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_profile: Option<WorkspaceProfileConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageConfig>,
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
            retrieval: Some(RetrievalConfig::default()),
            output_guard: Some(OutputGuardConfig::default()),
            oauth_broker: Some(OAuthBrokerConfig::default()),
            workspace_profile: Some(WorkspaceProfileConfig::default()),
            storage: Some(StorageConfig::default()),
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

/// Lazy downstream MCP proxy limits and persistent indexing circuit-breaker settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct McpProxyConfig {
    pub idle_timeout_sec: u64,
    pub call_timeout_ms: u64,
    pub max_concurrent_servers: u32,
    #[serde(default)]
    pub ignore_servers: Vec<String>,
    #[serde(default = "default_cb_threshold")]
    pub circuit_breaker_threshold: u32,
    #[serde(default = "default_cb_cooldown_sec")]
    pub circuit_breaker_cooldown_sec: u64,
}

impl Default for McpProxyConfig {
    fn default() -> Self {
        Self {
            idle_timeout_sec: 300,
            call_timeout_ms: 30_000,
            max_concurrent_servers: 8,
            ignore_servers: Vec::new(),
            circuit_breaker_threshold: default_cb_threshold(),
            circuit_breaker_cooldown_sec: default_cb_cooldown_sec(),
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

/// Component-level official marketplace protection policy (zero-legacy replacement for
/// the removed boolean `whitelist_official_marketplace`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfficialMarketplacePolicy {
    All,
    #[default]
    CapabilitiesOnly,
    None,
}

impl OfficialMarketplacePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::CapabilitiesOnly => "capabilities_only",
            Self::None => "none",
        }
    }
}

/// Protection, official marketplace policy, direct skill vaulting, sub-plugin skill vaulting,
/// and reparse-point link vaulting settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdapterProtectionConfig {
    #[serde(default = "default_true")]
    pub protect_hooks_rules_agents: bool,
    #[serde(default)]
    pub official_marketplace_policy: OfficialMarketplacePolicy,
    #[serde(default = "default_true")]
    pub vault_direct_skills: bool,
    #[serde(default = "default_true")]
    pub vault_links: bool,
    #[serde(default = "default_true")]
    pub vault_plugin_skills: bool,
    #[serde(default = "default_true")]
    pub protect_executable_skills: bool,
    #[serde(default)]
    pub vault_plugin_skills_exclude: Vec<String>,
    #[serde(default = "default_true")]
    pub demote_plugin_rules: bool,
    #[serde(default)]
    pub demote_plugin_rules_exclude: Vec<String>,
    #[serde(default = "default_true")]
    pub proxy_plugin_mcp_servers: bool,
    #[serde(default)]
    pub proxy_plugin_mcp_exclude: Vec<String>,
    #[serde(default)]
    pub protected_plugins: Vec<String>,
    #[serde(default)]
    pub protected_servers: Vec<String>,
}

impl Default for AdapterProtectionConfig {
    fn default() -> Self {
        Self {
            protect_hooks_rules_agents: true,
            official_marketplace_policy: OfficialMarketplacePolicy::CapabilitiesOnly,
            vault_direct_skills: true,
            vault_links: true,
            vault_plugin_skills: true,
            protect_executable_skills: true,
            vault_plugin_skills_exclude: Vec::new(),
            demote_plugin_rules: true,
            demote_plugin_rules_exclude: Vec::new(),
            proxy_plugin_mcp_servers: true,
            proxy_plugin_mcp_exclude: Vec::new(),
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

/// Telemetry, exponential-decay LFU, and token-inversion detection settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelemetryConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    pub baseline_turns: u64,
    pub min_net_savings_ratio: f64,
    #[serde(default = "default_promote_after_searches")]
    pub promote_after_searches: u64,
    #[serde(default = "default_decay_half_life_days")]
    pub decay_half_life_days: f64,
    #[serde(default = "default_demote_after_idle_days")]
    pub demote_after_idle_days: f64,
    #[serde(default = "default_promote_score_threshold")]
    pub promote_score_threshold: f64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: None,
            baseline_turns: 5,
            min_net_savings_ratio: 0.3,
            promote_after_searches: default_promote_after_searches(),
            decay_half_life_days: default_decay_half_life_days(),
            demote_after_idle_days: default_demote_after_idle_days(),
            promote_score_threshold: default_promote_score_threshold(),
        }
    }
}

/// Field weights for pre-indexed BM25F hybrid retrieval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Bm25fWeights {
    #[serde(default = "default_bm25f_name")]
    pub name: f64,
    #[serde(default = "default_bm25f_tags")]
    pub tags: f64,
    #[serde(default = "default_bm25f_summary")]
    pub summary: f64,
    #[serde(default = "default_bm25f_args")]
    pub args: f64,
}

impl Default for Bm25fWeights {
    fn default() -> Self {
        Self {
            name: default_bm25f_name(),
            tags: default_bm25f_tags(),
            summary: default_bm25f_summary(),
            args: default_bm25f_args(),
        }
    }
}

/// Pure-Rust hybrid retrieval (`BM25F` + TDWA dense vectors + `RRF`) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetrievalConfig {
    #[serde(default)]
    pub bm25f_weights: Bm25fWeights,
    #[serde(default = "default_rrf_k")]
    pub rrf_k: u32,
    #[serde(default = "default_true")]
    pub enable_synonyms: bool,
    #[serde(default = "default_true")]
    pub enable_semantic_rrf: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embeddings_path: Option<String>,
}

impl Default for RetrievalConfig {
    fn default() -> Self {
        Self {
            bm25f_weights: Bm25fWeights::default(),
            rrf_k: default_rrf_k(),
            enable_synonyms: true,
            enable_semantic_rrf: true,
            embeddings_path: None,
        }
    }
}

/// `OutputGuard` projection, truncation, and offloading settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OutputGuardConfig {
    #[serde(default = "default_max_result_chars")]
    pub default_max_result_chars: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offload_dir: Option<String>,
}

impl Default for OutputGuardConfig {
    fn default() -> Self {
        Self {
            default_max_result_chars: default_max_result_chars(),
            offload_dir: None,
        }
    }
}

/// Pure-Rust OAuth 2.1 + PKCE broker settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OAuthBrokerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_oauth_callback_timeout_sec")]
    pub callback_timeout_sec: u64,
    #[serde(default = "default_oauth_refresh_skew_sec")]
    pub refresh_skew_sec: u64,
}

impl Default for OAuthBrokerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            callback_timeout_sec: default_oauth_callback_timeout_sec(),
            refresh_skew_sec: default_oauth_refresh_skew_sec(),
        }
    }
}

/// Workspace-marker Lua domain profile detection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WorkspaceProfileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default = "default_true")]
    pub auto_detect: bool,
}

impl Default for WorkspaceProfileConfig {
    fn default() -> Self {
        Self {
            active_profile: None,
            auto_detect: true,
        }
    }
}

/// Storage lifecycle retention and compaction settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    #[serde(default = "default_history_max_snapshots")]
    pub history_max_snapshots: usize,
    #[serde(default = "default_offload_ttl_hours")]
    pub offload_ttl_hours: u64,
    #[serde(default = "default_offload_max_bytes")]
    pub offload_max_bytes: u64,
    #[serde(default = "default_telemetry_max_bytes")]
    pub telemetry_max_bytes: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            history_max_snapshots: default_history_max_snapshots(),
            offload_ttl_hours: default_offload_ttl_hours(),
            offload_max_bytes: default_offload_max_bytes(),
            telemetry_max_bytes: default_telemetry_max_bytes(),
        }
    }
}
