use crate::catalog::{CatalogItemKind, PinTier};
use crate::snapshot::ProjectionScope;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;
pub const OPTIMIZATION_PLAN_SCHEMA_VERSION: u32 = 1;
pub const AUDIT_REPORT_SCHEMA_VERSION: u32 = 1;

/// Detailed token accounting breakdown inside a telemetry report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryBreakdown {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_tokens_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta_tool_tokens_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_turn_tokens_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lazy_loaded_tokens_total: Option<u64>,
}

/// Frequently searched `lazy` item recommended for promotion to `pinned`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinCandidate {
    pub id: String,
    pub kind: CatalogItemKind,
    pub search_hits: u64,
    pub estimated_tokens: u64,
    pub reason: String,
}

/// Canonical telemetry report matching `schemas/telemetry-report.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryReport {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub turns: u64,
    pub baseline_static_tokens: u64,
    pub hybrid_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakdown: Option<TelemetryBreakdown>,
    pub net_savings_tokens: i64,
    pub net_savings_ratio: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub break_even_turn: Option<u64>,
    pub inversion_detected: bool,
    pub pin_candidates: Vec<PinCandidate>,
}

/// Action proposed by the Exponential-Decay LFU optimization loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationAction {
    Promote,
    Demote,
}

impl OptimizationAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::Demote => "demote",
        }
    }
}

/// Fixed application timing (`const: "session_boundary"`) preserving Prompt Caching prefixes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyTiming {
    #[default]
    SessionBoundary,
}

impl ApplyTiming {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionBoundary => "session_boundary",
        }
    }
}

/// Single promotion or demotion recommendation matching
/// `schemas/optimization-plan.schema.json#/$defs/optimizationRecommendation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationRecommendation {
    pub id: String,
    pub kind: CatalogItemKind,
    pub action: OptimizationAction,
    pub current_tier: PinTier,
    pub target_tier: PinTier,
    pub decayed_score: f64,
    pub raw_hits: u64,
    pub call_count: u64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub idle_days: Option<f64>,
    pub estimated_tokens: u64,
    pub estimated_savings_delta_tokens: i64,
    pub reason: String,
}

/// Session-boundary-only Exponential-Decay LFU optimization plan matching
/// `schemas/optimization-plan.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationPlan {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub half_life_days: f64,
    pub demote_after_idle_days: f64,
    pub promote_score_threshold: f64,
    pub apply_timing: ApplyTiming,
    pub current_pinned_tokens: u64,
    pub projected_pinned_tokens: u64,
    pub max_pinned_tokens: u64,
    pub inversion_detected: bool,
    pub baseline_net_savings_ratio: f64,
    pub recommendations: Vec<OptimizationRecommendation>,
}

/// Real per-turn Antigravity system-prompt token breakdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptBudgetBreakdown {
    pub mcp_schema_tokens: u64,
    pub skill_index_tokens: u64,
    pub rules_tokens: u64,
    pub meta_tool_tokens: u64,
    pub total_tokens: u64,
}

/// Multi-turn KV-Cache-adjusted effective token cost analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvCacheCostAnalysis {
    pub cache_read_discount: f64,
    pub eager_effective_tokens: u64,
    pub dynamic_tools_mutation_effective_tokens: u64,
    pub agy_lazy_effective_tokens: u64,
    pub savings_vs_eager_ratio: f64,
    pub savings_vs_dynamic_mutation_ratio: f64,
}

/// Category of a remaining system-prompt token hog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenHogCategory {
    PluginSkills,
    PluginRules,
    McpServer,
    DirectSkill,
}

/// Ranked entry identifying a top remaining per-turn system-prompt token consumer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenHogEntry {
    pub category: TokenHogCategory,
    pub name: String,
    pub item_count: usize,
    pub tokens_per_turn: u64,
    pub note: String,
}

/// Secret-free indexing health / circuit-breaker entry for a downstream MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHealthEntry {
    pub server_name: String,
    pub consecutive_failures: u32,
    pub circuit_open: bool,
    #[serde(default)]
    pub open_until_unix_ms: Option<u64>,
    pub last_error: String,
    pub last_failure_unix_ms: u64,
}

/// Canonical prompt & KV-Cache audit report matching `schemas/audit-report.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptAuditReport {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub scope: ProjectionScope,
    pub turns: u64,
    pub before_per_turn: PromptBudgetBreakdown,
    pub after_per_turn: PromptBudgetBreakdown,
    pub saved_per_turn: i64,
    pub net_savings_ratio: f64,
    pub kv_cache_cost: KvCacheCostAnalysis,
    pub top_remaining_hogs: Vec<TokenHogEntry>,
    pub unhealthy_servers: Vec<ServerHealthEntry>,
    pub warnings: Vec<String>,
}
