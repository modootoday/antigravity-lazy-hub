use crate::catalog::{CatalogItemKind, PinTier};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;
pub const OPTIMIZATION_PLAN_SCHEMA_VERSION: u32 = 1;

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
