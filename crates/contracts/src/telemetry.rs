use crate::catalog::CatalogItemKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;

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
