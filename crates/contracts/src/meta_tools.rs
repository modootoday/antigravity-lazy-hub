use crate::catalog::{CatalogItemKind, PinTier};
use crate::error::ErrorEnvelope;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_FIND_QUERY_LEN: usize = 256;
pub const DEFAULT_FIND_LIMIT: u32 = 5;
pub const MAX_FIND_LIMIT: u32 = 20;
pub const MAX_SUMMARY_CHARS: usize = 200;
pub const MIN_INSPECT_MAX_CHARS: usize = 256;
pub const DEFAULT_INSPECT_MAX_CHARS: usize = 8192;
pub const MAX_INSPECT_MAX_CHARS: usize = 32768;
pub const MIN_CALL_TIMEOUT_MS: u64 = 100;
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 30_000;
pub const MAX_CALL_TIMEOUT_MS: u64 = 300_000;
pub const MAX_META_TOOL_TOKENS: u64 = 400;

fn default_find_limit() -> u32 {
    DEFAULT_FIND_LIMIT
}

fn default_inspect_max_chars() -> usize {
    DEFAULT_INSPECT_MAX_CHARS
}

fn default_call_timeout_ms() -> u64 {
    DEFAULT_CALL_TIMEOUT_MS
}

/// Filter selector for `lazy_find`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LazyFindKind {
    #[default]
    All,
    Skill,
    McpTool,
}

/// Input payload matching `schemas/meta-tools.schema.json#/$defs/lazyFindInput`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyFindInput {
    pub query: String,
    #[serde(default)]
    pub kind: LazyFindKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default = "default_find_limit")]
    pub limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Single ranked search hit matching `schemas/meta-tools.schema.json#/$defs/lazyFindResultItem`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyFindResultItem {
    pub id: String,
    pub kind: CatalogItemKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub summary: String,
    pub tier: PinTier,
    pub score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<u64>,
}

/// Output payload matching `schemas/meta-tools.schema.json#/$defs/lazyFindOutput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyFindOutput {
    pub items: Vec<LazyFindResultItem>,
    pub total: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Input payload matching `schemas/meta-tools.schema.json#/$defs/lazyInspectInput`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyInspectInput {
    pub id: String,
    #[serde(default)]
    pub include_examples: bool,
    #[serde(default = "default_inspect_max_chars")]
    pub max_chars: usize,
}

/// Output payload matching `schemas/meta-tools.schema.json#/$defs/lazyInspectOutput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyInspectOutput {
    pub id: String,
    pub kind: CatalogItemKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<String>>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<u64>,
}

/// Input payload matching `schemas/meta-tools.schema.json#/$defs/lazyCallInput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyCallInput {
    pub id: String,
    pub arguments: Map<String, Value>,
    #[serde(default = "default_call_timeout_ms")]
    pub timeout_ms: u64,
}

/// Structured content returned by `lazy_call` when `kind == "skill"` and `ok == true`.
/// Matches `schemas/meta-tools.schema.json#/$defs/skillCallContent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillCallContent {
    pub instructions: String,
    pub references: Vec<String>,
    pub arguments: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Output payload matching `schemas/meta-tools.schema.json#/$defs/lazyCallOutput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LazyCallOutput {
    pub ok: bool,
    pub id: String,
    pub kind: CatalogItemKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorEnvelope>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawned_cold: Option<bool>,
}

impl LazyCallOutput {
    /// Construct a successful `lazy_call` output for `kind: "skill"`.
    /// Always sets `spawned_cold: Some(false)` because skills never spawn MCP processes.
    pub fn skill_ok(id: impl Into<String>, content: SkillCallContent, latency_ms: u64) -> Self {
        let value = serde_json::to_value(content).unwrap_or(Value::Null);
        Self {
            ok: true,
            id: id.into(),
            kind: CatalogItemKind::Skill,
            content: Some(value),
            error: None,
            latency_ms,
            spawned_cold: Some(false),
        }
    }

    /// Construct a successful `lazy_call` output for `kind: "mcp_tool"`.
    pub fn mcp_ok(
        id: impl Into<String>,
        content: Value,
        latency_ms: u64,
        spawned_cold: bool,
    ) -> Self {
        Self {
            ok: true,
            id: id.into(),
            kind: CatalogItemKind::McpTool,
            content: Some(content),
            error: None,
            latency_ms,
            spawned_cold: Some(spawned_cold),
        }
    }

    /// Construct a failed `lazy_call` output with a canonical `ErrorEnvelope`.
    pub fn failure(
        id: impl Into<String>,
        kind: CatalogItemKind,
        error: ErrorEnvelope,
        latency_ms: u64,
        spawned_cold: Option<bool>,
    ) -> Self {
        Self {
            ok: false,
            id: id.into(),
            kind,
            content: None,
            error: Some(error),
            latency_ms,
            spawned_cold,
        }
    }
}
