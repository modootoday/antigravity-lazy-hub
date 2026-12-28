use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Unified conservative upper-bound token estimator: `ceil(utf8_bytes / 3.5)`.
pub fn estimate_tokens_conservative(text: &str) -> u64 {
    ((text.len() as u64).saturating_mul(10)).div_ceil(35)
}

/// Kind of indexed catalog entry matching `schemas/meta-tools.schema.json#/$defs/itemKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogItemKind {
    Skill,
    McpTool,
}

impl CatalogItemKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::McpTool => "mcp_tool",
        }
    }
}

/// Three-tier hybrid exposure classification matching `schemas/meta-tools.schema.json#/$defs/pinTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinTier {
    Pinned,
    Lazy,
    Excluded,
}

impl PinTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Lazy => "lazy",
            Self::Excluded => "excluded",
        }
    }
}

/// Cache visibility scope advertised by downstream MCP `tools/list` metadata (MCP 2025/2026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheScope {
    Public,
    Private,
    None,
    Session,
}

impl CacheScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::None => "none",
            Self::Session => "session",
        }
    }
}

/// Optional caching hints returned at page-level or per-tool-level in MCP `tools/list`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCacheMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_scope: Option<CacheScope>,
}

/// Supported downstream MCP transports (legacy HTTP+SSE is intentionally unsupported).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum McpTransportKind {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    StreamableHttp {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

/// Declarative downstream MCP server descriptor discovered from Antigravity configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub name: String,
    pub transport: McpTransportKind,
    #[serde(default)]
    pub source: String,
}

/// Pure descriptor for an indexed `SKILL.md` runbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillDescriptor {
    pub id: String,
    pub name: String,
    pub source: String,
    pub summary: String,
    pub description: String,
    pub body: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub estimated_tokens: u64,
}

/// Pure descriptor for an indexed downstream MCP tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub id: String,
    pub server_name: String,
    pub name: String,
    pub source: String,
    pub summary: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub estimated_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_scope: Option<CacheScope>,
}

/// Unified catalog item stored in the registry and evaluated by the pinning/policy engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogItem {
    pub id: String,
    pub kind: CatalogItemKind,
    pub name: String,
    pub source: String,
    pub summary: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_body: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub tier: PinTier,
    pub estimated_tokens: u64,
    #[serde(default)]
    pub search_hits: u64,
}

impl CatalogItem {
    pub fn from_skill(skill: SkillDescriptor, tier: PinTier) -> Self {
        Self {
            id: skill.id,
            kind: CatalogItemKind::Skill,
            name: skill.name,
            source: skill.source,
            summary: skill.summary,
            description: skill.description,
            server_name: None,
            input_schema: None,
            skill_body: Some(skill.body),
            references: skill.references,
            tags: skill.tags,
            tier,
            estimated_tokens: skill.estimated_tokens,
            search_hits: 0,
        }
    }

    pub fn from_mcp_tool(tool: McpToolDescriptor, tier: PinTier) -> Self {
        Self {
            id: tool.id,
            kind: CatalogItemKind::McpTool,
            name: tool.name,
            source: tool.source,
            summary: tool.summary,
            description: tool.description,
            server_name: Some(tool.server_name),
            input_schema: Some(tool.input_schema),
            skill_body: None,
            references: Vec::new(),
            tags: tool.tags,
            tier,
            estimated_tokens: tool.estimated_tokens,
            search_hits: 0,
        }
    }

    pub fn to_policy_view(&self) -> PolicyItemView {
        PolicyItemView {
            id: self.id.clone(),
            kind: self.kind,
            name: self.name.clone(),
            source: self.source.clone(),
            estimated_tokens: self.estimated_tokens,
            search_hits: self.search_hits,
        }
    }
}

/// Read-only `item` table passed to Lua `classify(item, ctx)` per canonical policy contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyItemView {
    pub id: String,
    pub kind: CatalogItemKind,
    pub name: String,
    pub source: String,
    pub estimated_tokens: u64,
    pub search_hits: u64,
}

/// Read-only `ctx` table passed to Lua `classify(item, ctx)` per canonical policy contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyContext {
    pub pinned_tokens_used: u64,
    pub max_pinned_tokens: u64,
    pub promote_after_searches: u64,
    pub baseline_turns: u64,
    #[serde(default)]
    pub workspace_markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
}
