#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Shared Kernel for `agy-lazy`.
//!
//! Pure domain types, canonical `AGY_LAZY_*` error codes, schema-aligned DTOs,
//! and Hexagonal Port traits. Contains zero workspace dependencies and performs
//! zero filesystem, network, subprocess, or environment I/O.

pub mod auth;
pub mod catalog;
pub mod config;
pub mod error;
pub mod meta_tools;
pub mod ports;
pub mod snapshot;
pub mod telemetry;

pub use auth::AuthServerStatus;
pub use catalog::{
    estimate_tokens_conservative, CacheScope, CatalogItem, CatalogItemKind, McpCacheMetadata,
    McpServerConfig, McpToolDescriptor, McpTransportKind, PinTier, PolicyContext, PolicyItemView,
    SkillDescriptor,
};
pub use config::{
    AdapterConfig, AdapterMode, AdapterProtectionConfig, AgyLazyConfig, Bm25fWeights,
    DefaultPinTier, DiscoveryConfig, LuaPolicyConfig, McpProxyConfig, OAuthBrokerConfig,
    OfficialMarketplacePolicy, OutputGuardConfig, PinningConfig, RetrievalConfig, StorageConfig,
    TelemetryConfig, WorkspaceProfileConfig, CONFIG_SCHEMA_VERSION,
};
pub use error::{AgyLazyError, ErrorCode, ErrorEnvelope};
pub use meta_tools::{
    LazyCallInput, LazyCallOutput, LazyFindInput, LazyFindKind, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, SkillCallContent, DEFAULT_CALL_TIMEOUT_MS,
    DEFAULT_FIND_LIMIT, DEFAULT_INSPECT_MAX_CHARS, DEFAULT_MAX_RESULT_CHARS, MAX_CALL_TIMEOUT_MS,
    MAX_FIND_LIMIT, MAX_FIND_QUERY_LEN, MAX_INSPECT_MAX_CHARS, MAX_MAX_RESULT_CHARS,
    MAX_META_TOOL_TOKENS, MAX_SELECT_PATHS, MAX_SUMMARY_CHARS, MIN_CALL_TIMEOUT_MS,
    MIN_INSPECT_MAX_CHARS, MIN_MAX_RESULT_CHARS,
};
pub use ports::{
    AdapterProjectionPort, CatalogDiscoveryPort, CatalogIndexPort, DiscoveryBundle, IndexSummary,
    McpCallOutcome, McpTransportPort, NoopSkillResourcePort, NoopTelemetrySink, PolicyEnginePort,
    SkillResourcePort, TelemetryEvent, TelemetrySinkPort,
};
pub use snapshot::{
    validate_snapshot_id, ManagedInventory, PluginCapabilitySummary, PluginMcpProxyTarget,
    PluginRuleDemoteTarget, PluginSkillVaultTarget, ProjectionPlan, ProjectionScope,
    ProtectedPluginRecord, ProtectionReason, SnapshotEntry, SnapshotManifest, SnapshotSummary,
    SyncDryRunReport, VaultLinkEntry, VaultLinkKind, VaultSnapshotEntry, VaultedSkillEntry,
    WhitelistedServerRecord, INVENTORY_SCHEMA_VERSION, SNAPSHOT_MANIFEST_VERSION,
};
pub use telemetry::{
    ApplyTiming, KvCacheCostAnalysis, OptimizationAction, OptimizationPlan,
    OptimizationRecommendation, PinCandidate, PromptAuditReport, PromptBudgetBreakdown,
    ServerHealthEntry, TelemetryBreakdown, TelemetryReport, TokenHogCategory, TokenHogEntry,
    AUDIT_REPORT_SCHEMA_VERSION, OPTIMIZATION_PLAN_SCHEMA_VERSION, TELEMETRY_SCHEMA_VERSION,
};
