#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Shared Kernel for `agy-lazy`.
//!
//! Pure domain types, canonical `AGY_LAZY_*` error codes, schema-aligned DTOs,
//! and Hexagonal Port traits. Contains zero workspace dependencies and performs
//! zero filesystem, network, subprocess, or environment I/O.

pub mod catalog;
pub mod config;
pub mod error;
pub mod meta_tools;
pub mod ports;
pub mod snapshot;
pub mod telemetry;

pub use catalog::{
    CatalogItem, CatalogItemKind, McpServerConfig, McpToolDescriptor, McpTransportKind, PinTier,
    PolicyContext, PolicyItemView, SkillDescriptor,
};
pub use config::{
    AdapterConfig, AdapterMode, AdapterProtectionConfig, AgyLazyConfig, DefaultPinTier,
    DiscoveryConfig, LuaPolicyConfig, McpProxyConfig, PinningConfig, TelemetryConfig,
    CONFIG_SCHEMA_VERSION,
};
pub use error::{AgyLazyError, ErrorCode, ErrorEnvelope};
pub use meta_tools::{
    LazyCallInput, LazyCallOutput, LazyFindInput, LazyFindKind, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, SkillCallContent, DEFAULT_CALL_TIMEOUT_MS,
    DEFAULT_FIND_LIMIT, DEFAULT_INSPECT_MAX_CHARS, MAX_CALL_TIMEOUT_MS, MAX_FIND_LIMIT,
    MAX_FIND_QUERY_LEN, MAX_INSPECT_MAX_CHARS, MAX_META_TOOL_TOKENS, MAX_SUMMARY_CHARS,
    MIN_CALL_TIMEOUT_MS, MIN_INSPECT_MAX_CHARS,
};
pub use ports::{
    AdapterProjectionPort, CatalogDiscoveryPort, CatalogIndexPort, DiscoveryBundle, IndexSummary,
    McpCallOutcome, McpTransportPort, PolicyEnginePort, TelemetryEvent, TelemetrySinkPort,
};
pub use snapshot::{
    ManagedInventory, PluginCapabilitySummary, ProjectionPlan, ProjectionScope,
    ProtectedPluginRecord, ProtectionReason, SnapshotEntry, SnapshotManifest, SyncDryRunReport,
    VaultSnapshotEntry, VaultedSkillEntry, WhitelistedServerRecord, INVENTORY_SCHEMA_VERSION,
    SNAPSHOT_MANIFEST_VERSION,
};
pub use telemetry::{PinCandidate, TelemetryBreakdown, TelemetryReport, TELEMETRY_SCHEMA_VERSION};
