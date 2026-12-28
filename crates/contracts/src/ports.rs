use crate::catalog::{
    CatalogItem, McpServerConfig, McpToolDescriptor, PinTier, PolicyContext, PolicyItemView,
    SkillDescriptor,
};
use crate::error::{AgyLazyError, ErrorCode};
use crate::meta_tools::{LazyFindInput, LazyFindOutput};
use crate::snapshot::{
    ManagedInventory, ProjectionPlan, SnapshotManifest, SnapshotSummary, SyncDryRunReport,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Discovered skills, downstream MCP servers, and cached MCP tool descriptors.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiscoveryBundle {
    pub skills: Vec<SkillDescriptor>,
    pub servers: Vec<McpServerConfig>,
    pub mcp_tools: Vec<McpToolDescriptor>,
}

/// Result summary produced by live MCP `tools/list` indexing (`agy-lazy index`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSummary {
    pub probed_servers: usize,
    pub skipped_fresh: usize,
    #[serde(default)]
    pub skipped_ignored: usize,
    #[serde(default)]
    pub skipped_circuit_open: usize,
    pub discovered_tools: usize,
    pub failed_servers: Vec<String>,
}

/// Result returned by a downstream MCP tool invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallOutcome {
    pub content: Value,
    pub latency_ms: u64,
    pub spawned_cold: bool,
    #[serde(default)]
    pub is_error: bool,
}

/// Recorded usage event fed to the telemetry calculator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TelemetryEvent {
    Find {
        timestamp: DateTime<Utc>,
        query: String,
        returned_ids: Vec<String>,
        estimated_tokens: u64,
    },
    Inspect {
        timestamp: DateTime<Utc>,
        id: String,
        estimated_tokens: u64,
    },
    Call {
        timestamp: DateTime<Utc>,
        id: String,
        latency_ms: u64,
        spawned_cold: bool,
        ok: bool,
    },
}

/// Port for discovering Antigravity skills and MCP server configurations.
#[async_trait]
pub trait CatalogDiscoveryPort: Send + Sync {
    async fn discover(&self) -> Result<DiscoveryBundle, AgyLazyError>;
}

/// Port for indexing and searching the unified skill + MCP tool catalog.
pub trait CatalogIndexPort: Send + Sync {
    fn upsert(&mut self, item: CatalogItem);
    fn get(&self, id: &str) -> Option<CatalogItem>;
    fn search(&self, input: &LazyFindInput) -> LazyFindOutput;
    fn all(&self) -> Vec<CatalogItem>;
}

/// Port for classifying catalog items into `pinned`, `lazy`, or `excluded`.
pub trait PolicyEnginePort: Send + Sync {
    fn classify(&self, item: &PolicyItemView, ctx: &PolicyContext) -> PinTier;
}

/// Port for lazily spawning and invoking downstream MCP servers.
#[async_trait]
pub trait McpTransportPort: Send + Sync {
    async fn list_tools(
        &self,
        server: &McpServerConfig,
        timeout_ms: u64,
    ) -> Result<Vec<McpToolDescriptor>, AgyLazyError>;

    async fn call_tool(
        &self,
        server: &McpServerConfig,
        tool_name: &str,
        arguments: Value,
        timeout_ms: u64,
        cwd: Option<&std::path::Path>,
    ) -> Result<McpCallOutcome, AgyLazyError>;

    async fn shutdown_idle(&self) -> usize;
    async fn shutdown_all(&self);
}

/// Port for non-destructive Antigravity projection (`sync`), preview (`dry_run_sync`), and rollback (`restore`).
pub trait AdapterProjectionPort: Send + Sync {
    fn sync(&self, plan: &ProjectionPlan) -> Result<SnapshotManifest, AgyLazyError>;
    fn dry_run_sync(&self, plan: &ProjectionPlan) -> Result<SyncDryRunReport, AgyLazyError>;
    fn load_inventory(&self) -> Result<Option<ManagedInventory>, AgyLazyError>;
    fn restore(&self) -> Result<SnapshotManifest, AgyLazyError>;
    fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>, AgyLazyError>;
    fn restore_snapshot(&self, snapshot_id: &str) -> Result<SnapshotManifest, AgyLazyError>;
}

/// Port for persisting and reading telemetry usage events.
pub trait TelemetrySinkPort: Send + Sync {
    fn record_event(&self, event: &TelemetryEvent) -> Result<(), AgyLazyError>;
    fn load_events(&self) -> Result<Vec<TelemetryEvent>, AgyLazyError>;
}

/// No-op telemetry sink used when `telemetry.enabled = false`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetrySink;

impl TelemetrySinkPort for NoopTelemetrySink {
    fn record_event(&self, _event: &TelemetryEvent) -> Result<(), AgyLazyError> {
        Ok(())
    }

    fn load_events(&self) -> Result<Vec<TelemetryEvent>, AgyLazyError> {
        Ok(Vec::new())
    }
}

/// Port for listing and reading companion files belonging to a skill (vaulted or on disk).
pub trait SkillResourcePort: Send + Sync {
    fn read_skill_resource(&self, skill_id: &str, rel_path: &str) -> Result<Vec<u8>, AgyLazyError>;
    fn list_skill_resources(&self, skill_id: &str) -> Vec<String>;
}

/// Default no-op implementation when no skill companion resources are mounted.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSkillResourcePort;

impl SkillResourcePort for NoopSkillResourcePort {
    fn read_skill_resource(&self, skill_id: &str, rel_path: &str) -> Result<Vec<u8>, AgyLazyError> {
        Err(AgyLazyError::new(
            ErrorCode::RouterNotFound,
            format!("resource '{rel_path}' not found for skill '{skill_id}'"),
        ))
    }

    fn list_skill_resources(&self, _skill_id: &str) -> Vec<String> {
        Vec::new()
    }
}
