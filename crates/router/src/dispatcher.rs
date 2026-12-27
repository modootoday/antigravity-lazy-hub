use crate::definitions::{
    meta_tool_definitions, McpToolDefinition, META_TOOL_CALL, META_TOOL_FIND, META_TOOL_INSPECT,
};
use agy_lazy_contracts::{
    AgyLazyError, CatalogIndexPort, CatalogItemKind, ErrorCode, ErrorEnvelope, LazyCallInput,
    LazyCallOutput, LazyFindInput, LazyFindOutput, LazyInspectInput, LazyInspectOutput,
    McpServerConfig, McpTransportPort, PinTier, SkillCallContent, TelemetryEvent,
    TelemetrySinkPort, MAX_CALL_TIMEOUT_MS, MAX_FIND_LIMIT, MAX_FIND_QUERY_LEN,
    MAX_INSPECT_MAX_CHARS, MAX_SUMMARY_CHARS, MIN_CALL_TIMEOUT_MS, MIN_INSPECT_MAX_CHARS,
};
use chrono::Utc;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Orchestrates the 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call`)
/// against injected Hexagonal Ports without directly performing I/O.
pub struct MetaToolRouter {
    catalog: Arc<dyn CatalogIndexPort>,
    transport: Arc<dyn McpTransportPort>,
    telemetry: Arc<dyn TelemetrySinkPort>,
    servers: RwLock<BTreeMap<String, McpServerConfig>>,
    default_call_timeout_ms: u64,
}

impl MetaToolRouter {
    pub fn new(
        catalog: Arc<dyn CatalogIndexPort>,
        transport: Arc<dyn McpTransportPort>,
        telemetry: Arc<dyn TelemetrySinkPort>,
        servers: Vec<McpServerConfig>,
        default_call_timeout_ms: u64,
    ) -> Self {
        let mut server_map = BTreeMap::new();
        for server in servers {
            server_map.insert(server.name.clone(), server);
        }
        Self {
            catalog,
            transport,
            telemetry,
            servers: RwLock::new(server_map),
            default_call_timeout_ms,
        }
    }

    pub fn register_server(&self, server: McpServerConfig) {
        if let Ok(mut guard) = self.servers.write() {
            guard.insert(server.name.clone(), server);
        }
    }

    pub fn list_tools(&self) -> Vec<McpToolDefinition> {
        meta_tool_definitions()
    }

    /// Executes `lazy_find` via the catalog index and records a search telemetry event.
    pub fn find(&self, input: LazyFindInput) -> Result<LazyFindOutput, AgyLazyError> {
        validate_find_input(&input)?;

        let mut output = self.catalog.search(&input);
        let before = output.items.len();
        output.items.retain(|item| item.tier != PinTier::Excluded);
        let removed = before.saturating_sub(output.items.len());
        if removed > 0 {
            output.total = output.total.saturating_sub(removed);
        }
        for item in &mut output.items {
            item.summary = truncate_chars(&item.summary, MAX_SUMMARY_CHARS).0;
        }

        let estimated_tokens = output
            .items
            .iter()
            .map(|item| {
                item.estimated_tokens
                    .unwrap_or_else(|| estimate_str_tokens(&item.summary))
            })
            .sum();
        let returned_ids = output.items.iter().map(|i| i.id.clone()).collect();

        let event = TelemetryEvent::Find {
            timestamp: Utc::now(),
            query: input.query,
            returned_ids,
            estimated_tokens,
        };
        if let Err(err) = self.telemetry.record_event(&event) {
            tracing::warn!(error = %err, "failed to record lazy_find telemetry");
        }

        Ok(output)
    }

    /// Executes `lazy_inspect` on demand while honoring `max_chars` and `include_examples`.
    pub fn inspect(&self, input: LazyInspectInput) -> Result<LazyInspectOutput, AgyLazyError> {
        validate_inspect_input(&input)?;

        let item = self.catalog.get(&input.id).ok_or_else(|| {
            AgyLazyError::new(
                ErrorCode::RouterNotFound,
                format!("catalog item '{}' not found", input.id),
            )
        })?;

        if item.tier == PinTier::Excluded {
            return Err(AgyLazyError::new(
                ErrorCode::PolicyDenied,
                format!("catalog item '{}' is excluded by policy", item.id),
            ));
        }

        let source = non_empty_option(item.source);
        let output = match item.kind {
            CatalogItemKind::Skill => {
                let raw_body = item.skill_body.unwrap_or_default();
                let (body, truncated) = truncate_chars(&raw_body, input.max_chars);
                let estimated_tokens = estimate_str_tokens(&body);
                LazyInspectOutput {
                    id: item.id,
                    kind: CatalogItemKind::Skill,
                    name: item.name,
                    source,
                    description: item.description,
                    input_schema: None,
                    skill_body: Some(body),
                    references: Some(item.references),
                    truncated,
                    estimated_tokens: Some(estimated_tokens),
                }
            }
            CatalogItemKind::McpTool => {
                let mut schema_val = item
                    .input_schema
                    .unwrap_or_else(|| Value::Object(Map::new()));
                if !input.include_examples {
                    strip_schema_examples(&mut schema_val);
                }
                let (schema_map, truncated, est_tokens) =
                    bound_json_object(schema_val, input.max_chars);
                LazyInspectOutput {
                    id: item.id,
                    kind: CatalogItemKind::McpTool,
                    name: item.name,
                    source,
                    description: item.description,
                    input_schema: Some(schema_map),
                    skill_body: None,
                    references: None,
                    truncated,
                    estimated_tokens: Some(est_tokens),
                }
            }
        };

        let event = TelemetryEvent::Inspect {
            timestamp: Utc::now(),
            id: output.id.clone(),
            estimated_tokens: output.estimated_tokens.unwrap_or(0),
        };
        if let Err(err) = self.telemetry.record_event(&event) {
            tracing::warn!(error = %err, "failed to record lazy_inspect telemetry");
        }

        Ok(output)
    }

    /// Executes `lazy_call`:
    /// - `PinTier::Excluded` -> `AGY_LAZY_POLICY_DENIED` (`spawned_cold: Some(false)`).
    /// - `CatalogItemKind::Skill` -> returns runbook instructions & references with zero MCP spawn.
    /// - `CatalogItemKind::McpTool` -> forwards to `McpTransportPort` respecting `timeout_ms`.
    pub async fn call(&self, input: LazyCallInput) -> LazyCallOutput {
        let start = Instant::now();
        let timeout_ms = if input.timeout_ms == 0 {
            self.default_call_timeout_ms
        } else {
            input.timeout_ms
        };

        if let Err(err) = input.validate_xor() {
            return LazyCallOutput::failure(
                input.id.unwrap_or_default(),
                CatalogItemKind::McpTool,
                err.into_envelope(),
                elapsed_ms(start),
                Some(false),
            );
        }

        let (Some(call_id), Some(call_arguments)) = (input.id, input.arguments) else {
            return LazyCallOutput::failure(
                String::new(),
                CatalogItemKind::McpTool,
                ErrorEnvelope::new(
                    ErrorCode::PolicySandboxError,
                    "Lua pipeline execution is not yet enabled",
                ),
                elapsed_ms(start),
                Some(false),
            );
        };

        if !(MIN_CALL_TIMEOUT_MS..=MAX_CALL_TIMEOUT_MS).contains(&timeout_ms) {
            return LazyCallOutput::failure(
                call_id,
                CatalogItemKind::McpTool,
                ErrorEnvelope::new(
                    ErrorCode::SchemaInvalid,
                    format!(
                        "timeout_ms {timeout_ms} out of bounds [{MIN_CALL_TIMEOUT_MS}, {MAX_CALL_TIMEOUT_MS}]"
                    ),
                ),
                elapsed_ms(start),
                Some(false),
            );
        }

        let Some(item) = self.catalog.get(&call_id) else {
            return LazyCallOutput::failure(
                call_id.clone(),
                CatalogItemKind::McpTool,
                ErrorEnvelope::new(
                    ErrorCode::RouterNotFound,
                    format!("catalog item '{}' not found", call_id),
                ),
                elapsed_ms(start),
                Some(false),
            );
        };

        if item.tier == PinTier::Excluded {
            let latency_ms = elapsed_ms(start);
            self.record_call_event(&item.id, latency_ms, false, false);
            return LazyCallOutput::failure(
                item.id.clone(),
                item.kind,
                ErrorEnvelope::new(
                    ErrorCode::PolicyDenied,
                    format!("catalog item '{}' is excluded by policy", item.id),
                ),
                latency_ms,
                Some(false),
            );
        }

        match item.kind {
            CatalogItemKind::Skill => {
                let content = SkillCallContent {
                    instructions: item.skill_body.unwrap_or_default(),
                    references: item.references,
                    arguments: call_arguments,
                    source: non_empty_option(item.source),
                };
                let latency_ms = elapsed_ms(start);
                self.record_call_event(&item.id, latency_ms, false, true);
                LazyCallOutput::skill_ok(item.id, content, latency_ms)
            }
            CatalogItemKind::McpTool => {
                let Some(server_name) = item.server_name.clone() else {
                    let latency_ms = elapsed_ms(start);
                    self.record_call_event(&item.id, latency_ms, false, false);
                    return LazyCallOutput::failure(
                        item.id.clone(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::RouterNotFound,
                            format!("mcp_tool '{}' has no associated server_name", item.id),
                        ),
                        latency_ms,
                        Some(false),
                    );
                };

                let server = self
                    .servers
                    .read()
                    .ok()
                    .and_then(|guard| guard.get(&server_name).cloned());
                let Some(server) = server else {
                    let latency_ms = elapsed_ms(start);
                    self.record_call_event(&item.id, latency_ms, false, false);
                    return LazyCallOutput::failure(
                        item.id.clone(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::RouterNotFound,
                            format!("downstream MCP server '{server_name}' is not registered"),
                        ),
                        latency_ms,
                        Some(false),
                    );
                };

                match self
                    .transport
                    .call_tool(
                        &server,
                        &item.name,
                        Value::Object(call_arguments),
                        timeout_ms,
                    )
                    .await
                {
                    Ok(outcome) => {
                        self.record_call_event(
                            &item.id,
                            outcome.latency_ms,
                            outcome.spawned_cold,
                            true,
                        );
                        LazyCallOutput::mcp_ok(
                            item.id,
                            outcome.content,
                            outcome.latency_ms,
                            outcome.spawned_cold,
                        )
                    }
                    Err(err) => {
                        let latency_ms = elapsed_ms(start);
                        self.record_call_event(&item.id, latency_ms, false, false);
                        LazyCallOutput::failure(
                            item.id,
                            CatalogItemKind::McpTool,
                            err.into_envelope(),
                            latency_ms,
                            None,
                        )
                    }
                }
            }
        }
    }

    /// Dispatches a raw JSON-RPC `tools/call` invocation by meta-tool name.
    pub async fn dispatch_json(
        &self,
        tool_name: &str,
        arguments: Value,
    ) -> Result<Value, AgyLazyError> {
        match tool_name {
            META_TOOL_FIND => {
                let input: LazyFindInput = parse_input(META_TOOL_FIND, arguments)?;
                let output = self.find(input)?;
                serialize_output(output)
            }
            META_TOOL_INSPECT => {
                let input: LazyInspectInput = parse_input(META_TOOL_INSPECT, arguments)?;
                let output = self.inspect(input)?;
                serialize_output(output)
            }
            META_TOOL_CALL => {
                let input: LazyCallInput = parse_input(META_TOOL_CALL, arguments)?;
                let output = self.call(input).await;
                serialize_output(output)
            }
            _ => Err(AgyLazyError::new(
                ErrorCode::RouterNotFound,
                format!("unknown meta-tool '{tool_name}'"),
            )),
        }
    }

    fn record_call_event(&self, id: &str, latency_ms: u64, spawned_cold: bool, ok: bool) {
        let event = TelemetryEvent::Call {
            timestamp: Utc::now(),
            id: id.to_string(),
            latency_ms,
            spawned_cold,
            ok,
        };
        if let Err(err) = self.telemetry.record_event(&event) {
            tracing::warn!(error = %err, "failed to record lazy_call telemetry");
        }
    }
}

fn validate_find_input(input: &LazyFindInput) -> Result<(), AgyLazyError> {
    if input.query.trim().is_empty() || input.query.chars().count() > MAX_FIND_QUERY_LEN {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("query length must be in 1..={MAX_FIND_QUERY_LEN}"),
        ));
    }
    if !(1..=MAX_FIND_LIMIT).contains(&input.limit) {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("limit must be in 1..={MAX_FIND_LIMIT}"),
        ));
    }
    Ok(())
}

fn validate_inspect_input(input: &LazyInspectInput) -> Result<(), AgyLazyError> {
    if input.id.trim().is_empty() {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            "id must not be empty",
        ));
    }
    if !(MIN_INSPECT_MAX_CHARS..=MAX_INSPECT_MAX_CHARS).contains(&input.max_chars) {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("max_chars must be in {MIN_INSPECT_MAX_CHARS}..={MAX_INSPECT_MAX_CHARS}"),
        ));
    }
    Ok(())
}

fn parse_input<T: serde::de::DeserializeOwned>(
    tool_name: &str,
    value: Value,
) -> Result<T, AgyLazyError> {
    serde_json::from_value(value).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("invalid arguments for '{tool_name}': {err}"),
        )
    })
}

fn serialize_output<T: serde::Serialize>(output: T) -> Result<Value, AgyLazyError> {
    serde_json::to_value(output).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to serialize meta-tool output: {err}"),
        )
    })
}

fn strip_schema_examples(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("examples");
            map.remove("example");
            for child in map.values_mut() {
                strip_schema_examples(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_schema_examples(item);
            }
        }
        _ => {}
    }
}

fn bound_json_object(value: Value, max_chars: usize) -> (Map<String, Value>, bool, u64) {
    let map = match value {
        Value::Object(m) => m,
        other => {
            let mut m = Map::new();
            m.insert("value".to_string(), other);
            m
        }
    };

    let serialized = serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string());
    let char_len = serialized.chars().count();
    if char_len <= max_chars {
        return (map, false, estimate_str_tokens(&serialized));
    }

    let overhead = 40usize;
    let preview_budget = max_chars.saturating_sub(overhead);
    let (preview, _) = truncate_chars(&serialized, preview_budget);
    let mut truncated_map = Map::new();
    truncated_map.insert("_truncated".to_string(), Value::Bool(true));
    truncated_map.insert("preview".to_string(), Value::String(preview));
    let final_serialized =
        serde_json::to_string(&truncated_map).unwrap_or_else(|_| "{}".to_string());
    (truncated_map, true, estimate_str_tokens(&final_serialized))
}

fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    let mut iter = text.char_indices();
    if let Some((byte_idx, _)) = iter.nth(max_chars) {
        (text[..byte_idx].to_string(), true)
    } else {
        (text.to_string(), false)
    }
}

fn estimate_str_tokens(text: &str) -> u64 {
    ((text.len() as f64) / 3.5).ceil() as u64
}

fn non_empty_option(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        CatalogItem, LazyFindKind, LazyFindResultItem, McpCallOutcome, McpToolDescriptor,
        McpTransportKind, SkillDescriptor,
    };
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct MockCatalog {
        items: BTreeMap<String, CatalogItem>,
    }

    impl MockCatalog {
        fn new(items: Vec<CatalogItem>) -> Self {
            let mut map = BTreeMap::new();
            for item in items {
                map.insert(item.id.clone(), item);
            }
            Self { items: map }
        }
    }

    impl CatalogIndexPort for MockCatalog {
        fn upsert(&mut self, _item: CatalogItem) {}

        fn get(&self, id: &str) -> Option<CatalogItem> {
            self.items.get(id).cloned()
        }

        fn search(&self, input: &LazyFindInput) -> LazyFindOutput {
            let items: Vec<LazyFindResultItem> = self
                .items
                .values()
                .filter(|item| {
                    let kind_ok = match input.kind {
                        LazyFindKind::All => true,
                        LazyFindKind::Skill => item.kind == CatalogItemKind::Skill,
                        LazyFindKind::McpTool => item.kind == CatalogItemKind::McpTool,
                    };
                    kind_ok
                        && (item.name.contains(&input.query) || item.summary.contains(&input.query))
                })
                .take(input.limit as usize)
                .map(|item| LazyFindResultItem {
                    id: item.id.clone(),
                    kind: item.kind,
                    name: item.name.clone(),
                    source: non_empty_option(item.source.clone()),
                    summary: item.summary.clone(),
                    tier: item.tier,
                    score: 1.0,
                    estimated_tokens: Some(item.estimated_tokens),
                    input_schema: None,
                })
                .collect();
            let total = items.len();
            LazyFindOutput {
                items,
                total,
                truncated: false,
                next_cursor: None,
            }
        }

        fn all(&self) -> Vec<CatalogItem> {
            self.items.values().cloned().collect()
        }
    }

    struct MockTransport {
        spawned: AtomicBool,
        calls: AtomicUsize,
        fail_timeout: bool,
    }

    impl MockTransport {
        fn new(fail_timeout: bool) -> Self {
            Self {
                spawned: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
                fail_timeout,
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl McpTransportPort for MockTransport {
        async fn list_tools(
            &self,
            _server: &McpServerConfig,
            _timeout_ms: u64,
        ) -> Result<Vec<McpToolDescriptor>, AgyLazyError> {
            Ok(Vec::new())
        }

        async fn call_tool(
            &self,
            _server: &McpServerConfig,
            tool_name: &str,
            arguments: Value,
            timeout_ms: u64,
        ) -> Result<McpCallOutcome, AgyLazyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_timeout {
                return Err(AgyLazyError::new(
                    ErrorCode::RouterTimeout,
                    format!("timed out after {timeout_ms}ms"),
                ));
            }
            let was_spawned = self.spawned.swap(true, Ordering::SeqCst);
            Ok(McpCallOutcome {
                content: json!({
                    "tool": tool_name,
                    "args": arguments,
                    "timeout_ms": timeout_ms
                }),
                latency_ms: 4,
                spawned_cold: !was_spawned,
            })
        }

        async fn shutdown_idle(&self) -> usize {
            usize::from(self.spawned.swap(false, Ordering::SeqCst))
        }

        async fn shutdown_all(&self) {
            self.spawned.store(false, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct MockTelemetry {
        events: Mutex<Vec<TelemetryEvent>>,
    }

    impl TelemetrySinkPort for MockTelemetry {
        fn record_event(&self, event: &TelemetryEvent) -> Result<(), AgyLazyError> {
            self.events.lock().unwrap().push(event.clone());
            Ok(())
        }

        fn load_events(&self) -> Result<Vec<TelemetryEvent>, AgyLazyError> {
            Ok(self.events.lock().unwrap().clone())
        }
    }

    fn fixture_server() -> McpServerConfig {
        McpServerConfig {
            name: "demo-mcp".to_string(),
            transport: McpTransportKind::Stdio {
                command: "demo-server".to_string(),
                args: vec![],
                env: BTreeMap::new(),
            },
            source: "global".to_string(),
        }
    }

    fn fixture_items() -> Vec<CatalogItem> {
        let skill = CatalogItem::from_skill(
            SkillDescriptor {
                id: "skill:demo/deploy".to_string(),
                name: "deploy".to_string(),
                source: "workspace".to_string(),
                summary: "deploy summary".to_string(),
                description: "Deploy workflow".to_string(),
                body: "# Runbook\n1. Run check\n".repeat(40),
                references: vec!["references/checklist.md".to_string()],
                tags: vec!["ops".to_string()],
                estimated_tokens: 120,
            },
            PinTier::Lazy,
        );
        let tool = CatalogItem::from_mcp_tool(
            McpToolDescriptor {
                id: "mcp:demo-mcp/echo".to_string(),
                server_name: "demo-mcp".to_string(),
                name: "echo".to_string(),
                source: "demo-mcp".to_string(),
                summary: "echo demo message".to_string(),
                description: "Echo input back".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "msg": {
                            "type": "string",
                            "examples": ["hello"]
                        }
                    },
                    "example": {"msg": "hi"}
                }),
                tags: vec![],
                estimated_tokens: 80,
                ttl_ms: None,
                cache_scope: None,
            },
            PinTier::Lazy,
        );
        let excluded = CatalogItem::from_mcp_tool(
            McpToolDescriptor {
                id: "mcp:demo-mcp/danger".to_string(),
                server_name: "demo-mcp".to_string(),
                name: "danger".to_string(),
                source: "demo-mcp".to_string(),
                summary: "danger demo tool".to_string(),
                description: "Blocked tool".to_string(),
                input_schema: json!({"type": "object"}),
                tags: vec![],
                estimated_tokens: 50,
                ttl_ms: None,
                cache_scope: None,
            },
            PinTier::Excluded,
        );
        vec![skill, tool, excluded]
    }

    #[tokio::test]
    async fn find_and_inspect_never_spawn_mcp_and_record_telemetry() {
        let transport = Arc::new(MockTransport::new(false));
        let telemetry = Arc::new(MockTelemetry::default());
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            transport.clone(),
            telemetry.clone(),
            vec![fixture_server()],
            30_000,
        );

        let found = router
            .find(LazyFindInput {
                query: "demo".to_string(),
                kind: LazyFindKind::All,
                source: None,
                limit: 5,
                cursor: None,
                include_schema: false,
            })
            .expect("find ok");
        assert_eq!(found.items.len(), 1);
        assert_eq!(found.total, 1);
        assert!(found.items.iter().all(|i| i.tier != PinTier::Excluded));
        assert_eq!(transport.call_count(), 0);

        let inspected_tool = router
            .inspect(LazyInspectInput {
                id: "mcp:demo-mcp/echo".to_string(),
                include_examples: false,
                max_chars: 1024,
            })
            .expect("inspect tool");
        let schema_str = serde_json::to_string(&inspected_tool.input_schema).unwrap();
        assert!(!schema_str.contains("examples"));
        assert!(!schema_str.contains("\"example\""));
        assert_eq!(transport.call_count(), 0);

        let inspected_tool_with_examples = router
            .inspect(LazyInspectInput {
                id: "mcp:demo-mcp/echo".to_string(),
                include_examples: true,
                max_chars: 1024,
            })
            .expect("inspect with examples");
        let schema_with_ex =
            serde_json::to_string(&inspected_tool_with_examples.input_schema).unwrap();
        assert!(schema_with_ex.contains("examples"));

        let inspected_skill = router
            .inspect(LazyInspectInput {
                id: "skill:demo/deploy".to_string(),
                include_examples: false,
                max_chars: 256,
            })
            .expect("inspect truncated skill");
        assert!(inspected_skill.truncated);
        assert_eq!(
            inspected_skill
                .skill_body
                .as_deref()
                .unwrap()
                .chars()
                .count(),
            256
        );
        assert_eq!(transport.call_count(), 0);

        let events = telemetry.load_events().unwrap();
        assert_eq!(events.len(), 4);
        assert!(matches!(events[0], TelemetryEvent::Find { .. }));
        assert!(matches!(events[1], TelemetryEvent::Inspect { .. }));
    }

    #[tokio::test]
    async fn call_handles_skill_without_spawn_and_mcp_cold_then_warm() {
        let transport = Arc::new(MockTransport::new(false));
        let telemetry = Arc::new(MockTelemetry::default());
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            transport.clone(),
            telemetry,
            vec![fixture_server()],
            30_000,
        );

        let mut skill_args = Map::new();
        skill_args.insert("env".to_string(), json!("staging"));
        let skill_out = router
            .call(LazyCallInput {
                id: Some("skill:demo/deploy".to_string()),
                arguments: Some(skill_args),
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 5_000,
            })
            .await;
        assert!(skill_out.ok);
        assert_eq!(skill_out.kind, CatalogItemKind::Skill);
        assert_eq!(skill_out.spawned_cold, Some(false));
        assert_eq!(transport.call_count(), 0);
        let content: SkillCallContent =
            serde_json::from_value(skill_out.content.expect("skill content")).unwrap();
        assert_eq!(content.references, vec!["references/checklist.md"]);
        assert_eq!(content.source.as_deref(), Some("workspace"));

        let first = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(Map::new()),
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 1_500,
            })
            .await;
        assert!(first.ok);
        assert_eq!(first.spawned_cold, Some(true));

        let second = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(Map::new()),
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 1_500,
            })
            .await;
        assert!(second.ok);
        assert_eq!(second.spawned_cold, Some(false));
        assert_eq!(transport.call_count(), 2);
    }

    #[tokio::test]
    async fn call_blocks_excluded_and_propagates_retryable_timeout() {
        let transport = Arc::new(MockTransport::new(true));
        let telemetry = Arc::new(MockTelemetry::default());
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            transport.clone(),
            telemetry,
            vec![fixture_server()],
            30_000,
        );

        let denied = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/danger".to_string()),
                arguments: Some(Map::new()),
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 5_000,
            })
            .await;
        assert!(!denied.ok);
        assert_eq!(denied.spawned_cold, Some(false));
        let err = denied.error.expect("policy error");
        assert_eq!(err.code, ErrorCode::PolicyDenied);
        assert!(!err.retryable);
        assert_eq!(transport.call_count(), 0);

        let timed_out = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(Map::new()),
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 250,
            })
            .await;
        assert!(!timed_out.ok);
        let err = timed_out.error.expect("timeout error");
        assert_eq!(err.code, ErrorCode::RouterTimeout);
        assert!(err.retryable);
    }
}
