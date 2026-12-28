use crate::definitions::{
    estimate_tokens_conservative, meta_tool_definitions, McpToolDefinition, META_TOOL_CALL,
    META_TOOL_FIND, META_TOOL_INSPECT,
};
use crate::output_guard::{truncate_chars, OutputGuard};
use agy_lazy_contracts::{
    AgyLazyError, CatalogIndexPort, CatalogItemKind, ErrorCode, ErrorEnvelope, LazyCallInput,
    LazyCallOutput, LazyFindInput, LazyFindOutput, LazyFindResultItem, LazyInspectInput,
    LazyInspectOutput, McpServerConfig, McpTransportPort, NoopSkillResourcePort, PinTier,
    SkillCallContent, SkillResourcePort, TelemetryEvent, TelemetrySinkPort, MAX_CALL_TIMEOUT_MS,
    MAX_FIND_LIMIT, MAX_FIND_QUERY_LEN, MAX_INSPECT_MAX_CHARS, MAX_SUMMARY_CHARS,
    MIN_CALL_TIMEOUT_MS, MIN_INSPECT_MAX_CHARS,
};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Instant;

const INCLUDE_SCHEMA_MAX_CHARS: usize = 1024;
const ROUTER_FILTERED_CURSOR_PREFIX: &str = "rf1:";

tokio::task_local! {
    static IN_PIPELINE_EXECUTION: bool;
}

/// Optional injected executor for sandboxed Lua 5.4 `lazy_call(pipeline=...)`
/// scripts, keeping `agy-lazy-router` free of any `agy-lazy-policy-lua` dependency.
#[async_trait]
pub trait PipelineRunner: Send + Sync {
    async fn run_pipeline(
        &self,
        script: &str,
        timeout_ms: u64,
        cwd: Option<&std::path::Path>,
    ) -> Result<Value, AgyLazyError>;
}

/// Orchestrates the 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call`)
/// against injected Hexagonal Ports without directly performing I/O.
pub struct MetaToolRouter {
    catalog: Arc<dyn CatalogIndexPort>,
    transport: Arc<dyn McpTransportPort>,
    telemetry: Arc<dyn TelemetrySinkPort>,
    skill_resources: Arc<dyn SkillResourcePort>,
    servers: RwLock<BTreeMap<String, McpServerConfig>>,
    default_call_timeout_ms: u64,
    output_guard: OutputGuard,
    pipeline_runner: Option<Arc<dyn PipelineRunner>>,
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
            skill_resources: Arc::new(NoopSkillResourcePort),
            servers: RwLock::new(server_map),
            default_call_timeout_ms,
            output_guard: OutputGuard::default(),
            pipeline_runner: None,
        }
    }

    pub fn with_skill_resources(mut self, store: Arc<dyn SkillResourcePort>) -> Self {
        self.skill_resources = store;
        self
    }

    pub fn with_output_guard(mut self, output_guard: OutputGuard) -> Self {
        self.output_guard = output_guard;
        self
    }

    pub fn with_pipeline_runner(mut self, runner: Arc<dyn PipelineRunner>) -> Self {
        self.pipeline_runner = Some(runner);
        self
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

        // Over-fetch conservatively when filtering out Excluded items so `total`, page
        // slices, and pagination cursors stay accurate without leaking excluded entries.
        let take = (input.limit as usize).clamp(1, MAX_FIND_LIMIT as usize);
        let mut output = if let Some(raw_offset) = input
            .cursor
            .as_deref()
            .and_then(|c| c.strip_prefix(ROUTER_FILTERED_CURSOR_PREFIX))
        {
            match raw_offset.parse::<usize>() {
                Ok(offset) => {
                    let (visible, _) = self.collect_visible_items(&input);
                    build_filtered_page(visible, offset, take)
                }
                Err(_) => LazyFindOutput {
                    items: Vec::new(),
                    total: 0,
                    truncated: false,
                    next_cursor: None,
                },
            }
        } else {
            let mut out = self.catalog.search(&input);
            let original_len = out.items.len();
            out.items.retain(|item| item.tier != PinTier::Excluded);
            let removed = original_len.saturating_sub(out.items.len());

            if removed > 0 || (input.cursor.is_none() && out.truncated) {
                let (visible, saw_excluded) = self.collect_visible_items(&input);
                if removed > 0 || saw_excluded {
                    let offset = if input.cursor.is_none() {
                        0
                    } else if let Some(first_visible) = out.items.first() {
                        visible
                            .iter()
                            .position(|item| item.id == first_visible.id)
                            .unwrap_or(visible.len())
                    } else {
                        let probe_cursor = if out.truncated {
                            out.next_cursor.clone()
                        } else {
                            None
                        };
                        self.find_first_visible_after_cursor(&input, probe_cursor)
                            .and_then(|id| visible.iter().position(|item| item.id == id))
                            .unwrap_or(visible.len())
                    };
                    out = build_filtered_page(visible, offset, take);
                }
            }
            out
        };
        let mut removed_on_recheck = 0usize;
        output.items.retain_mut(|item| {
            item.summary = truncate_chars(&item.summary, MAX_SUMMARY_CHARS).0;
            if input.include_schema && item.kind == CatalogItemKind::McpTool {
                if let Some(full_item) = self.catalog.get(&item.id) {
                    if full_item.tier == PinTier::Excluded {
                        removed_on_recheck += 1;
                        return false;
                    }
                    let mut schema_val = full_item
                        .input_schema
                        .unwrap_or_else(|| Value::Object(Map::new()));
                    strip_schema_examples(&mut schema_val);
                    let (schema_map, _, _) =
                        bound_json_object(schema_val, INCLUDE_SCHEMA_MAX_CHARS);
                    item.input_schema = Some(schema_map);
                }
            }
            true
        });
        if removed_on_recheck > 0 {
            output.total = output.total.saturating_sub(removed_on_recheck);
        }

        let estimated_tokens = output
            .items
            .iter()
            .map(|item| {
                serde_json::to_string(item)
                    .map(|serialized| estimate_tokens_conservative(&serialized))
                    .unwrap_or_else(|_| estimate_tokens_conservative(&item.summary))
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

    fn collect_visible_items(&self, input: &LazyFindInput) -> (Vec<LazyFindResultItem>, bool) {
        let mut full_input = input.clone();
        full_input.cursor = None;
        full_input.limit = MAX_FIND_LIMIT;
        let mut visible = Vec::new();
        let mut saw_excluded = false;
        let mut seen_cursors = HashSet::new();
        loop {
            let page = self.catalog.search(&full_input);
            if page.items.iter().any(|item| item.tier == PinTier::Excluded) {
                saw_excluded = true;
            }
            for item in page.items {
                if item.tier != PinTier::Excluded {
                    visible.push(item);
                }
            }
            if !page.truncated {
                break;
            }
            match page.next_cursor {
                Some(c) if seen_cursors.insert(c.clone()) => full_input.cursor = Some(c),
                _ => break,
            }
        }
        (visible, saw_excluded)
    }

    fn find_first_visible_after_cursor(
        &self,
        input: &LazyFindInput,
        start_cursor: Option<String>,
    ) -> Option<String> {
        let mut cursor = start_cursor?;
        let mut seen_cursors = HashSet::new();
        seen_cursors.insert(cursor.clone());
        let mut probe_input = input.clone();
        probe_input.limit = MAX_FIND_LIMIT;
        loop {
            probe_input.cursor = Some(cursor);
            let page = self.catalog.search(&probe_input);
            if let Some(first) = page
                .items
                .into_iter()
                .find(|item| item.tier != PinTier::Excluded)
            {
                return Some(first.id);
            }
            if !page.truncated {
                return None;
            }
            match page.next_cursor {
                Some(next) if seen_cursors.insert(next.clone()) => cursor = next,
                _ => return None,
            }
        }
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
        let output = if let Some(rel_path) = input.resource {
            if item.kind != CatalogItemKind::Skill {
                return Err(AgyLazyError::new(
                    ErrorCode::SchemaInvalid,
                    format!(
                        "resource parameter is only valid for skill items, got '{}'",
                        item.id
                    ),
                ));
            }
            validate_skill_resource_rel_path(&rel_path)?;
            let bytes = self
                .skill_resources
                .read_skill_resource(&item.id, &rel_path)?;
            let raw_text = String::from_utf8(bytes).map_err(|_| {
                AgyLazyError::new(
                    ErrorCode::SchemaInvalid,
                    format!(
                        "skill resource '{rel_path}' for '{}' is binary/non-UTF-8; binary companion resources must be fetched via MCP resources/read or kept unvaulted",
                        item.id
                    ),
                )
            })?;
            let (text, truncated) = truncate_chars(&raw_text, input.max_chars);
            let estimated_tokens = estimate_str_tokens(&text);
            LazyInspectOutput {
                id: item.id,
                kind: CatalogItemKind::Skill,
                name: item.name,
                source,
                description: item.description,
                input_schema: None,
                skill_body: Some(text),
                references: Some(vec![rel_path]),
                truncated,
                estimated_tokens: Some(estimated_tokens),
            }
        } else {
            match item.kind {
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

        let validated_cwd = match input.cwd.as_deref() {
            Some(raw) => {
                if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return LazyCallOutput::failure(
                        input.id.unwrap_or_default(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::SchemaInvalid,
                            "cwd must not contain control characters",
                        ),
                        elapsed_ms(start),
                        Some(false),
                    );
                }
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return LazyCallOutput::failure(
                        input.id.unwrap_or_default(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::SchemaInvalid,
                            "cwd must be a non-empty path without control characters",
                        ),
                        elapsed_ms(start),
                        Some(false),
                    );
                }
                Some(std::path::PathBuf::from(trimmed))
            }
            None => None,
        };

        let (call_id, call_arguments) = match (input.id, input.arguments, input.pipeline) {
            (Some(id), Some(arguments), None) => (id, arguments),
            (None, None, Some(script)) => {
                if !(MIN_CALL_TIMEOUT_MS..=MAX_CALL_TIMEOUT_MS).contains(&timeout_ms) {
                    return LazyCallOutput::failure(
                        "pipeline".to_string(),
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
                let in_pipeline = IN_PIPELINE_EXECUTION
                    .try_with(|flag| *flag)
                    .unwrap_or(false);
                if in_pipeline {
                    let latency_ms = elapsed_ms(start);
                    self.record_call_event("pipeline", latency_ms, false, false);
                    return LazyCallOutput::failure(
                        "pipeline".to_string(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::PolicyDenied,
                            "recursive pipeline execution is not allowed",
                        ),
                        latency_ms,
                        Some(false),
                    );
                }
                let Some(runner) = self.pipeline_runner.clone() else {
                    return LazyCallOutput::failure(
                        "pipeline".to_string(),
                        CatalogItemKind::McpTool,
                        ErrorEnvelope::new(
                            ErrorCode::PolicySandboxError,
                            "Lua pipeline execution is not yet enabled",
                        ),
                        elapsed_ms(start),
                        Some(false),
                    );
                };
                match IN_PIPELINE_EXECUTION
                    .scope(
                        true,
                        runner.run_pipeline(&script, timeout_ms, validated_cwd.as_deref()),
                    )
                    .await
                {
                    Ok(value) => match self.output_guard.apply(
                        "pipeline",
                        value,
                        input.select.as_deref(),
                        input.max_result_chars,
                    ) {
                        Ok(guarded) => {
                            let latency_ms = elapsed_ms(start);
                            self.record_call_event("pipeline", latency_ms, false, true);
                            return LazyCallOutput {
                                ok: true,
                                id: "pipeline".to_string(),
                                kind: CatalogItemKind::McpTool,
                                content: Some(guarded.content),
                                error: None,
                                latency_ms,
                                spawned_cold: Some(false),
                                truncated: guarded.truncated,
                                offloaded_path: guarded.offloaded_path,
                                original_chars: guarded.original_chars,
                            };
                        }
                        Err(err) => {
                            let latency_ms = elapsed_ms(start);
                            self.record_call_event("pipeline", latency_ms, false, false);
                            return LazyCallOutput::failure(
                                "pipeline".to_string(),
                                CatalogItemKind::McpTool,
                                err.into_envelope(),
                                latency_ms,
                                Some(false),
                            );
                        }
                    },
                    Err(err) => {
                        let latency_ms = elapsed_ms(start);
                        self.record_call_event("pipeline", latency_ms, false, false);
                        return LazyCallOutput::failure(
                            "pipeline".to_string(),
                            CatalogItemKind::McpTool,
                            err.into_envelope(),
                            latency_ms,
                            Some(false),
                        );
                    }
                }
            }
            _ => {
                return LazyCallOutput::failure(
                    String::new(),
                    CatalogItemKind::McpTool,
                    ErrorEnvelope::new(
                        ErrorCode::SchemaInvalid,
                        "lazy_call requires either (id + arguments) or pipeline, never both or partial",
                    ),
                    elapsed_ms(start),
                    Some(false),
                );
            }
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
                        validated_cwd.as_deref(),
                    )
                    .await
                {
                    Ok(outcome) => {
                        let tool_err_message = outcome
                            .is_error
                            .then(|| extract_mcp_tool_error_message(&outcome.content));
                        match self.output_guard.apply_mcp_result(
                            &outcome.content,
                            input.select.as_deref(),
                            input.max_result_chars,
                            &item.id,
                        ) {
                            Ok(guarded) => {
                                if let Some(err_msg) = tool_err_message {
                                    self.record_call_event(
                                        &item.id,
                                        outcome.latency_ms,
                                        outcome.spawned_cold,
                                        false,
                                    );
                                    LazyCallOutput {
                                        ok: false,
                                        id: item.id,
                                        kind: CatalogItemKind::McpTool,
                                        content: Some(guarded.content),
                                        error: Some(ErrorEnvelope::new(
                                            ErrorCode::RouterToolError,
                                            err_msg,
                                        )),
                                        latency_ms: outcome.latency_ms,
                                        spawned_cold: Some(outcome.spawned_cold),
                                        truncated: guarded.truncated,
                                        offloaded_path: guarded.offloaded_path,
                                        original_chars: guarded.original_chars,
                                    }
                                } else {
                                    self.record_call_event(
                                        &item.id,
                                        outcome.latency_ms,
                                        outcome.spawned_cold,
                                        true,
                                    );
                                    LazyCallOutput {
                                        ok: true,
                                        id: item.id,
                                        kind: CatalogItemKind::McpTool,
                                        content: Some(guarded.content),
                                        error: None,
                                        latency_ms: outcome.latency_ms,
                                        spawned_cold: Some(outcome.spawned_cold),
                                        truncated: guarded.truncated,
                                        offloaded_path: guarded.offloaded_path,
                                        original_chars: guarded.original_chars,
                                    }
                                }
                            }
                            Err(err) => {
                                self.record_call_event(&item.id, outcome.latency_ms, false, false);
                                LazyCallOutput::failure(
                                    item.id,
                                    CatalogItemKind::McpTool,
                                    err.into_envelope(),
                                    outcome.latency_ms,
                                    Some(outcome.spawned_cold),
                                )
                            }
                        }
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

fn build_filtered_page(
    visible: Vec<LazyFindResultItem>,
    offset: usize,
    take: usize,
) -> LazyFindOutput {
    let total = visible.len();
    let items: Vec<LazyFindResultItem> = visible.into_iter().skip(offset).take(take).collect();
    let next_offset = offset.saturating_add(items.len());
    let truncated = next_offset < total;
    let next_cursor = truncated.then(|| format!("{ROUTER_FILTERED_CURSOR_PREFIX}{next_offset}"));
    LazyFindOutput {
        items,
        total,
        truncated,
        next_cursor,
    }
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

fn validate_skill_resource_rel_path(rel_path: &str) -> Result<(), AgyLazyError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
    {
        return Err(AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("invalid skill resource path '{rel_path}'"),
        ));
    }
    for segment in rel_path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                format!("invalid segment in skill resource path '{rel_path}'"),
            ));
        }
    }
    Ok(())
}

fn extract_mcp_tool_error_message(result: &Value) -> String {
    const MAX_TOOL_ERR_CHARS: usize = 500;
    if let Some(blocks) = result.get("content").and_then(Value::as_array) {
        let texts: Vec<&str> = blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !texts.is_empty() {
            let joined = texts.join("\n");
            return truncate_chars(&joined, MAX_TOOL_ERR_CHARS).0;
        }
    }
    "downstream MCP tool returned isError: true".to_string()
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

    let base = serde_json::json!({
        "_truncated": true,
        "preview": ""
    });
    let base_len = serde_json::to_string(&base)
        .map(|s| s.chars().count())
        .unwrap_or(max_chars);
    let mut preview_budget = max_chars.saturating_sub(base_len);
    loop {
        let (preview, _) = truncate_chars(&serialized, preview_budget);
        let mut truncated_map = Map::new();
        truncated_map.insert("_truncated".to_string(), Value::Bool(true));
        truncated_map.insert("preview".to_string(), Value::String(preview));
        let final_serialized =
            serde_json::to_string(&truncated_map).unwrap_or_else(|_| "{}".to_string());
        let len = final_serialized.chars().count();
        if len <= max_chars || preview_budget == 0 {
            return (truncated_map, true, estimate_str_tokens(&final_serialized));
        }
        let overshoot = len - max_chars;
        preview_budget = preview_budget.saturating_sub(overshoot.max(1));
    }
}

fn estimate_str_tokens(text: &str) -> u64 {
    estimate_tokens_conservative(text)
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
        CatalogItem, LazyFindKind, McpCallOutcome, McpToolDescriptor, McpTransportKind,
        SkillDescriptor,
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
            _cwd: Option<&std::path::Path>,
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
                is_error: false,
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
                resource: None,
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
                resource: None,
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
                resource: None,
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
                cwd: None,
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
                cwd: None,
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
                cwd: None,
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
                cwd: None,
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
                cwd: None,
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

    #[tokio::test]
    async fn find_include_schema_strips_examples_and_bounds_size() {
        let mut big_props = Map::new();
        for i in 0..40 {
            big_props.insert(
                format!("field_{i}"),
                json!({
                    "type": "string",
                    "description": "padding description text to exceed one kilobyte cap",
                    "examples": ["secret-example"]
                }),
            );
        }
        let tool = CatalogItem::from_mcp_tool(
            McpToolDescriptor {
                id: "mcp:demo-mcp/big".to_string(),
                server_name: "demo-mcp".to_string(),
                name: "big".to_string(),
                source: "demo-mcp".to_string(),
                summary: "big demo schema".to_string(),
                description: "Big schema".to_string(),
                input_schema: json!({
                    "type": "object",
                    "example": {"field_0": "x"},
                    "properties": big_props
                }),
                tags: vec![],
                estimated_tokens: 400,
                ttl_ms: None,
                cache_scope: None,
            },
            PinTier::Lazy,
        );
        let mut items = fixture_items();
        items.push(tool);

        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(items)),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![fixture_server()],
            30_000,
        );

        let found = router
            .find(LazyFindInput {
                query: "demo".to_string(),
                kind: LazyFindKind::McpTool,
                source: None,
                limit: 10,
                cursor: None,
                include_schema: true,
            })
            .expect("find with include_schema");
        assert_eq!(found.items.len(), 2);

        let echo_item = found
            .items
            .iter()
            .find(|i| i.name == "echo")
            .expect("echo item");
        let echo_schema = serde_json::to_string(echo_item.input_schema.as_ref().unwrap()).unwrap();
        assert!(!echo_schema.contains("examples"));
        assert!(!echo_schema.contains("\"example\""));

        let big_item = found
            .items
            .iter()
            .find(|i| i.name == "big")
            .expect("big item");
        let big_schema_map = big_item.input_schema.as_ref().unwrap();
        let big_schema_str = serde_json::to_string(big_schema_map).unwrap();
        assert_eq!(big_schema_map.get("_truncated"), Some(&json!(true)));
        assert!(
            big_schema_str.chars().count() <= INCLUDE_SCHEMA_MAX_CHARS,
            "inline schema {} > {INCLUDE_SCHEMA_MAX_CHARS}",
            big_schema_str.chars().count()
        );
    }

    struct MockPipelineRunner {
        nested_router: Mutex<Option<Arc<MetaToolRouter>>>,
    }

    #[async_trait]
    impl PipelineRunner for MockPipelineRunner {
        async fn run_pipeline(
            &self,
            script: &str,
            _timeout_ms: u64,
            _cwd: Option<&std::path::Path>,
        ) -> Result<Value, AgyLazyError> {
            if script == "recurse" {
                let maybe_router = self.nested_router.lock().unwrap().clone();
                if let Some(router) = maybe_router {
                    let nested = router
                        .call(LazyCallInput {
                            id: None,
                            arguments: None,
                            cwd: None,
                            pipeline: Some("return 1".to_string()),
                            select: None,
                            max_result_chars: None,
                            timeout_ms: 1_000,
                        })
                        .await;
                    if !nested.ok {
                        let err = nested.error.unwrap();
                        return Err(AgyLazyError::new(err.code, err.message));
                    }
                }
            }
            Ok(json!({
                "script": script,
                "items": [{"id": "x1", "drop": "noise"}, {"id": "x2", "drop": "noise"}]
            }))
        }
    }

    #[tokio::test]
    async fn call_pipeline_enforces_xor_applies_output_guard_and_blocks_recursion() {
        let runner = Arc::new(MockPipelineRunner {
            nested_router: Mutex::new(None),
        });
        let router = Arc::new(
            MetaToolRouter::new(
                Arc::new(MockCatalog::new(fixture_items())),
                Arc::new(MockTransport::new(false)),
                Arc::new(MockTelemetry::default()),
                vec![fixture_server()],
                30_000,
            )
            .with_pipeline_runner(runner.clone()),
        );
        *runner.nested_router.lock().unwrap() = Some(router.clone());

        // XOR failure: both id+arguments and pipeline.
        let both = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(Map::new()),
                cwd: None,
                pipeline: Some("return 1".to_string()),
                select: None,
                max_result_chars: None,
                timeout_ms: 1_000,
            })
            .await;
        assert!(!both.ok);
        assert_eq!(both.error.unwrap().code, ErrorCode::SchemaInvalid);

        // Valid pipeline with select projection.
        let ok = router
            .call(LazyCallInput {
                id: None,
                arguments: None,
                cwd: None,
                pipeline: Some("return call('x')".to_string()),
                select: Some(vec!["items[].id".to_string()]),
                max_result_chars: None,
                timeout_ms: 2_000,
            })
            .await;
        assert!(ok.ok);
        assert_eq!(ok.spawned_cold, Some(false));
        assert_eq!(
            ok.content,
            Some(json!({"items": [{"id": "x1"}, {"id": "x2"}]}))
        );

        // Recursive pipeline call blocked.
        let rec = router
            .call(LazyCallInput {
                id: None,
                arguments: None,
                cwd: None,
                pipeline: Some("recurse".to_string()),
                select: None,
                max_result_chars: None,
                timeout_ms: 2_000,
            })
            .await;
        assert!(!rec.ok);
        assert_eq!(rec.error.unwrap().code, ErrorCode::PolicyDenied);
    }

    #[tokio::test]
    async fn call_applies_output_guard_offload_and_select_to_mcp_tool() {
        let dir = tempfile::tempdir().unwrap();
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![fixture_server()],
            30_000,
        )
        .with_output_guard(OutputGuard::default().with_offload_dir(dir.path()));

        let mut args = Map::new();
        args.insert("blob".to_string(), json!("x".repeat(800)));
        let offloaded = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(args),
                cwd: None,
                pipeline: None,
                select: None,
                max_result_chars: Some(300),
                timeout_ms: 1_500,
            })
            .await;
        assert!(offloaded.ok);
        assert!(offloaded.truncated);
        assert!(offloaded.offloaded_path.is_some());
        assert!(offloaded.original_chars.unwrap() > 800);
    }

    struct PaginatedMockCatalog {
        ordered: Vec<CatalogItem>,
    }

    impl CatalogIndexPort for PaginatedMockCatalog {
        fn upsert(&mut self, _item: CatalogItem) {}

        fn get(&self, id: &str) -> Option<CatalogItem> {
            self.ordered.iter().find(|i| i.id == id).cloned()
        }

        fn search(&self, input: &LazyFindInput) -> LazyFindOutput {
            let offset = input
                .cursor
                .as_deref()
                .and_then(|c| c.strip_prefix("c:"))
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0);
            let total = self.ordered.len();
            let limit = input.limit as usize;
            let items: Vec<LazyFindResultItem> = self
                .ordered
                .iter()
                .skip(offset)
                .take(limit)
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
            let next_offset = offset.saturating_add(items.len());
            let truncated = next_offset < total;
            LazyFindOutput {
                items,
                total,
                truncated,
                next_cursor: truncated.then(|| format!("c:{next_offset}")),
            }
        }

        fn all(&self) -> Vec<CatalogItem> {
            self.ordered.clone()
        }
    }

    fn make_paginated_tool(name: &str, tier: PinTier) -> CatalogItem {
        CatalogItem::from_mcp_tool(
            McpToolDescriptor {
                id: format!("mcp:demo-mcp/{name}"),
                server_name: "demo-mcp".to_string(),
                name: name.to_string(),
                source: "demo-mcp".to_string(),
                summary: format!("{name} summary"),
                description: format!("{name} desc"),
                input_schema: json!({"type": "object"}),
                tags: vec![],
                estimated_tokens: 10,
                ttl_ms: None,
                cache_scope: None,
            },
            tier,
        )
    }

    #[test]
    fn find_pagination_with_excluded_items_keeps_accurate_total_and_no_skips_or_dupes() {
        // Case 1: <= 50 items with excluded entries on page 1 and page 2.
        let small_items = vec![
            make_paginated_tool("t1", PinTier::Lazy),
            make_paginated_tool("ex1", PinTier::Excluded),
            make_paginated_tool("t2", PinTier::Lazy),
            make_paginated_tool("ex2", PinTier::Excluded),
            make_paginated_tool("t3", PinTier::Lazy),
        ];
        let small_router = MetaToolRouter::new(
            Arc::new(PaginatedMockCatalog {
                ordered: small_items,
            }),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![fixture_server()],
            30_000,
        );

        let p1 = small_router
            .find(LazyFindInput {
                query: "t".to_string(),
                kind: LazyFindKind::All,
                source: None,
                limit: 2,
                cursor: None,
                include_schema: false,
            })
            .expect("page 1");
        assert_eq!(p1.total, 3);
        assert!(p1.truncated);
        assert_eq!(
            p1.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["t1", "t2"]
        );
        assert_eq!(p1.next_cursor.as_deref(), Some("rf1:2"));

        let p2 = small_router
            .find(LazyFindInput {
                query: "t".to_string(),
                kind: LazyFindKind::All,
                source: None,
                limit: 2,
                cursor: p1.next_cursor,
                include_schema: false,
            })
            .expect("page 2");
        assert_eq!(p2.total, 3);
        assert!(!p2.truncated);
        assert_eq!(p2.next_cursor, None);
        assert_eq!(
            p2.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["t3"]
        );

        // Case 2: > 50 items where an entire intermediate opaque page is Excluded.
        let mut large_items = Vec::new();
        for i in 0..55 {
            let tier = if i == 2 || i == 3 {
                PinTier::Excluded
            } else {
                PinTier::Lazy
            };
            large_items.push(make_paginated_tool(&format!("item_{i:02}"), tier));
        }
        let large_router = MetaToolRouter::new(
            Arc::new(PaginatedMockCatalog {
                ordered: large_items,
            }),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![fixture_server()],
            30_000,
        );

        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = large_router
                .find(LazyFindInput {
                    query: "item".to_string(),
                    kind: LazyFindKind::All,
                    source: None,
                    limit: 2,
                    cursor,
                    include_schema: false,
                })
                .expect("paginated find");
            for item in page.items {
                assert_ne!(item.tier, PinTier::Excluded);
                seen.push(item.name);
            }
            if !page.truncated {
                assert!(page.next_cursor.is_none());
                break;
            }
            assert_eq!(page.total, 53);
            cursor = page.next_cursor;
            assert!(cursor.is_some());
        }

        let expected: Vec<String> = (0..55)
            .filter(|i| *i != 2 && *i != 3)
            .map(|i| format!("item_{i:02}"))
            .collect();
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn call_rejects_leading_and_trailing_control_chars_in_cwd() {
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(vec![])),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![],
            5_000,
        );
        for bad in ["\n/tmp\r", "\t/tmp", "/tmp\x0b", "/tmp\x7f"] {
            let out = router
                .call(LazyCallInput {
                    id: Some("skill:s1".to_string()),
                    arguments: Some(Map::new()),
                    cwd: Some(bad.to_string()),
                    pipeline: None,
                    select: None,
                    max_result_chars: None,
                    timeout_ms: 5_000,
                })
                .await;
            assert!(!out.ok);
            assert_eq!(out.error.unwrap().code, ErrorCode::SchemaInvalid);
        }
    }

    struct MockSkillResourceStore {
        files: BTreeMap<(String, String), Vec<u8>>,
    }

    impl SkillResourcePort for MockSkillResourceStore {
        fn read_skill_resource(
            &self,
            skill_id: &str,
            rel_path: &str,
        ) -> Result<Vec<u8>, AgyLazyError> {
            self.files
                .get(&(skill_id.to_string(), rel_path.to_string()))
                .cloned()
                .ok_or_else(|| {
                    AgyLazyError::new(
                        ErrorCode::RouterNotFound,
                        format!("resource '{rel_path}' not found for '{skill_id}'"),
                    )
                })
        }

        fn list_skill_resources(&self, skill_id: &str) -> Vec<String> {
            self.files
                .keys()
                .filter(|(id, _)| id == skill_id)
                .map(|(_, path)| path.clone())
                .collect()
        }
    }

    #[test]
    fn inspect_skill_resource_reads_truncates_and_rejects_binary_traversal_and_mcp_tool() {
        let mut files = BTreeMap::new();
        files.insert(
            (
                "skill:demo/deploy".to_string(),
                "references/checklist.md".to_string(),
            ),
            "Step 1: Verify health\n".repeat(30).into_bytes(),
        );
        files.insert(
            (
                "skill:demo/deploy".to_string(),
                "assets/logo.png".to_string(),
            ),
            vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00],
        );

        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![fixture_server()],
            30_000,
        )
        .with_skill_resources(Arc::new(MockSkillResourceStore { files }));

        // Text read + truncation.
        let ok = router
            .inspect(LazyInspectInput {
                id: "skill:demo/deploy".to_string(),
                include_examples: false,
                max_chars: 256,
                resource: Some("references/checklist.md".to_string()),
            })
            .expect("resource read ok");
        assert!(ok.truncated);
        assert_eq!(ok.skill_body.as_deref().unwrap().chars().count(), 256);
        assert_eq!(
            ok.references.as_deref(),
            Some(&["references/checklist.md".to_string()][..])
        );
        assert!(ok.estimated_tokens.is_some());

        // Binary resource rejected with SchemaInvalid explaining MCP resources/read.
        let bin_err = router
            .inspect(LazyInspectInput {
                id: "skill:demo/deploy".to_string(),
                include_examples: false,
                max_chars: 1024,
                resource: Some("assets/logo.png".to_string()),
            })
            .expect_err("binary resource must fail");
        assert_eq!(bin_err.code, ErrorCode::SchemaInvalid);
        assert!(bin_err.message.contains("resources/read"));

        // Path traversal / invalid relative paths rejected.
        for bad in [
            "",
            "../secret.txt",
            "references/../secret.txt",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:drive.txt",
            "references//checklist.md",
            "references/./checklist.md",
            "bad\0null.txt",
        ] {
            let err = router
                .inspect(LazyInspectInput {
                    id: "skill:demo/deploy".to_string(),
                    include_examples: false,
                    max_chars: 1024,
                    resource: Some(bad.to_string()),
                })
                .expect_err("bad rel_path must fail");
            assert_eq!(err.code, ErrorCode::SchemaInvalid, "failed for '{bad}'");
        }

        // MCP tool rejected when resource is passed.
        let tool_err = router
            .inspect(LazyInspectInput {
                id: "mcp:demo-mcp/echo".to_string(),
                include_examples: false,
                max_chars: 1024,
                resource: Some("references/checklist.md".to_string()),
            })
            .expect_err("mcp tool with resource must fail");
        assert_eq!(tool_err.code, ErrorCode::SchemaInvalid);
    }

    struct ErrorOutcomeTransport {
        outcome: McpCallOutcome,
    }

    #[async_trait]
    impl McpTransportPort for ErrorOutcomeTransport {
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
            _tool_name: &str,
            _arguments: Value,
            _timeout_ms: u64,
            _cwd: Option<&std::path::Path>,
        ) -> Result<McpCallOutcome, AgyLazyError> {
            Ok(self.outcome.clone())
        }

        async fn shutdown_idle(&self) -> usize {
            0
        }

        async fn shutdown_all(&self) {}
    }

    #[tokio::test]
    async fn call_propagates_mcp_is_error_with_router_tool_error_and_telemetry_false() {
        let telemetry = Arc::new(MockTelemetry::default());
        let transport = Arc::new(ErrorOutcomeTransport {
            outcome: McpCallOutcome {
                content: json!({
                    "isError": true,
                    "content": [
                        {"type": "text", "text": "rate limit exceeded on upstream API"}
                    ]
                }),
                latency_ms: 17,
                spawned_cold: true,
                is_error: true,
            },
        });
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(fixture_items())),
            transport,
            telemetry.clone(),
            vec![fixture_server()],
            30_000,
        );

        let out = router
            .call(LazyCallInput {
                id: Some("mcp:demo-mcp/echo".to_string()),
                arguments: Some(Map::new()),
                cwd: None,
                pipeline: None,
                select: None,
                max_result_chars: None,
                timeout_ms: 5_000,
            })
            .await;

        assert!(!out.ok);
        assert_eq!(out.latency_ms, 17);
        assert_eq!(out.spawned_cold, Some(true));
        assert!(out.content.is_some());
        assert_eq!(out.content.as_ref().unwrap()["isError"], true);
        let err = out.error.expect("RouterToolError envelope");
        assert_eq!(err.code, ErrorCode::RouterToolError);
        assert!(!err.retryable);
        assert!(err.message.contains("rate limit exceeded"));

        let events = telemetry.load_events().unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            TelemetryEvent::Call {
                id,
                latency_ms,
                spawned_cold,
                ok,
                ..
            } => {
                assert_eq!(id, "mcp:demo-mcp/echo");
                assert_eq!(*latency_ms, 17);
                assert!(*spawned_cold);
                assert!(!ok);
            }
            other => panic!("unexpected telemetry event: {other:?}"),
        }
    }

    #[test]
    fn find_telemetry_uses_serialized_result_tokens_not_full_body_estimate() {
        let huge_body_item = CatalogItem::from_skill(
            SkillDescriptor {
                id: "skill:demo/huge".to_string(),
                name: "huge".to_string(),
                source: "global".to_string(),
                summary: "short summary".to_string(),
                description: "Short description".to_string(),
                body: "x".repeat(100_000),
                references: vec![],
                tags: vec![],
                estimated_tokens: 50_000,
            },
            PinTier::Lazy,
        );
        let telemetry = Arc::new(MockTelemetry::default());
        let router = MetaToolRouter::new(
            Arc::new(MockCatalog::new(vec![huge_body_item])),
            Arc::new(MockTransport::new(false)),
            telemetry.clone(),
            vec![],
            30_000,
        );

        let found = router
            .find(LazyFindInput {
                query: "huge".to_string(),
                kind: LazyFindKind::All,
                source: None,
                limit: 5,
                cursor: None,
                include_schema: false,
            })
            .expect("find ok");
        assert_eq!(found.items.len(), 1);
        let expected_tokens =
            estimate_tokens_conservative(&serde_json::to_string(&found.items[0]).unwrap());
        assert!(expected_tokens < 200);

        let events = telemetry.load_events().unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            TelemetryEvent::Find {
                estimated_tokens, ..
            } => {
                assert_eq!(*estimated_tokens, expected_tokens);
                assert!(*estimated_tokens < 200);
            }
            other => panic!("unexpected telemetry event: {other:?}"),
        }
    }

    #[test]
    fn find_include_schema_rechecks_excluded_tier() {
        struct DivergentCatalog {
            search_item: CatalogItem,
            live_item: CatalogItem,
        }
        impl CatalogIndexPort for DivergentCatalog {
            fn upsert(&mut self, _item: CatalogItem) {}
            fn search(&self, _input: &LazyFindInput) -> LazyFindOutput {
                LazyFindOutput {
                    items: vec![LazyFindResultItem {
                        id: self.search_item.id.clone(),
                        kind: self.search_item.kind,
                        name: self.search_item.name.clone(),
                        source: non_empty_option(self.search_item.source.clone()),
                        summary: self.search_item.summary.clone(),
                        tier: self.search_item.tier,
                        score: 1.0,
                        estimated_tokens: Some(self.search_item.estimated_tokens),
                        input_schema: None,
                    }],
                    total: 1,
                    truncated: false,
                    next_cursor: None,
                }
            }
            fn get(&self, id: &str) -> Option<CatalogItem> {
                (id == self.live_item.id).then(|| self.live_item.clone())
            }
            fn all(&self) -> Vec<CatalogItem> {
                vec![self.live_item.clone()]
            }
        }

        let search_item = make_paginated_tool("secret", PinTier::Lazy);
        let mut live_item = search_item.clone();
        live_item.tier = PinTier::Excluded;
        let router = MetaToolRouter::new(
            Arc::new(DivergentCatalog {
                search_item,
                live_item,
            }),
            Arc::new(MockTransport::new(false)),
            Arc::new(MockTelemetry::default()),
            vec![],
            30_000,
        );

        let out = router
            .find(LazyFindInput {
                query: "secret".to_string(),
                kind: LazyFindKind::All,
                source: None,
                limit: 5,
                cursor: None,
                include_schema: true,
            })
            .expect("find ok");
        assert!(out.items.is_empty());
        assert_eq!(out.total, 0);
    }
}
