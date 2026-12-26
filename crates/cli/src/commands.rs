use crate::runtime::{
    build_policy_engine, load_and_validate_config, AppRuntime, DEFAULT_CONFIG_ROOT_REL,
};
use agy_lazy_contracts::{
    AdapterProjectionPort, AgyLazyError, ErrorCode, LazyCallInput, LazyCallOutput, LazyFindInput,
    LazyFindKind, LazyFindOutput, LazyInspectInput, LazyInspectOutput, ManagedInventory,
    ProjectionPlan, ProjectionScope, SnapshotManifest, TelemetryReport, TelemetrySinkPort,
    INVENTORY_SCHEMA_VERSION,
};
use agy_lazy_router::{estimate_tokens_conservative, meta_tool_definitions};
use agy_lazy_telemetry::{TelemetryCalculator, TelemetryInput};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::io::Write;
use std::path::PathBuf;

pub fn write_json_stdout<T: Serialize>(value: &T) -> Result<(), AgyLazyError> {
    let mut text = serde_json::to_string_pretty(value).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("failed to serialize output JSON: {err}"),
        )
    })?;
    text.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed writing stdout: {err}"),
        )
    })?;
    out.flush().map_err(|err| {
        AgyLazyError::new(
            ErrorCode::AdapterIoError,
            format!("failed flushing stdout: {err}"),
        )
    })
}

pub fn run_sync(
    app: &AppRuntime,
    config_root_override: Option<PathBuf>,
) -> Result<SnapshotManifest, AgyLazyError> {
    let config_root = app.resolve_config_root(config_root_override);
    let adapter = app.adapter(config_root);
    let pinned_items = app.pinned_items();
    let meta_server = app.self_mcp_server_config();
    let plan = ProjectionPlan {
        scope: ProjectionScope::Workspace,
        pinned_items,
        pinned_servers: Vec::new(),
        disable_plugins: Vec::new(),
        meta_server,
        inventory: ManagedInventory {
            schema_version: INVENTORY_SCHEMA_VERSION,
            created_at: Utc::now(),
            scope: ProjectionScope::Workspace,
            baseline_static_tokens: 0,
            servers: Vec::new(),
            skills: Vec::new(),
            disabled_plugins: Vec::new(),
        },
    };
    adapter.sync(&plan)
}

pub fn run_restore(
    app: &AppRuntime,
    config_root_override: Option<PathBuf>,
) -> Result<SnapshotManifest, AgyLazyError> {
    let config_root = app.resolve_config_root(config_root_override);
    let adapter = app.adapter(config_root);
    adapter.restore()
}

pub fn run_find(
    app: &AppRuntime,
    query: String,
    kind: LazyFindKind,
    source: Option<String>,
    limit: u32,
    cursor: Option<String>,
) -> Result<LazyFindOutput, AgyLazyError> {
    app.router.find(LazyFindInput {
        query,
        kind,
        source,
        limit,
        cursor,
    })
}

pub fn run_inspect(
    app: &AppRuntime,
    id: String,
    include_examples: bool,
    max_chars: usize,
) -> Result<LazyInspectOutput, AgyLazyError> {
    app.router.inspect(LazyInspectInput {
        id,
        include_examples,
        max_chars,
    })
}

pub async fn run_call(
    app: &AppRuntime,
    id: String,
    args_json: &str,
    timeout_ms: u64,
) -> Result<LazyCallOutput, AgyLazyError> {
    let parsed: Value = serde_json::from_str(args_json).map_err(|err| {
        AgyLazyError::new(
            ErrorCode::SchemaInvalid,
            format!("--args must be a valid JSON object: {err}"),
        )
    })?;
    let arguments: Map<String, Value> = match parsed {
        Value::Object(map) => map,
        _ => {
            return Err(AgyLazyError::new(
                ErrorCode::SchemaInvalid,
                "--args must be a JSON object",
            ));
        }
    };
    Ok(app
        .router
        .call(LazyCallInput {
            id,
            arguments,
            timeout_ms,
        })
        .await)
}

pub fn run_report(
    app: &AppRuntime,
    turns_override: Option<u64>,
) -> Result<TelemetryReport, AgyLazyError> {
    let events = app.telemetry.load_events()?;
    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tool_tokens = estimate_tokens_conservative(&defs_json);
    let turns = turns_override.unwrap_or(app.config.telemetry.baseline_turns);

    Ok(TelemetryCalculator::build_report(&TelemetryInput {
        turns,
        meta_tool_tokens_per_turn: meta_tool_tokens,
        promote_after_searches: app.config.telemetry.promote_after_searches,
        catalog: &app.catalog_items,
        events: &events,
        generated_at: Utc::now(),
    }))
}

pub fn run_doctor(
    workspace: PathBuf,
    explicit_config: Option<PathBuf>,
    config_root_override: Option<PathBuf>,
) -> Value {
    let mut checks = Vec::new();
    let mut all_ok = true;

    let version = env!("CARGO_PKG_VERSION");
    let config_root =
        config_root_override.unwrap_or_else(|| workspace.join(DEFAULT_CONFIG_ROOT_REL));

    // 1. Meta-tool definition token overhead check.
    let defs = meta_tool_definitions();
    let defs_json = serde_json::to_string(&defs).unwrap_or_else(|_| "[]".to_string());
    let meta_tokens = estimate_tokens_conservative(&defs_json);
    let meta_budget_ok = defs.len() == 3 && meta_tokens < 400;
    if !meta_budget_ok {
        all_ok = false;
    }
    checks.push(json!({
        "name": "meta_tool_budget",
        "ok": meta_budget_ok,
        "tool_count": defs.len(),
        "estimated_tokens": meta_tokens,
        "limit": 400
    }));

    // 2. Config validation + Lua policy sandbox check.
    let loaded = load_and_validate_config(&workspace, explicit_config);
    let (config_ok, config_detail, lua_ok, lua_detail, custom_meta_limit) = match loaded {
        Ok(cfg) => {
            let meta_limit = cfg.config.pinning.max_meta_tool_tokens;
            let lua_res = build_policy_engine(&cfg.config.lua_policy);
            let (l_ok, l_msg) = match lua_res {
                Ok(_) => (
                    true,
                    if cfg.config.lua_policy.script_path.is_some() && cfg.config.lua_policy.enabled
                    {
                        "Lua 5.4 policy script compiled inside sandbox".to_string()
                    } else {
                        "Lua 5.4 policy disabled (no script configured)".to_string()
                    },
                ),
                Err(err) => (false, err.message),
            };
            let msg = match cfg.path {
                Some(ref p) => format!("loaded {}", p.display()),
                None => "using built-in default configuration".to_string(),
            };
            (true, msg, l_ok, l_msg, meta_limit)
        }
        Err(err) => (
            false,
            format!("{}: {}", err.code.as_str(), err.message),
            false,
            "skipped due to invalid config".to_string(),
            400,
        ),
    };
    if !config_ok || !lua_ok || meta_tokens >= custom_meta_limit {
        all_ok = false;
    }
    checks.push(json!({
        "name": "config",
        "ok": config_ok,
        "detail": config_detail
    }));
    checks.push(json!({
        "name": "lua_sandbox",
        "ok": lua_ok,
        "detail": lua_detail
    }));

    // 3. Discovery roots inspection.
    let skills_dir = config_root.join("skills");
    let mcp_config_file = config_root.join("mcp_config.json");
    checks.push(json!({
        "name": "discovery_roots",
        "ok": true,
        "workspace_exists": workspace.is_dir(),
        "config_root": config_root.display().to_string(),
        "config_root_exists": config_root.is_dir(),
        "skills_dir_exists": skills_dir.is_dir(),
        "mcp_config_exists": mcp_config_file.is_file()
    }));

    json!({
        "ok": all_ok,
        "version": version,
        "workspace": workspace.display().to_string(),
        "checks": checks
    })
}
