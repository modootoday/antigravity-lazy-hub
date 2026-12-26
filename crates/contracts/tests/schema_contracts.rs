use agy_lazy_contracts::{
    AgyLazyConfig, AgyLazyError, CatalogItemKind, ErrorCode, ErrorEnvelope, LazyCallInput,
    LazyCallOutput, LazyFindInput, LazyFindKind, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, ManagedInventory, McpServerConfig, McpTransportKind,
    PinCandidate, PinTier, ProjectionScope, SkillCallContent, SkillDescriptor, SnapshotEntry,
    SnapshotManifest, TelemetryBreakdown, TelemetryReport, CONFIG_SCHEMA_VERSION,
    DEFAULT_CALL_TIMEOUT_MS, DEFAULT_FIND_LIMIT, DEFAULT_INSPECT_MAX_CHARS,
    INVENTORY_SCHEMA_VERSION, SNAPSHOT_MANIFEST_VERSION, TELEMETRY_SCHEMA_VERSION,
};
use chrono::{TimeZone, Utc};
use jsonschema::Validator;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn load_schema(filename: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(filename);
    let raw = fs::read_to_string(&path).expect("schema file must exist");
    serde_json::from_str(&raw).expect("schema JSON must parse")
}

fn def_schema(root: &Value, def_name: &str) -> Value {
    let mut wrapped = root.clone();
    let obj = wrapped.as_object_mut().expect("schema root must be object");
    obj.insert("$ref".to_string(), json!(format!("#/$defs/{def_name}")));
    wrapped
}

fn compile_validator(schema: &Value) -> Validator {
    jsonschema::draft202012::new(schema).expect("schema must compile under Draft 2020-12")
}

fn assert_valid(schema: &Value, instance: &Value, label: &str) {
    let validator = compile_validator(schema);
    if let Err(err) = validator.validate(instance) {
        panic!("{label} failed Draft 2020-12 validation: {err}\npayload: {instance}");
    }
}

fn assert_invalid(schema: &Value, instance: &Value, label: &str) {
    let validator = compile_validator(schema);
    assert!(
        !validator.is_valid(instance),
        "{label} unexpectedly passed Draft 2020-12 validation\npayload: {instance}"
    );
}

#[test]
fn config_default_matches_draft_2020_12_schema() {
    let schema = load_schema("config.schema.json");
    let cfg = AgyLazyConfig::default();
    assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    let val = serde_json::to_value(&cfg).unwrap();
    assert_valid(&schema, &val, "AgyLazyConfig::default");

    let roundtrip: AgyLazyConfig = serde_json::from_value(val).unwrap();
    assert_eq!(cfg, roundtrip);
}

#[test]
fn telemetry_report_matches_draft_2020_12_schema() {
    let schema = load_schema("telemetry-report.schema.json");
    let report = TelemetryReport {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        generated_at: Utc.with_ymd_and_hms(2026, 12, 26, 19, 30, 0).unwrap(),
        turns: 5,
        baseline_static_tokens: 10_000,
        hybrid_tokens: 5_000,
        breakdown: Some(TelemetryBreakdown {
            pinned_tokens_total: Some(2_000),
            meta_tool_tokens_total: Some(1_500),
            search_turn_tokens_total: Some(500),
            lazy_loaded_tokens_total: Some(1_000),
        }),
        net_savings_tokens: 5_000,
        net_savings_ratio: 0.5,
        break_even_turn: Some(2),
        inversion_detected: false,
        pin_candidates: vec![PinCandidate {
            id: "skill:spec-gate".to_string(),
            kind: CatalogItemKind::Skill,
            search_hits: 4,
            estimated_tokens: 320,
            reason: "searched >= promote_after_searches (3)".to_string(),
        }],
    };
    let val = serde_json::to_value(&report).unwrap();
    assert_valid(&schema, &val, "TelemetryReport");

    let roundtrip: TelemetryReport = serde_json::from_value(val).unwrap();
    assert_eq!(report, roundtrip);
}

#[test]
fn meta_tools_dtos_match_draft_2020_12_schema() {
    let root = load_schema("meta-tools.schema.json");

    let find_in = LazyFindInput {
        query: "deploy".to_string(),
        kind: LazyFindKind::All,
        source: Some("workspace".to_string()),
        limit: DEFAULT_FIND_LIMIT,
        cursor: None,
    };
    let find_in_val = serde_json::to_value(&find_in).unwrap();
    assert_valid(
        &def_schema(&root, "lazyFindInput"),
        &find_in_val,
        "LazyFindInput",
    );
    assert_eq!(find_in, serde_json::from_value(find_in_val).unwrap());

    let find_out = LazyFindOutput {
        items: vec![LazyFindResultItem {
            id: "mcp:github:create_pr".to_string(),
            kind: CatalogItemKind::McpTool,
            name: "create_pr".to_string(),
            source: Some("github".to_string()),
            summary: "Open a pull request".to_string(),
            tier: PinTier::Lazy,
            score: 1.5,
            estimated_tokens: Some(180),
        }],
        total: 1,
        truncated: false,
        next_cursor: None,
    };
    let find_out_val = serde_json::to_value(&find_out).unwrap();
    assert_valid(
        &def_schema(&root, "lazyFindOutput"),
        &find_out_val,
        "LazyFindOutput",
    );
    assert_eq!(find_out, serde_json::from_value(find_out_val).unwrap());

    let inspect_in = LazyInspectInput {
        id: "skill:spec-gate".to_string(),
        include_examples: false,
        max_chars: DEFAULT_INSPECT_MAX_CHARS,
    };
    let inspect_in_val = serde_json::to_value(&inspect_in).unwrap();
    assert_valid(
        &def_schema(&root, "lazyInspectInput"),
        &inspect_in_val,
        "LazyInspectInput",
    );

    let inspect_out = LazyInspectOutput {
        id: "skill:spec-gate".to_string(),
        kind: CatalogItemKind::Skill,
        name: "spec-gate".to_string(),
        source: Some("workspace".to_string()),
        description: "Validate canonical docs".to_string(),
        input_schema: None,
        skill_body: Some("# Run specfold check".to_string()),
        references: Some(vec!["references/checklist.md".to_string()]),
        truncated: false,
        estimated_tokens: Some(120),
    };
    let inspect_out_val = serde_json::to_value(&inspect_out).unwrap();
    assert_valid(
        &def_schema(&root, "lazyInspectOutput"),
        &inspect_out_val,
        "LazyInspectOutput",
    );

    let mut args = Map::new();
    args.insert("target".to_string(), json!("pr-5"));
    let call_in = LazyCallInput {
        id: "skill:spec-gate".to_string(),
        arguments: args.clone(),
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    let call_in_val = serde_json::to_value(&call_in).unwrap();
    assert_valid(
        &def_schema(&root, "lazyCallInput"),
        &call_in_val,
        "LazyCallInput",
    );

    let skill_content = SkillCallContent {
        instructions: "Run specfold --no-local check".to_string(),
        references: vec!["references/checklist.md".to_string()],
        arguments: args,
        source: Some("workspace".to_string()),
    };
    assert_valid(
        &def_schema(&root, "skillCallContent"),
        &serde_json::to_value(&skill_content).unwrap(),
        "SkillCallContent",
    );

    let skill_out = LazyCallOutput::skill_ok("skill:spec-gate", skill_content, 2);
    assert_eq!(skill_out.spawned_cold, Some(false));
    assert_valid(
        &def_schema(&root, "lazyCallOutput"),
        &serde_json::to_value(&skill_out).unwrap(),
        "LazyCallOutput::skill_ok",
    );

    let mcp_out = LazyCallOutput::mcp_ok("mcp:github:create_pr", json!({ "number": 5 }), 42, true);
    assert_valid(
        &def_schema(&root, "lazyCallOutput"),
        &serde_json::to_value(&mcp_out).unwrap(),
        "LazyCallOutput::mcp_ok",
    );

    let err_out = LazyCallOutput::failure(
        "mcp:github:create_pr",
        CatalogItemKind::McpTool,
        AgyLazyError::new(ErrorCode::RouterTimeout, "downstream timeout").into_envelope(),
        30_000,
        Some(true),
    );
    assert_valid(
        &def_schema(&root, "lazyCallOutput"),
        &serde_json::to_value(&err_out).unwrap(),
        "LazyCallOutput::failure",
    );

    // Invalid skill output attempting cold spawn must fail schema validation.
    let bad_skill_out = json!({
        "ok": true,
        "id": "skill:spec-gate",
        "kind": "skill",
        "content": { "instructions": "x", "references": [], "arguments": {} },
        "latency_ms": 1,
        "spawned_cold": true
    });
    assert_invalid(
        &def_schema(&root, "lazyCallOutput"),
        &bad_skill_out,
        "skill output with spawned_cold=true",
    );
}

#[test]
fn all_error_codes_match_canonical_regex_and_envelope_schema() {
    let root = load_schema("meta-tools.schema.json");
    let env_schema = def_schema(&root, "errorEnvelope");

    for code in ErrorCode::ALL {
        let s = code.as_str();
        assert!(s.starts_with("AGY_LAZY_"), "unexpected prefix: {s}");
        let env = ErrorEnvelope::new(code, format!("test error for {s}"));
        let val = serde_json::to_value(&env).unwrap();
        assert_valid(&env_schema, &val, s);
        let decoded: ErrorEnvelope = serde_json::from_value(val).unwrap();
        assert_eq!(decoded.code, code);
    }
}

#[test]
fn snapshot_manifest_schema_and_path_traversal_validation() {
    let schema = load_schema("snapshot.schema.json");
    let sha = "a".repeat(64);
    let manifest = SnapshotManifest {
        version: SNAPSHOT_MANIFEST_VERSION,
        created_at: Utc.with_ymd_and_hms(2026, 12, 26, 19, 40, 0).unwrap(),
        entries: vec![
            SnapshotEntry {
                relative_path: "mcp_config.json".to_string(),
                original_exists: true,
                sha256: Some(sha),
                backup_file: Some("000-mcp_config.json.bak".to_string()),
            },
            SnapshotEntry {
                relative_path: "plugins.json".to_string(),
                original_exists: false,
                sha256: None,
                backup_file: None,
            },
        ],
    };

    manifest.validate().expect("valid manifest must pass");
    let val = serde_json::to_value(&manifest).unwrap();
    assert_valid(&schema, &val, "SnapshotManifest");

    let mut traversal = manifest.clone();
    traversal.entries[1].relative_path = "../escape.json".to_string();
    assert_eq!(
        traversal.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut abs_path = manifest.clone();
    abs_path.entries[1].relative_path = "/etc/passwd".to_string();
    assert_eq!(
        abs_path.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut win_abs = manifest.clone();
    win_abs.entries[1].relative_path = "C:\\Windows\\win.ini".to_string();
    assert_eq!(
        win_abs.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut bad_backup = manifest.clone();
    bad_backup.entries[0].backup_file = Some("../evil.bak".to_string());
    assert_eq!(
        bad_backup.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut bad_sha = manifest.clone();
    bad_sha.entries[0].sha256 = Some("UPPERCASE".to_string());
    assert_eq!(
        bad_sha.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut inconsistent = manifest;
    inconsistent.entries[1].sha256 = Some("b".repeat(64));
    assert_eq!(
        inconsistent.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&inconsistent).unwrap(),
        "inconsistent original_exists=false with sha256",
    );
}

#[test]
fn managed_inventory_schema_and_validation() {
    let schema = load_schema("inventory.schema.json");
    let inventory = ManagedInventory {
        schema_version: INVENTORY_SCHEMA_VERSION,
        created_at: Utc.with_ymd_and_hms(2026, 12, 26, 21, 30, 0).unwrap(),
        scope: ProjectionScope::Global,
        baseline_static_tokens: 4_800,
        servers: vec![
            McpServerConfig {
                name: "github".to_string(),
                transport: McpTransportKind::Stdio {
                    command: "npx".to_string(),
                    args: vec![
                        "-y".to_string(),
                        "@modelcontextprotocol/server-github".to_string(),
                    ],
                    env: BTreeMap::new(),
                },
                source: "global".to_string(),
            },
            McpServerConfig {
                name: "docs".to_string(),
                transport: McpTransportKind::StreamableHttp {
                    url: "https://example.com/mcp".to_string(),
                    headers: BTreeMap::new(),
                },
                source: "workspace".to_string(),
            },
        ],
        skills: vec![SkillDescriptor {
            id: "skill:spec-gate".to_string(),
            name: "spec-gate".to_string(),
            source: "workspace".to_string(),
            summary: "Validate canonical docs".to_string(),
            description: "Validate canonical docs".to_string(),
            body: "# Spec Gate".to_string(),
            references: vec!["references/checklist.md".to_string()],
            tags: vec!["spec".to_string()],
            estimated_tokens: 180,
        }],
        disabled_plugins: vec!["legacy-pack".to_string()],
    };

    inventory.validate().expect("valid inventory must pass");
    let val = serde_json::to_value(&inventory).unwrap();
    assert_valid(&schema, &val, "ManagedInventory");

    let roundtrip: ManagedInventory = serde_json::from_value(val).unwrap();
    assert_eq!(inventory, roundtrip);

    let mut bad_version = inventory.clone();
    bad_version.schema_version = 99;
    assert_eq!(
        bad_version.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&bad_version).unwrap(),
        "inventory with invalid schema_version",
    );

    let mut disables_self = inventory.clone();
    disables_self.disabled_plugins = vec!["agy-lazy".to_string()];
    assert_eq!(
        disables_self.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&disables_self).unwrap(),
        "inventory disabling self-plugin agy-lazy",
    );

    let mut dup_plugin = inventory.clone();
    dup_plugin.disabled_plugins = vec!["dup".to_string(), "dup".to_string()];
    assert_eq!(
        dup_plugin.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&dup_plugin).unwrap(),
        "inventory with duplicate disabled_plugins",
    );

    let mut empty_cmd = inventory;
    empty_cmd.servers[0].transport = McpTransportKind::Stdio {
        command: "  ".to_string(),
        args: vec![],
        env: BTreeMap::new(),
    };
    assert_eq!(
        empty_cmd.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
}
