use agy_lazy_contracts::{
    AdapterProtectionConfig, AgyLazyConfig, AgyLazyError, ApplyTiming, AuthServerStatus,
    Bm25fWeights, CacheScope, CatalogItemKind, ErrorCode, ErrorEnvelope, KvCacheCostAnalysis,
    LazyCallInput, LazyCallOutput, LazyFindInput, LazyFindKind, LazyFindOutput, LazyFindResultItem,
    LazyInspectInput, LazyInspectOutput, ManagedInventory, McpCacheMetadata, McpServerConfig,
    McpToolDescriptor, McpTransportKind, OAuthBrokerConfig, OfficialMarketplacePolicy,
    OptimizationAction, OptimizationPlan, OptimizationRecommendation, OutputGuardConfig,
    PinCandidate, PinTier, PluginCapabilitySummary, PolicyContext, ProjectionScope,
    PromptAuditReport, PromptBudgetBreakdown, ProtectedPluginRecord, ProtectionReason,
    RetrievalConfig, ServerHealthEntry, SkillCallContent, SkillDescriptor, SnapshotEntry,
    SnapshotManifest, SyncDryRunReport, TelemetryBreakdown, TelemetryConfig, TelemetryReport,
    TokenHogCategory, TokenHogEntry, VaultLinkEntry, VaultLinkKind, VaultSnapshotEntry,
    VaultedSkillEntry, WhitelistedServerRecord, WorkspaceProfileConfig,
    AUDIT_REPORT_SCHEMA_VERSION, CONFIG_SCHEMA_VERSION, DEFAULT_CALL_TIMEOUT_MS,
    DEFAULT_FIND_LIMIT, DEFAULT_INSPECT_MAX_CHARS, INVENTORY_SCHEMA_VERSION,
    OPTIMIZATION_PLAN_SCHEMA_VERSION, SNAPSHOT_MANIFEST_VERSION, TELEMETRY_SCHEMA_VERSION,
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
    assert_eq!(
        cfg.adapter.protection,
        AdapterProtectionConfig {
            protect_hooks_rules_agents: true,
            official_marketplace_policy: OfficialMarketplacePolicy::CapabilitiesOnly,
            vault_direct_skills: true,
            vault_links: true,
            protect_executable_skills: true,
            vault_plugin_skills: true,
            vault_plugin_skills_exclude: vec![],
            demote_plugin_rules: true,
            demote_plugin_rules_exclude: vec![],
            proxy_plugin_mcp_servers: true,
            proxy_plugin_mcp_exclude: vec![],
            protected_plugins: vec![],
            protected_servers: vec![],
        }
    );
    assert_eq!(
        cfg.retrieval,
        Some(RetrievalConfig {
            bm25f_weights: Bm25fWeights {
                name: 3.0,
                tags: 2.5,
                summary: 1.5,
                args: 1.0,
            },
            rrf_k: 60,
            enable_synonyms: true,
            enable_semantic_rrf: true,
            embeddings_path: None,
        })
    );
    assert_eq!(
        cfg.output_guard,
        Some(OutputGuardConfig {
            default_max_result_chars: 16_384,
            offload_dir: None,
        })
    );
    assert_eq!(
        cfg.oauth_broker,
        Some(OAuthBrokerConfig {
            enabled: true,
            callback_timeout_sec: 120,
            refresh_skew_sec: 60,
        })
    );
    assert_eq!(
        cfg.workspace_profile,
        Some(WorkspaceProfileConfig {
            active_profile: None,
            auto_detect: true,
        })
    );
    assert_eq!(cfg.telemetry.decay_half_life_days, 7.0);
    assert_eq!(cfg.telemetry.demote_after_idle_days, 14.0);
    assert_eq!(cfg.telemetry.promote_score_threshold, 3.0);
    let val = serde_json::to_value(&cfg).unwrap();
    assert!(val["adapter"]["protection"]
        .get("whitelist_official_marketplace")
        .is_none());
    assert_eq!(
        val["adapter"]["protection"]["official_marketplace_policy"],
        json!("capabilities_only")
    );
    assert_valid(&schema, &val, "AgyLazyConfig::default");

    let roundtrip: AgyLazyConfig = serde_json::from_value(val).unwrap();
    assert_eq!(cfg, roundtrip);

    // Zero-legacy check: removed boolean flag must be rejected.
    let mut legacy_flag = serde_json::to_value(&cfg).unwrap();
    legacy_flag["adapter"]["protection"]["whitelist_official_marketplace"] = json!(true);
    assert_invalid(
        &schema,
        &legacy_flag,
        "legacy whitelist_official_marketplace rejected by schema",
    );
    assert!(
        serde_json::from_value::<AgyLazyConfig>(legacy_flag).is_err(),
        "legacy whitelist_official_marketplace must be rejected by Rust serde"
    );

    // Config without explicit optional RC5 sections must deserialize with defaults.
    let partial: AgyLazyConfig = serde_json::from_value(json!({})).unwrap();
    assert_eq!(partial, AgyLazyConfig::default());

    let mut telemetry_only_required = serde_json::to_value(&cfg).unwrap();
    let t_obj = telemetry_only_required["telemetry"]
        .as_object_mut()
        .unwrap();
    t_obj.remove("decay_half_life_days");
    t_obj.remove("demote_after_idle_days");
    t_obj.remove("promote_score_threshold");
    assert_valid(
        &schema,
        &telemetry_only_required,
        "AgyLazyConfig without RC5 telemetry fields",
    );
    let decoded_t: TelemetryConfig =
        serde_json::from_value(telemetry_only_required["telemetry"].clone()).unwrap();
    assert_eq!(decoded_t.decay_half_life_days, 7.0);
    assert_eq!(decoded_t.demote_after_idle_days, 14.0);
    assert_eq!(decoded_t.promote_score_threshold, 3.0);

    // Config without explicit `adapter.protection` must deserialize with schema defaults.
    let mut without_protection = serde_json::to_value(&cfg).unwrap();
    without_protection["adapter"]
        .as_object_mut()
        .unwrap()
        .remove("protection");
    assert_valid(
        &schema,
        &without_protection,
        "AgyLazyConfig without protection",
    );
    let decoded: AgyLazyConfig = serde_json::from_value(without_protection).unwrap();
    assert_eq!(
        decoded.adapter.protection,
        AdapterProtectionConfig::default()
    );

    // Invalid protection field type must fail Draft 2020-12 schema.
    let mut bad_protection = serde_json::to_value(&cfg).unwrap();
    bad_protection["adapter"]["protection"]["extra_unknown"] = json!(true);
    assert_invalid(&schema, &bad_protection, "adapter.protection unknown field");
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
        include_schema: true,
    };
    let find_in_val = serde_json::to_value(&find_in).unwrap();
    assert_valid(
        &def_schema(&root, "lazyFindInput"),
        &find_in_val,
        "LazyFindInput",
    );
    assert_eq!(find_in, serde_json::from_value(find_in_val).unwrap());

    let mut inline_schema = Map::new();
    inline_schema.insert("type".to_string(), json!("object"));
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
            input_schema: Some(inline_schema),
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
        resource: None,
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
        id: Some("skill:spec-gate".to_string()),
        arguments: Some(args.clone()),
        cwd: None,
        pipeline: None,
        select: Some(vec!["items[].id".to_string()]),
        max_result_chars: Some(8192),
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    call_in.validate_xor().expect("direct call XOR valid");
    let call_in_val = serde_json::to_value(&call_in).unwrap();
    assert_valid(
        &def_schema(&root, "lazyCallInput"),
        &call_in_val,
        "LazyCallInput direct",
    );

    let pipeline_in = LazyCallInput {
        id: None,
        arguments: None,
        cwd: None,
        pipeline: Some("return call('mcp:github:list_prs', {})".to_string()),
        select: Some(vec!["title".to_string()]),
        max_result_chars: Some(4096),
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    pipeline_in.validate_xor().expect("pipeline call XOR valid");
    assert_valid(
        &def_schema(&root, "lazyCallInput"),
        &serde_json::to_value(&pipeline_in).unwrap(),
        "LazyCallInput pipeline",
    );

    let bad_both = LazyCallInput {
        id: Some("skill:spec-gate".to_string()),
        arguments: Some(args.clone()),
        cwd: None,
        pipeline: Some("return 1".to_string()),
        select: None,
        max_result_chars: None,
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    assert_eq!(
        bad_both.validate_xor().unwrap_err().code,
        ErrorCode::SchemaInvalid
    );
    assert_invalid(
        &def_schema(&root, "lazyCallInput"),
        &serde_json::to_value(&bad_both).unwrap(),
        "LazyCallInput both direct and pipeline",
    );

    let bad_partial = LazyCallInput {
        id: Some("skill:spec-gate".to_string()),
        arguments: None,
        cwd: None,
        pipeline: None,
        select: None,
        max_result_chars: None,
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    assert_eq!(
        bad_partial.validate_xor().unwrap_err().code,
        ErrorCode::SchemaInvalid
    );
    assert_invalid(
        &def_schema(&root, "lazyCallInput"),
        &serde_json::to_value(&bad_partial).unwrap(),
        "LazyCallInput missing arguments",
    );

    let bad_empty = LazyCallInput {
        id: None,
        arguments: None,
        cwd: None,
        pipeline: None,
        select: None,
        max_result_chars: None,
        timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
    };
    assert_eq!(
        bad_empty.validate_xor().unwrap_err().code,
        ErrorCode::SchemaInvalid
    );
    assert_invalid(
        &def_schema(&root, "lazyCallInput"),
        &serde_json::to_value(&bad_empty).unwrap(),
        "LazyCallInput empty",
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

    let mut mcp_out =
        LazyCallOutput::mcp_ok("mcp:github:create_pr", json!({ "number": 5 }), 42, true);
    mcp_out.truncated = true;
    mcp_out.offloaded_path = Some(".agy-lazy/offload/123-pr-deadbeef.json".to_string());
    mcp_out.original_chars = Some(48_000);
    assert_valid(
        &def_schema(&root, "lazyCallOutput"),
        &serde_json::to_value(&mcp_out).unwrap(),
        "LazyCallOutput::mcp_ok with offload",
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
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 40, 0).unwrap();
    let updated_ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let manifest = SnapshotManifest {
        version: SNAPSHOT_MANIFEST_VERSION,
        snapshot_id: "20261226T194000000Z".to_string(),
        created_at: ts,
        updated_at: updated_ts,
        entries: vec![
            SnapshotEntry {
                relative_path: "mcp_config.json".to_string(),
                original_exists: true,
                sha256: Some(sha),
                backup_file: Some("20261226T194000000Z__000_mcp_config.json.bak".to_string()),
                backed_up_at: ts,
                unix_mode: None,
            },
            SnapshotEntry {
                relative_path: "plugins.json".to_string(),
                original_exists: false,
                sha256: None,
                backup_file: None,
                backed_up_at: ts,
                unix_mode: None,
            },
        ],
        vault_entries: vec![VaultSnapshotEntry {
            relative_path: "skills/loose-skill/SKILL.md".to_string(),
            vault_rel_path: "vault/skills/loose-skill/SKILL.md".to_string(),
            sha256: "c".repeat(64),
            size_bytes: 128,
            backed_up_at: ts,
            unix_mode: None,
        }],
        vault_links: vec![VaultLinkEntry {
            link_type: VaultLinkKind::Junction,
            relative_path: "skills/dangling-link".to_string(),
            target_path: r"C:\Users\alice\.gemini\config\plugins\missing\skills\foo".to_string(),
            target_is_dir: None,
            backed_up_at: Some(ts),
        }],
    };

    manifest.validate().expect("valid manifest must pass");
    let val = serde_json::to_value(&manifest).unwrap();
    assert_valid(&schema, &val, "SnapshotManifest");

    // Zero-legacy check: v1 manifest JSON must be rejected by both schema and Rust.
    let v1_legacy = json!({
        "version": 1,
        "created_at": "2026-12-26T19:40:00Z",
        "entries": [{
            "relative_path": "plugins.json",
            "original_exists": false,
            "sha256": null,
            "backup_file": null
        }]
    });
    assert_invalid(&schema, &v1_legacy, "legacy v1 snapshot rejected by schema");
    assert!(
        serde_json::from_value::<SnapshotManifest>(v1_legacy).is_err(),
        "legacy v1 snapshot must be rejected by Rust serde"
    );

    let mut bad_id = manifest.clone();
    bad_id.snapshot_id = "../escape".to_string();
    assert_eq!(
        bad_id.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&bad_id).unwrap(),
        "invalid snapshot_id rejected by schema",
    );

    let mut with_exec_mode = manifest.clone();
    with_exec_mode.entries[0].unix_mode = Some(0o644);
    with_exec_mode.vault_entries[0].unix_mode = Some(0o755);
    with_exec_mode
        .validate()
        .expect("unix_mode <= 0o777 must pass");
    assert_valid(
        &schema,
        &serde_json::to_value(&with_exec_mode).unwrap(),
        "SnapshotManifest with unix_mode",
    );

    let mut bad_mode_entry = manifest.clone();
    bad_mode_entry.entries[0].unix_mode = Some(0o4755);
    assert_eq!(
        bad_mode_entry.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&bad_mode_entry).unwrap(),
        "setuid unix_mode rejected by schema",
    );

    let mut bad_mode_vault = manifest.clone();
    bad_mode_vault.vault_entries[0].unix_mode = Some(0o1755);
    assert_eq!(
        bad_mode_vault.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&bad_mode_vault).unwrap(),
        "sticky unix_mode rejected by schema",
    );

    let mut absent_with_mode = manifest.clone();
    absent_with_mode.entries[1].unix_mode = Some(0o644);
    assert_eq!(
        absent_with_mode.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&absent_with_mode).unwrap(),
        "unix_mode on absent entry rejected by schema",
    );

    let mut inverted_ts = manifest.clone();
    inverted_ts.updated_at = Utc.with_ymd_and_hms(2026, 12, 26, 19, 39, 0).unwrap();
    assert_eq!(
        inverted_ts.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut missing_link_ts = manifest.clone();
    missing_link_ts.vault_links[0].backed_up_at = None;
    assert_eq!(
        missing_link_ts.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&missing_link_ts).unwrap(),
        "vault_links missing backed_up_at rejected by snapshot schema",
    );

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

    let mut inconsistent = manifest.clone();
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

    // Vault entry strict path and SHA-256 validation.
    for bad_path in [
        "../escape/SKILL.md",
        "/abs/SKILL.md",
        "\\abs\\SKILL.md",
        "C:\\Windows\\SKILL.md",
        "skills/a:stream",
        "skills/a\0b/SKILL.md",
        "./skills/a/SKILL.md",
    ] {
        let mut bad_rel = manifest.clone();
        bad_rel.vault_entries[0].relative_path = bad_path.to_string();
        assert_eq!(
            bad_rel.validate().unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid,
            "expected relative_path rejection for {bad_path:?}"
        );

        let mut bad_vault_rel = manifest.clone();
        bad_vault_rel.vault_entries[0].vault_rel_path = bad_path.to_string();
        assert_eq!(
            bad_vault_rel.validate().unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid,
            "expected vault_rel_path rejection for {bad_path:?}"
        );
    }

    for bad_sha in [
        "A".repeat(64),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        "".to_string(),
    ] {
        let mut m = manifest.clone();
        m.vault_entries[0].sha256 = bad_sha.clone();
        assert_eq!(
            m.validate().unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid,
            "expected sha256 rejection for {bad_sha:?}"
        );
        assert_invalid(
            &schema,
            &serde_json::to_value(&m).unwrap(),
            "vault_entries invalid sha256",
        );
    }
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
        vaulted_skills: vec![VaultedSkillEntry {
            dir_name: "loose-skill".to_string(),
            name: "loose-skill".to_string(),
            description: "Loose direct skill".to_string(),
            source_rel_path: "skills/loose-skill".to_string(),
            vault_rel_path: "vault/skills/loose-skill".to_string(),
            file_count: 2,
            sha256: "d".repeat(64),
        }],
        vaulted_links: vec![VaultLinkEntry {
            link_type: VaultLinkKind::Symlink,
            relative_path: "skills/cua-driver".to_string(),
            target_path: "/opt/skills/cua-driver".to_string(),
            target_is_dir: None,
            backed_up_at: Some(Utc.with_ymd_and_hms(2026, 12, 26, 21, 30, 0).unwrap()),
        }],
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

    let mut dup_vault = inventory.clone();
    let extra_vault = dup_vault.vaulted_skills[0].clone();
    dup_vault.vaulted_skills.push(extra_vault);
    assert_eq!(
        dup_vault.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut bad_vault_dir = inventory.clone();
    bad_vault_dir.vaulted_skills[0].dir_name = "../escape".to_string();
    assert_eq!(
        bad_vault_dir.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );

    let mut bad_vault_sha = inventory.clone();
    bad_vault_sha.vaulted_skills[0].sha256 = "NOT_HEX".to_string();
    assert_eq!(
        bad_vault_sha.validate().unwrap_err().code,
        ErrorCode::AdapterSnapshotInvalid
    );
    assert_invalid(
        &schema,
        &serde_json::to_value(&bad_vault_sha).unwrap(),
        "inventory vaulted_skills invalid sha256",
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

#[test]
fn protection_and_dry_run_report_dtos_roundtrip() {
    let reason = ProtectionReason::OAuthManagedMcp;
    assert_eq!(
        serde_json::to_value(reason).unwrap(),
        json!("oauth_managed_mcp")
    );

    let summary = PluginCapabilitySummary {
        plugin_name: "official-oauth".to_string(),
        marketplace: Some("antigravity-plugins-official".to_string()),
        has_hooks: true,
        has_rules: true,
        has_agents: false,
        has_commands: false,
        has_workflows: false,
        has_sidecars: false,
        has_themes: false,
        oauth_managed_servers: vec!["workspace-mcp".to_string()],
        has_auth_providers: true,
        auth_providers: vec!["google".to_string()],
        skill_count: 2,
        mcp_server_count: 1,
    };
    let summary_rt: PluginCapabilitySummary =
        serde_json::from_value(serde_json::to_value(&summary).unwrap()).unwrap();
    assert_eq!(summary, summary_rt);
    assert_eq!(
        serde_json::to_value(ProtectionReason::AuthProvider).unwrap(),
        json!("auth_provider")
    );

    let report = SyncDryRunReport {
        scope: ProjectionScope::Global,
        would_disable_plugins: vec!["noisy-plugin".to_string()],
        protected_plugins: vec![ProtectedPluginRecord {
            plugin_name: "agy-lazy".to_string(),
            reasons: vec![ProtectionReason::SelfPlugin],
        }],
        would_proxy_servers: vec!["github".to_string()],
        whitelisted_servers: vec![WhitelistedServerRecord {
            server_name: "workspace-mcp".to_string(),
            source_plugin: Some("official-oauth".to_string()),
            reasons: vec![
                ProtectionReason::OfficialMarketplace,
                ProtectionReason::OAuthManagedMcp,
                ProtectionReason::AuthProvider,
            ],
        }],
        would_vault_skills: vec!["loose-skill".to_string()],
        would_vault_plugin_skills: vec!["cloudflare/wrangler".to_string()],
        would_demote_plugin_rules: vec!["plugins/gcd/rules/auth.md".to_string()],
        would_proxy_plugin_mcp_servers: vec!["arks".to_string()],
        would_vault_links: vec![VaultLinkEntry {
            link_type: VaultLinkKind::Junction,
            relative_path: "skills/dangling".to_string(),
            target_path: r"C:\does\not\exist\skill".to_string(),
            target_is_dir: None,
            backed_up_at: None,
        }],
        estimated_tokens_before: 5_000,
        estimated_tokens_after: 400,
        estimated_tokens_saved: 4_600,
        warnings: vec!["malformed third-party mcp_config.json skipped".to_string()],
    };
    let report_val = serde_json::to_value(&report).unwrap();
    let report_rt: SyncDryRunReport = serde_json::from_value(report_val).unwrap();
    assert_eq!(report, report_rt);
}

#[test]
fn vault_link_entry_allows_dangling_targets_and_rejects_unsafe_paths() {
    let valid_cases = [
        VaultLinkEntry {
            link_type: VaultLinkKind::Junction,
            relative_path: "skills/dangling-win".to_string(),
            target_path: r"C:\nonexistent\plugins\arks\skills\arks-merge-order".to_string(),
            target_is_dir: None,
            backed_up_at: None,
        },
        VaultLinkEntry {
            link_type: VaultLinkKind::Symlink,
            relative_path: "skills/dangling-posix".to_string(),
            target_path: "/nonexistent/plugins/cua-driver".to_string(),
            target_is_dir: None,
            backed_up_at: None,
        },
    ];
    for entry in &valid_cases {
        entry.validate().expect("valid dangling target must pass");
    }

    let bad_rel_paths = [
        "",
        "../escape",
        "skills/../escape",
        "/abs/link",
        r"\abs\link",
        r"C:\abs\link",
        "skills/bad:ads",
        "skills/a\0b",
        "skills/a\r\nb",
        "skills/a&b",
        "skills/a|b",
        "skills/a<b",
        "skills/a>b",
        "skills/a^b",
        "skills/a%b",
        "skills/a!b",
        "skills/a\"b",
    ];
    for rel in bad_rel_paths {
        let entry = VaultLinkEntry {
            link_type: VaultLinkKind::Junction,
            relative_path: rel.to_string(),
            target_path: r"C:\safe\target".to_string(),
            target_is_dir: None,
            backed_up_at: None,
        };
        assert_eq!(
            entry.validate().unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid,
            "expected relative_path rejection for {rel:?}"
        );
    }

    let bad_targets = [
        "",
        r"C:\a\..\escape",
        "/a/../escape",
        "target\0nul",
        "target\rnewline",
        "target\nnewline",
        r"\\?\C:\extended\path",
        r"\\.\pipe\something",
        "//?/extended/path",
        "//./device/path",
        r"C:\file:ads",
        "relative:colon",
        r"C:\a&b",
        r"C:\a|b",
        r"C:\a<b",
        r"C:\a>b",
        r"C:\a^b",
        r"C:\a%VAR%",
        r"C:\a!b",
        "C:\\a\"b",
    ];
    for target in bad_targets {
        let entry = VaultLinkEntry {
            link_type: VaultLinkKind::Junction,
            relative_path: "skills/ok".to_string(),
            target_path: target.to_string(),
            target_is_dir: None,
            backed_up_at: None,
        };
        assert_eq!(
            entry.validate().unwrap_err().code,
            ErrorCode::AdapterSnapshotInvalid,
            "expected target_path rejection for {target:?}"
        );
    }
}

#[test]
fn optimization_plan_matches_draft_2020_12_schema() {
    let schema = load_schema("optimization-plan.schema.json");
    let plan = OptimizationPlan {
        schema_version: OPTIMIZATION_PLAN_SCHEMA_VERSION,
        generated_at: Utc.with_ymd_and_hms(2026, 12, 27, 2, 0, 0).unwrap(),
        half_life_days: 7.0,
        demote_after_idle_days: 14.0,
        promote_score_threshold: 3.0,
        apply_timing: ApplyTiming::SessionBoundary,
        current_pinned_tokens: 1_200,
        projected_pinned_tokens: 900,
        max_pinned_tokens: 2_000,
        inversion_detected: false,
        baseline_net_savings_ratio: 0.72,
        recommendations: vec![
            OptimizationRecommendation {
                id: "skill:stale-guide".to_string(),
                kind: CatalogItemKind::Skill,
                action: OptimizationAction::Demote,
                current_tier: PinTier::Pinned,
                target_tier: PinTier::Lazy,
                decayed_score: 0.1,
                raw_hits: 2,
                call_count: 1,
                last_used_at: Some(Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap()),
                idle_days: Some(17.08),
                estimated_tokens: 500,
                estimated_savings_delta_tokens: 500,
                reason: "idle >= 14 days".to_string(),
            },
            OptimizationRecommendation {
                id: "mcp:github:create_pr".to_string(),
                kind: CatalogItemKind::McpTool,
                action: OptimizationAction::Promote,
                current_tier: PinTier::Lazy,
                target_tier: PinTier::Pinned,
                decayed_score: 4.5,
                raw_hits: 6,
                call_count: 3,
                last_used_at: None,
                idle_days: None,
                estimated_tokens: 200,
                estimated_savings_delta_tokens: -200,
                reason: "decayed_score >= 3.0".to_string(),
            },
        ],
    };

    let val = serde_json::to_value(&plan).unwrap();
    assert_eq!(val["apply_timing"], json!("session_boundary"));
    assert!(val["recommendations"][1]["last_used_at"].is_null());
    assert!(val["recommendations"][1]["idle_days"].is_null());
    assert_valid(&schema, &val, "OptimizationPlan");
    let rt: OptimizationPlan = serde_json::from_value(val).unwrap();
    assert_eq!(plan, rt);
}

#[test]
fn cache_metadata_policy_context_and_auth_status_roundtrip() {
    let meta = McpCacheMetadata {
        ttl_ms: Some(60_000),
        cache_scope: Some(CacheScope::Session),
    };
    let meta_rt: McpCacheMetadata =
        serde_json::from_value(serde_json::to_value(meta).unwrap()).unwrap();
    assert_eq!(meta, meta_rt);

    let tool = McpToolDescriptor {
        id: "mcp:srv:op".to_string(),
        server_name: "srv".to_string(),
        name: "op".to_string(),
        source: "srv".to_string(),
        summary: "Run op".to_string(),
        description: "Run op".to_string(),
        input_schema: json!({"type": "object"}),
        tags: vec![],
        estimated_tokens: 25,
        ttl_ms: Some(30_000),
        cache_scope: Some(CacheScope::Private),
    };
    let tool_rt: McpToolDescriptor =
        serde_json::from_value(serde_json::to_value(&tool).unwrap()).unwrap();
    assert_eq!(tool, tool_rt);

    let ctx = PolicyContext {
        pinned_tokens_used: 400,
        max_pinned_tokens: 2_000,
        promote_after_searches: 3,
        baseline_turns: 5,
        workspace_markers: vec!["Cargo.toml".to_string()],
        active_profile: Some("rust-core".to_string()),
    };
    let ctx_rt: PolicyContext =
        serde_json::from_value(serde_json::to_value(&ctx).unwrap()).unwrap();
    assert_eq!(ctx, ctx_rt);

    let status = AuthServerStatus {
        server_name: "workspace-mcp".to_string(),
        authenticated: true,
        expires_at: Some(Utc.with_ymd_and_hms(2026, 12, 27, 4, 0, 0).unwrap()),
        has_refresh_token: Some(true),
        scopes: vec!["read".to_string()],
        resource: Some("https://example.com/mcp".to_string()),
        auth_server: Some("https://auth.example.com".to_string()),
    };
    let status_val = serde_json::to_value(&status).unwrap();
    assert!(status_val.get("access_token").is_none());
    assert!(status_val.get("refresh_token").is_none());
    assert!(status_val.get("client_secret").is_none());
    let status_rt: AuthServerStatus = serde_json::from_value(status_val).unwrap();
    assert_eq!(status, status_rt);
}

#[test]
fn audit_report_matches_draft_2020_12_schema() {
    let schema = load_schema("audit-report.schema.json");
    let report = PromptAuditReport {
        schema_version: AUDIT_REPORT_SCHEMA_VERSION,
        generated_at: Utc.with_ymd_and_hms(2026, 12, 27, 6, 30, 0).unwrap(),
        scope: ProjectionScope::Global,
        turns: 5,
        before_per_turn: PromptBudgetBreakdown {
            mcp_schema_tokens: 44_439,
            skill_index_tokens: 14_268,
            rules_tokens: 9_432,
            meta_tool_tokens: 0,
            total_tokens: 68_139,
        },
        after_per_turn: PromptBudgetBreakdown {
            mcp_schema_tokens: 0,
            skill_index_tokens: 800,
            rules_tokens: 9_716,
            meta_tool_tokens: 288,
            total_tokens: 10_804,
        },
        saved_per_turn: 57_335,
        net_savings_ratio: 0.8414,
        kv_cache_cost: KvCacheCostAnalysis {
            cache_read_discount: 0.9,
            eager_effective_tokens: 95_395,
            dynamic_tools_mutation_effective_tokens: 340_695,
            agy_lazy_effective_tokens: 15_126,
            savings_vs_eager_ratio: 0.8414,
            savings_vs_dynamic_mutation_ratio: 0.9556,
        },
        top_remaining_hogs: vec![TokenHogEntry {
            category: TokenHogCategory::PluginRules,
            name: "google-cloud-developer".to_string(),
            item_count: 2,
            tokens_per_turn: 4_094,
            note: "enabled plugin rules/ injected verbatim every turn".to_string(),
        }],
        unhealthy_servers: vec![ServerHealthEntry {
            server_name: "windows-mcp".to_string(),
            consecutive_failures: 2,
            circuit_open: true,
            open_until_unix_ms: Some(1_798_355_000_000),
            last_error: "program not found".to_string(),
            last_failure_unix_ms: 1_798_353_200_000,
        }],
        warnings: vec![],
    };

    let val = serde_json::to_value(&report).unwrap();
    assert_valid(&schema, &val, "PromptAuditReport");
    let rt: PromptAuditReport = serde_json::from_value(val).unwrap();
    assert_eq!(report, rt);
}
