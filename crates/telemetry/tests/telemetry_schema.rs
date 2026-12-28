use agy_lazy_contracts::{
    CatalogItem, CatalogItemKind, PinTier, TelemetryEvent, TelemetrySinkPort,
};
use agy_lazy_telemetry::{
    compute_break_even_turn, estimate_json_tokens, estimate_text_tokens, JsonlTelemetrySink,
    TelemetryCalculator, TelemetryInput,
};
use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

fn load_telemetry_schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/telemetry-report.schema.json");
    let raw = fs::read_to_string(&path).expect("telemetry schema must exist");
    serde_json::from_str(&raw).expect("telemetry schema JSON must parse")
}

fn make_item(
    id: &str,
    kind: CatalogItemKind,
    tier: PinTier,
    estimated_tokens: u64,
    search_hits: u64,
) -> CatalogItem {
    CatalogItem {
        id: id.to_string(),
        kind,
        name: id.to_string(),
        source: "test".to_string(),
        summary: "summary".to_string(),
        description: "description".to_string(),
        server_name: (kind == CatalogItemKind::McpTool).then(|| "srv".to_string()),
        input_schema: None,
        skill_body: None,
        references: Vec::new(),
        tags: Vec::new(),
        tier,
        estimated_tokens,
        search_hits,
    }
}

#[test]
fn five_turn_baseline_meets_30_percent_savings_and_matches_schema() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let catalog = vec![
        make_item(
            "skill:core",
            CatalogItemKind::Skill,
            PinTier::Pinned,
            400,
            0,
        ),
        make_item(
            "mcp:srv:freq",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            350,
            4,
        ),
        make_item(
            "mcp:srv:rare1",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            600,
            1,
        ),
        make_item(
            "mcp:srv:rare2",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            650,
            0,
        ),
        make_item(
            "mcp:srv:blocked",
            CatalogItemKind::McpTool,
            PinTier::Excluded,
            500,
            9,
        ),
    ];
    // Non-excluded static per turn = 400 + 350 + 600 + 650 = 2000 -> 5 turns = 10000.
    // Pinned per turn = 400; meta per turn = 300 -> fixed hybrid per turn = 700 (5 turns = 3500).
    // One-time search + inspect = 500 + 1000 = 1500 -> hybrid = 5000.
    // Net savings = 5000, ratio = 0.50 (>= 0.30), break-even = ceil(1500 / 1300) = 2.
    let events = vec![
        TelemetryEvent::Find {
            timestamp: ts,
            query: "rare".to_string(),
            returned_ids: vec!["mcp:srv:rare1".to_string()],
            estimated_tokens: 500,
        },
        TelemetryEvent::Inspect {
            timestamp: ts,
            id: "mcp:srv:rare1".to_string(),
            estimated_tokens: 1000,
        },
    ];

    let report = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 5,
        meta_tool_tokens_per_turn: 300,
        promote_after_searches: 3,
        catalog: &catalog,
        events: &events,
        generated_at: ts,
    });

    assert_eq!(report.turns, 5);
    assert_eq!(report.baseline_static_tokens, 10_000);
    assert_eq!(report.hybrid_tokens, 5_000);
    assert_eq!(report.net_savings_tokens, 5_000);
    assert!((report.net_savings_ratio - 0.5).abs() < 1e-9);
    assert!(report.net_savings_ratio >= 0.30);
    assert_eq!(report.break_even_turn, Some(2));
    assert!(!report.inversion_detected);

    let breakdown = report.breakdown.as_ref().unwrap();
    assert_eq!(breakdown.pinned_tokens_total, Some(2_000));
    assert_eq!(breakdown.meta_tool_tokens_total, Some(1_500));
    assert_eq!(breakdown.search_turn_tokens_total, Some(500));
    assert_eq!(breakdown.lazy_loaded_tokens_total, Some(1_000));

    // Only lazy items with hits >= 3 become pin candidates (excluded item is ignored!).
    assert_eq!(report.pin_candidates.len(), 1);
    assert_eq!(report.pin_candidates[0].id, "mcp:srv:freq");
    assert_eq!(report.pin_candidates[0].search_hits, 4);

    // Validate against Draft 2020-12 schema.
    let schema = load_telemetry_schema();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let val = serde_json::to_value(&report).unwrap();
    if let Err(err) = validator.validate(&val) {
        panic!("report failed Draft 2020-12 validation: {err}\npayload: {val}");
    }
}

#[test]
fn detects_token_inversion_when_hybrid_exceeds_static_baseline() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let catalog = vec![
        make_item("skill:a", CatalogItemKind::Skill, PinTier::Pinned, 800, 0),
        make_item("mcp:b", CatalogItemKind::McpTool, PinTier::Lazy, 200, 0),
    ];
    // Static per turn = 1000 -> 5 turns = 5000.
    // Pinned (800) + meta (400) = 1200/turn -> 6000 + 600 lazy overhead = 6600.
    let events = vec![
        TelemetryEvent::Find {
            timestamp: ts,
            query: "b".to_string(),
            returned_ids: vec!["mcp:b".to_string()],
            estimated_tokens: 200,
        },
        TelemetryEvent::Inspect {
            timestamp: ts,
            id: "mcp:b".to_string(),
            estimated_tokens: 400,
        },
    ];

    let report = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 5,
        meta_tool_tokens_per_turn: 400,
        promote_after_searches: 3,
        catalog: &catalog,
        events: &events,
        generated_at: ts,
    });

    assert_eq!(report.baseline_static_tokens, 5_000);
    assert_eq!(report.hybrid_tokens, 6_600);
    assert_eq!(report.net_savings_tokens, -1_600);
    assert!((report.net_savings_ratio - (-0.32)).abs() < 1e-9);
    assert!(report.inversion_detected);
    assert_eq!(report.break_even_turn, None);
}

#[test]
fn break_even_turn_math_covers_edge_cases() {
    assert_eq!(compute_break_even_turn(2000, 700, 1500), Some(2));
    assert_eq!(compute_break_even_turn(2000, 700, 1300), Some(1));
    assert_eq!(compute_break_even_turn(1000, 800, 1500), Some(8));
    assert_eq!(compute_break_even_turn(1000, 1000, 0), Some(1));
    assert_eq!(compute_break_even_turn(1000, 1000, 1), None);
    assert_eq!(compute_break_even_turn(1000, 1200, 0), None);
    assert_eq!(compute_break_even_turn(1000, 1200, 500), None);
}

#[test]
fn pin_candidates_combine_event_hits_and_catalog_hits_sorted_deterministically() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let catalog = vec![
        make_item("mcp:z", CatalogItemKind::McpTool, PinTier::Lazy, 150, 0),
        make_item("mcp:a", CatalogItemKind::McpTool, PinTier::Lazy, 120, 3),
        make_item("mcp:m", CatalogItemKind::McpTool, PinTier::Lazy, 120, 2),
    ];
    let events = vec![
        TelemetryEvent::Find {
            timestamp: ts,
            query: "z".to_string(),
            returned_ids: vec!["mcp:z".to_string()],
            estimated_tokens: 50,
        },
        TelemetryEvent::Find {
            timestamp: ts,
            query: "z".to_string(),
            returned_ids: vec!["mcp:z".to_string()],
            estimated_tokens: 50,
        },
        TelemetryEvent::Find {
            timestamp: ts,
            query: "z".to_string(),
            returned_ids: vec!["mcp:z".to_string()],
            estimated_tokens: 50,
        },
    ];

    let report = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 5,
        meta_tool_tokens_per_turn: 300,
        promote_after_searches: 3,
        catalog: &catalog,
        events: &events,
        generated_at: ts,
    });

    assert_eq!(report.pin_candidates.len(), 2);
    assert_eq!(report.pin_candidates[0].id, "mcp:a");
    assert_eq!(report.pin_candidates[1].id, "mcp:z");
}

#[test]
fn token_estimator_is_deterministic() {
    assert_eq!(estimate_text_tokens(""), 0);
    assert_eq!(estimate_text_tokens("   \n\t "), 0);
    assert_eq!(estimate_text_tokens("hello world"), 3);
    assert_eq!(estimate_text_tokens("a"), 1);
    assert!(estimate_text_tokens("안녕하세요") >= 3);
    assert!(estimate_json_tokens(&json!({"name": "lazy_find", "limit": 10})) >= 6);
}

#[test]
fn jsonl_sink_creates_parent_dirs_appends_loads_and_rejects_corrupt_lines() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir
        .path()
        .join("nested")
        .join("telemetry")
        .join("events.jsonl");
    let sink = JsonlTelemetrySink::new(&log_path);

    // Missing file returns empty list cleanly.
    assert!(sink.load_events().unwrap().is_empty());

    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let e1 = TelemetryEvent::Find {
        timestamp: ts,
        query: "deploy".to_string(),
        returned_ids: vec!["skill:deploy".to_string()],
        estimated_tokens: 80,
    };
    let e2 = TelemetryEvent::Inspect {
        timestamp: ts,
        id: "skill:deploy".to_string(),
        estimated_tokens: 240,
    };
    let e3 = TelemetryEvent::Call {
        timestamp: ts,
        id: "skill:deploy".to_string(),
        latency_ms: 12,
        spawned_cold: false,
        ok: true,
    };

    sink.record_event(&e1).unwrap();
    sink.record_event(&e2).unwrap();
    sink.record_event(&e3).unwrap();

    assert!(log_path.exists());
    let loaded = sink.load_events().unwrap();
    assert_eq!(loaded, vec![e1.clone(), e2, e3]);

    // Corrupt lines are skipped leniently without bricking load_events().
    let corrupt_payload = format!(
        "{{not valid json}}\n{}\n",
        serde_json::to_string(&e1).unwrap()
    );
    fs::write(&log_path, corrupt_payload).unwrap();
    let (lenient, skipped) = sink.load_events_lenient().unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(lenient, vec![e1.clone()]);
    assert_eq!(sink.load_events().unwrap(), vec![e1]);
}

#[test]
fn audit_skill_index_tokens_matches_contracts_conservative_estimator() {
    use agy_lazy_contracts::estimate_tokens_conservative;
    use agy_lazy_telemetry::PromptAuditCalculator;

    let name = "deploy";
    let path_hint = "workspace/.agents/skills/deploy/SKILL.md";
    let desc = "Deploy application safely";
    let line = format!("- {name} ({path_hint}): {desc}");
    assert_eq!(
        PromptAuditCalculator::estimate_skill_index_tokens(name, path_hint, desc),
        estimate_tokens_conservative(&line).max(1)
    );
}

#[test]
fn server_level_eager_accounting_matches_pinning_engine_semantics() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let make_srv_tool = |id: &str, srv: &str, tier: PinTier, tokens: u64| CatalogItem {
        id: id.to_string(),
        kind: CatalogItemKind::McpTool,
        name: id.to_string(),
        source: "test".to_string(),
        summary: "summary".to_string(),
        description: "description".to_string(),
        server_name: Some(srv.to_string()),
        input_schema: None,
        skill_body: None,
        references: Vec::new(),
        tags: Vec::new(),
        tier,
        estimated_tokens: tokens,
        search_hits: 0,
    };

    // Server "big" has 3 non-excluded tools (100 + 150 + 250 = 500) + 1 excluded tool (1000).
    // Pinning 2 of its tools exposes "big" eagerly ONCE (500 tokens, zero double-counting).
    // Server "cold" has no pinned tools (0 tokens).
    // Skill "skill:core" pays its own tokens (120).
    // Expected pinned_per_turn = 500 + 120 = 620.
    // Expected all_static_per_turn = 500 + 300 + 120 = 920.
    let catalog = vec![
        make_srv_tool("mcp:big:t1", "big", PinTier::Pinned, 100),
        make_srv_tool("mcp:big:t2", "big", PinTier::Pinned, 150),
        make_srv_tool("mcp:big:t3", "big", PinTier::Lazy, 250),
        make_srv_tool("mcp:big:excluded", "big", PinTier::Excluded, 1_000),
        make_srv_tool("mcp:cold:c1", "cold", PinTier::Lazy, 300),
        make_item(
            "skill:core",
            CatalogItemKind::Skill,
            PinTier::Pinned,
            120,
            0,
        ),
    ];

    let report = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 3,
        meta_tool_tokens_per_turn: 200,
        promote_after_searches: 3,
        catalog: &catalog,
        events: &[],
        generated_at: ts,
    });

    assert_eq!(report.baseline_static_tokens, 3 * 920);
    let breakdown = report.breakdown.as_ref().unwrap();
    assert_eq!(breakdown.pinned_tokens_total, Some(3 * 620));
    assert_eq!(breakdown.meta_tool_tokens_total, Some(3 * 200));
    assert_eq!(report.hybrid_tokens, 3 * (620 + 200));
}

#[test]
fn duplicate_returned_ids_in_single_find_event_count_once() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 26, 19, 45, 0).unwrap();
    let catalog = vec![make_item(
        "skill:a",
        CatalogItemKind::Skill,
        PinTier::Lazy,
        100,
        0,
    )];
    let events = vec![
        TelemetryEvent::Find {
            timestamp: ts,
            query: "dup".to_string(),
            returned_ids: vec!["skill:a".to_string(), "skill:a".to_string()],
            estimated_tokens: 40,
        },
        TelemetryEvent::Find {
            timestamp: ts,
            query: "dup2".to_string(),
            returned_ids: vec!["skill:a".to_string()],
            estimated_tokens: 40,
        },
    ];

    // Total unique-per-event hits = 2 (1 from first Find + 1 from second Find), NOT 3.
    let report_thresh_3 = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 1,
        meta_tool_tokens_per_turn: 100,
        promote_after_searches: 3,
        catalog: &catalog,
        events: &events,
        generated_at: ts,
    });
    assert!(report_thresh_3.pin_candidates.is_empty());

    let report_thresh_2 = TelemetryCalculator::build_report(&TelemetryInput {
        turns: 1,
        meta_tool_tokens_per_turn: 100,
        promote_after_searches: 2,
        catalog: &catalog,
        events: &events,
        generated_at: ts,
    });
    assert_eq!(report_thresh_2.pin_candidates.len(), 1);
    assert_eq!(report_thresh_2.pin_candidates[0].search_hits, 2);
}
