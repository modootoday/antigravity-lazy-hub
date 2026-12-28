use agy_lazy_contracts::{
    ApplyTiming, CatalogItem, CatalogItemKind, ErrorCode, OptimizationAction, OptimizationPlan,
    PinTier, TelemetryEvent, OPTIMIZATION_PLAN_SCHEMA_VERSION,
};
use agy_lazy_telemetry::{
    OptimizationInput, TelemetryOptimizer, DEFAULT_DEMOTE_AFTER_IDLE_DAYS, DEFAULT_HALF_LIFE_DAYS,
    DEFAULT_PROMOTE_SCORE_THRESHOLD,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn load_optimization_plan_schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/optimization-plan.schema.json");
    let raw = fs::read_to_string(&path).expect("optimization-plan schema must exist");
    serde_json::from_str(&raw).expect("optimization-plan schema JSON must parse")
}

fn make_item(id: &str, kind: CatalogItemKind, tier: PinTier, estimated_tokens: u64) -> CatalogItem {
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
        search_hits: 0,
    }
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 27, 12, 0, 0).unwrap()
}

fn default_input<'a>(
    catalog: &'a [CatalogItem],
    events: &'a [TelemetryEvent],
    protected_ids: &'a BTreeSet<String>,
    now: DateTime<Utc>,
    max_pinned_tokens: u64,
) -> OptimizationInput<'a> {
    OptimizationInput {
        catalog,
        events,
        protected_ids,
        generated_at: now,
        max_pinned_tokens,
        half_life_days: DEFAULT_HALF_LIFE_DAYS,
        demote_after_idle_days: DEFAULT_DEMOTE_AFTER_IDLE_DAYS,
        promote_score_threshold: DEFAULT_PROMOTE_SCORE_THRESHOLD,
        inversion_detected: false,
        baseline_net_savings_ratio: 0.45,
    }
}

fn call_event(ts: DateTime<Utc>, id: &str, ok: bool) -> TelemetryEvent {
    TelemetryEvent::Call {
        timestamp: ts,
        id: id.to_string(),
        latency_ms: 10,
        spawned_cold: false,
        ok,
    }
}

fn inspect_event(ts: DateTime<Utc>, id: &str) -> TelemetryEvent {
    TelemetryEvent::Inspect {
        timestamp: ts,
        id: id.to_string(),
        estimated_tokens: 100,
    }
}

fn find_event(ts: DateTime<Utc>, ids: &[&str]) -> TelemetryEvent {
    TelemetryEvent::Find {
        timestamp: ts,
        query: "q".to_string(),
        returned_ids: ids.iter().map(|s| (*s).to_string()).collect(),
        estimated_tokens: 50,
    }
}

#[test]
fn exponential_decay_half_life_and_event_weights_match_spec() {
    let now = base_time();
    let catalog = vec![make_item(
        "mcp:srv:calc",
        CatalogItemKind::McpTool,
        PinTier::Lazy,
        150,
    )];
    // Weights at exact multiples of half_life_days = 7.0:
    // - Call ok at age 0d:   1.0 * 2^0   = 1.0
    // - Call ok at age 7d:   1.0 * 2^-1  = 0.5
    // - Call ok at age 14d:  1.0 * 2^-2  = 0.25
    // - Inspect at age 0d:   0.5 * 2^0   = 0.5
    // - Find at age 0d (x2): 0.25 * 2    = 0.5
    // - Call ok future (-2d) clamped to 0d: 1.0
    // - Call err at age 0d:  0.0
    // Total = 3.75 >= 3.0
    let events = vec![
        call_event(now, "mcp:srv:calc", true),
        call_event(now - Duration::days(7), "mcp:srv:calc", true),
        call_event(now - Duration::days(14), "mcp:srv:calc", true),
        inspect_event(now, "mcp:srv:calc"),
        find_event(now, &["mcp:srv:calc", "mcp:srv:calc"]),
        call_event(now + Duration::days(2), "mcp:srv:calc", true),
        call_event(now, "mcp:srv:calc", false),
    ];
    let protected = BTreeSet::new();
    let plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &events, &protected, now, 1000))
            .unwrap();

    assert_eq!(plan.schema_version, OPTIMIZATION_PLAN_SCHEMA_VERSION);
    assert_eq!(plan.apply_timing, ApplyTiming::SessionBoundary);
    assert_eq!(plan.recommendations.len(), 1);
    let rec = &plan.recommendations[0];
    assert_eq!(rec.action, OptimizationAction::Promote);
    assert_eq!(rec.current_tier, PinTier::Lazy);
    assert_eq!(rec.target_tier, PinTier::Pinned);
    assert!((rec.decayed_score - 3.75).abs() < 1e-12);
    assert_eq!(rec.raw_hits, 2);
    assert_eq!(rec.call_count, 5);
    assert_eq!(rec.last_used_at, Some(now + Duration::days(2)));
    assert_eq!(rec.idle_days, Some(0.0));
}

#[test]
fn failed_calls_have_zero_weight_and_do_not_refresh_last_used_at() {
    let now = base_time();
    let catalog = vec![
        make_item(
            "mcp:srv:broken",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
        make_item(
            "mcp:srv:stale",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            100,
        ),
    ];
    let events = vec![
        // Many failed calls on lazy tool -> score stays 0.0, never promoted.
        call_event(now, "mcp:srv:broken", false),
        call_event(now, "mcp:srv:broken", false),
        call_event(now, "mcp:srv:broken", false),
        call_event(now, "mcp:srv:broken", false),
        call_event(now, "mcp:srv:broken", false),
        // Old active use on pinned tool (15d ago) + recent failed call + recent passive Find.
        call_event(now - Duration::days(15), "mcp:srv:stale", true),
        call_event(now - Duration::days(1), "mcp:srv:stale", false),
        find_event(now, &["mcp:srv:stale"]),
    ];
    let protected = BTreeSet::new();
    let plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &events, &protected, now, 1000))
            .unwrap();

    assert_eq!(plan.recommendations.len(), 1);
    let rec = &plan.recommendations[0];
    assert_eq!(rec.id, "mcp:srv:stale");
    assert_eq!(rec.action, OptimizationAction::Demote);
    assert_eq!(rec.last_used_at, Some(now - Duration::days(15)));
    assert_eq!(rec.idle_days, Some(15.0));
    assert_eq!(rec.raw_hits, 1);
    assert_eq!(rec.call_count, 2);
}

#[test]
fn empty_and_short_history_never_demote_pinned_items() {
    let now = base_time();
    let catalog = vec![make_item(
        "skill:core",
        CatalogItemKind::Skill,
        PinTier::Pinned,
        300,
    )];
    let protected = BTreeSet::new();

    // Empty history -> zero demotions.
    let empty_plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &[], &protected, now, 1000))
            .unwrap();
    assert!(empty_plan.recommendations.is_empty());
    assert_eq!(empty_plan.current_pinned_tokens, 300);
    assert_eq!(empty_plan.projected_pinned_tokens, 300);

    // History span = 13d (< 14d default) -> zero demotions.
    let short_events = vec![call_event(now - Duration::days(13), "skill:other", true)];
    let short_plan = TelemetryOptimizer::build_plan(&default_input(
        &catalog,
        &short_events,
        &protected,
        now,
        1000,
    ))
    .unwrap();
    assert!(short_plan.recommendations.is_empty());

    // History span = 14d (>= 14d default) -> demotion guard is open, so never-used pinned item
    // (`last_used_at = None`) gets `idle_days = history_span_days` (14.0) and is demoted cleanly.
    let full_events = vec![call_event(now - Duration::days(14), "skill:other", true)];
    let full_plan = TelemetryOptimizer::build_plan(&default_input(
        &catalog,
        &full_events,
        &protected,
        now,
        1000,
    ))
    .unwrap();
    assert_eq!(full_plan.recommendations.len(), 1);
    assert_eq!(full_plan.recommendations[0].id, "skill:core");
    assert_eq!(
        full_plan.recommendations[0].action,
        OptimizationAction::Demote
    );
    assert_eq!(full_plan.recommendations[0].last_used_at, None);
    assert_eq!(full_plan.recommendations[0].idle_days, Some(14.0));
    assert_eq!(full_plan.projected_pinned_tokens, 0);
}

#[test]
fn demotions_reclaim_budget_before_promotions_and_excluded_never_promoted() {
    let now = base_time();
    let catalog = vec![
        make_item(
            "mcp:srv:stale",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            400,
        ),
        make_item("mcp:srv:hot", CatalogItemKind::McpTool, PinTier::Lazy, 350),
        make_item(
            "mcp:srv:overflow",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            200,
        ),
        make_item(
            "mcp:srv:excluded",
            CatalogItemKind::McpTool,
            PinTier::Excluded,
            50,
        ),
    ];
    let events = vec![
        // Anchor history >= 14d.
        call_event(now - Duration::days(20), "mcp:srv:stale", true),
        // Hot lazy tool (score = 5.0) fits once stale (400) is demoted (budget 500).
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
        // Overflow lazy tool (score = 4.0) would push 350 + 200 = 550 > 500.
        call_event(now, "mcp:srv:overflow", true),
        call_event(now, "mcp:srv:overflow", true),
        call_event(now, "mcp:srv:overflow", true),
        call_event(now, "mcp:srv:overflow", true),
        // Excluded item (score = 6.0) must never be promoted.
        call_event(now, "mcp:srv:excluded", true),
        call_event(now, "mcp:srv:excluded", true),
        call_event(now, "mcp:srv:excluded", true),
        call_event(now, "mcp:srv:excluded", true),
        call_event(now, "mcp:srv:excluded", true),
        call_event(now, "mcp:srv:excluded", true),
    ];
    let protected = BTreeSet::new();
    let plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &events, &protected, now, 500))
            .unwrap();

    assert_eq!(plan.current_pinned_tokens, 400);
    assert_eq!(plan.projected_pinned_tokens, 350);
    assert_eq!(plan.max_pinned_tokens, 500);
    assert_eq!(plan.recommendations.len(), 2);
    assert_eq!(plan.recommendations[0].id, "mcp:srv:stale");
    assert_eq!(plan.recommendations[0].action, OptimizationAction::Demote);
    assert_eq!(plan.recommendations[1].id, "mcp:srv:hot");
    assert_eq!(plan.recommendations[1].action, OptimizationAction::Promote);
}

#[test]
fn protected_ids_are_never_demoted() {
    let now = base_time();
    let catalog = vec![
        make_item("skill:guard", CatalogItemKind::Skill, PinTier::Pinned, 250),
        make_item("skill:stale", CatalogItemKind::Skill, PinTier::Pinned, 250),
    ];
    let events = vec![
        call_event(now - Duration::days(30), "skill:guard", true),
        call_event(now - Duration::days(30), "skill:stale", true),
    ];
    let mut protected = BTreeSet::new();
    protected.insert("skill:guard".to_string());

    let plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &events, &protected, now, 1000))
            .unwrap();

    assert_eq!(plan.recommendations.len(), 1);
    assert_eq!(plan.recommendations[0].id, "skill:stale");
    assert_eq!(plan.projected_pinned_tokens, 250);
}

#[test]
fn deterministic_sort_and_schema_round_trip() {
    let now = base_time();
    let catalog = vec![
        make_item(
            "mcp:d:small",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            100,
        ),
        make_item(
            "mcp:d:large_b",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            300,
        ),
        make_item(
            "mcp:d:large_a",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            300,
        ),
        make_item("mcp:p:big", CatalogItemKind::McpTool, PinTier::Lazy, 200),
        make_item(
            "mcp:p:small_b",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
        make_item(
            "mcp:p:small_a",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
        make_item(
            "mcp:p:small_hot",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
    ];
    let events = vec![
        call_event(now - Duration::days(20), "mcp:d:small", true),
        call_event(now - Duration::days(20), "mcp:d:large_b", true),
        call_event(now - Duration::days(20), "mcp:d:large_a", true),
        // Promote candidates:
        call_event(now, "mcp:p:big", true),
        call_event(now, "mcp:p:big", true),
        call_event(now, "mcp:p:big", true),
        call_event(now, "mcp:p:small_b", true),
        call_event(now, "mcp:p:small_b", true),
        call_event(now, "mcp:p:small_b", true),
        call_event(now, "mcp:p:small_a", true),
        call_event(now, "mcp:p:small_a", true),
        call_event(now, "mcp:p:small_a", true),
        call_event(now, "mcp:p:small_hot", true),
        call_event(now, "mcp:p:small_hot", true),
        call_event(now, "mcp:p:small_hot", true),
        call_event(now, "mcp:p:small_hot", true),
    ];
    let protected = BTreeSet::new();
    let mut input = default_input(&catalog, &events, &protected, now, 2000);
    input.inversion_detected = true;

    let plan = TelemetryOptimizer::build_plan(&input).unwrap();
    let ids: Vec<&str> = plan.recommendations.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "mcp:d:large_a",
            "mcp:d:large_b",
            "mcp:d:small",
            "mcp:p:small_hot",
            "mcp:p:small_a",
            "mcp:p:small_b",
            "mcp:p:big",
        ]
    );
    assert_eq!(plan.apply_timing, ApplyTiming::SessionBoundary);
    assert!(plan.inversion_detected);
    assert!(plan.recommendations[3].reason.contains("token inversion"));

    // Draft 2020-12 schema validation + JSON round-trip.
    let schema = load_optimization_plan_schema();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let serialized = serde_json::to_string(&plan).unwrap();
    let val: Value = serde_json::from_str(&serialized).unwrap();
    if let Err(err) = validator.validate(&val) {
        panic!("plan failed Draft 2020-12 validation: {err}\npayload: {val}");
    }
    let round_tripped: OptimizationPlan = serde_json::from_value(val).unwrap();
    assert_eq!(round_tripped, plan);
}

#[test]
fn rejects_invalid_config_parameters() {
    let now = base_time();
    let protected = BTreeSet::new();
    for bad_half_life in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let mut input = default_input(&[], &[], &protected, now, 1000);
        input.half_life_days = bad_half_life;
        let err = TelemetryOptimizer::build_plan(&input).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);
    }
    for bad_idle in [0.5, 0.0, -2.0, f64::NAN, f64::INFINITY] {
        let mut input = default_input(&[], &[], &protected, now, 1000);
        input.demote_after_idle_days = bad_idle;
        let err = TelemetryOptimizer::build_plan(&input).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);
    }
    for bad_threshold in [0.0, -0.5, f64::NAN, f64::INFINITY] {
        let mut input = default_input(&[], &[], &protected, now, 1000);
        input.promote_score_threshold = bad_threshold;
        let err = TelemetryOptimizer::build_plan(&input).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);
    }
    for bad_ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut input = default_input(&[], &[], &protected, now, 1000);
        input.baseline_net_savings_ratio = bad_ratio;
        let err = TelemetryOptimizer::build_plan(&input).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigInvalid);
    }
}

#[test]
fn never_used_pinned_item_demotes_when_guard_open_unless_protected() {
    let now = base_time();
    let catalog = vec![
        make_item(
            "skill:never_used_pinned",
            CatalogItemKind::Skill,
            PinTier::Pinned,
            200,
        ),
        make_item(
            "skill:protected_never_used",
            CatalogItemKind::Skill,
            PinTier::Pinned,
            250,
        ),
    ];
    let events = vec![
        call_event(now - Duration::days(30), "skill:other", true),
        find_event(now - Duration::days(20), &["skill:never_used_pinned"]),
    ];
    let mut protected = BTreeSet::new();
    protected.insert("skill:protected_never_used".to_string());

    let plan =
        TelemetryOptimizer::build_plan(&default_input(&catalog, &events, &protected, now, 1000))
            .unwrap();
    assert_eq!(plan.recommendations.len(), 1);
    let rec = &plan.recommendations[0];
    assert_eq!(rec.id, "skill:never_used_pinned");
    assert_eq!(rec.action, OptimizationAction::Demote);
    assert_eq!(rec.last_used_at, None);
    assert_eq!(rec.idle_days, Some(30.0));
    assert_eq!(plan.projected_pinned_tokens, 250);
}

#[test]
fn no_promote_demote_oscillation_across_boundary_states() {
    let now = base_time();
    let protected = BTreeSet::new();

    // 1. Stale Lazy item with high score from an old burst (idle_days >= 14) must NOT be promoted.
    // 2. Pinned item with idle_days >= 14 but decayed_score >= 3.0 must NOT be demoted.
    let mut burst_events = vec![call_event(now - Duration::days(20), "mcp:srv:anchor", true)];
    for _ in 0..16 {
        burst_events.push(call_event(
            now - Duration::days(14),
            "mcp:srv:old_burst_lazy",
            true,
        ));
        burst_events.push(call_event(
            now - Duration::days(14),
            "mcp:srv:old_burst_pinned",
            true,
        ));
    }
    let boundary_catalog = vec![
        make_item(
            "mcp:srv:old_burst_lazy",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
        make_item(
            "mcp:srv:old_burst_pinned",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            100,
        ),
    ];
    let boundary_plan = TelemetryOptimizer::build_plan(&default_input(
        &boundary_catalog,
        &burst_events,
        &protected,
        now,
        1000,
    ))
    .unwrap();
    assert!(
        boundary_plan.recommendations.is_empty(),
        "expected zero recommendations at boundary, got {:?}",
        boundary_plan.recommendations
    );

    // 3. Re-evaluating after applying a promotion or demotion produces zero reverse flip.
    let events = vec![
        call_event(now - Duration::days(20), "mcp:srv:stale", true),
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
        call_event(now, "mcp:srv:hot", true),
    ];
    let initial_catalog = vec![
        make_item(
            "mcp:srv:stale",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            100,
        ),
        make_item("mcp:srv:hot", CatalogItemKind::McpTool, PinTier::Lazy, 100),
    ];
    let first_plan = TelemetryOptimizer::build_plan(&default_input(
        &initial_catalog,
        &events,
        &protected,
        now,
        1000,
    ))
    .unwrap();
    assert_eq!(first_plan.recommendations.len(), 2);

    let applied_catalog = vec![
        make_item(
            "mcp:srv:stale",
            CatalogItemKind::McpTool,
            PinTier::Lazy,
            100,
        ),
        make_item(
            "mcp:srv:hot",
            CatalogItemKind::McpTool,
            PinTier::Pinned,
            100,
        ),
    ];
    let second_plan = TelemetryOptimizer::build_plan(&default_input(
        &applied_catalog,
        &events,
        &protected,
        now,
        1000,
    ))
    .unwrap();
    assert!(
        second_plan.recommendations.is_empty(),
        "re-evaluation must not oscillate: {:?}",
        second_plan.recommendations
    );
}
