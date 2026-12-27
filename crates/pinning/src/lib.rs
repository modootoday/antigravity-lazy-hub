#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Three-tier hybrid pinning engine and Tier 0 token budget enforcement.

mod engine;

pub use engine::{validate_pinning_config, PinningEngine, PinningOutcome, PinningSummary};

#[cfg(test)]
mod tests {
    use super::*;
    use agy_lazy_contracts::{
        CatalogItem, CatalogItemKind, DefaultPinTier, ErrorCode, PinTier, PinningConfig,
        PolicyContext, PolicyEnginePort, PolicyItemView,
    };
    use std::collections::BTreeMap;

    struct StubPolicy {
        decisions: BTreeMap<String, PinTier>,
    }

    impl PolicyEnginePort for StubPolicy {
        fn classify(&self, item: &PolicyItemView, _ctx: &PolicyContext) -> PinTier {
            self.decisions
                .get(&item.id)
                .copied()
                .unwrap_or(PinTier::Lazy)
        }
    }

    fn make_item(id: &str, estimated_tokens: u64, search_hits: u64) -> CatalogItem {
        CatalogItem {
            id: id.to_string(),
            kind: CatalogItemKind::McpTool,
            name: id.to_string(),
            source: "test".to_string(),
            summary: format!("summary for {id}"),
            description: format!("desc for {id}"),
            server_name: Some("srv".to_string()),
            input_schema: None,
            skill_body: None,
            references: Vec::new(),
            tags: Vec::new(),
            tier: PinTier::Lazy,
            estimated_tokens,
            search_hits,
        }
    }

    #[test]
    fn explicit_excluded_always_wins_over_pinned_and_policy() {
        let cfg = PinningConfig {
            default_tier: DefaultPinTier::Lazy,
            pinned: vec!["tool:danger".to_string(), "tool:core".to_string()],
            excluded: vec!["tool:danger".to_string(), "tool:blocked".to_string()],
            max_pinned_tokens: 2000,
            max_meta_tool_tokens: 400,
        };
        let mut decisions = BTreeMap::new();
        decisions.insert("tool:danger".to_string(), PinTier::Pinned);
        decisions.insert("tool:blocked".to_string(), PinTier::Pinned);
        decisions.insert("tool:policy_pin".to_string(), PinTier::Pinned);
        let policy = StubPolicy { decisions };

        let engine = PinningEngine::new(cfg, 3, 5);
        let items = vec![
            make_item("tool:danger", 100, 10),
            make_item("tool:blocked", 100, 10),
            make_item("tool:core", 200, 1),
            make_item("tool:policy_pin", 150, 5),
        ];

        let outcome = engine.classify_all(&items, Some(&policy));
        let by_id: BTreeMap<&str, &CatalogItem> =
            outcome.items.iter().map(|i| (i.id.as_str(), i)).collect();

        assert_eq!(by_id["tool:danger"].tier, PinTier::Excluded);
        assert_eq!(by_id["tool:blocked"].tier, PinTier::Excluded);
        assert_eq!(by_id["tool:core"].tier, PinTier::Pinned);
        assert_eq!(by_id["tool:policy_pin"].tier, PinTier::Pinned);
        assert_eq!(outcome.summary.pinned_tokens_used, 350);
        assert_eq!(outcome.summary.excluded_count, 2);

        let err = engine.check_callable(by_id["tool:danger"]).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied);
        engine.check_callable(by_id["tool:core"]).unwrap();
    }

    #[test]
    fn budget_cap_overflow_demotes_cleanly_to_lazy() {
        let cfg = PinningConfig {
            default_tier: DefaultPinTier::Lazy,
            pinned: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            excluded: Vec::new(),
            max_pinned_tokens: 500,
            max_meta_tool_tokens: 400,
        };
        let engine = PinningEngine::new(cfg, 3, 5);
        let items = vec![
            make_item("c", 200, 0),
            make_item("a", 300, 0),
            make_item("b", 250, 0), // overflows 300 + 250 = 550 > 500
        ];

        let outcome = engine.classify_all(&items, None);
        let by_id: BTreeMap<&str, PinTier> = outcome
            .items
            .iter()
            .map(|i| (i.id.as_str(), i.tier))
            .collect();

        // Priority order follows config.pinned: "a" (300) fits, "b" (250) overflows, "c" (200) fits!
        assert_eq!(by_id["a"], PinTier::Pinned);
        assert_eq!(by_id["b"], PinTier::Lazy);
        assert_eq!(by_id["c"], PinTier::Pinned);
        assert_eq!(outcome.summary.pinned_tokens_used, 500);
        assert_eq!(outcome.summary.demoted_ids, vec!["b".to_string()]);
    }

    #[test]
    fn explicit_pinned_gets_budget_priority_over_policy_pinned() {
        let cfg = PinningConfig {
            default_tier: DefaultPinTier::Lazy,
            pinned: vec!["z-core".to_string()],
            excluded: Vec::new(),
            max_pinned_tokens: 400,
            max_meta_tool_tokens: 400,
        };
        let mut decisions = BTreeMap::new();
        decisions.insert("a-policy".to_string(), PinTier::Pinned);
        let policy = StubPolicy { decisions };

        let engine = PinningEngine::new(cfg, 3, 5);
        let items = vec![make_item("a-policy", 300, 5), make_item("z-core", 350, 0)];

        let outcome = engine.classify_all(&items, Some(&policy));
        let by_id: BTreeMap<&str, PinTier> = outcome
            .items
            .iter()
            .map(|i| (i.id.as_str(), i.tier))
            .collect();

        assert_eq!(by_id["z-core"], PinTier::Pinned);
        assert_eq!(by_id["a-policy"], PinTier::Lazy);
        assert_eq!(outcome.summary.demoted_ids, vec!["a-policy".to_string()]);
    }

    #[test]
    fn policy_denied_on_policy_excluded_and_default_excluded() {
        let cfg = PinningConfig {
            default_tier: DefaultPinTier::Excluded,
            pinned: Vec::new(),
            excluded: Vec::new(),
            max_pinned_tokens: 2000,
            max_meta_tool_tokens: 400,
        };
        let engine = PinningEngine::new(cfg, 3, 5);
        let items = vec![make_item("tool:unknown", 100, 0)];

        // Without policy engine, default_tier = Excluded applies.
        let outcome = engine.classify_all(&items, None);
        assert_eq!(outcome.items[0].tier, PinTier::Excluded);
        assert_eq!(
            engine.check_callable(&outcome.items[0]).unwrap_err().code,
            ErrorCode::PolicyDenied
        );

        // With policy engine returning Excluded, check_callable denies execution.
        let mut decisions = BTreeMap::new();
        decisions.insert("tool:unknown".to_string(), PinTier::Excluded);
        let policy = StubPolicy { decisions };
        let outcome_policy = engine.classify_all(&items, Some(&policy));
        assert_eq!(outcome_policy.items[0].tier, PinTier::Excluded);
        assert_eq!(
            engine
                .check_callable(&outcome_policy.items[0])
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn deterministic_tier_and_id_ordering_regardless_of_input_order() {
        let cfg = PinningConfig {
            default_tier: DefaultPinTier::Lazy,
            pinned: vec!["p2".to_string(), "p1".to_string()],
            excluded: vec!["x2".to_string(), "x1".to_string()],
            max_pinned_tokens: 2000,
            max_meta_tool_tokens: 400,
        };
        let engine = PinningEngine::new(cfg, 3, 5);

        let a = vec![
            make_item("x2", 50, 0),
            make_item("l2", 50, 0),
            make_item("p2", 50, 0),
            make_item("x1", 50, 0),
            make_item("l1", 50, 0),
            make_item("p1", 50, 0),
        ];
        let mut b = a.clone();
        b.reverse();

        let out_a = engine.classify_all(&a, None);
        let out_b = engine.classify_all(&b, None);

        let ids_a: Vec<&str> = out_a.items.iter().map(|i| i.id.as_str()).collect();
        let ids_b: Vec<&str> = out_b.items.iter().map(|i| i.id.as_str()).collect();

        assert_eq!(ids_a, vec!["p1", "p2", "l1", "l2", "x1", "x2"]);
        assert_eq!(ids_a, ids_b);
        assert_eq!(out_a.summary, out_b.summary);
    }

    #[test]
    fn validate_pinning_config_enforces_schema_bounds() {
        let mut cfg = PinningConfig::default();
        validate_pinning_config(&cfg).unwrap();

        cfg.max_pinned_tokens = 20_000;
        assert_eq!(
            validate_pinning_config(&cfg).unwrap_err().code,
            ErrorCode::ConfigInvalid
        );

        cfg.max_pinned_tokens = 2_000;
        cfg.max_meta_tool_tokens = 50;
        assert_eq!(
            validate_pinning_config(&cfg).unwrap_err().code,
            ErrorCode::ConfigInvalid
        );
    }

    #[test]
    fn builder_forwards_normalized_markers_and_active_profile() {
        use std::sync::{Arc, Mutex};

        struct CapturingPolicy {
            seen: Arc<Mutex<Vec<PolicyContext>>>,
        }

        impl PolicyEnginePort for CapturingPolicy {
            fn classify(&self, _item: &PolicyItemView, ctx: &PolicyContext) -> PinTier {
                self.seen.lock().unwrap().push(ctx.clone());
                PinTier::Lazy
            }
        }

        let seen = Arc::new(Mutex::new(Vec::new()));
        let policy = CapturingPolicy {
            seen: Arc::clone(&seen),
        };

        let engine = PinningEngine::new(PinningConfig::default(), 3, 5)
            .with_workspace_markers(vec![
                "firebase.json".to_string(),
                " Cargo.toml ".to_string(),
                "Cargo.toml".to_string(),
                "   ".to_string(),
            ])
            .with_active_profile(Some("  Rust-Core ".to_string()));

        let items = vec![make_item("tool:a", 100, 1)];
        let _ = engine.classify_all(&items, Some(&policy));

        {
            let captured = seen.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(
                captured[0].workspace_markers,
                vec!["Cargo.toml".to_string(), "firebase.json".to_string()]
            );
            assert_eq!(captured[0].active_profile.as_deref(), Some("rust-core"));
        }

        // Blank profile normalizes to None; default engine sends empty markers and None.
        let engine_blank = PinningEngine::new(PinningConfig::default(), 3, 5)
            .with_active_profile(Some("   ".to_string()));
        let _ = engine_blank.classify_all(&items, Some(&policy));

        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[1].workspace_markers.is_empty());
        assert_eq!(captured[1].active_profile, None);
    }
}
