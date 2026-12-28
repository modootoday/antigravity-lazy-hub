use agy_lazy_contracts::{
    CatalogIndexPort, CatalogItem, CatalogItemKind, LazyFindInput, LazyFindKind, LazyInspectInput,
    McpToolDescriptor, PinTier, SkillDescriptor, MAX_SUMMARY_CHARS,
};
use agy_lazy_registry::{compact_summary, truncate_utf8_chars, CatalogRegistry};
use serde_json::json;

fn make_skill(id: &str, name: &str, source: &str, desc: &str, tags: &[&str]) -> CatalogItem {
    CatalogItem::from_skill(
        SkillDescriptor {
            id: id.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            summary: desc.to_string(),
            description: desc.to_string(),
            body: format!("Runbook instructions for {name}.\nStep 1: inspect.\nStep 2: verify."),
            references: vec!["references/guide.md".to_string()],
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            estimated_tokens: 120,
        },
        PinTier::Lazy,
    )
}

fn make_tool(
    id: &str,
    server: &str,
    name: &str,
    source: &str,
    desc: &str,
    tags: &[&str],
) -> CatalogItem {
    CatalogItem::from_mcp_tool(
        McpToolDescriptor {
            id: id.to_string(),
            server_name: server.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            summary: desc.to_string(),
            description: desc.to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["repo"],
                "examples": [{ "repo": "modootoday/antigravity-lazy-hub" }],
                "properties": {
                    "repo": {
                        "type": "string",
                        "description": "Repository slug in owner/name format",
                        "example": "owner/repo"
                    },
                    "body": {
                        "type": "string",
                        "description": "Detailed body text for the request payload"
                    }
                }
            }),
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            estimated_tokens: 180,
            ttl_ms: None,
            cache_scope: None,
        },
        PinTier::Lazy,
    )
}

#[test]
fn deduplicates_by_highest_precedence_source_regardless_of_insert_order() {
    let mut reg = CatalogRegistry::new();

    let ws = make_skill(
        "skill:deploy",
        "deploy",
        "workspace",
        "Workspace deploy",
        &[],
    );
    let global = make_skill("skill:deploy", "deploy", "global", "Global deploy", &[]);
    let extra = make_skill("skill:deploy", "deploy", "extra", "Extra deploy", &[]);

    reg.upsert(ws.clone());
    // Lower-precedence items must NOT overwrite workspace
    reg.upsert(global);
    reg.upsert(extra);
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.get("skill:deploy").unwrap().source, "workspace");

    // Equal-precedence update replaces existing entry
    let ws_v2 = make_skill(
        "skill:deploy",
        "deploy",
        "workspace",
        "Updated workspace deploy",
        &[],
    );
    reg.upsert(ws_v2);
    assert_eq!(
        reg.get("skill:deploy").unwrap().description,
        "Updated workspace deploy"
    );
}

#[test]
fn ranks_exact_name_alias_and_tags_above_body_only_match() {
    let mut reg = CatalogRegistry::new();

    reg.upsert(make_tool(
        "mcp:github:create_issue",
        "github",
        "create_issue",
        "workspace",
        "Open a new tracker item in a repository.",
        &["github", "issue", "tracker"],
    ));
    reg.upsert(make_skill(
        "skill:triage",
        "triage",
        "workspace",
        "General helper that occasionally mentions create issue in prose text.",
        &["workflow"],
    ));
    reg.upsert(make_tool(
        "mcp:linear:update_ticket",
        "linear",
        "update_ticket",
        "global",
        "Modify ticket state in Linear.",
        &["issue", "linear"],
    ));

    let out = reg.search(&LazyFindInput {
        query: "create issue".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });

    assert_eq!(out.total, 3);
    assert_eq!(out.items[0].id, "mcp:github:create_issue");
    assert!(out.items[0].score > out.items[1].score);
    assert!(out.items.iter().all(|i| i.score >= 0.0));

    // Kind + source filters narrow deterministically
    let filtered = reg.search(&LazyFindInput {
        query: "issue".to_string(),
        kind: LazyFindKind::McpTool,
        source: Some("global".to_string()),
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(filtered.total, 1);
    assert_eq!(filtered.items[0].id, "mcp:linear:update_ticket");
    assert_eq!(filtered.items[0].kind, CatalogItemKind::McpTool);
}

#[test]
fn truncates_summaries_and_strings_on_utf8_char_boundaries() {
    let long_kr = "가나다라마바사아자차카타파하".repeat(25);
    assert!(long_kr.chars().count() > MAX_SUMMARY_CHARS);

    let (clipped, was_truncated) = truncate_utf8_chars(&long_kr, MAX_SUMMARY_CHARS);
    assert!(was_truncated);
    assert_eq!(clipped.chars().count(), MAX_SUMMARY_CHARS);
    assert!(clipped.ends_with('…'));

    let (tiny, tiny_trunc) = truncate_utf8_chars("🚀🔥✨💯", 2);
    assert!(tiny_trunc);
    assert_eq!(tiny, "🚀🔥");

    let summary = compact_summary(&format!("   {long_kr}\n\n   extra   "), MAX_SUMMARY_CHARS);
    assert!(summary.chars().count() <= MAX_SUMMARY_CHARS);

    let mut reg = CatalogRegistry::new();
    reg.upsert(make_skill(
        "skill:kr",
        "korean-guide",
        "workspace",
        &long_kr,
        &["한글"],
    ));
    let out = reg.search(&LazyFindInput {
        query: "한글".to_string(),
        kind: LazyFindKind::Skill,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(out.items.len(), 1);
    assert!(out.items[0].summary.chars().count() <= MAX_SUMMARY_CHARS);
}

#[test]
fn cursor_pagination_is_deterministic_and_handles_mismatched_cursors() {
    let mut reg = CatalogRegistry::new();
    for i in 0..7 {
        reg.upsert(make_skill(
            &format!("skill:search-{i}"),
            &format!("search-{i}"),
            "workspace",
            "Common pagination test skill",
            &["paginate"],
        ));
    }

    let first_req = LazyFindInput {
        query: "paginate".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 3,
        cursor: None,
        include_schema: false,
    };
    let p1 = reg.search(&first_req);
    assert_eq!(p1.total, 7);
    assert_eq!(p1.items.len(), 3);
    assert!(p1.truncated);
    let c1 = p1.next_cursor.clone().expect("page 1 cursor");

    // Identical query yields identical cursor deterministically
    let p1_again = reg.search(&first_req);
    assert_eq!(p1_again.next_cursor.as_deref(), Some(c1.as_str()));

    let p2 = reg.search(&LazyFindInput {
        cursor: Some(c1),
        ..first_req.clone()
    });
    assert_eq!(p2.items.len(), 3);
    assert!(p2.truncated);
    let c2 = p2.next_cursor.clone().expect("page 2 cursor");

    let p3 = reg.search(&LazyFindInput {
        cursor: Some(c2.clone()),
        ..first_req
    });
    assert_eq!(p3.items.len(), 1);
    assert!(!p3.truncated);
    assert!(p3.next_cursor.is_none());

    let mut seen_ids: Vec<_> = p1
        .items
        .iter()
        .chain(p2.items.iter())
        .chain(p3.items.iter())
        .map(|i| i.id.clone())
        .collect();
    seen_ids.sort();
    seen_ids.dedup();
    assert_eq!(seen_ids.len(), 7);

    // Cursor from a different query fails cleanly with empty page (no infinite loop)
    let mismatched = reg.search(&LazyFindInput {
        query: "different".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 3,
        cursor: Some(c2),
        include_schema: false,
    });
    assert!(mismatched.items.is_empty());
    assert!(!mismatched.truncated);
    assert!(mismatched.next_cursor.is_none());
}

#[test]
fn empty_and_no_match_queries_return_empty_results() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_skill(
        "skill:alpha",
        "alpha",
        "workspace",
        "Alpha skill",
        &[],
    ));

    let blank = reg.search(&LazyFindInput {
        query: "   ".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(blank.total, 0);
    assert!(blank.items.is_empty());
    assert!(!blank.truncated);

    let miss = reg.search(&LazyFindInput {
        query: "nonexistentxyz".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(miss.total, 0);
    assert!(miss.items.is_empty());
    assert!(miss.next_cursor.is_none());
}

#[test]
fn inspect_honors_include_examples_and_max_chars_truncation() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_tool(
        "mcp:gh:pr",
        "gh",
        "pr",
        "workspace",
        "Create a pull request.",
        &["git"],
    ));

    let without_examples = reg
        .inspect(&LazyInspectInput {
            id: "mcp:gh:pr".to_string(),
            include_examples: false,
            max_chars: 4096,
            resource: None,
        })
        .expect("inspect without examples");
    assert!(!without_examples.truncated);
    let schema = without_examples.input_schema.unwrap();
    assert!(!schema.contains_key("examples"));
    assert!(!schema["properties"]["repo"]
        .as_object()
        .unwrap()
        .contains_key("example"));

    let with_examples = reg
        .inspect(&LazyInspectInput {
            id: "mcp:gh:pr".to_string(),
            include_examples: true,
            max_chars: 4096,
            resource: None,
        })
        .expect("inspect with examples");
    assert!(with_examples.input_schema.unwrap().contains_key("examples"));

    // Tight max_chars triggers truncation while preserving valid JSON object schema
    let truncated = reg
        .inspect(&LazyInspectInput {
            id: "mcp:gh:pr".to_string(),
            include_examples: true,
            max_chars: 256,
            resource: None,
        })
        .expect("inspect truncated");
    assert!(truncated.truncated);
    assert!(truncated.input_schema.is_some());

    // Long skill body truncates cleanly on char boundaries
    let huge_body = "단계 설명입니다. ".repeat(100);
    reg.upsert(CatalogItem::from_skill(
        SkillDescriptor {
            id: "skill:huge".to_string(),
            name: "huge".to_string(),
            source: "global".to_string(),
            summary: "Huge".to_string(),
            description: "Huge runbook".to_string(),
            body: huge_body,
            references: vec!["references/a.md".to_string()],
            tags: vec![],
            estimated_tokens: 500,
        },
        PinTier::Lazy,
    ));
    let skill_out = reg
        .inspect(&LazyInspectInput {
            id: "skill:huge".to_string(),
            include_examples: false,
            max_chars: 256,
            resource: None,
        })
        .expect("inspect skill");
    assert!(skill_out.truncated);
    let body = skill_out.skill_body.unwrap();
    assert!(skill_out.description.chars().count() + body.chars().count() <= 256);
    assert_eq!(
        skill_out.references,
        Some(vec!["references/a.md".to_string()])
    );
    assert!(reg
        .inspect(&LazyInspectInput {
            id: "missing".to_string(),
            include_examples: false,
            max_chars: 512,
            resource: None,
        })
        .is_none());
}

#[test]
fn search_excludes_excluded_tier_and_keeps_total_exact() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(CatalogItem::from_mcp_tool(
        McpToolDescriptor {
            id: "mcp:srv:visible".to_string(),
            server_name: "srv".to_string(),
            name: "visible_tool".to_string(),
            source: "workspace".to_string(),
            summary: "shared query keyword".to_string(),
            description: "Visible tool".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 100,
            ttl_ms: None,
            cache_scope: None,
        },
        PinTier::Lazy,
    ));
    reg.upsert(CatalogItem::from_mcp_tool(
        McpToolDescriptor {
            id: "mcp:srv:blocked".to_string(),
            server_name: "srv".to_string(),
            name: "blocked_tool".to_string(),
            source: "workspace".to_string(),
            summary: "shared query keyword".to_string(),
            description: "Excluded tool".to_string(),
            input_schema: json!({"type": "object"}),
            tags: vec![],
            estimated_tokens: 100,
            ttl_ms: None,
            cache_scope: None,
        },
        PinTier::Excluded,
    ));

    let out = reg.search(&LazyFindInput {
        query: "shared query".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(out.items.len(), 1);
    assert_eq!(out.total, 1);
    assert_eq!(out.items[0].id, "mcp:srv:visible");
    assert!(reg.get("mcp:srv:blocked").is_some());
}

#[test]
fn acronym_and_camelcase_tokenizer_and_trigrams_u64() {
    use agy_lazy_registry::text::tokenize;
    use agy_lazy_registry::trigrams_u64;

    assert_eq!(tokenize("parseJSONFile"), vec!["parse", "json", "file"]);
    assert_eq!(tokenize("getHTTPUrl"), vec!["get", "http", "url"]);
    assert_eq!(tokenize("HTMLParser"), vec!["html", "parser"]);
    assert_eq!(tokenize("v2ApiEndpoint"), vec!["v2", "api", "endpoint"]);
    assert_eq!(tokenize("getID"), vec!["get", "id"]);
    assert_eq!(
        tokenize("한글_스크린샷-capture"),
        vec!["한글", "스크린샷", "capture"]
    );

    // Search matches split acronym token directly.
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_tool(
        "mcp:fs:parseJSONFile",
        "fs",
        "parseJSONFile",
        "workspace",
        "Read structured configuration data.",
        &["parser"],
    ));
    let hit = reg.search(&LazyFindInput {
        query: "json".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(hit.total, 1);
    assert_eq!(hit.items[0].id, "mcp:fs:parseJSONFile");

    // Trigram packing matches (c0 << 42) | (c1 << 21) | c2, sorted & deduped.
    assert!(trigrams_u64("ab").is_empty());
    let tris = trigrams_u64("aaaa");
    let expected = (('a' as u64) << 42) | (('a' as u64) << 21) | ('a' as u64);
    assert_eq!(tris, vec![expected]);

    let kr_tris = trigrams_u64("가나다라");
    assert_eq!(kr_tris.len(), 2);
    let t0 = (('가' as u64) << 42) | (('나' as u64) << 21) | ('다' as u64);
    let t1 = (('나' as u64) << 42) | (('다' as u64) << 21) | ('라' as u64);
    assert!(kr_tris.contains(&t0));
    assert!(kr_tris.contains(&t1));
    assert!(kr_tris.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn synonym_clusters_are_disjoint_and_enable_kr_en_recall() {
    use agy_lazy_registry::synonyms;
    use std::collections::HashSet;

    assert_eq!(synonyms::CLUSTERS.len(), 34);
    let mut seen = HashSet::new();
    for cluster in synonyms::CLUSTERS {
        for &word in *cluster {
            assert!(
                seen.insert(word),
                "duplicate synonym word across clusters: {word}"
            );
        }
    }

    let mut reg = CatalogRegistry::new();
    reg.upsert(make_tool(
        "mcp:ci:deploy_service",
        "ci",
        "deploy_service",
        "workspace",
        "Ship container builds to production.",
        &["release"],
    ));
    reg.upsert(make_skill(
        "skill:배포가이드",
        "배포",
        "global",
        "운영 환경 릴리스 절차",
        &["배포"],
    ));
    reg.upsert(make_tool(
        "mcp:view:take_screenshot",
        "view",
        "screenshot",
        "workspace",
        "Capture the active viewport.",
        &["capture"],
    ));
    reg.upsert(make_tool(
        "mcp:kit:ui_component",
        "kit",
        "ui_component",
        "workspace",
        "Render a design interface widget.",
        &["화면"],
    ));

    // Korean query recalls both literal Korean and synonym English deploy tool, literal ranked first.
    let kr_deploy = reg.search(&LazyFindInput {
        query: "배포".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(kr_deploy.total, 2);
    assert_eq!(kr_deploy.items[0].id, "skill:배포가이드");
    assert_eq!(kr_deploy.items[1].id, "mcp:ci:deploy_service");
    assert!(kr_deploy.items[0].score > kr_deploy.items[1].score);

    // No `화면` collision between `screenshot` and `ui`.
    let screen_cap = reg.search(&LazyFindInput {
        query: "화면캡처".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(screen_cap.items[0].id, "mcp:view:take_screenshot");
    assert!(!screen_cap
        .items
        .iter()
        .any(|i| i.id == "mcp:kit:ui_component"));

    let ui_only = reg.search(&LazyFindInput {
        query: "화면".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(ui_only.items[0].id, "mcp:kit:ui_component");
    assert!(!ui_only
        .items
        .iter()
        .any(|i| i.id == "mcp:view:take_screenshot"));
}

#[test]
fn indexes_input_schema_args_and_nested_descriptions() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(CatalogItem::from_mcp_tool(
        McpToolDescriptor {
            id: "mcp:billing:charge".to_string(),
            server_name: "billing".to_string(),
            name: "charge".to_string(),
            source: "workspace".to_string(),
            summary: "Submit a payment.".to_string(),
            description: "Submit a payment request.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "idempotency_key": {
                        "type": "string",
                        "title": "Deduplication Token",
                        "description": "Prevents duplicate ledger postings."
                    },
                    "metadata": {
                        "type": "object",
                        "properties": {
                            "commitSha": {
                                "type": "string",
                                "description": "Originating source revision."
                            }
                        }
                    }
                }
            }),
            tags: vec!["finance".to_string()],
            estimated_tokens: 150,
            ttl_ms: None,
            cache_scope: None,
        },
        PinTier::Lazy,
    ));

    let by_key = reg.search(&LazyFindInput {
        query: "idempotency".to_string(),
        kind: LazyFindKind::McpTool,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(by_key.total, 1);
    assert_eq!(by_key.items[0].id, "mcp:billing:charge");

    let by_nested = reg.search(&LazyFindInput {
        query: "ledger".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(by_nested.total, 1);
    assert_eq!(by_nested.items[0].id, "mcp:billing:charge");

    let by_camel_arg = reg.search(&LazyFindInput {
        query: "sha".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(by_camel_arg.total, 1);
    assert_eq!(by_camel_arg.items[0].id, "mcp:billing:charge");
}

#[test]
fn trigram_typo_rescue_recovers_typos_and_rejects_nonmatches() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_tool(
        "mcp:gcal:calendar_list",
        "gcal",
        "calendar",
        "workspace",
        "List upcoming calendar events.",
        &["calendar"],
    ));
    reg.upsert(make_tool(
        "mcp:browser:screenshot",
        "browser",
        "screenshot",
        "workspace",
        "Capture PNG image of the page.",
        &["screenshot"],
    ));
    reg.upsert(make_tool(
        "mcp:ops:deploy",
        "ops",
        "deploy",
        "workspace",
        "Promote build artifact.",
        &["deploy"],
    ));

    let cal = reg.search(&LazyFindInput {
        query: "calender".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert!(cal.total >= 1);
    assert_eq!(cal.items[0].id, "mcp:gcal:calendar_list");

    let shot = reg.search(&LazyFindInput {
        query: "screnshot".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert!(shot.total >= 1);
    assert_eq!(shot.items[0].id, "mcp:browser:screenshot");

    let dep = reg.search(&LazyFindInput {
        query: "deply".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert!(dep.total >= 1);
    assert_eq!(dep.items[0].id, "mcp:ops:deploy");

    let miss = reg.search(&LazyFindInput {
        query: "nonexistentxyz".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(miss.total, 0);
    assert!(miss.items.is_empty());
}

#[test]
fn rrf_fusion_and_cursor_v2_reject_stale_v1_cursors() {
    use agy_lazy_contracts::RetrievalConfig;

    let mut reg = CatalogRegistry::with_retrieval_config(RetrievalConfig {
        enable_semantic_rrf: true,
        rrf_k: 60,
        ..RetrievalConfig::default()
    });
    for i in 0..5 {
        reg.upsert(make_skill(
            &format!("skill:item-{i}"),
            &format!("item-{i}"),
            "workspace",
            "RRF pagination tool",
            &["fusion"],
        ));
    }
    let page = reg.search(&LazyFindInput {
        query: "fusion".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 2,
        cursor: None,
        include_schema: false,
    });
    let cursor = page.next_cursor.expect("cursor");
    assert!(
        cursor.starts_with("02"),
        "expected CURSOR_VERSION=2 prefix, got {cursor}"
    );

    // Mutating version byte to `01` (RC4 v1 cursor) must fail cleanly.
    let v1_cursor = format!("01{}", &cursor[2..]);
    let stale = reg.search(&LazyFindInput {
        query: "fusion".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 2,
        cursor: Some(v1_cursor),
        include_schema: false,
    });
    assert!(stale.items.is_empty());
    assert!(!stale.truncated);
    assert!(stale.next_cursor.is_none());

    // Disabling semantic RRF keeps lexical search working deterministically.
    let mut lex_only = CatalogRegistry::with_retrieval_config(RetrievalConfig {
        enable_semantic_rrf: false,
        ..RetrievalConfig::default()
    });
    lex_only.upsert(make_skill(
        "skill:exact",
        "alpha",
        "workspace",
        "Exact alpha item",
        &["alpha"],
    ));
    let lex_out = lex_only.search(&LazyFindInput {
        query: "alpha".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(lex_out.total, 1);
    assert_eq!(lex_out.items[0].id, "skill:exact");
    // BM25F only -> 1 / (60 + 1)
    assert!((lex_out.items[0].score - (1.0 / 61.0)).abs() < 1e-9);
}

#[test]
fn external_embeddings_pack_valid_and_invalid_fallbacks() {
    use agy_lazy_contracts::RetrievalConfig;
    use agy_lazy_registry::EmbeddingsPack;

    let mut unit_a = vec![0.0f32; 32];
    unit_a[0] = 2.0; // unnormalized; pack should L2-normalize to 1.0
    let mut unit_b = vec![0.0f32; 32];
    unit_b[1] = 3.0;

    let valid_json = json!({
        "version": 1,
        "model": "tiny-test-32",
        "dimensions": 32,
        "normalized": false,
        "items": {
            "mcp:srv:a": unit_a,
            "mcp:srv:b": unit_b
        },
        "tokens": {
            "boost": unit_a
        }
    })
    .to_string();

    let pack = EmbeddingsPack::from_json_str(&valid_json).expect("valid pack");
    assert_eq!(pack.dimensions(), 32);
    assert_eq!(pack.model(), "tiny-test-32");
    assert_eq!(pack.item_count(), 2);
    assert_eq!(pack.token_count(), 1);

    let mut reg = CatalogRegistry::new();
    reg.set_embeddings_pack(pack);
    reg.upsert(make_tool(
        "mcp:srv:a",
        "srv",
        "alpha_tool",
        "workspace",
        "First tool description.",
        &["misc"],
    ));
    reg.upsert(make_tool(
        "mcp:srv:b",
        "srv",
        "beta_tool",
        "workspace",
        "Second tool description.",
        &["misc"],
    ));

    // Query term "boost" has cosine 1.0 with mcp:srv:a in the external vector space.
    let ext_hit = reg.search(&LazyFindInput {
        query: "boost".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(ext_hit.items.len(), 1);
    assert_eq!(ext_hit.items[0].id, "mcp:srv:a");

    // Token absent from external pack falls back wholesale to built-in TDWA/BM25F.
    let fallback_hit = reg.search(&LazyFindInput {
        query: "beta".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(fallback_hit.items[0].id, "mcp:srv:b");

    // Reject wrong version.
    let bad_version = json!({
        "version": 2,
        "dimensions": 32,
        "items": {}
    })
    .to_string();
    assert!(EmbeddingsPack::from_json_str(&bad_version).is_err());

    // Reject out-of-range dimensions.
    let bad_dim = json!({
        "version": 1,
        "dimensions": 16,
        "items": {}
    })
    .to_string();
    assert!(EmbeddingsPack::from_json_str(&bad_dim).is_err());

    // Reject vector length mismatch.
    let bad_len = json!({
        "version": 1,
        "dimensions": 32,
        "items": { "mcp:x:y": [0.1, 0.2] }
    })
    .to_string();
    assert!(EmbeddingsPack::from_json_str(&bad_len).is_err());

    // Reject literal NaN/Inf (invalid JSON) and huge float overflowing f32 to Inf.
    let nan_json = r#"{"version":1,"dimensions":32,"items":{"x":[NaN]}}"#;
    assert!(EmbeddingsPack::from_json_str(nan_json).is_err());

    let mut overflow_vec = vec![0.0f64; 32];
    overflow_vec[0] = 1e40;
    let inf_json = json!({
        "version": 1,
        "dimensions": 32,
        "items": { "mcp:x:inf": overflow_vec }
    })
    .to_string();
    assert!(EmbeddingsPack::from_json_str(&inf_json).is_err());

    // Missing file via with_retrieval_config falls back gracefully and records warning.
    let missing_path = std::env::temp_dir().join("agy-lazy-nonexistent-embeddings-rc5.json");
    let mut graceful = CatalogRegistry::with_retrieval_config(RetrievalConfig {
        embeddings_path: Some(missing_path.to_string_lossy().to_string()),
        ..RetrievalConfig::default()
    });
    assert!(graceful.last_embeddings_warning().is_some());
    graceful.upsert(make_skill(
        "skill:ok",
        "fallback_skill",
        "workspace",
        "Still searchable via TDWA.",
        &["ok"],
    ));
    let ok_hit = graceful.search(&LazyFindInput {
        query: "fallback".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(ok_hit.total, 1);
    assert_eq!(ok_hit.items[0].id, "skill:ok");
}

#[test]
fn upsert_replacement_updates_index_stats_and_tdwa_matrix() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_skill(
        "skill:swap",
        "oldname",
        "workspace",
        "Original description with legacyzephyr.",
        &["oldtag"],
    ));
    assert_eq!(
        reg.search(&LazyFindInput {
            query: "legacyzephyr".to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        })
        .total,
        1
    );

    // Replace with equal precedence -> old token gone, new token searchable.
    reg.upsert(make_skill(
        "skill:swap",
        "newname",
        "workspace",
        "Updated description with freshquartz.",
        &["newtag"],
    ));
    assert_eq!(
        reg.search(&LazyFindInput {
            query: "legacyzephyr".to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        })
        .total,
        0
    );
    assert_eq!(
        reg.search(&LazyFindInput {
            query: "freshquartz".to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        })
        .total,
        1
    );

    // Replacing with Excluded removes it from search results.
    let excluded = CatalogItem::from_skill(
        SkillDescriptor {
            id: "skill:swap".to_string(),
            name: "newname".to_string(),
            source: "workspace".to_string(),
            summary: "Updated description with freshquartz.".to_string(),
            description: "Updated description with freshquartz.".to_string(),
            body: "Hidden".to_string(),
            references: vec![],
            tags: vec!["newtag".to_string()],
            estimated_tokens: 50,
        },
        PinTier::Excluded,
    );
    reg.upsert(excluded);
    assert_eq!(
        reg.search(&LazyFindInput {
            query: "freshquartz".to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        })
        .total,
        0
    );
}

#[test]
fn benchmark_250_item_synthetic_corpus_under_5ms() {
    use std::time::Instant;

    let domains = [
        (
            "github",
            "pull_request",
            "git",
            "Create and review pull requests.",
        ),
        (
            "gcal",
            "calendar_event",
            "calendar",
            "Schedule meetings and inspect dates.",
        ),
        (
            "ops",
            "deploy_release",
            "deploy",
            "Roll out container builds to clusters.",
        ),
        (
            "mail",
            "send_email",
            "email",
            "Compose and dispatch inbox notifications.",
        ),
        (
            "docs",
            "markdown_doc",
            "doc",
            "Edit structured markdown notes and specs.",
        ),
        (
            "sheet",
            "excel_table",
            "sheet",
            "Query spreadsheet cells and export csv.",
        ),
        (
            "slide",
            "deck_slide",
            "slide",
            "Generate presentation slides automatically.",
        ),
        (
            "browser",
            "capture_screenshot",
            "screenshot",
            "Capture full-page visual snapshots.",
        ),
        (
            "auth",
            "oauth_login",
            "auth",
            "Refresh credentials and verify tokens.",
        ),
        (
            "db",
            "postgres_query",
            "db",
            "Execute read-only SQL database queries.",
        ),
    ];

    let mut reg = CatalogRegistry::new();
    for i in 0..250 {
        let (srv, base, tag, desc) = domains[i % domains.len()];
        let id = format!("mcp:{srv}:{base}_{i}");
        let name = format!("{base}_{i}");
        let source = if i % 3 == 0 { "workspace" } else { "global" };
        reg.upsert(make_tool(
            &id,
            srv,
            &name,
            source,
            &format!("{desc} Synthetic item number {i} for hybrid retrieval benchmarking."),
            &[tag, srv],
        ));
    }
    assert_eq!(reg.len(), 250);

    // Warm-up query to stabilize allocator pages before timing.
    let _ = reg.search(&LazyFindInput {
        query: "deploy".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 10,
        cursor: None,
        include_schema: false,
    });

    let queries = [
        ("deploy_release_2", 1),
        ("배포", 1),
        ("calender", 1),
        ("postgres query", 1),
        ("nonexistentxyz", 0),
    ];
    for (q, expected_min) in queries {
        let start = Instant::now();
        let out = reg.search(&LazyFindInput {
            query: q.to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 10,
            cursor: None,
            include_schema: false,
        });
        let elapsed = start.elapsed();
        eprintln!(
            "250-item search '{q}' -> total={} in {:.3}ms",
            out.total,
            elapsed.as_secs_f64() * 1000.0
        );
        if expected_min == 0 {
            assert_eq!(out.total, 0, "expected 0 hits for '{q}'");
        } else {
            assert!(out.total >= expected_min, "expected hits for '{q}'");
        }
        assert!(
            elapsed.as_secs_f64() * 1000.0 < 5.0,
            "query '{q}' exceeded 5ms budget: {elapsed:?}"
        );
    }
}

#[test]
fn pure_korean_domain_queries_hit_expected_skills_rank_1() {
    let mut reg = CatalogRegistry::new();
    for (id, name, source, summary, tags) in [
        (
            "skill:firebase:firebase-app-hosting-basics",
            "firebase-app-hosting-basics",
            "global:plugin:firebase",
            "Deploys and manages full-stack web applications using Firebase App Hosting.",
            vec!["firebase", "deploy", "hosting"],
        ),
        (
            "skill:android-cli-plugin:compose-preview",
            "compose-preview",
            "global:plugin:android-cli-plugin",
            "Renders Jetpack Compose @Preview functions for Android apps.",
            vec!["android", "compose", "preview"],
        ),
        (
            "skill:gemini-api:gemini-omni-flash-api",
            "gemini-omni-flash-api",
            "global:plugin:gemini-api",
            "Generative video editing, image- and video-referenced media generation.",
            vec!["video", "image", "media", "generate"],
        ),
    ] {
        reg.upsert(CatalogItem {
            id: id.to_string(),
            kind: CatalogItemKind::Skill,
            name: name.to_string(),
            source: source.to_string(),
            summary: summary.to_string(),
            description: summary.to_string(),
            tier: PinTier::Lazy,
            estimated_tokens: 100,
            input_schema: None,
            skill_body: Some(summary.to_string()),
            references: vec![],
            server_name: None,
            tags: tags.into_iter().map(String::from).collect(),
            search_hits: 0,
        });
    }

    for (query, expected_id) in [
        (
            "파이어베이스 배포 설정",
            "skill:firebase:firebase-app-hosting-basics",
        ),
        (
            "파이어베이스배포",
            "skill:firebase:firebase-app-hosting-basics",
        ),
        (
            "파이어베이스배포에서",
            "skill:firebase:firebase-app-hosting-basics",
        ),
        (
            "안드로이드 앱 빌드 프리뷰",
            "skill:android-cli-plugin:compose-preview",
        ),
        (
            "안드로이드프리뷰",
            "skill:android-cli-plugin:compose-preview",
        ),
        (
            "영상 이미지 생성 미디어",
            "skill:gemini-api:gemini-omni-flash-api",
        ),
    ] {
        let out = reg.search(&LazyFindInput {
            query: query.to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        });
        assert_eq!(
            out.items.first().map(|i| i.id.as_str()),
            Some(expected_id),
            "query '{query}' returned {:?}",
            out.items.iter().map(|i| &i.id).collect::<Vec<_>>()
        );
    }
}

#[test]
fn per_term_trigram_rescue_fires_when_other_query_terms_hit_bm25() {
    let mut reg = CatalogRegistry::new();
    reg.upsert(make_tool(
        "mcp:firebase:deploy",
        "firebase",
        "deploy",
        "workspace",
        "Deploy Firebase services.",
        &["firebase", "deploy"],
    ));
    reg.upsert(make_tool(
        "mcp:firebase:auth",
        "firebase",
        "auth",
        "workspace",
        "Manage Firebase auth.",
        &["firebase", "auth"],
    ));

    // "firebase" hits BM25F on both docs; "deplyo" is unmatched and must rescue "deploy" via trigram.
    let out = reg.search(&LazyFindInput {
        query: "firebase deplyo".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(out.items.len(), 2);
    assert_eq!(out.items[0].id, "mcp:firebase:deploy");
    assert!(out.items[0].score > out.items[1].score);
}

#[test]
fn indexes_schema_defs_definitions_and_bounded_enums() {
    let mut reg = CatalogRegistry::new();
    let mut many_enums: Vec<serde_json::Value> = (0..35)
        .map(|i| serde_json::Value::String(format!("opt{i}")))
        .collect();
    many_enums[0] = serde_json::Value::String("firstenumchoice".to_string());
    many_enums[31] = serde_json::Value::String("thirtysecondchoice".to_string());
    many_enums[34] = serde_json::Value::String("overflowenummarker".to_string());

    reg.upsert(CatalogItem::from_mcp_tool(
        McpToolDescriptor {
            id: "mcp:cloud:configure".to_string(),
            server_name: "cloud".to_string(),
            name: "configure".to_string(),
            source: "workspace".to_string(),
            summary: "Configure cloud service.".to_string(),
            description: "Configure cloud service.".to_string(),
            input_schema: json!({
                "type": "object",
                "$defs": {
                    "RolloutStrategy": {
                        "type": "object",
                        "properties": {
                            "canaryPercent": { "type": "integer", "description": "Traffic split ratio." }
                        }
                    }
                },
                "definitions": {
                    "LegacyRegion": {
                        "type": "string",
                        "enum": ["seoul_kr", "tokyo_jp"]
                    }
                },
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": many_enums
                    }
                }
            }),
            tags: vec![],
            estimated_tokens: 150,
            ttl_ms: None,
            cache_scope: None,
        },
        PinTier::Lazy,
    ));

    for hit_query in ["canary", "seoul", "firstenumchoice", "thirtysecondchoice"] {
        let out = reg.search(&LazyFindInput {
            query: hit_query.to_string(),
            kind: LazyFindKind::All,
            source: None,
            limit: 5,
            cursor: None,
            include_schema: false,
        });
        assert_eq!(out.total, 1, "expected hit for '{hit_query}'");
    }

    // Enum entries past the 32-entry cap per node are not indexed.
    let capped = reg.search(&LazyFindInput {
        query: "overflowenummarker".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(capped.total, 0);
}

#[test]
fn bounded_usage_boost_breaks_ties_for_hot_tools_without_overriding_rank_deltas() {
    use agy_lazy_contracts::RetrievalConfig;

    let mut reg = CatalogRegistry::with_retrieval_config(RetrievalConfig {
        enable_semantic_rrf: false,
        ..RetrievalConfig::default()
    });

    let mut cold = make_tool(
        "mcp:a:cold",
        "srv",
        "widget_helper",
        "workspace",
        "Render widget helper.",
        &["widget"],
    );
    cold.search_hits = 0;

    let mut hot = make_tool(
        "mcp:z:hot",
        "srv",
        "widget_helper",
        "workspace",
        "Render widget helper.",
        &["widget"],
    );
    hot.search_hits = 10_000; // would tie lexicographically behind mcp:a:cold without usage boost

    reg.upsert(cold);
    reg.upsert(hot);

    let out = reg.search(&LazyFindInput {
        query: "widget".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(out.items.len(), 2);
    assert_eq!(out.items[0].id, "mcp:z:hot");
    assert_eq!(out.items[1].id, "mcp:a:cold");
    // Boost is strictly capped at 0.0001 (below rrf_k=60 rank-1 vs rank-2 delta ~0.00026).
    assert!(out.items[0].score - out.items[1].score <= 0.0001 + 1e-12);
    assert!(out.items[0].score > out.items[1].score);

    // A hot tool (`search_hits = 1000`) at BM25F rank 2 must not overtake a cold rank-1 BM25F hit.
    let mut reg2 = CatalogRegistry::with_retrieval_config(RetrievalConfig {
        enable_semantic_rrf: false,
        ..RetrievalConfig::default()
    });

    let mut rank1_cold = make_tool(
        "mcp:srv:primary_panel",
        "srv",
        "primary_widget_panel",
        "workspace",
        "Manage widget panels cleanly.",
        &["widget", "panel"],
    );
    rank1_cold.search_hits = 0;

    let mut rank2_hot = make_tool(
        "mcp:srv:secondary_panel",
        "srv",
        "secondary_panel",
        "workspace",
        "Uses widget helper.",
        &[],
    );
    rank2_hot.search_hits = 1_000;

    reg2.upsert(rank1_cold);
    reg2.upsert(rank2_hot);

    let ranked = reg2.search(&LazyFindInput {
        query: "widget".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 5,
        cursor: None,
        include_schema: false,
    });
    assert_eq!(ranked.items.len(), 2);
    assert_eq!(ranked.items[0].id, "mcp:srv:primary_panel");
    assert_eq!(ranked.items[1].id, "mcp:srv:secondary_panel");
    assert!(ranked.items[0].score > ranked.items[1].score);
}

#[test]
fn cursor_rejects_stale_catalog_epoch_on_add_remove_or_update() {
    let build_base_items = || {
        (0..5)
            .map(|i| {
                make_skill(
                    &format!("skill:ep-{i}"),
                    &format!("ep-{i}"),
                    "workspace",
                    "Epoch pagination skill",
                    &["epoch"],
                )
            })
            .collect::<Vec<_>>()
    };

    let mut reg_v1 = CatalogRegistry::new();
    for item in build_base_items() {
        reg_v1.upsert(item);
    }
    let epoch_v1 = reg_v1.catalog_epoch();

    let req = LazyFindInput {
        query: "epoch".to_string(),
        kind: LazyFindKind::All,
        source: None,
        limit: 2,
        cursor: None,
        include_schema: false,
    };
    let page1 = reg_v1.search(&req);
    assert_eq!(page1.total, 5);
    assert!(page1.truncated);
    let cursor_v1 = page1.next_cursor.expect("page 1 cursor");

    // Matching catalog v1 continues paginating cleanly.
    let page2 = reg_v1.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req.clone()
    });
    assert_eq!(page2.items.len(), 2);
    assert!(page2.truncated);

    // Reloading identical items in reversed insertion order produces the same epoch
    // and keeps the cursor valid.
    let mut reg_reloaded = CatalogRegistry::new();
    for item in build_base_items().into_iter().rev() {
        reg_reloaded.upsert(item);
    }
    assert_eq!(reg_reloaded.catalog_epoch(), epoch_v1);
    let reloaded_page2 = reg_reloaded.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req.clone()
    });
    assert_eq!(reloaded_page2.items.len(), 2);

    // Adding an item changes epoch and rejects cursor from catalog v1.
    let mut reg_added = reg_v1.clone();
    reg_added.upsert(make_skill(
        "skill:ep-added",
        "ep-added",
        "workspace",
        "Epoch pagination skill",
        &["epoch"],
    ));
    assert_ne!(reg_added.catalog_epoch(), epoch_v1);
    let stale_after_add = reg_added.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req.clone()
    });
    assert!(stale_after_add.items.is_empty());
    assert!(!stale_after_add.truncated);
    assert!(stale_after_add.next_cursor.is_none());

    // Updating an item (e.g. token count or summary) changes epoch and rejects cursor.
    let mut reg_updated = reg_v1.clone();
    let mut updated = make_skill(
        "skill:ep-0",
        "ep-0",
        "workspace",
        "Epoch pagination skill",
        &["epoch"],
    );
    updated.estimated_tokens += 42;
    reg_updated.upsert(updated);
    assert_ne!(reg_updated.catalog_epoch(), epoch_v1);
    let stale_after_update = reg_updated.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req.clone()
    });
    assert!(stale_after_update.items.is_empty());
    assert!(!stale_after_update.truncated);
    assert!(stale_after_update.next_cursor.is_none());

    // Updating only search_hits also changes epoch and rejects cursor.
    let mut reg_hits = reg_v1.clone();
    let mut hits_item = make_skill(
        "skill:ep-1",
        "ep-1",
        "workspace",
        "Epoch pagination skill",
        &["epoch"],
    );
    hits_item.search_hits = 7;
    reg_hits.upsert(hits_item);
    assert_ne!(reg_hits.catalog_epoch(), epoch_v1);
    let stale_after_hits = reg_hits.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req.clone()
    });
    assert!(stale_after_hits.items.is_empty());
    assert!(stale_after_hits.next_cursor.is_none());

    // Reloading without an item (removal) changes epoch and rejects cursor.
    let mut reg_removed = CatalogRegistry::new();
    for item in build_base_items().into_iter().skip(1) {
        reg_removed.upsert(item);
    }
    assert_ne!(reg_removed.catalog_epoch(), epoch_v1);
    let stale_after_remove = reg_removed.search(&LazyFindInput {
        cursor: Some(cursor_v1.clone()),
        ..req
    });
    assert!(stale_after_remove.items.is_empty());
    assert!(!stale_after_remove.truncated);
    assert!(stale_after_remove.next_cursor.is_none());

    // Changing only MCP tool input_schema / term-frequency distribution updates epoch.
    let mut reg_schema_a = reg_v1.clone();
    let mut t_a = make_tool("mcp:srv:s1", "srv", "s1", "workspace", "Schema tool", &[]);
    t_a.input_schema = Some(json!({
        "type": "object",
        "properties": {"alpha": {"description": "alpha beta"}}
    }));
    reg_schema_a.upsert(t_a);
    let epoch_schema_a = reg_schema_a.catalog_epoch();

    let mut reg_schema_b = reg_v1.clone();
    let mut t_b = make_tool("mcp:srv:s1", "srv", "s1", "workspace", "Schema tool", &[]);
    t_b.input_schema = Some(json!({
        "type": "object",
        "properties": {"alpha": {"description": "beta beta"}}
    }));
    reg_schema_b.upsert(t_b);
    assert_ne!(reg_schema_a.catalog_epoch(), reg_schema_b.catalog_epoch());
    assert_ne!(epoch_schema_a, epoch_v1);

    // Installing/clearing an embeddings pack updates epoch.
    let mut vec_a = vec![0.0f32; 32];
    vec_a[0] = 1.0;
    let pack = agy_lazy_registry::EmbeddingsPack::from_json_str(
        &json!({
            "version": 1,
            "model": "epoch-test-32",
            "dimensions": 32,
            "normalized": true,
            "items": {"skill:ep-1": vec_a}
        })
        .to_string(),
    )
    .unwrap();
    let mut reg_emb = reg_v1.clone();
    reg_emb.set_embeddings_pack(pack);
    assert_ne!(reg_emb.catalog_epoch(), epoch_v1);
    reg_emb.clear_embeddings_pack();
    assert_eq!(reg_emb.catalog_epoch(), epoch_v1);

    // Changing RetrievalConfig updates epoch.
    let mut reg_cfg = CatalogRegistry::with_retrieval_config(agy_lazy_contracts::RetrievalConfig {
        rrf_k: 42,
        ..agy_lazy_contracts::RetrievalConfig::default()
    });
    for item in build_base_items() {
        reg_cfg.upsert(item);
    }
    assert_ne!(reg_cfg.catalog_epoch(), epoch_v1);
    let _ = cursor_v1;
}
