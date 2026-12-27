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
        })
        .expect("inspect with examples");
    assert!(with_examples.input_schema.unwrap().contains_key("examples"));

    // Tight max_chars triggers truncation while preserving valid JSON object schema
    let truncated = reg
        .inspect(&LazyInspectInput {
            id: "mcp:gh:pr".to_string(),
            include_examples: true,
            max_chars: 256,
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
