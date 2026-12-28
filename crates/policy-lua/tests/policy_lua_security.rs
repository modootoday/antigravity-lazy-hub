use agy_lazy_contracts::{
    CatalogItemKind, ErrorCode, LuaPolicyConfig, PinTier, PolicyContext, PolicyEnginePort,
    PolicyItemView,
};
use agy_lazy_policy_lua::{validate_lua_policy_config, LuaPolicyEngine};
use std::path::PathBuf;

fn sample_item(tokens: u64, hits: u64) -> PolicyItemView {
    PolicyItemView {
        id: "mcp:github:create_pr".to_string(),
        kind: CatalogItemKind::McpTool,
        name: "create_pr".to_string(),
        source: "github".to_string(),
        estimated_tokens: tokens,
        search_hits: hits,
    }
}

fn sample_ctx(used: u64, max_budget: u64) -> PolicyContext {
    PolicyContext {
        pinned_tokens_used: used,
        max_pinned_tokens: max_budget,
        promote_after_searches: 3,
        baseline_turns: 5,
        workspace_markers: Vec::new(),
        active_profile: None,
    }
}

fn default_cfg() -> LuaPolicyConfig {
    LuaPolicyConfig::default()
}

fn default_policy_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../policies/default-pinning.lua")
}

#[test]
fn valid_classification_for_all_three_tiers() {
    let script = r#"
        function classify(item, ctx)
            if item.source == "blocked" then
                return "excluded"
            elseif item.search_hits >= ctx.promote_after_searches and (ctx.pinned_tokens_used + item.estimated_tokens) <= ctx.max_pinned_tokens then
                return "pinned"
            else
                return "lazy"
            end
        end
    "#;
    let engine = LuaPolicyEngine::from_source(script, &default_cfg()).unwrap();

    let mut excluded = sample_item(100, 10);
    excluded.source = "blocked".to_string();
    assert_eq!(
        engine.classify(&excluded, &sample_ctx(0, 2000)),
        PinTier::Excluded
    );

    let pinned = sample_item(300, 4);
    assert_eq!(
        engine.classify(&pinned, &sample_ctx(500, 2000)),
        PinTier::Pinned
    );

    let lazy = sample_item(300, 1);
    assert_eq!(
        engine.classify(&lazy, &sample_ctx(500, 2000)),
        PinTier::Lazy
    );
}

#[test]
fn sandbox_blocks_forbidden_globals_and_escape_attempts() {
    let checks = [
        ("io", "io == nil"),
        ("os", "os == nil"),
        ("debug", "debug == nil"),
        ("package", "package == nil"),
        ("require", "require == nil"),
        ("dofile", "dofile == nil"),
        ("loadfile", "loadfile == nil"),
        ("load", "load == nil"),
        ("collectgarbage", "collectgarbage == nil"),
        ("pcall", "pcall == nil"),
        ("xpcall", "xpcall == nil"),
        ("print", "print == nil"),
        ("warn", "warn == nil"),
        ("string.dump", "string.dump == nil"),
    ];

    for (name, expr) in checks {
        let script = format!(
            r#"
            function classify(item, ctx)
                local ok = ({expr})
                if ok then return "excluded" end
                return "pinned"
            end
            "#
        );
        let engine = LuaPolicyEngine::from_source(&script, &default_cfg())
            .unwrap_or_else(|e| panic!("script checking {name} failed to load: {e}"));
        let tier = engine
            .evaluate(&sample_item(100, 1), &sample_ctx(0, 2000))
            .unwrap_or_else(|e| panic!("script checking {name} failed to evaluate: {e}"));
        assert_eq!(
            tier,
            PinTier::Excluded,
            "forbidden global `{name}` was NOT removed!"
        );
    }

    // Direct escape attempts must fail closed to Lazy (and return PolicySandboxError in evaluate).
    let escape_scripts = [
        r#"function classify(item, ctx) io.open("/etc/passwd", "r"); return "pinned" end"#,
        r#"function classify(item, ctx) os.execute("whoami"); return "pinned" end"#,
        r#"function classify(item, ctx) debug.getregistry(); return "pinned" end"#,
        r#"function classify(item, ctx) require("os"); return "pinned" end"#,
        r#"function classify(item, ctx) loadfile("foo.lua"); return "pinned" end"#,
        r#"function classify(item, ctx) dofile("foo.lua"); return "pinned" end"#,
        r#"function classify(item, ctx) load("return 'pinned'")(); return "pinned" end"#,
    ];

    for script in escape_scripts {
        let engine = LuaPolicyEngine::from_source(script, &default_cfg()).unwrap();
        let err = engine
            .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
        assert_eq!(
            engine.classify(&sample_item(100, 5), &sample_ctx(0, 2000)),
            PinTier::Lazy
        );
    }
}

#[test]
fn safe_pure_stdlib_remains_available() {
    let script = r#"
        function classify(item, ctx)
            local lower = string.lower(item.id)
            local n = math.floor(item.estimated_tokens / 10)
            local parts = { "a", "b" }
            local joined = table.concat(parts, "-")
            local len = utf8.len("hello")
            if lower ~= "" and n >= 1 and joined == "a-b" and len == 5 then
                return "pinned"
            end
            return "lazy"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(script, &default_cfg()).unwrap();
    assert_eq!(
        engine
            .evaluate(&sample_item(100, 1), &sample_ctx(0, 2000))
            .unwrap(),
        PinTier::Pinned
    );
}

#[test]
fn item_and_ctx_tables_are_readonly() {
    let mutate_item = r#"
        function classify(item, ctx)
            item.search_hits = 999
            return "pinned"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(mutate_item, &default_cfg()).unwrap();
    assert_eq!(
        engine
            .evaluate(&sample_item(100, 0), &sample_ctx(0, 2000))
            .unwrap_err()
            .code,
        ErrorCode::PolicySandboxError
    );
    assert_eq!(
        engine.classify(&sample_item(100, 0), &sample_ctx(0, 2000)),
        PinTier::Lazy
    );

    let mutate_ctx = r#"
        function classify(item, ctx)
            ctx.max_pinned_tokens = 999999
            return "pinned"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(mutate_ctx, &default_cfg()).unwrap();
    assert_eq!(
        engine
            .evaluate(&sample_item(100, 0), &sample_ctx(0, 2000))
            .unwrap_err()
            .code,
        ErrorCode::PolicySandboxError
    );
    assert_eq!(
        engine.classify(&sample_item(100, 0), &sample_ctx(0, 2000)),
        PinTier::Lazy
    );
}

#[test]
fn infinite_loop_stopped_by_instruction_limit_and_fails_closed() {
    let cfg = LuaPolicyConfig {
        enabled: true,
        script_path: None,
        instruction_limit: 1_000,
        memory_limit_bytes: 4_194_304,
    };
    let script = r#"
        function classify(item, ctx)
            while true do end
            return "pinned"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(script, &cfg).unwrap();
    let err = engine
        .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert!(
        err.message.contains("instruction limit"),
        "unexpected error message: {}",
        err.message
    );
    assert_eq!(
        engine.classify(&sample_item(100, 5), &sample_ctx(0, 2000)),
        PinTier::Lazy
    );

    // Even wrapping infinite loop inside pcall must still terminate at instruction_limit.
    let pcall_escape = r#"
        function classify(item, ctx)
            while true do
                pcall(function() while true do end end)
            end
            return "pinned"
        end
    "#;
    let engine2 = LuaPolicyEngine::from_source(pcall_escape, &cfg).unwrap();
    assert_eq!(
        engine2
            .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
            .unwrap_err()
            .code,
        ErrorCode::PolicySandboxError
    );
}

#[test]
fn memory_bomb_stopped_by_memory_limit_and_fails_closed() {
    let cfg = LuaPolicyConfig {
        enabled: true,
        script_path: None,
        instruction_limit: 1_000_000,
        memory_limit_bytes: 262_144, // 256 KiB
    };
    let script = r#"
        function classify(item, ctx)
            local t = {}
            for i = 1, 10000 do
                t[i] = string.rep("A", 1024)
            end
            return "pinned"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(script, &cfg).unwrap();
    let err = engine
        .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicySandboxError);
    assert_eq!(
        engine.classify(&sample_item(100, 5), &sample_ctx(0, 2000)),
        PinTier::Lazy
    );
}

#[test]
fn missing_classify_and_invalid_returns_fail_closed_to_lazy() {
    let missing = LuaPolicyEngine::from_source("local x = 42", &default_cfg());
    assert!(matches!(missing, Err(e) if e.code == ErrorCode::PolicySandboxError));

    let invalid_scripts = [
        r#"function classify(item, ctx) return "invalid" end"#,
        r#"function classify(item, ctx) return 123 end"#,
        r#"function classify(item, ctx) return true end"#,
        r#"function classify(item, ctx) return nil end"#,
        r#"function classify(item, ctx) return {} end"#,
        r#"function classify(item, ctx) error("boom") end"#,
    ];

    for script in invalid_scripts {
        let engine = LuaPolicyEngine::from_source(script, &default_cfg()).unwrap();
        let err = engine
            .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
        assert_eq!(
            engine.classify(&sample_item(100, 5), &sample_ctx(0, 2000)),
            PinTier::Lazy
        );
    }
}

#[test]
fn schema_config_bounds_and_disabled_engine_are_enforced() {
    let mut cfg = default_cfg();
    cfg.instruction_limit = 500;
    assert_eq!(
        validate_lua_policy_config(&cfg).unwrap_err().code,
        ErrorCode::ConfigInvalid
    );

    cfg = default_cfg();
    cfg.memory_limit_bytes = 1024;
    assert_eq!(
        validate_lua_policy_config(&cfg).unwrap_err().code,
        ErrorCode::ConfigInvalid
    );

    cfg = default_cfg();
    cfg.enabled = false;
    let disabled = LuaPolicyEngine::from_config(&cfg).unwrap();
    assert_eq!(
        disabled.classify(&sample_item(100, 100), &sample_ctx(0, 2000)),
        PinTier::Lazy
    );

    cfg = default_cfg();
    cfg.enabled = true;
    cfg.script_path = None;
    assert!(matches!(
        LuaPolicyEngine::from_config(&cfg),
        Err(e) if e.code == ErrorCode::ConfigInvalid
    ));
}

#[test]
fn canonical_default_pinning_lua_policy_matches_contract() {
    let engine = LuaPolicyEngine::from_file(default_policy_path(), &default_cfg()).unwrap();

    // Below search threshold -> lazy.
    assert_eq!(
        engine
            .evaluate(&sample_item(250, 2), &sample_ctx(0, 2000))
            .unwrap(),
        PinTier::Lazy
    );

    // At threshold, fits in budget and <= half of max_pinned_tokens -> pinned.
    assert_eq!(
        engine
            .evaluate(&sample_item(300, 3), &sample_ctx(500, 2000))
            .unwrap(),
        PinTier::Pinned
    );

    // Would overflow remaining budget -> lazy.
    assert_eq!(
        engine
            .evaluate(&sample_item(300, 10), &sample_ctx(1800, 2000))
            .unwrap(),
        PinTier::Lazy
    );

    // Too large (> 50% of max_pinned_tokens) even when budget is empty -> lazy.
    assert_eq!(
        engine
            .evaluate(&sample_item(1200, 10), &sample_ctx(0, 2000))
            .unwrap(),
        PinTier::Lazy
    );

    // Zero-token item stays lazy.
    assert_eq!(
        engine
            .evaluate(&sample_item(0, 10), &sample_ctx(0, 2000))
            .unwrap(),
        PinTier::Lazy
    );
}

fn item_with_source(id: &str, source: &str, tokens: u64, hits: u64) -> PolicyItemView {
    PolicyItemView {
        id: id.to_string(),
        kind: CatalogItemKind::Skill,
        name: id.to_string(),
        source: source.to_string(),
        estimated_tokens: tokens,
        search_hits: hits,
    }
}

fn ctx_with_profile(markers: &[&str], active_profile: Option<&str>) -> PolicyContext {
    PolicyContext {
        pinned_tokens_used: 0,
        max_pinned_tokens: 2000,
        promote_after_searches: 3,
        baseline_turns: 5,
        workspace_markers: markers.iter().map(|s| s.to_string()).collect(),
        active_profile: active_profile.map(|s| s.to_string()),
    }
}

#[test]
fn ctx_exposes_readonly_workspace_markers_and_active_profile() {
    let read_script = r#"
        function classify(item, ctx)
            if ctx.active_profile == "rust-core"
                and #ctx.workspace_markers == 2
                and ctx.workspace_markers[1] == "Cargo.toml"
                and ctx.workspace_markers[2] == "DESIGN.md" then
                local seen = {}
                for i, m in ipairs(ctx.workspace_markers) do
                    seen[i] = m
                end
                if seen[1] == "Cargo.toml" and seen[2] == "DESIGN.md" then
                    return "pinned"
                end
            end
            return "lazy"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(read_script, &default_cfg()).unwrap();
    let ctx = ctx_with_profile(&["Cargo.toml", "DESIGN.md"], Some("rust-core"));
    assert_eq!(
        engine.evaluate(&sample_item(100, 1), &ctx).unwrap(),
        PinTier::Pinned
    );

    let nil_profile_script = r#"
        function classify(item, ctx)
            if ctx.active_profile == nil and #ctx.workspace_markers == 0 then
                return "pinned"
            end
            return "lazy"
        end
    "#;
    let engine_nil = LuaPolicyEngine::from_source(nil_profile_script, &default_cfg()).unwrap();
    assert_eq!(
        engine_nil
            .evaluate(&sample_item(100, 1), &sample_ctx(0, 2000))
            .unwrap(),
        PinTier::Pinned
    );

    let mutate_markers = r#"
        function classify(item, ctx)
            ctx.workspace_markers[1] = "evil"
            return "pinned"
        end
    "#;
    let engine_mut = LuaPolicyEngine::from_source(mutate_markers, &default_cfg()).unwrap();
    assert_eq!(
        engine_mut
            .evaluate(&sample_item(100, 5), &ctx)
            .unwrap_err()
            .code,
        ErrorCode::PolicySandboxError
    );
    assert_eq!(
        engine_mut.classify(&sample_item(100, 5), &ctx),
        PinTier::Lazy
    );
}

#[test]
fn default_policy_domain_profiles_activate_union_sleep_and_fallback() {
    let engine = LuaPolicyEngine::from_file(default_policy_path(), &default_cfg()).unwrap();

    // rust-core: Cargo.toml activates rust/core plugins and sleeps web/firebase/design/google/science.
    let rust_ctx = ctx_with_profile(&["Cargo.toml"], None);
    assert_eq!(
        engine
            .evaluate(
                &item_with_source(
                    "skill:dev-engineering-kit/tdd",
                    "dev-engineering-kit",
                    200,
                    5
                ),
                &rust_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source(
                    "skill:google-antigravity-sdk/ref",
                    "google-antigravity-sdk",
                    200,
                    5
                ),
                &rust_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:agy-lazy/ops", "agy-lazy", 200, 5),
                &rust_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    for sleeping in [
        "firebase",
        "cloudflare",
        "android-cli-plugin",
        "stitch",
        "apps-in-toss",
        "dev-web-kit",
        "modern-web-guidance-plugin",
        "chrome-devtools-plugin",
        "gdocs",
        "chemistry",
    ] {
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source(&format!("skill:{sleeping}/run"), sleeping, 200, 50),
                    &rust_ctx
                )
                .unwrap(),
            PinTier::Lazy,
            "expected `{sleeping}` to sleep under rust-core"
        );
    }

    // firebase-app: firebase/gcp/web active, cloudflare/android/stitch/science/workspace sleep.
    let fb_ctx = ctx_with_profile(&["firebase.json"], None);
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:firebase/deploy", "firebase", 200, 5),
                &fb_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source(
                    "skill:google-cloud-developer/run",
                    "google-cloud-developer",
                    200,
                    5
                ),
                &fb_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:cloudflare/wrangler", "cloudflare", 200, 50),
                &fb_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:gmail/send", "gmail", 200, 50),
                &fb_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );
    // Additional firebase markers (.firebaserc, firestore.rules, apphosting.yaml).
    for marker in [".firebaserc", "firestore.rules", "apphosting.yaml"] {
        let mctx = ctx_with_profile(&[marker], None);
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source("skill:firebase/deploy", "firebase", 200, 5),
                    &mctx
                )
                .unwrap(),
            PinTier::Pinned,
            "marker `{marker}` should activate firebase-app"
        );
    }

    // cloudflare-worker: wrangler.* glob.
    let cf_ctx = ctx_with_profile(&["wrangler.jsonc"], None);
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:cloudflare/deploy", "cloudflare", 200, 5),
                &cf_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:firebase/deploy", "firebase", 200, 50),
                &cf_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );

    // android: build.gradle*, settings.gradle*, AndroidManifest.xml.
    for marker in ["build.gradle.kts", "settings.gradle", "AndroidManifest.xml"] {
        let actx = ctx_with_profile(&[marker], None);
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source(
                        "skill:android-cli-plugin/build",
                        "android-cli-plugin",
                        200,
                        5
                    ),
                    &actx
                )
                .unwrap(),
            PinTier::Pinned,
            "marker `{marker}` should activate android"
        );
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source("skill:stitch/ui", "stitch", 200, 50),
                    &actx
                )
                .unwrap(),
            PinTier::Lazy
        );
    }

    // design: .stitch and DESIGN.md.
    for marker in [".stitch", "DESIGN.md"] {
        let dctx = ctx_with_profile(&[marker], None);
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source("skill:stitch/screen", "stitch", 200, 5),
                    &dctx
                )
                .unwrap(),
            PinTier::Pinned,
            "marker `{marker}` should activate design"
        );
        assert_eq!(
            engine
                .evaluate(
                    &item_with_source("skill:firebase/deploy", "firebase", 200, 50),
                    &dctx
                )
                .unwrap(),
            PinTier::Lazy
        );
    }

    // Hybrid multi-marker union: firebase.json + .stitch keeps both active while sleeping cloudflare.
    let hybrid_ctx = ctx_with_profile(&[".stitch", "firebase.json"], None);
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:firebase/deploy", "firebase", 200, 5),
                &hybrid_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:stitch/screen", "stitch", 200, 5),
                &hybrid_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:cloudflare/deploy", "cloudflare", 200, 50),
                &hybrid_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );

    // Explicit active_profile overrides workspace_markers.
    let override_ctx = ctx_with_profile(&["Cargo.toml"], Some("firebase-app"));
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:firebase/deploy", "firebase", 200, 5),
                &override_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source(
                    "skill:google-antigravity-sdk/ref",
                    "google-antigravity-sdk",
                    200,
                    5
                ),
                &override_ctx
            )
            .unwrap(),
        PinTier::Pinned // not in firebase-app sleep list
    );
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:stitch/ui", "stitch", 200, 50),
                &override_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );

    // ID prefix fallback when item.source is generic/unrelated.
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:firebase/deploy", "local", 200, 50),
                &rust_ctx
            )
            .unwrap(),
        PinTier::Lazy
    );

    // Unknown marker falls back conservatively (all non-excluded eligible).
    let unknown_ctx = ctx_with_profile(&["README.md"], None);
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:chemistry/analyze", "chemistry", 200, 5),
                &unknown_ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
}

#[test]
fn sandbox_allows_hyphenated_identifiers_in_patterns_and_amortizes_gc_over_many_items() {
    let script = r#"
        function classify(item, ctx)
            -- Literal `plain = true` and escaped `%-` patterns stay allowed; unescaped multi-hyphen patterns are rejected.
            local _ = string.find(item.id, "my-plugin-name", 1, true)
            if string.match(item.id, "-leading") == "-leading" then
                return "excluded"
            end
            if string.find(item.id, "my%-plugin%-name") ~= nil then
                return "pinned"
            end
            return "lazy"
        end
    "#;
    let engine = LuaPolicyEngine::from_source(script, &default_cfg()).unwrap();

    // Run >64 classifications to exercise amortized gc_collect() every 32 items.
    for i in 0..70 {
        let item = item_with_source(
            &format!("skill:my-plugin-name:tool-{i}"),
            "my-plugin-name",
            100,
            5,
        );
        assert_eq!(
            engine.evaluate(&item, &sample_ctx(0, 2000)).unwrap(),
            PinTier::Pinned
        );
    }

    let leading = item_with_source("skill:-leading-flag:x", "test", 100, 1);
    assert_eq!(
        engine.evaluate(&leading, &sample_ctx(0, 2000)).unwrap(),
        PinTier::Excluded
    );

    // ReDoS patterns like (.*)* and a+b+ remain blocked in policy scripts too.
    for bad_pat in ["(.*)*", "a+b+"] {
        let bad_script = format!(
            r#"
            function classify(item, ctx)
                string.match(item.id, "{bad_pat}")
                return "pinned"
            end
            "#
        );
        let bad_engine = LuaPolicyEngine::from_source(&bad_script, &default_cfg()).unwrap();
        let err = bad_engine
            .evaluate(&sample_item(100, 5), &sample_ctx(0, 2000))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicySandboxError);
    }
}

#[test]
fn default_policy_matches_global_plugin_source_with_distinct_mcp_server_name() {
    let engine = LuaPolicyEngine::from_file(default_policy_path(), &default_cfg()).unwrap();

    let cf_tool = PolicyItemView {
        id: "mcp:cloudflare_cloudflare:d1_studio".to_string(),
        kind: CatalogItemKind::McpTool,
        name: "d1_studio".to_string(),
        source: "global:plugin:cloudflare".to_string(),
        estimated_tokens: 200,
        search_hits: 5,
    };

    // Active under cloudflare-worker profile (wrangler.toml).
    let cf_ctx = ctx_with_profile(&["wrangler.toml"], None);
    assert_eq!(engine.evaluate(&cf_tool, &cf_ctx).unwrap(), PinTier::Pinned);

    // Slept under rust-core profile (Cargo.toml) despite distinct MCP server name.
    let rust_ctx = ctx_with_profile(&["Cargo.toml"], None);
    assert_eq!(engine.evaluate(&cf_tool, &rust_ctx).unwrap(), PinTier::Lazy);

    // SHARED_CORE plugin matches via `:plugin:<name>` even with unrelated MCP server name.
    let core_tool = PolicyItemView {
        id: "mcp:custom_core_srv:status".to_string(),
        kind: CatalogItemKind::McpTool,
        name: "status".to_string(),
        source: "global:plugin:agy-lazy".to_string(),
        estimated_tokens: 200,
        search_hits: 5,
    };
    assert_eq!(
        engine.evaluate(&core_tool, &rust_ctx).unwrap(),
        PinTier::Pinned
    );
}

#[test]
fn default_policy_unknown_explicit_profile_does_not_fall_through_to_markers() {
    let engine = LuaPolicyEngine::from_file(default_policy_path(), &default_cfg()).unwrap();

    // Cargo.toml alone would sleep `cloudflare`, but an explicit unknown profile
    // must return conservative fallback instead of auto-detecting from markers.
    let ctx = ctx_with_profile(&["Cargo.toml"], Some("unknown-profile"));
    assert_eq!(
        engine
            .evaluate(
                &item_with_source("skill:cloudflare/deploy", "cloudflare", 200, 5),
                &ctx
            )
            .unwrap(),
        PinTier::Pinned
    );
}
