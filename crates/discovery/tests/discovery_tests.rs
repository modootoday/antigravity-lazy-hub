use agy_lazy_contracts::{
    CacheScope, CatalogDiscoveryPort, DiscoveryBundle, DiscoveryConfig, ErrorCode,
    ManagedInventory, McpServerConfig, McpToolDescriptor, McpTransportKind,
};
use agy_lazy_discovery::{
    cache_entry_key, cache_scope_for_source, current_unix_ms, current_unix_sec,
    detect_workspace_markers, discover_direct_skill_dirs, discover_direct_skill_links,
    discover_plugin_mcp_proxy_targets, discover_plugin_rule_demote_targets, estimate_tokens,
    is_always_on_rule_filename, is_official_marketplace, is_self_server,
    measure_plugin_rules_bytes, measure_plugin_rules_files, measure_rule_file_effective_bytes,
    merge_inventory, parse_agy_plugin_list_json, parse_mcp_config, parse_mcp_config_detailed,
    parse_plugins_manifest, parse_skill_markdown, parse_skills_manifest,
    prune_orphaned_cache_files, read_disabled_plugins_from_config, scan_plugin_capabilities,
    AntigravityDiscovery, CacheLookup, DiscoveryOptions, PluginExternalMeta, SchemaCache,
    ServerHealthStore, CACHE_SCHEMA_VERSION, INDEX_STAMP_FILENAME, MAX_CACHE_TTL_MS,
    OFFICIAL_MARKETPLACES, SERVER_HEALTH_FILENAME,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

#[test]
fn parses_skill_md_lf_and_crlf_frontmatter_variants() {
    let lf = "\
---
name: code-review
description: >-
  Review pull requests carefully
  and report concrete bugs.

  Include line numbers.
tags: [review, \"git-diff\", 'quality']
owner: ignored
  nested: true
---

# Code Review Runbook
Check edge cases first.
";
    let parsed_lf = parse_skill_markdown(lf).expect("parse LF skill");
    assert_eq!(parsed_lf.name.as_deref(), Some("code-review"));
    assert_eq!(
        parsed_lf.description,
        "Review pull requests carefully and report concrete bugs.\nInclude line numbers."
    );
    assert_eq!(parsed_lf.tags, vec!["review", "git-diff", "quality"]);
    assert!(parsed_lf.body.starts_with("# Code Review Runbook"));

    let crlf = "---\r\nname: \"deploy-check\"\r\ndescription: |\r\n  Line one\r\n  Line two\r\ntags:\r\n  - ops\r\n  - \"release\"\r\n---\r\nBody line 1\r\nBody line 2\r\n";
    let parsed_crlf = parse_skill_markdown(crlf).expect("parse CRLF skill");
    assert_eq!(parsed_crlf.name.as_deref(), Some("deploy-check"));
    assert_eq!(parsed_crlf.description, "Line one\nLine two\n");
    assert_eq!(parsed_crlf.tags, vec!["ops", "release"]);
    assert_eq!(parsed_crlf.body, "Body line 1\nBody line 2\n");

    let quoted = "---\nname: 'quote''s'\ndescription: \"hello\\n\\\"world\\\"\"\n---\nRunbook\n";
    let parsed_q = parse_skill_markdown(quoted).expect("parse quoted scalars");
    assert_eq!(parsed_q.name.as_deref(), Some("quote's"));
    assert_eq!(parsed_q.description, "hello\n\"world\"");
}

#[test]
fn rejects_malformed_skill_frontmatter() {
    let missing_open = "# No frontmatter\nJust markdown.\n";
    let err = parse_skill_markdown(missing_open).expect_err("must reject missing opening ---");
    assert_eq!(err.code, ErrorCode::DiscoveryParseError);

    let missing_close = "---\nname: broken\ndescription: never closed\n";
    let err2 = parse_skill_markdown(missing_close).expect_err("must reject unclosed frontmatter");
    assert_eq!(err2.code, ErrorCode::DiscoveryParseError);
}

#[test]
fn parses_stdio_and_streamable_http_including_server_url_and_unknown_keys() {
    let json = r#"{
      "mcpServers": {
        "github": {
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-github"],
          "env": { "GITHUB_TOKEN": "redacted" },
          "timeoutSeconds": 60,
          "tools": ["list_issues"],
          "variables": { "region": "us" }
        },
        "remote": {
          "url": "https://mcp.example.com/mcp",
          "headers": { "Authorization": "Bearer token" }
        },
        "stitch": {
          "serverUrl": "https://stitch.googleapis.com/mcp",
          "oauth": { "clientId": "abc" },
          "authProviderType": "google_oauth",
          "timeoutSeconds": 30
        },
        "disabled-srv": {
          "command": "node",
          "args": ["nope.js"],
          "disabled": true
        }
      }
    }"#;
    let servers = parse_mcp_config(json, "workspace").expect("parse valid mcp_config");
    assert_eq!(servers.len(), 3);
    assert_eq!(servers[0].name, "github");
    assert_eq!(servers[0].source, "workspace");
    assert!(matches!(
        servers[0].transport,
        McpTransportKind::Stdio { .. }
    ));
    assert_eq!(servers[1].name, "remote");
    assert!(matches!(
        servers[1].transport,
        McpTransportKind::StreamableHttp { .. }
    ));
    assert_eq!(servers[2].name, "stitch");
    assert!(matches!(
        servers[2].transport,
        McpTransportKind::StreamableHttp { ref url, .. }
            if url == "https://stitch.googleapis.com/mcp"
    ));

    let detailed = parse_mcp_config_detailed(json, "global", None).expect("detailed parse");
    assert_eq!(detailed.len(), 3);
    assert!(!detailed[0].oauth_managed);
    assert!(!detailed[1].oauth_managed);
    assert!(detailed[2].oauth_managed);

    let both = r#"{ "mcpServers": { "bad": { "command": "x", "url": "https://x" } } }"#;
    assert_eq!(
        parse_mcp_config(both, "global").unwrap_err().code,
        ErrorCode::DiscoveryParseError
    );

    let both_urls =
        r#"{ "mcpServers": { "bad": { "url": "https://x", "serverUrl": "https://y" } } }"#;
    assert_eq!(
        parse_mcp_config(both_urls, "global").unwrap_err().code,
        ErrorCode::DiscoveryParseError
    );

    let neither = r#"{ "mcpServers": { "bad": { "args": [] } } }"#;
    assert_eq!(
        parse_mcp_config(neither, "global").unwrap_err().code,
        ErrorCode::DiscoveryParseError
    );
}

#[test]
fn expands_plugin_root_and_preserves_unknown_placeholders() {
    let tmp = TempDir::new().expect("tempdir");
    let plugin_root = tmp.path().join("my-plugin");
    let json = r#"{
      "mcpServers": {
        "runner": {
          "command": "${PLUGIN_ROOT}/bin/server",
          "args": ["--cfg", "${PLUGIN_ROOT}/cfg.json", "--token", "${MY_API_TOKEN}"],
          "env": {
            "ROOT": "${PLUGIN_ROOT}",
            "SECRET": "${KEEP_ME}"
          }
        },
        "managed-http": {
          "url": "https://api.cloudflare.com/mcp",
          "timeoutSeconds": 45
        },
        "static-http": {
          "url": "https://api.cloudflare.com/mcp",
          "headers": { "Authorization": "Bearer static-key" }
        },
        "oauth-stdio": {
          "command": "node",
          "args": ["auth.js"],
          "authProviderType": "oauth2"
        }
      }
    }"#;
    let parsed = parse_mcp_config_detailed(json, "global:plugin:my-plugin", Some(&plugin_root))
        .expect("parse with PLUGIN_ROOT");
    let root_str = plugin_root.to_string_lossy().into_owned();

    let runner = parsed.iter().find(|p| p.config.name == "runner").unwrap();
    assert!(!runner.oauth_managed);
    match &runner.config.transport {
        McpTransportKind::Stdio { command, args, env } => {
            assert_eq!(command, &format!("{root_str}/bin/server"));
            assert_eq!(
                args,
                &vec![
                    "--cfg".to_string(),
                    format!("{root_str}/cfg.json"),
                    "--token".to_string(),
                    "${MY_API_TOKEN}".to_string(),
                ]
            );
            assert_eq!(env.get("ROOT").map(String::as_str), Some(root_str.as_str()));
            assert_eq!(env.get("SECRET").map(String::as_str), Some("${KEEP_ME}"));
        }
        _ => panic!("expected stdio"),
    }

    assert!(
        parsed
            .iter()
            .find(|p| p.config.name == "managed-http")
            .unwrap()
            .oauth_managed
    );
    assert!(
        !parsed
            .iter()
            .find(|p| p.config.name == "static-http")
            .unwrap()
            .oauth_managed
    );
    assert!(
        parsed
            .iter()
            .find(|p| p.config.name == "oauth-stdio")
            .unwrap()
            .oauth_managed
    );
}

#[test]
fn warns_and_continues_on_malformed_plugin_files_and_skips_disabled_plugins() {
    let tmp = TempDir::new().expect("tempdir");
    let global_dir = tmp.path().join("global");

    // Broken plugin: malformed mcp_config.json + malformed SKILL.md
    write_file(
        &global_dir.join("plugins/broken/mcp_config.json"),
        "{ not valid json",
    );
    write_file(
        &global_dir.join("plugins/broken/skills/bad-skill/SKILL.md"),
        "no frontmatter here",
    );

    // Disabled plugin via plugin.json
    write_file(
        &global_dir.join("plugins/off-plugin/plugin.json"),
        r#"{ "name": "off-plugin", "disabled": true }"#,
    );
    write_file(
        &global_dir.join("plugins/off-plugin/skills/off-skill/SKILL.md"),
        "---\nname: off-skill\ndescription: Should be skipped\n---\nBody\n",
    );
    write_file(
        &global_dir.join("plugins/off-plugin/mcp_config.json"),
        r#"{ "mcpServers": { "off-srv": { "command": "node" } } }"#,
    );

    // Healthy plugin using ${PLUGIN_ROOT} and serverUrl
    write_file(
        &global_dir.join("plugins/good/skills/ok-skill/SKILL.md"),
        "---\nname: ok-skill\ndescription: Works cleanly\n---\nBody\n",
    );
    write_file(
        &global_dir.join("plugins/good/mcp_config.json"),
        r#"{
          "mcpServers": {
            "good-stdio": { "command": "${PLUGIN_ROOT}/run.sh", "args": [] },
            "good-oauth": { "serverUrl": "https://stitch.googleapis.com/mcp", "oauth": {} },
            "good-disabled": { "command": "never", "disabled": true }
          }
        }"#,
    );

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: false,
            include_global: true,
            extra_skill_dirs: vec![],
            extra_mcp_configs: vec![],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: None,
        global_config_dir: Some(global_dir),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: Some(1_000),
    });

    let bundle = discovery
        .discover_sync()
        .expect("scan must succeed despite malformed plugin");
    let skill_names: Vec<&str> = bundle.skills.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(skill_names, vec!["ok-skill"]);

    let server_names: Vec<&str> = bundle.servers.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(server_names, vec!["good-oauth", "good-stdio"]);
    match &bundle.servers[1].transport {
        McpTransportKind::Stdio { command, .. } => {
            assert!(!command.contains("${PLUGIN_ROOT}"));
            assert!(command.ends_with("/run.sh"));
        }
        _ => panic!("expected stdio"),
    }
}

#[test]
fn scans_plugin_capabilities_marketplace_and_direct_skill_dirs() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Official marketplace helper
    assert_eq!(
        OFFICIAL_MARKETPLACES,
        &[
            "antigravity-plugins-official",
            "antigravity-plugins-partners"
        ]
    );
    assert!(is_official_marketplace(Some(
        "antigravity-plugins-official"
    )));
    assert!(is_official_marketplace(Some(
        "antigravity-plugins-partners"
    )));
    assert!(!is_official_marketplace(Some("community")));
    assert!(!is_official_marketplace(None));

    // Plugin list JSON parsing: array shape and { "plugins": [...] } shape
    let parsed_arr = parse_agy_plugin_list_json(
        r#"[
          { "name": "stitch", "source": "antigravity-plugins-official", "enabled": true },
          { "name": "legacy", "marketplace": "custom", "enabled": false }
        ]"#,
    );
    assert_eq!(
        parsed_arr.get("stitch").unwrap().marketplace.as_deref(),
        Some("antigravity-plugins-official")
    );
    assert_eq!(parsed_arr.get("legacy").unwrap().enabled, Some(false));

    let parsed_obj = parse_agy_plugin_list_json(
        r#"{ "plugins": [{ "name": "cf", "marketplace": "antigravity-plugins-partners", "enabled": true }] }"#,
    );
    assert_eq!(
        parsed_obj.get("cf").unwrap().marketplace.as_deref(),
        Some("antigravity-plugins-partners")
    );
    assert!(parse_agy_plugin_list_json("not json").is_empty());

    // Rich plugin with hooks, rules, agents, sidecars, themes, OAuth server, and skills
    write_file(&root.join("plugins/rich/hooks.json"), "{}");
    write_file(&root.join("plugins/rich/rules.md"), "# Rules");
    write_file(&root.join("plugins/rich/agents/helper.md"), "# Agent");
    fs::create_dir_all(root.join("plugins/rich/sidecars")).unwrap();
    fs::create_dir_all(root.join("plugins/rich/themes")).unwrap();
    write_file(
        &root.join("plugins/rich/skills/s1/SKILL.md"),
        "---\nname: s1\ndescription: d\n---\nbody\n",
    );
    write_file(
        &root.join("plugins/rich/mcp_config.json"),
        r#"{ "mcpServers": { "oauth-srv": { "serverUrl": "https://stitch.googleapis.com/mcp" }, "plain": { "command": "npx" } } }"#,
    );

    // Sidecar/themes declared in plugin.json + malformed mcp_config.json (warn-and-continue)
    write_file(
        &root.join("plugins/manifest-caps/plugin.json"),
        r#"{ "name": "manifest-caps", "marketplace": "antigravity-plugins-partners", "sidecar": true, "themes": ["dark"] }"#,
    );
    write_file(&root.join("plugins/manifest-caps/hooks/h.json"), "{}");
    write_file(&root.join("plugins/manifest-caps/rules/r.md"), "# Rule");
    write_file(
        &root.join("plugins/manifest-caps/mcp_config.json"),
        "{ broken",
    );

    let mut ext = BTreeMap::new();
    ext.insert(
        "rich".to_string(),
        PluginExternalMeta {
            marketplace: Some("antigravity-plugins-official".to_string()),
            enabled: Some(true),
        },
    );

    let caps = scan_plugin_capabilities(root, &ext).expect("scan capabilities");
    assert_eq!(caps.len(), 2);

    let mc = caps
        .iter()
        .find(|c| c.plugin_name == "manifest-caps")
        .unwrap();
    assert_eq!(
        mc.marketplace.as_deref(),
        Some("antigravity-plugins-partners")
    );
    assert!(mc.has_hooks);
    assert!(mc.has_rules);
    assert!(!mc.has_agents);
    assert!(mc.has_sidecars);
    assert!(mc.has_themes);
    assert_eq!(mc.mcp_server_count, 0);

    let rich = caps.iter().find(|c| c.plugin_name == "rich").unwrap();
    assert_eq!(
        rich.marketplace.as_deref(),
        Some("antigravity-plugins-official")
    );
    assert!(rich.has_hooks);
    assert!(rich.has_rules);
    assert!(rich.has_agents);
    assert!(rich.has_sidecars);
    assert!(rich.has_themes);
    assert_eq!(rich.skill_count, 1);
    assert_eq!(rich.mcp_server_count, 2);
    assert_eq!(rich.oauth_managed_servers, vec!["oauth-srv"]);

    // Direct skill dirs discovery
    write_file(
        &root.join("skills/zeta/SKILL.md"),
        "---\nname: zeta\ndescription: z\n---\nbody\n",
    );
    write_file(
        &root.join("skills/alpha/SKILL.md"),
        "---\nname: alpha\ndescription: a\n---\nbody\n",
    );
    fs::create_dir_all(root.join("skills/not-a-skill")).unwrap();
    write_file(&root.join("skills/README.md"), "ignore me");

    assert_eq!(
        discover_direct_skill_dirs(root, true),
        vec!["alpha", "zeta"]
    );
}

#[test]
fn manifest_filters_enforce_include_only_and_exclude_precedence() {
    let skills =
        parse_skills_manifest(r#"{ "include_only": ["alpha", "beta"], "exclude": ["beta"] }"#)
            .expect("parse skills.json");
    assert!(skills.allows("alpha", None));
    assert!(!skills.allows("beta", None));
    assert!(!skills.allows("gamma", None));

    let plugins = parse_plugins_manifest(r#"{ "enabled": false, "include_only": ["p1"] }"#)
        .expect("parse plugins.json");
    assert!(!plugins.allows("p1", None));
}

#[test]
fn schema_cache_honors_ttl_hit_expiry_and_config_fingerprint() {
    let tmp = TempDir::new().expect("tempdir");
    let cache = SchemaCache::new(tmp.path().join("cache"), 60);

    let server = McpServerConfig {
        name: "fs/server:1".to_string(),
        transport: McpTransportKind::Stdio {
            command: "mcp-fs".to_string(),
            args: vec!["--root".to_string(), ".".to_string()],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    };
    let tool = McpToolDescriptor {
        id: "mcp:fs/server:1:read_file".to_string(),
        server_name: server.name.clone(),
        name: "read_file".to_string(),
        source: "workspace".to_string(),
        summary: "Read a file".to_string(),
        description: "Reads a UTF-8 file from disk.".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec!["fs".to_string()],
        estimated_tokens: 40,
        ttl_ms: None,
        cache_scope: None,
    };

    assert_eq!(cache.lookup(&server, 1_000), CacheLookup::Miss);
    cache
        .store(&server, std::slice::from_ref(&tool), 1_000)
        .expect("store cache");

    // Within TTL -> Hit
    assert_eq!(
        cache.lookup(&server, 1_059),
        CacheLookup::Hit(vec![tool.clone()])
    );
    // At TTL boundary -> Stale (still returns cached descriptors cleanly)
    assert_eq!(cache.lookup(&server, 1_060), CacheLookup::Stale(vec![tool]));

    // Modified transport config invalidates fingerprint -> Miss
    let changed = McpServerConfig {
        transport: McpTransportKind::Stdio {
            command: "mcp-fs-v2".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        ..server
    };
    assert_eq!(cache.lookup(&changed, 1_010), CacheLookup::Miss);
}

#[tokio::test]
async fn workspace_walk_up_precedence_filtering_references_and_cache() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let repo_root = root.join("repo");
    let sub_pkg = repo_root.join("packages").join("app");
    let global_dir = root.join("global-gemini");
    let extra_skills = root.join("extra-skills");
    let extra_mcp = root.join("extra-mcp.json");
    let cache_dir = root.join("schema-cache");

    // Child workspace overrides parent workspace & global
    write_file(
        &sub_pkg.join(".agents/skills/shared/SKILL.md"),
        "---\nname: shared\ndescription: Child workspace override\ntags: [child]\n---\nChild body\n",
    );
    write_file(
        &sub_pkg.join(".agents/skills/shared/references/checklist.md"),
        "# Checklist\n",
    );
    write_file(
        &sub_pkg.join(".agents/skills/ignored/SKILL.md"),
        "---\nname: ignored\ndescription: Excluded by skills.json\n---\nNo\n",
    );
    write_file(
        &sub_pkg.join(".agents/skills.json"),
        r#"{ "exclude": ["ignored"] }"#,
    );
    write_file(
        &sub_pkg.join(".agents/mcp_config.json"),
        r#"{ "mcpServers": { "svc": { "command": "child-svc", "args": [] } } }"#,
    );

    // Parent workspace
    write_file(
        &repo_root.join(".agents/skills/shared/SKILL.md"),
        "---\nname: shared\ndescription: Parent workspace version\n---\nParent body\n",
    );
    write_file(
        &repo_root.join(".agents/skills/parent-only/SKILL.md"),
        "---\nname: parent-only\ndescription: Parent skill\n---\nBody\n",
    );
    write_file(
        &repo_root.join(".agents/plugins/team/skills/helper/SKILL.md"),
        "---\nname: helper\ndescription: Team plugin skill\n---\nPlugin body\n",
    );
    write_file(
        &repo_root.join(".agents/plugins/blocked/skills/nope/SKILL.md"),
        "---\nname: nope\ndescription: Blocked plugin\n---\nBlocked\n",
    );
    write_file(
        &repo_root.join(".agents/plugins.json"),
        r#"{ "include_only": ["team"] }"#,
    );

    // Global config
    write_file(
        &global_dir.join("skills/shared/SKILL.md"),
        "---\nname: shared\ndescription: Global version\n---\nGlobal body\n",
    );
    write_file(
        &global_dir.join("skills/global-only/SKILL.md"),
        "---\nname: global-only\ndescription: Global skill\n---\nGlobal body\n",
    );
    write_file(
        &global_dir.join("mcp_config.json"),
        r#"{ "mcpServers": { "svc": { "command": "global-svc" }, "glob": { "url": "https://glob.example/mcp" } } }"#,
    );

    // Extra sources
    write_file(
        &extra_skills.join("extra-one/SKILL.md"),
        "---\nname: extra-one\ndescription: Extra skill\n---\nExtra body\n",
    );
    write_file(
        &extra_mcp,
        r#"{ "mcpServers": { "ext": { "url": "https://ext.example/mcp" } } }"#,
    );

    // Pre-populate schema cache for winning `svc` server so discover() never spawns MCP
    let winning_svc = McpServerConfig {
        name: "svc".to_string(),
        transport: McpTransportKind::Stdio {
            command: "child-svc".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    };
    let cached_tool = McpToolDescriptor {
        id: "mcp:svc:ping".to_string(),
        server_name: "svc".to_string(),
        name: "ping".to_string(),
        source: "workspace".to_string(),
        summary: "Ping service".to_string(),
        description: "Health ping".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec!["health".to_string()],
        estimated_tokens: 15,
        ttl_ms: None,
        cache_scope: None,
    };
    SchemaCache::new(cache_dir.clone(), 3600)
        .store(&winning_svc, std::slice::from_ref(&cached_tool), 2_000)
        .expect("seed cache");

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: true,
            include_global: true,
            extra_skill_dirs: vec![extra_skills.to_string_lossy().into_owned()],
            extra_mcp_configs: vec![extra_mcp.to_string_lossy().into_owned()],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: Some(sub_pkg),
        global_config_dir: Some(global_dir),
        cache_dir: Some(cache_dir),
        global_cache_dir: None,
        now_unix_sec: Some(2_100),
    });

    let bundle = discovery.discover().await.expect("discover succeeds");

    // Verify precedence and filtering on skills
    let shared = bundle
        .skills
        .iter()
        .find(|s| s.id == "skill:shared")
        .expect("shared skill present");
    assert_eq!(shared.source, "workspace");
    assert_eq!(shared.description, "Child workspace override");
    assert_eq!(shared.references, vec!["references/checklist.md"]);
    assert!(bundle.skills.iter().any(|s| s.id == "skill:parent-only"));
    assert!(bundle.skills.iter().any(|s| s.id == "skill:team:helper"));
    assert!(bundle.skills.iter().any(|s| s.id == "skill:global-only"));
    assert!(bundle.skills.iter().any(|s| s.id == "skill:extra-one"));
    assert!(!bundle.skills.iter().any(|s| s.name == "ignored"));
    assert!(!bundle.skills.iter().any(|s| s.name == "nope"));

    // Verify precedence on MCP servers
    let svc = bundle
        .servers
        .iter()
        .find(|s| s.name == "svc")
        .expect("svc present");
    assert_eq!(svc.source, "workspace");
    assert_eq!(
        svc.transport,
        McpTransportKind::Stdio {
            command: "child-svc".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        }
    );
    assert!(bundle.servers.iter().any(|s| s.name == "glob"));
    assert!(bundle.servers.iter().any(|s| s.name == "ext"));

    // Verify cached MCP tool returned without spawning any process
    assert_eq!(bundle.mcp_tools, vec![cached_tool]);
    assert_eq!(estimate_tokens("12345"), 2);
}

#[test]
fn excludes_self_servers_across_scopes_and_preserves_unrelated_hub() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let repo = root.join("repo");
    let global_dir = root.join("global");
    let extra_mcp = root.join("extra-mcp.json");

    write_file(
        &repo.join(".agents/mcp_config.json"),
        r#"{
          "mcpServers": {
            "agy-lazy": { "command": "agy-lazy", "args": ["serve"] },
            "agy-lazy_hub": { "url": "https://self.example/mcp" },
            "hub": { "command": "node", "args": ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"] },
            "real-server": { "command": "npx", "args": ["-y", "real-mcp"] }
          }
        }"#,
    );
    write_file(
        &repo.join(".agents/plugins/agy-lazy/mcp_config.json"),
        r#"{
          "mcpServers": {
            "hub": { "command": "node", "args": ["D:\\tools\\agy-lazy-mcp.mjs", "serve"] }
          }
        }"#,
    );
    write_file(
        &global_dir.join("mcp_config.json"),
        r#"{
          "mcpServers": {
            "hub": { "command": "C:\\bin\\agy-lazy.exe", "args": ["serve"] },
            "global-tool": { "url": "https://tool.example/mcp" }
          }
        }"#,
    );
    write_file(
        &extra_mcp,
        r#"{
          "mcpServers": {
            "hub": { "command": "node", "args": ["other-unrelated-hub.mjs"] }
          }
        }"#,
    );

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: true,
            include_global: true,
            extra_skill_dirs: vec![],
            extra_mcp_configs: vec![extra_mcp.to_string_lossy().into_owned()],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: Some(repo),
        global_config_dir: Some(global_dir),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: Some(1_000),
    });

    let bundle = discovery.discover_sync().expect("discover succeeds");
    let names: Vec<&str> = bundle.servers.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["real-server", "global-tool", "hub"]);
    assert_eq!(bundle.servers[2].source, "extra");

    // Sanity-check predicate directly.
    assert!(is_self_server(&McpServerConfig {
        name: "hub".to_string(),
        transport: McpTransportKind::Stdio {
            command: "cargo".to_string(),
            args: vec![
                "run".to_string(),
                "--bin".to_string(),
                "agy-lazy".to_string()
            ],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    }));
    assert!(!is_self_server(&bundle.servers[2]));
    assert!(current_unix_sec() > 0);
}

#[test]
fn discover_with_inventory_merges_hidden_skills_servers_and_hydrates_cache() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let repo = root.join("repo");
    let cache_dir = root.join("cache");

    // Post-sync slimmed mcp_config.json only exposes `agy-lazy`.
    write_file(
        &repo.join(".agents/mcp_config.json"),
        r#"{
          "mcpServers": {
            "agy-lazy": { "command": "agy-lazy", "args": ["serve"] }
          }
        }"#,
    );
    // Live skill present on disk should win over inventory entry with same id.
    write_file(
        &repo.join(".agents/skills/pinned-skill/SKILL.md"),
        "---\nname: pinned-skill\ndescription: Live pinned version\n---\nLive body\n",
    );

    let hidden_server = McpServerConfig {
        name: "db".to_string(),
        transport: McpTransportKind::Stdio {
            command: "mcp-db".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    };
    let cached_db_tool = McpToolDescriptor {
        id: "mcp:db:query".to_string(),
        server_name: "db".to_string(),
        name: "query".to_string(),
        source: "workspace".to_string(),
        summary: "Run SQL query".to_string(),
        description: "Executes a read-only query.".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec!["sql".to_string()],
        estimated_tokens: 30,
        ttl_ms: None,
        cache_scope: None,
    };
    SchemaCache::new(cache_dir.clone(), 3600)
        .store(&hidden_server, std::slice::from_ref(&cached_db_tool), 5_000)
        .expect("seed cache for hidden server");

    let inventory: ManagedInventory = serde_json::from_value(json!({
        "schema_version": 1,
        "created_at": "2026-12-26T21:00:00Z",
        "scope": "workspace",
        "baseline_static_tokens": 2500,
        "servers": [
            {
                "name": "agy-lazy",
                "transport": { "transport": "stdio", "command": "agy-lazy", "args": ["serve"] },
                "source": "builtin"
            },
            {
                "name": "db",
                "transport": { "transport": "stdio", "command": "mcp-db", "args": [] },
                "source": "workspace"
            }
        ],
        "skills": [
            {
                "id": "skill:pinned-skill",
                "name": "pinned-skill",
                "source": "workspace",
                "summary": "stale inventory summary",
                "description": "Stale inventory copy",
                "body": "Old body"
            },
            {
                "id": "skill:hidden-skill",
                "name": "hidden-skill",
                "source": "workspace",
                "summary": "Hidden after sync",
                "description": "Restored from inventory",
                "body": "# Hidden"
            }
        ],
        "disabled_plugins": []
    }))
    .expect("deserialize inventory");

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: true,
            include_global: false,
            extra_skill_dirs: vec![],
            extra_mcp_configs: vec![],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: Some(repo),
        global_config_dir: None,
        cache_dir: Some(cache_dir),
        global_cache_dir: None,
        now_unix_sec: Some(5_100),
    });

    let bundle = discovery
        .discover_with_inventory(Some(&inventory))
        .expect("discover_with_inventory succeeds");

    // Self-server `agy-lazy` excluded; `db` restored from inventory.
    assert_eq!(bundle.servers.len(), 1);
    assert_eq!(bundle.servers[0].name, "db");

    // Live `pinned-skill` kept without duplication; `hidden-skill` merged from inventory.
    let pinned_matches: Vec<_> = bundle
        .skills
        .iter()
        .filter(|s| s.id == "skill:pinned-skill")
        .collect();
    assert_eq!(pinned_matches.len(), 1);
    assert_eq!(pinned_matches[0].description, "Live pinned version");
    assert_eq!(
        bundle
            .skills
            .iter()
            .filter(|s| s.id == "skill:hidden-skill")
            .count(),
        1
    );

    // Cached MCP tool descriptor hydrated for inventory-merged `db` server.
    assert_eq!(bundle.mcp_tools, vec![cached_db_tool]);

    // Direct merge_inventory idempotency check.
    let mut manual = DiscoveryBundle::default();
    merge_inventory(&mut manual, &inventory);
    merge_inventory(&mut manual, &inventory);
    assert_eq!(manual.servers.len(), 1);
    assert_eq!(manual.skills.len(), 2);
}

#[test]
fn read_disabled_plugins_and_skip_in_discovery_and_capabilities() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Missing config.json -> empty set.
    assert!(read_disabled_plugins_from_config(root).is_empty());

    // Malformed config.json -> empty set (warn-and-continue).
    write_file(&root.join("config.json"), "{ not valid json");
    assert!(read_disabled_plugins_from_config(root).is_empty());

    // Valid config.json disabling `off-cfg`.
    write_file(
        &root.join("config.json"),
        r#"{
          "plugins": {
            "off-cfg": { "enabled": false },
            "enabled-one": { "enabled": true },
            "off-ext": { "enabled": true }
          }
        }"#,
    );
    let disabled = read_disabled_plugins_from_config(root);
    assert_eq!(disabled.len(), 1);
    assert!(disabled.contains("off-cfg"));

    // Create three plugins: off-cfg (disabled in config.json), off-ext (disabled via external_meta),
    // and enabled-one (active).
    for name in ["off-cfg", "off-ext", "enabled-one"] {
        write_file(
            &root.join(format!("plugins/{name}/skills/{name}-skill/SKILL.md")),
            &format!("---\nname: {name}-skill\ndescription: Skill for {name}\n---\nBody\n"),
        );
        write_file(
            &root.join(format!("plugins/{name}/mcp_config.json")),
            &format!(r#"{{ "mcpServers": {{ "{name}-srv": {{ "command": "node" }} }} }}"#),
        );
    }

    // discover_sync skips `off-cfg`.
    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: false,
            include_global: true,
            extra_skill_dirs: vec![],
            extra_mcp_configs: vec![],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: None,
        global_config_dir: Some(root.to_path_buf()),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: Some(1_000),
    });
    let bundle = discovery.discover_sync().expect("discover_sync ok");
    let skill_names: Vec<&str> = bundle.skills.iter().map(|s| s.name.as_str()).collect();
    assert!(!skill_names.contains(&"off-cfg-skill"));
    assert!(skill_names.contains(&"enabled-one-skill"));
    let server_names: Vec<&str> = bundle.servers.iter().map(|s| s.name.as_str()).collect();
    assert!(!server_names.contains(&"off-cfg-srv"));
    assert!(server_names.contains(&"enabled-one-srv"));

    // scan_plugin_capabilities skips BOTH `off-cfg` (config.json) and `off-ext` (external_meta).
    let mut ext = BTreeMap::new();
    ext.insert(
        "off-ext".to_string(),
        PluginExternalMeta {
            marketplace: Some("antigravity-plugins-official".to_string()),
            enabled: Some(false),
        },
    );
    let caps = scan_plugin_capabilities(root, &ext).expect("scan_plugin_capabilities ok");
    let cap_names: Vec<&str> = caps.iter().map(|c| c.plugin_name.as_str()).collect();
    assert_eq!(cap_names, vec!["enabled-one"]);
}

#[test]
fn oauth_managed_broad_https_detection_respects_loopback_http_and_static_auth() {
    let json = r#"{
      "mcpServers": {
        "remote-no-auth": { "url": "https://arbitrary.vendor.example/mcp" },
        "remote-blank-auth": {
          "url": "https://arbitrary.vendor.example/mcp",
          "headers": { "X-Auth-Token": "   " }
        },
        "remote-authz": {
          "url": "https://arbitrary.vendor.example/mcp",
          "headers": { "Authorization": "Bearer static-tok" }
        },
        "remote-x-api-key": {
          "url": "https://arbitrary.vendor.example/mcp",
          "headers": { "x-api-key": "k1" }
        },
        "remote-api-key": {
          "url": "https://arbitrary.vendor.example/mcp",
          "headers": { "Api-Key": "k2" }
        },
        "remote-x-auth-token": {
          "url": "https://arbitrary.vendor.example/mcp",
          "headers": { "X-Auth-Token": "t3" }
        },
        "http-loopback": { "url": "http://127.0.0.1:8080/mcp" },
        "http-remote": { "url": "http://plain.example.com/mcp" },
        "https-localhost": { "url": "https://localhost:8443/mcp" },
        "https-v4-loopback": { "url": "https://127.0.0.1:8443/mcp" },
        "https-v6-loopback": { "url": "https://[::1]:8443/mcp" }
      }
    }"#;
    let parsed = parse_mcp_config_detailed(json, "global", None).expect("parse ok");
    let flag = |name: &str| {
        parsed
            .iter()
            .find(|p| p.config.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .oauth_managed
    };

    assert!(flag("remote-no-auth"));
    assert!(flag("remote-blank-auth"));
    assert!(!flag("remote-authz"));
    assert!(!flag("remote-x-api-key"));
    assert!(!flag("remote-api-key"));
    assert!(!flag("remote-x-auth-token"));
    assert!(!flag("http-loopback"));
    assert!(!flag("http-remote"));
    assert!(!flag("https-localhost"));
    assert!(!flag("https-v4-loopback"));
    assert!(!flag("https-v6-loopback"));
}

#[test]
fn detects_antigravity_plugin_manifest_fallback_and_real_auth_providers_without_secrets() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // 1. `.antigravity-plugin/plugin.json` fallback with sidecar/themes/marketplace
    write_file(
        &root.join("plugins/alt-manifest/.antigravity-plugin/plugin.json"),
        r#"{ "name": "alt-manifest", "source": "antigravity-plugins-official", "sidecar": true, "themes": ["light"] }"#,
    );

    // 2. Disabled plugin via `.antigravity-plugin/plugin.json`
    write_file(
        &root.join("plugins/alt-disabled/.antigravity-plugin/plugin.json"),
        r#"{ "name": "alt-disabled", "disabled": true }"#,
    );
    write_file(
        &root.join("plugins/alt-disabled/skills/s/SKILL.md"),
        "---\nname: s\ndescription: hidden\n---\nbody\n",
    );

    // 3. auth.json + remote_auth.json (multi-provider, zero secrets retained)
    write_file(
        &root.join("plugins/lit-auth/auth.json"),
        r#"{
          "providers": {
            "openalex": { "type": "api_key", "env": { "OPENALEX_KEY": "TOP_SECRET_VALUE_1" } },
            "ncbi": { "type": "api_key", "env": { "NCBI_KEY": "TOP_SECRET_VALUE_2" } }
          }
        }"#,
    );
    write_file(
        &root.join("plugins/lit-auth/remote_auth.json"),
        r#"{
          "providers": {
            "google": {
              "type": "oauth2",
              "oauth2": { "clientId": "SECRET_CLIENT_ID", "tokenUrl": "https://oauth.example/token" }
            },
            "ncbi": { "type": "api_key" }
          }
        }"#,
    );

    // 4. authProviderType in both mcp_config.json and com.google.antigravity/mcp_config.json
    write_file(
        &root.join("plugins/gcp-auth/mcp_config.json"),
        r#"{
          "mcpServers": {
            "live": { "serverUrl": "https://gcp.example/mcp", "authProviderType": "google_credentials" },
            "disabled-srv": { "serverUrl": "https://off.example/mcp", "authProviderType": "should_skip", "disabled": true }
          }
        }"#,
    );
    write_file(
        &root.join("plugins/gcp-auth/com.google.antigravity/mcp_config.json"),
        r#"{
          "mcpServers": {
            "stub": { "authProviderType": "google_oauth_adc" }
          }
        }"#,
    );

    // 5. Plugin with only com.google.antigravity/mcp_config.json
    write_file(
        &root.join("plugins/stub-only/com.google.antigravity/mcp_config.json"),
        r#"{
          "mcpServers": {
            "stub": { "authProviderType": "service_account" }
          }
        }"#,
    );

    let caps = scan_plugin_capabilities(root, &BTreeMap::new()).expect("scan capabilities");
    let names: Vec<&str> = caps.iter().map(|c| c.plugin_name.as_str()).collect();
    assert_eq!(
        names,
        vec!["alt-manifest", "gcp-auth", "lit-auth", "stub-only"]
    );

    let alt = &caps[0];
    assert_eq!(
        alt.marketplace.as_deref(),
        Some("antigravity-plugins-official")
    );
    assert!(alt.has_sidecars);
    assert!(alt.has_themes);
    assert!(!alt.has_auth_providers);
    assert!(alt.auth_providers.is_empty());

    let gcp = &caps[1];
    assert!(gcp.has_auth_providers);
    assert_eq!(
        gcp.auth_providers,
        vec!["google_credentials", "google_oauth_adc"]
    );
    assert_eq!(gcp.mcp_server_count, 1);

    let lit = &caps[2];
    assert!(lit.has_auth_providers);
    assert_eq!(lit.auth_providers, vec!["google", "ncbi", "openalex"]);
    let lit_json = serde_json::to_string(lit).expect("serialize summary");
    assert!(!lit_json.contains("TOP_SECRET_VALUE"));
    assert!(!lit_json.contains("SECRET_CLIENT_ID"));

    let stub = &caps[3];
    assert!(stub.has_auth_providers);
    assert_eq!(stub.auth_providers, vec!["service_account"]);
    assert_eq!(stub.mcp_server_count, 0);

    // Also verify discover_sync respects `.antigravity-plugin/plugin.json` disabled: true.
    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: false,
            include_global: true,
            extra_skill_dirs: vec![],
            extra_mcp_configs: vec![],
            schema_cache_ttl_sec: 3600,
        },
        workspace_start_dir: None,
        global_config_dir: Some(root.to_path_buf()),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: Some(1_000),
    });
    let bundle = discovery.discover_sync().expect("discover_sync ok");
    assert!(bundle.skills.is_empty());
}

#[test]
fn detect_workspace_markers_is_shallow_sorted_and_covers_all_markers() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Missing path returns empty.
    assert!(detect_workspace_markers(&tmp.path().join("missing")).is_empty());

    let expected_all = [
        ".arks",
        ".firebaserc",
        ".gcloudignore",
        ".spec",
        ".stitch",
        "AndroidManifest.xml",
        "Cargo.toml",
        "DESIGN.md",
        "app.yaml",
        "apphosting.yaml",
        "build.gradle",
        "build.gradle.kts",
        "cloudbuild.yaml",
        "firebase.json",
        "firestore.rules",
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "package.json",
        "settings.gradle",
        "settings.gradle.kts",
        "tsconfig.json",
        "wrangler.json",
        "wrangler.jsonc",
        "wrangler.toml",
    ];
    for name in expected_all {
        if matches!(name, ".arks" | ".spec" | ".stitch") {
            fs::create_dir_all(ws.join(name)).unwrap();
        } else {
            write_file(&ws.join(name), "");
        }
    }
    // Noise & nested marker that MUST be ignored (no recursive crawl).
    write_file(&ws.join("README.md"), "# ignore");
    write_file(&ws.join("sub/Cargo.toml"), "");
    write_file(&ws.join("next.config.yaml"), "");

    assert_eq!(detect_workspace_markers(&ws), expected_all);

    // Confirm nested-only workspace returns empty.
    let nested_only = tmp.path().join("nested_only");
    write_file(&nested_only.join("packages/app/package.json"), "{}");
    assert!(detect_workspace_markers(&nested_only).is_empty());
}

#[test]
fn discover_direct_skill_links_includes_live_and_dangling_links() {
    let tmp = TempDir::new().expect("tempdir");
    let config_root = tmp.path().join("config");
    let skills_dir = config_root.join("skills");
    fs::create_dir_all(&skills_dir).unwrap();

    // Regular skill directory must NOT be returned as a link.
    write_file(
        &skills_dir.join("regular-skill/SKILL.md"),
        "---\nname: regular-skill\ndescription: regular\n---\nbody\n",
    );

    let live_target = tmp.path().join("external-live-skill");
    write_file(
        &live_target.join("SKILL.md"),
        "---\nname: live-link\ndescription: live\n---\nbody\n",
    );
    let dangling_target = tmp.path().join("does-not-exist");

    let live_link = skills_dir.join("z-live");
    let dangling_link = skills_dir.join("a-dangling");

    #[cfg(windows)]
    {
        for (link, target) in [
            (&live_link, &live_target),
            (&dangling_link, &dangling_target),
        ] {
            let status = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .status()
                .expect("create NTFS junction via mklink /J");
            assert!(status.success(), "mklink /J failed for {}", link.display());
        }
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&live_target, &live_link).expect("create live symlink");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link)
            .expect("create dangling symlink");
    }

    assert_eq!(
        discover_direct_skill_links(&config_root),
        vec!["a-dangling", "z-live"]
    );
    assert_eq!(
        discover_direct_skill_dirs(&config_root, true),
        vec!["regular-skill"]
    );
}

#[test]
fn schema_cache_v2_enforces_ttl_ms_scope_isolation_and_rejects_v1() {
    use sha2::{Digest, Sha256};

    assert_eq!(CACHE_SCHEMA_VERSION, 2);
    let now_ms = current_unix_ms();
    assert!(now_ms > 0);
    assert!(
        now_ms
            >= current_unix_sec()
                .saturating_mul(1_000)
                .saturating_sub(1_000)
    );

    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("cache-v2");
    let cache = SchemaCache::new(cache_dir.clone(), 60);

    let make_server = |source: &str, cmd: &str| McpServerConfig {
        name: "shared-srv".to_string(),
        transport: McpTransportKind::Stdio {
            command: cmd.to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: source.to_string(),
    };
    let make_tool = |source: &str, name: &str, ttl_ms: Option<u64>| McpToolDescriptor {
        id: format!("mcp:shared-srv:{name}"),
        server_name: "shared-srv".to_string(),
        name: name.to_string(),
        source: source.to_string(),
        summary: format!("tool {name}"),
        description: "desc".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec![],
        estimated_tokens: 10,
        ttl_ms,
        cache_scope: None,
    };

    let global_srv = make_server("global:plugin:core", "global-cmd");
    let ws_srv = make_server("workspace", "global-cmd");
    let ws_a_srv = make_server("workspace:proj-a", "global-cmd");
    let extra_srv = make_server("extra", "global-cmd");

    let global_tool = make_tool("global:plugin:core", "from_global", None);
    let ws_tool = make_tool("workspace", "from_ws", Some(500));
    let ws_a_tool = make_tool("workspace:proj-a", "from_ws_a", None);
    let extra_tool = make_tool("extra", "from_extra", None);

    assert_eq!(cache_scope_for_source("global:plugin:core"), "global");
    assert_eq!(cache_scope_for_source("workspace:plugin:team"), "workspace");
    assert_eq!(
        cache_scope_for_source("workspace:proj-a"),
        "workspace:proj-a"
    );
    assert_eq!(cache_scope_for_source("extra"), "extra");

    cache
        .store_ms(
            &global_srv,
            std::slice::from_ref(&global_tool),
            10_000,
            None,
        )
        .expect("store global");
    cache
        .store_ms(&ws_srv, std::slice::from_ref(&ws_tool), 10_000, None)
        .expect("store workspace");
    cache
        .store_ms(
            &ws_a_srv,
            std::slice::from_ref(&ws_a_tool),
            10_000,
            Some(MAX_CACHE_TTL_MS + 5_000),
        )
        .expect("store workspace:proj-a");
    cache
        .store_ms(
            &extra_srv,
            std::slice::from_ref(&extra_tool),
            10_000,
            Some(250),
        )
        .expect("store extra");

    // Distinct sha256("{scope}\0{server_name}").json files exist for all 4 scopes.
    let expected_hash = |scope: &str, name: &str| {
        let mut h = Sha256::new();
        h.update(scope.as_bytes());
        h.update([0u8]);
        h.update(name.as_bytes());
        format!("{}.json", hex::encode(h.finalize()))
    };
    let ws_file = cache_dir.join(expected_hash("workspace", "shared-srv"));
    let global_file = cache_dir.join(expected_hash("global", "shared-srv"));
    let ws_a_file = cache_dir.join(expected_hash("workspace:proj-a", "shared-srv"));
    let extra_file = cache_dir.join(expected_hash("extra", "shared-srv"));
    assert!(ws_file.is_file());
    assert!(global_file.is_file());
    assert!(ws_a_file.is_file());
    assert!(extra_file.is_file());

    // Inspect on-disk v2 JSON fields & MAX_CACHE_TTL_MS clamping.
    let ws_a_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ws_a_file).unwrap()).unwrap();
    assert_eq!(ws_a_json["schema_version"], 2);
    assert_eq!(ws_a_json["cache_scope"], "workspace:proj-a");
    assert_eq!(ws_a_json["cached_at_unix_ms"], 10_000);
    assert_eq!(ws_a_json["ttl_ms"], MAX_CACHE_TTL_MS);
    assert!(ws_a_json.get("cached_at_unix_sec").is_none());

    // Scope isolation: identical server name & transport never collide.
    assert_eq!(
        cache.lookup_ms(&global_srv, 10_100),
        CacheLookup::Hit(vec![global_tool.clone()])
    );
    assert_eq!(
        cache.lookup_ms(&ws_srv, 10_499),
        CacheLookup::Hit(vec![ws_tool.clone()])
    );
    assert_eq!(
        cache.lookup_ms(&ws_srv, 10_500),
        CacheLookup::Stale(vec![ws_tool.clone()])
    );
    assert_eq!(
        cache.lookup_ms(&extra_srv, 10_249),
        CacheLookup::Hit(vec![extra_tool.clone()])
    );
    assert_eq!(
        cache.lookup_ms(&extra_srv, 10_250),
        CacheLookup::Stale(vec![extra_tool])
    );

    // Cross-scope lookup with wrong scope misses cleanly.
    assert_eq!(
        cache.lookup_scoped(&global_srv, "workspace:other", 10_100),
        CacheLookup::Miss
    );

    // v1 cache entry at the v2 filename cleanly returns Miss.
    fs::write(
        &global_file,
        serde_json::to_string(&json!({
            "schema_version": 1,
            "server_name": "shared-srv",
            "config_fingerprint": "legacy",
            "cached_at_unix_sec": 10,
            "tools": [global_tool]
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cache.lookup_ms(&global_srv, 10_100), CacheLookup::Miss);
}

#[test]
fn scope_partitioned_cache_isolates_global_and_workspace_and_writes_index_stamp() {
    let tmp = TempDir::new().unwrap();
    let ws_root = tmp.path().join("ws");
    let ws_agents = ws_root.join(".agents");
    let ws_cache_dir = ws_root.join(".agy-lazy").join("cache");
    let global_root = tmp.path().join("global");
    let global_cache_dir = global_root.join(".agy-lazy").join("cache");
    fs::create_dir_all(&ws_agents).unwrap();
    fs::create_dir_all(&global_root).unwrap();

    fs::write(
        ws_agents.join("mcp_config.json"),
        serde_json::to_string(&json!({
            "mcpServers": {
                "ws-srv": { "command": "ws-bin", "args": [] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        global_root.join("mcp_config.json"),
        serde_json::to_string(&json!({
            "mcpServers": {
                "global-srv": { "command": "global-bin", "args": [] }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let ws_srv = McpServerConfig {
        name: "ws-srv".to_string(),
        transport: McpTransportKind::Stdio {
            command: "ws-bin".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    };
    let global_srv = McpServerConfig {
        name: "global-srv".to_string(),
        transport: McpTransportKind::Stdio {
            command: "global-bin".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "global".to_string(),
    };

    let tool = |server: &str, name: &str, source: &str| McpToolDescriptor {
        id: format!("mcp:{server}:{name}"),
        server_name: server.to_string(),
        name: name.to_string(),
        source: source.to_string(),
        summary: format!("{name} summary"),
        description: format!("{name} description"),
        input_schema: json!({"type": "object"}),
        tags: vec![],
        estimated_tokens: 15,
        ttl_ms: None,
        cache_scope: None,
    };

    let ws_cache = SchemaCache::new(ws_cache_dir.clone(), 3600);
    let global_cache = SchemaCache::new(global_cache_dir.clone(), 3600);

    ws_cache
        .store_ms(
            &ws_srv,
            &[tool("ws-srv", "ws_only", "workspace")],
            1_000,
            None,
        )
        .unwrap();
    // Stale/wrong copy of global-srv placed in workspace cache must be IGNORED when global_cache_dir is configured.
    ws_cache
        .store_ms(
            &global_srv,
            &[tool("global-srv", "stale_ws_copy", "global")],
            1_000,
            None,
        )
        .unwrap();
    global_cache
        .store_ms(
            &global_srv,
            &[tool("global-srv", "fresh_global", "global")],
            2_000,
            None,
        )
        .unwrap();

    // Both cache directories must contain `.index-stamp`.
    assert!(ws_cache_dir
        .join(agy_lazy_discovery::INDEX_STAMP_FILENAME)
        .is_file());
    let global_stamp =
        fs::read_to_string(global_cache_dir.join(agy_lazy_discovery::INDEX_STAMP_FILENAME))
            .unwrap();
    assert!(global_stamp.contains(":global:global-srv"));

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: true,
            include_global: true,
            schema_cache_ttl_sec: 3600,
            ..DiscoveryConfig::default()
        },
        workspace_start_dir: Some(ws_root),
        global_config_dir: Some(global_root),
        cache_dir: Some(ws_cache_dir),
        global_cache_dir: Some(global_cache_dir),
        now_unix_sec: Some(2),
    });

    let bundle = discovery.discover_sync().unwrap();
    let tool_names: Vec<&str> = bundle.mcp_tools.iter().map(|t| t.name.as_str()).collect();
    assert!(tool_names.contains(&"ws_only"), "got {tool_names:?}");
    assert!(tool_names.contains(&"fresh_global"), "got {tool_names:?}");
    assert!(
        !tool_names.contains(&"stale_ws_copy"),
        "global server must not read from workspace cache when global_cache_dir is set: {tool_names:?}"
    );
}

#[test]
fn server_health_store_tracks_failures_opens_circuit_expires_and_resets() {
    use agy_lazy_discovery::ServerHealthStore;

    let tmp = TempDir::new().unwrap();
    let store = ServerHealthStore::new(tmp.path().join("cache"));

    assert!(store.is_circuit_open("broken-srv", 1_000).is_none());

    // First failure below threshold=2 does not open circuit.
    let f1 = store
        .record_failure("broken-srv", &"x".repeat(400), 1_000, 2, 60)
        .unwrap();
    assert_eq!(f1.consecutive_failures, 1);
    assert!(!f1.circuit_open);
    assert!(f1.last_error.chars().count() <= 240);
    assert!(store.is_circuit_open("broken-srv", 1_000).is_none());

    // Second failure opens circuit for 60s (60_000ms).
    let f2 = store
        .record_failure("broken-srv", "spawn failed", 2_000, 2, 60)
        .unwrap();
    assert_eq!(f2.consecutive_failures, 2);
    assert!(f2.circuit_open);
    assert_eq!(f2.open_until_unix_ms, Some(62_000));
    assert!(store.is_circuit_open("broken-srv", 61_999).is_some());
    assert!(store.is_circuit_open("broken-srv", 62_000).is_none());

    assert_eq!(store.list_unhealthy(10_000).len(), 1);
    store.record_success("broken-srv").unwrap();
    assert!(store.list_unhealthy(10_000).is_empty());
}

#[test]
fn discover_plugin_skill_vault_targets_handles_nested_and_flat_root_and_exclusions() {
    use agy_lazy_discovery::{discover_plugin_skill_vault_targets, measure_plugin_rules_bytes};

    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");
    // Nested plugin
    fs::create_dir_all(global.join("plugins/cloudflare/skills/wrangler")).unwrap();
    fs::create_dir_all(global.join("plugins/cloudflare/skills/d1")).unwrap();
    fs::create_dir_all(global.join("plugins/cloudflare/rules")).unwrap();
    fs::write(
        global.join("plugins/cloudflare/skills/wrangler/SKILL.md"),
        b"---\nname: wrangler\n---\n",
    )
    .unwrap();
    fs::write(
        global.join("plugins/cloudflare/skills/d1/SKILL.md"),
        b"---\nname: d1\n---\n",
    )
    .unwrap();
    fs::write(
        global.join("plugins/cloudflare/rules/AGENTS.md"),
        b"# CF Rules\n",
    )
    .unwrap();
    // Flat-root plugin
    fs::create_dir_all(global.join("plugins/android-cli/skills/sub")).unwrap();
    fs::write(
        global.join("plugins/android-cli/skills/SKILL.md"),
        b"---\nname: android-cli\n---\n",
    )
    .unwrap();
    // Excluded and self plugins
    fs::create_dir_all(global.join("plugins/agy-lazy/skills/self-skill")).unwrap();
    fs::write(
        global.join("plugins/agy-lazy/skills/self-skill/SKILL.md"),
        b"---\nname: self-skill\n---\n",
    )
    .unwrap();
    fs::create_dir_all(global.join("plugins/keep-me/skills/s1")).unwrap();
    fs::write(
        global.join("plugins/keep-me/skills/s1/SKILL.md"),
        b"---\nname: s1\n---\n",
    )
    .unwrap();

    let candidates = vec![
        "cloudflare".to_string(),
        "android-cli".to_string(),
        "agy-lazy".to_string(),
        "keep-me".to_string(),
    ];
    let targets =
        discover_plugin_skill_vault_targets(&global, &candidates, &["keep-me".to_string()], true);
    assert_eq!(targets.len(), 3);
    assert_eq!(targets[0].plugin_name, "android-cli");
    assert_eq!(targets[0].skill_dir, None);
    assert_eq!(targets[1].plugin_name, "cloudflare");
    assert_eq!(targets[1].skill_dir.as_deref(), Some("d1"));
    assert_eq!(targets[2].plugin_name, "cloudflare");
    assert_eq!(targets[2].skill_dir.as_deref(), Some("wrangler"));

    let rules = measure_plugin_rules_bytes(&global, &candidates);
    assert_eq!(rules, vec![("cloudflare".to_string(), 1, 11)]);
}

#[tokio::test]
async fn flat_root_plugin_skill_discovered_before_vaulting() {
    let dir = TempDir::new().unwrap();
    let global = dir.path().join("global");
    fs::create_dir_all(global.join("plugins/android-cli/skills/sub-skill")).unwrap();
    fs::write(
        global.join("plugins/android-cli/plugin.json"),
        br#"{"name":"android-cli"}"#,
    )
    .unwrap();
    fs::write(
        global.join("plugins/android-cli/skills/SKILL.md"),
        b"---\nname: android-cli\ndescription: Root skill\n---\nRoot body\n",
    )
    .unwrap();
    fs::write(
        global.join("plugins/android-cli/skills/sub-skill/SKILL.md"),
        b"---\nname: sub-skill\ndescription: Child skill\n---\nChild body\n",
    )
    .unwrap();

    let caps = scan_plugin_capabilities(&global, &BTreeMap::new()).expect("scan caps ok");
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].skill_count, 2);

    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: agy_lazy_contracts::DiscoveryConfig {
            include_global: true,
            ..Default::default()
        },
        workspace_start_dir: None,
        global_config_dir: Some(global),
        cache_dir: None,
        global_cache_dir: None,
        ..Default::default()
    });
    let bundle = discovery.discover().await.expect("discover ok");
    let names: Vec<&str> = bundle.skills.iter().map(|s| s.name.as_str()).collect();
    assert!(
        names.contains(&"android-cli"),
        "missing flat-root skill: {names:?}"
    );
    assert!(
        names.contains(&"sub-skill"),
        "missing child skill: {names:?}"
    );
}

#[test]
fn rc10_conditional_rules_and_verified_subplugin_mcp_targets() {
    use std::collections::BTreeSet;
    let dir = TempDir::new().unwrap();
    let global = dir.path().join("global");

    // 1. Plugin `gcd`: always_on rule + cached non-auth.json MCP server (`dev-docs`)
    fs::create_dir_all(global.join("plugins/gcd/rules")).unwrap();
    let big_body = "Always follow Google Cloud guidelines.\n".repeat(40);
    fs::write(
        global.join("plugins/gcd/rules/auth.md"),
        format!("---\ntrigger: always_on\ndescription: GCP rules\n---\n\n{big_body}"),
    )
    .unwrap();
    fs::write(
        global.join("plugins/gcd/rules/cond.md"),
        format!("---\ntrigger: model_decision\ndescription: Short cond\n---\n\n{big_body}"),
    )
    .unwrap();
    fs::write(
        global.join("plugins/gcd/mcp_config.json"),
        r#"{"mcpServers":{"dev-docs":{"serverUrl":"https://example.com/mcp"},"oauth-unindexed":{"serverUrl":"https://oauth.example.com/mcp"},"keep-me":{"command":"keep"}}}"#,
    )
    .unwrap();

    // 2. Plugin `stitch`: has auth.json -> excluded from MCP proxy.
    fs::create_dir_all(global.join("plugins/stitch/rules")).unwrap();
    fs::write(global.join("plugins/stitch/auth.json"), "{}").unwrap();
    fs::write(
        global.join("plugins/stitch/mcp_config.json"),
        r#"{"mcpServers":{"stitch-srv":{"command":"stitch"}}}"#,
    )
    .unwrap();

    // Effective bytes: conditional rule counts 1-line pointer, always_on counts full body.
    let cond_raw = fs::read_to_string(global.join("plugins/gcd/rules/cond.md")).unwrap();
    let (is_cond, cond_bytes) =
        measure_rule_file_effective_bytes(&global.join("plugins/gcd/rules/cond.md"), &cond_raw);
    assert!(is_cond);
    assert!(cond_bytes < 200);
    let auth_raw = fs::read_to_string(global.join("plugins/gcd/rules/auth.md")).unwrap();
    let (is_auth_cond, auth_bytes) =
        measure_rule_file_effective_bytes(&global.join("plugins/gcd/rules/auth.md"), &auth_raw);
    assert!(!is_auth_cond);
    assert_eq!(auth_bytes, auth_raw.len() as u64);

    let rules_summary = measure_plugin_rules_bytes(&global, &["gcd".to_string()]);
    assert_eq!(rules_summary[0].1, 2);
    assert_eq!(rules_summary[0].2, auth_bytes + cond_bytes);

    // Demote targets skip already `model_decision` (`cond.md`), `agy-lazy`, and excluded plugins.
    let demote = discover_plugin_rule_demote_targets(
        &global,
        &["gcd".to_string(), "agy-lazy".to_string()],
        &[],
    );
    assert_eq!(demote.len(), 1);
    assert_eq!(demote[0].rel_path, "plugins/gcd/rules/auth.md");

    // Proxy targets enforce Verified-Indexable Gate + keep_servers + auth.json exclusion.
    let cached: BTreeSet<String> = ["dev-docs", "stitch-srv", "keep-me"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let keep: BTreeSet<String> = ["keep-me"].into_iter().map(str::to_string).collect();
    let auth_plugins: BTreeSet<String> = ["stitch"].into_iter().map(str::to_string).collect();
    let proxy = discover_plugin_mcp_proxy_targets(
        &global,
        "global",
        &[
            "gcd".to_string(),
            "stitch".to_string(),
            "agy-lazy".to_string(),
        ],
        &[],
        &cached,
        &keep,
        &auth_plugins,
        &[],
    );
    assert_eq!(proxy.len(), 1);
    assert_eq!(proxy[0].plugin_name, "gcd");
    assert_eq!(proxy[0].server_names, vec!["dev-docs".to_string()]);
}

#[test]
fn always_on_rule_filenames_and_mdc_filtering_and_frontmatter_edge_cases() {
    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");
    let rules_dir = global.join("plugins/p1/rules");
    fs::create_dir_all(&rules_dir).unwrap();

    // AGENTS.md & GEMINI.md are always_on even if frontmatter says model_decision.
    assert!(is_always_on_rule_filename(Path::new("AGENTS.md")));
    assert!(is_always_on_rule_filename(Path::new("dir/gemini.md")));
    assert!(!is_always_on_rule_filename(Path::new("custom.md")));

    let agents_raw = "---\ntrigger: model_decision\ndescription: ignored\n---\nAlways loaded\n";
    let gemini_raw = "---\ntrigger: model_decision\ndescription: ignored\n---\nGemini rules\n";
    write_file(&rules_dir.join("AGENTS.md"), agents_raw);
    write_file(&rules_dir.join("GEMINI.md"), gemini_raw);
    write_file(&rules_dir.join("empty.md"), "   \n\t\n");
    write_file(&rules_dir.join("cursor.mdc"), "must be ignored completely");

    // UTF-8 BOM + inline # comment on trigger + multiline YAML description (> and |)
    let bom_folded = "\u{feff}---\ntrigger: model_decision # inline comment\ndescription: >\n  First line\n  second line\n---\nLong body content here\n".to_string() + &"x".repeat(300);
    let literal_block =
        "---\ntrigger: \"model_decision\" # quoted\ndescription: |\n  Line A\n  Line B\n---\n"
            .to_string()
            + &"y".repeat(300);
    write_file(&rules_dir.join("bom_folded.md"), &bom_folded);
    write_file(&rules_dir.join("literal.md"), &literal_block);
    write_file(&rules_dir.join("normal.md"), "# Normal rule\nAlways on\n");

    let (is_cond_agents, eff_agents) =
        measure_rule_file_effective_bytes(&rules_dir.join("AGENTS.md"), agents_raw);
    assert!(!is_cond_agents);
    assert_eq!(eff_agents, agents_raw.len() as u64);

    let (is_cond_bom, eff_bom) =
        measure_rule_file_effective_bytes(&rules_dir.join("bom_folded.md"), &bom_folded);
    assert!(is_cond_bom);
    assert!(eff_bom < 200);

    let (is_cond_lit, eff_lit) =
        measure_rule_file_effective_bytes(&rules_dir.join("literal.md"), &literal_block);
    assert!(is_cond_lit);
    assert!(eff_lit < 200);

    // .mdc is matched consistently alongside .md by measure_plugin_rules_bytes and measure_plugin_rules_files.
    let bytes_summary = measure_plugin_rules_bytes(&global, &["p1".to_string()]);
    assert_eq!(bytes_summary.len(), 1);
    assert_eq!(bytes_summary[0].0, "p1");
    assert_eq!(bytes_summary[0].1, 7); // AGENTS.md, GEMINI.md, bom_folded.md, cursor.mdc, empty.md, literal.md, normal.md

    let files_map = measure_plugin_rules_files(&global, &["p1".to_string()]);
    let p1_files = files_map.get("p1").expect("p1 entry present");
    assert!(p1_files.contains_key("plugins/p1/rules/cursor.mdc"));
    assert_eq!(
        p1_files.get("plugins/p1/rules/AGENTS.md").copied(),
        Some(agents_raw.len() as u64)
    );
    assert_eq!(
        p1_files.get("plugins/p1/rules/bom_folded.md").copied(),
        Some(eff_bom)
    );

    // Demote targets include always-on .md/.mdc while skipping AGENTS.md, GEMINI.md, empty.md, and conditional rules.
    let demote = discover_plugin_rule_demote_targets(&global, &["p1".to_string()], &[]);
    let rels: Vec<&str> = demote.iter().map(|d| d.rel_path.as_str()).collect();
    assert_eq!(
        rels,
        vec!["plugins/p1/rules/cursor.mdc", "plugins/p1/rules/normal.md"]
    );
}

#[test]
fn discovers_all_plugin_mcp_candidates_inline_and_protects_auth_disabled_and_scope() {
    use std::collections::BTreeSet;

    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");

    // Plugin `multi`: has mcp.json + com.google.antigravity/mcp_config.json + inline plugin.json mcpServers
    write_file(
        &global.join("plugins/multi/mcp.json"),
        r#"{
          "mcpServers": {
            "from-mcp-json": { "command": "mcp-bin" },
            "disabled-srv": { "command": "off", "disabled": true },
            "auth-protected": { "serverUrl": "https://a.example/mcp" }
          }
        }"#,
    );
    write_file(
        &global.join("plugins/multi/com.google.antigravity/mcp_config.json"),
        r#"{
          "mcpServers": {
            "auth-protected": { "authProviderType": "google_oauth" },
            "from-cga": { "command": "cga-bin" }
          }
        }"#,
    );
    write_file(
        &global.join("plugins/multi/plugin.json"),
        r#"{
          "name": "multi",
          "mcpServers": {
            "inline-srv": { "url": "https://inline.example/mcp" }
          }
        }"#,
    );

    // Plugin `remote-auth`: has remote_auth.json -> must be skipped from MCP proxy targets
    write_file(&global.join("plugins/remote-auth/remote_auth.json"), "{}");
    write_file(
        &global.join("plugins/remote-auth/mcp.json"),
        r#"{ "mcpServers": { "rem-srv": { "command": "rem" } } }"#,
    );

    // Scanner discovers mcp.json, com.google.antigravity/mcp_config.json, and inline plugin.json mcpServers
    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: DiscoveryConfig {
            include_workspace: false,
            include_global: true,
            ..Default::default()
        },
        workspace_start_dir: None,
        global_config_dir: Some(global.clone()),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: Some(1_000),
    });
    let bundle = discovery.discover_sync().expect("discover_sync ok");
    let discovered_names: BTreeSet<&str> = bundle.servers.iter().map(|s| s.name.as_str()).collect();
    assert!(discovered_names.contains("from-mcp-json"));
    assert!(discovered_names.contains("from-cga"));
    assert!(discovered_names.contains("inline-srv"));
    assert!(discovered_names.contains("auth-protected"));
    assert!(!discovered_names.contains("disabled-srv"));

    // Proxy targets protect authProviderType cross-file, skip remote_auth.json, and enforce exact scope_prefix
    let cached: BTreeSet<String> = [
        "from-mcp-json",
        "from-cga",
        "auth-protected",
        "disabled-srv",
        "rem-srv",
        "inv-ws-only",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let inv_servers = vec![McpServerConfig {
        name: "inv-ws-only".to_string(),
        transport: McpTransportKind::Stdio {
            command: "ws".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "workspace:plugin:multi".to_string(),
    }];

    let targets = discover_plugin_mcp_proxy_targets(
        &global,
        "global",
        &["multi".to_string(), "remote-auth".to_string()],
        &[],
        &cached,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &inv_servers,
    );
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets[0].mcp_config_rel_path,
        "plugins/multi/com.google.antigravity/mcp_config.json"
    );
    assert_eq!(targets[0].server_names, vec!["from-cga".to_string()]);
    assert_eq!(targets[1].mcp_config_rel_path, "plugins/multi/mcp.json");
    // Must NOT contain auth-protected, disabled-srv, or inv-ws-only (workspace scope != global)
    assert_eq!(targets[1].server_names, vec!["from-mcp-json".to_string()]);
}

#[test]
fn schema_cache_handles_clock_rollback_and_lowered_ttl_immediately() {
    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("cache");
    let srv = McpServerConfig {
        name: "srv".to_string(),
        transport: McpTransportKind::Stdio {
            command: "bin".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "workspace".to_string(),
    };
    let tool = McpToolDescriptor {
        id: "mcp:srv:t".to_string(),
        server_name: "srv".to_string(),
        name: "t".to_string(),
        source: "workspace".to_string(),
        summary: "s".to_string(),
        description: "d".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec![],
        estimated_tokens: 10,
        ttl_ms: None,
        cache_scope: None,
    };

    // Stored with 3600s TTL at t = 100_000ms
    SchemaCache::new(cache_dir.clone(), 3600)
        .store_ms(&srv, std::slice::from_ref(&tool), 100_000, None)
        .unwrap();

    // Lowering schema_cache_ttl_sec to 10s takes effect immediately on lookup
    let lowered = SchemaCache::new(cache_dir, 10);
    assert_eq!(
        lowered.lookup_ms(&srv, 109_999),
        CacheLookup::Hit(vec![tool.clone()])
    );
    assert_eq!(
        lowered.lookup_ms(&srv, 110_000),
        CacheLookup::Stale(vec![tool.clone()])
    );
    // Clock rollback (now_ms < cached_at_ms) is treated as Stale (expired)
    assert_eq!(
        lowered.lookup_ms(&srv, 99_999),
        CacheLookup::Stale(vec![tool])
    );
}

#[test]
fn server_health_store_redacts_quoted_bearer_and_preserves_file_on_corrupt_read() {
    use agy_lazy_discovery::ServerHealthStore;

    let tmp = TempDir::new().unwrap();
    let store = ServerHealthStore::new(tmp.path().join("cache"));

    let entry = store
        .record_failure(
            "api",
            r#"Authorization: "Bearer super_secret_tok_123" and 'Bearer another_tok_456'"#,
            1_000,
            1,
            60,
        )
        .unwrap();
    assert!(!entry.last_error.contains("super_secret_tok_123"));
    assert!(!entry.last_error.contains("another_tok_456"));
    assert!(entry.last_error.contains("[REDACTED]"));

    // Corrupt .server-health.json on disk: write paths warn and reset cleanly to HealthFile::default().
    let corrupt_payload = "{ not valid json";
    fs::write(store.path(), corrupt_payload).unwrap();
    let recovered = store
        .record_failure("api", "err", 2_000, 1, 60)
        .expect("corrupt health file resets on write");
    assert_eq!(recovered.consecutive_failures, 1);
    assert!(recovered.circuit_open);
    store.record_success("api").unwrap();
    assert!(store.list_unhealthy(2_000).is_empty());
}

#[test]
fn manifest_filter_parses_entries_objects() {
    let manifest = parse_skills_manifest(
        r#"{
          "entries": [
            { "name": "ok-skill", "path": "./extra/ok-skill", "enabled": true },
            { "name": "off-skill", "path": "./extra/off-skill", "enabled": false },
            { "path": "./extra/implicit-on" }
          ]
        }"#,
    )
    .expect("parse entries[] manifest");

    assert!(manifest.allows("ok-skill", None));
    assert!(!manifest.allows("off-skill", None));
    assert!(manifest.allows("other-skill", None));
    assert!(!manifest.allows_for_path("./extra/off-skill", "anything", None));
    assert_eq!(
        manifest.paths,
        vec![
            "./extra/ok-skill".to_string(),
            "./extra/implicit-on".to_string()
        ]
    );

    // Path-only `enabled: false` (with no `name` and no other `scoped_rules`) must still
    // deny via `allows_for_path`.
    let path_only_off = parse_skills_manifest(
        r#"{
          "entries": [
            { "path": "plugins/beta/skills", "enabled": false }
          ]
        }"#,
    )
    .expect("parse path-only disabled entry");
    assert!(!path_only_off.allows_for_path("plugins/beta/skills", "b1", None));
    assert!(path_only_off.allows_for_path("plugins/alpha/skills", "a1", None));
}

#[test]
fn scan_plugin_capabilities_scans_all_mcp_config_candidates() {
    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");
    let pdir = global.join("plugins").join("multi-cap");
    fs::create_dir_all(pdir.join(".antigravity-plugin")).unwrap();
    fs::create_dir_all(pdir.join("com.google.antigravity")).unwrap();
    fs::write(pdir.join("plugin.json"), r#"{"name":"multi-cap"}"#).unwrap();
    fs::write(
        pdir.join(".antigravity-plugin/mcp_config.json"),
        r#"{"mcpServers":{"dot-oauth":{"serverUrl":"https://api.example.com/mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        pdir.join("mcp.json"),
        r#"{"mcpServers":{"spec-oauth":{"url":"https://spec.example.com/mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        pdir.join("com.google.antigravity/mcp_config.json"),
        r#"{"mcpServers":{"spec-oauth":{"authProviderType":"google_credentials"}}}"#,
    )
    .unwrap();

    let caps = scan_plugin_capabilities(&global, &std::collections::BTreeMap::new()).unwrap();
    let multi = caps
        .iter()
        .find(|c| c.plugin_name == "multi-cap")
        .expect("multi-cap present");
    assert_eq!(multi.mcp_server_count, 2);
    assert!(multi
        .oauth_managed_servers
        .contains(&"dot-oauth".to_string()));
    assert!(multi
        .oauth_managed_servers
        .contains(&"spec-oauth".to_string()));
    assert!(multi
        .auth_providers
        .contains(&"google_credentials".to_string()));
}

#[tokio::test]
async fn manifest_entries_include_only_round_trips_without_fake_plugins_dir() {
    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");

    write_file(
        &global.join("skills/keep-direct/SKILL.md"),
        "---\nname: keep-direct\ndescription: keep\n---\nbody\n",
    );
    write_file(
        &global.join("skills/drop-direct/SKILL.md"),
        "---\nname: drop-direct\ndescription: drop\n---\nbody\n",
    );
    write_file(
        &global.join("plugins/alpha/skills/a1/SKILL.md"),
        "---\nname: a1\ndescription: a1\n---\nbody\n",
    );
    write_file(
        &global.join("plugins/alpha/skills/a2/SKILL.md"),
        "---\nname: a2\ndescription: a2\n---\nbody\n",
    );
    write_file(
        &global.join("plugins/beta/skills/b1/SKILL.md"),
        "---\nname: b1\ndescription: b1\n---\nbody\n",
    );
    // Even if `plugins/SKILL.md` or `plugins/skills/fake/SKILL.md` existed, `"plugins"` must
    // never be treated as a plugin directory itself.
    write_file(
        &global.join("plugins/skills/fake/SKILL.md"),
        "---\nname: fake\ndescription: fake\n---\nbody\n",
    );

    let skills_json = r#"{
        "entries": [
            { "path": "skills", "include_only": ["keep-direct"] },
            { "path": "plugins/alpha/skills", "include_only": ["a1"] }
        ]
    }"#;
    let plugins_json = r#"{
        "entries": [
            { "path": "plugins", "include_only": ["alpha"] }
        ]
    }"#;
    write_file(&global.join("skills.json"), skills_json);
    write_file(&global.join("plugins.json"), plugins_json);

    let parsed_skills = parse_skills_manifest(skills_json).unwrap();
    assert_eq!(parsed_skills.scoped_rules.len(), 2);
    assert!(parsed_skills.allows_for_path("skills", "keep-direct", None));
    assert!(!parsed_skills.allows_for_path("skills", "drop-direct", None));
    assert!(parsed_skills.allows_for_path("plugins/alpha/skills", "a1", None));
    assert!(!parsed_skills.allows_for_path("plugins/alpha/skills", "a2", None));

    let parsed_plugins = parse_plugins_manifest(plugins_json).unwrap();
    assert_eq!(parsed_plugins.scoped_rules.len(), 1);
    assert!(parsed_plugins.allows_for_path("plugins", "alpha", None));
    assert!(!parsed_plugins.allows_for_path("plugins", "beta", None));

    let cfg = DiscoveryConfig {
        include_workspace: false,
        ..Default::default()
    };
    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: cfg,
        workspace_start_dir: None,
        global_config_dir: Some(global.clone()),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: None,
    });
    let bundle = discovery.discover().await.unwrap();
    let ids: Vec<&str> = bundle.skills.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["skill:keep-direct", "skill:alpha:a1"]);
    assert!(!ids.iter().any(|id| id.contains("plugins")));
}

#[tokio::test]
async fn list_references_collects_flows_scripts_references_assets_and_respects_depth_and_vcs() {
    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");
    let skill_dir = global.join("skills/rich-skill");

    write_file(
        &skill_dir.join("SKILL.md"),
        "---\nname: rich-skill\ndescription: Rich\n---\nbody\n",
    );
    write_file(&skill_dir.join("flows/main.yaml"), "steps: []\n");
    write_file(&skill_dir.join("scripts/run.py"), "print('hi')\n");
    write_file(&skill_dir.join("references/guide.md"), "# Guide\n");
    write_file(&skill_dir.join("assets/logo.svg"), "<svg/>\n");
    write_file(&skill_dir.join(".git/config"), "[core]\n");
    // Depth 6 (`a/b/c/d/e/ok.txt` has 6 components from skill_dir) included; depth 7 skipped.
    write_file(&skill_dir.join("a/b/c/d/e/ok.txt"), "ok");
    write_file(&skill_dir.join("a/b/c/d/e/f/too_deep.txt"), "deep");

    let cfg = DiscoveryConfig {
        include_workspace: false,
        ..Default::default()
    };
    let discovery = AntigravityDiscovery::new(DiscoveryOptions {
        config: cfg,
        workspace_start_dir: None,
        global_config_dir: Some(global),
        cache_dir: None,
        global_cache_dir: None,
        now_unix_sec: None,
    });
    let bundle = discovery.discover().await.unwrap();
    let skill = bundle
        .skills
        .iter()
        .find(|s| s.id == "skill:rich-skill")
        .expect("rich-skill present");
    assert_eq!(
        skill.references,
        vec![
            "a/b/c/d/e/ok.txt".to_string(),
            "assets/logo.svg".to_string(),
            "flows/main.yaml".to_string(),
            "references/guide.md".to_string(),
            "scripts/run.py".to_string(),
        ]
    );
}

#[test]
fn dir_has_executable_scripts_and_protect_executable_skills() {
    use agy_lazy_discovery::{dir_has_executable_scripts, discover_plugin_skill_vault_targets};

    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");

    // 1. Pure markdown skill -> not executable
    write_file(
        &global.join("skills/docs-only/SKILL.md"),
        "---\nname: docs-only\n---\n",
    );
    write_file(&global.join("skills/docs-only/references/doc.md"), "# Doc");
    write_file(
        &global.join("skills/docs-only/.git/hooks/pre-commit.sh"),
        "#!/bin/sh",
    );
    assert!(!dir_has_executable_scripts(
        &global.join("skills/docs-only")
    ));

    // 2. Skill with extensionless file under `Scripts/` (case-insensitive)
    write_file(
        &global.join("skills/has-scripts-dir/SKILL.md"),
        "---\nname: has-scripts-dir\n---\n",
    );
    write_file(
        &global.join("skills/has-scripts-dir/Scripts/runner"),
        "#!/bin/sh",
    );
    assert!(dir_has_executable_scripts(
        &global.join("skills/has-scripts-dir")
    ));

    // 3. Skill with `.PS1` outside `scripts/`
    write_file(
        &global.join("skills/has-ps1/SKILL.md"),
        "---\nname: has-ps1\n---\n",
    );
    write_file(
        &global.join("skills/has-ps1/tools/deploy.PS1"),
        "Write-Host ok",
    );
    assert!(dir_has_executable_scripts(&global.join("skills/has-ps1")));

    // `discover_direct_skill_dirs` respects `protect_executable_skills`
    assert_eq!(
        discover_direct_skill_dirs(&global, true),
        vec!["docs-only".to_string()]
    );
    assert_eq!(
        discover_direct_skill_dirs(&global, false),
        vec![
            "docs-only".to_string(),
            "has-ps1".to_string(),
            "has-scripts-dir".to_string(),
        ]
    );

    // `discover_plugin_skill_vault_targets` respects `protect_executable_skills`
    write_file(
        &global.join("plugins/p/skills/exec-skill/SKILL.md"),
        "---\nname: exec-skill\n---\n",
    );
    write_file(
        &global.join("plugins/p/skills/exec-skill/bin/tool.mjs"),
        "console.log(1)",
    );
    write_file(
        &global.join("plugins/p/skills/pure-skill/SKILL.md"),
        "---\nname: pure-skill\n---\n",
    );
    let candidates = vec!["p".to_string()];
    let protected_targets = discover_plugin_skill_vault_targets(&global, &candidates, &[], true);
    assert_eq!(protected_targets.len(), 1);
    assert_eq!(
        protected_targets[0].skill_dir.as_deref(),
        Some("pure-skill")
    );

    let unprotected_targets = discover_plugin_skill_vault_targets(&global, &candidates, &[], false);
    assert_eq!(unprotected_targets.len(), 2);
}

#[test]
fn expands_plugin_root_in_http_headers_and_uses_conservative_tokens() {
    let raw = r#"{
      "mcpServers": {
        "http-srv": {
          "url": "https://example.com/${PLUGIN_ROOT}/mcp",
          "headers": {
            "X-Plugin-Root": "${PLUGIN_ROOT}/certs/client.pem",
            "X-Other": "${OTHER_VAR}"
          }
        }
      }
    }"#;
    let plugin_root = Path::new("/opt/plugins/demo");
    let parsed = parse_mcp_config_detailed(raw, "global:plugin:demo", Some(plugin_root))
        .expect("parse http headers");
    assert_eq!(parsed.len(), 1);
    match &parsed[0].config.transport {
        McpTransportKind::StreamableHttp { url, headers } => {
            assert_eq!(url, "https://example.com//opt/plugins/demo/mcp");
            assert_eq!(
                headers.get("X-Plugin-Root").map(String::as_str),
                Some("/opt/plugins/demo/certs/client.pem")
            );
            assert_eq!(
                headers.get("X-Other").map(String::as_str),
                Some("${OTHER_VAR}")
            );
        }
        other => panic!("unexpected transport: {other:?}"),
    }

    // ceil(8 * 10 / 35) == 3 (conservative 3.5 bytes/token vs legacy ceil(8/4) == 2).
    assert_eq!(estimate_tokens("12345678"), 3);
}

#[test]
fn cache_scope_none_and_session_are_omitted_and_orphan_gc_prunes_files_and_health() {
    use std::collections::BTreeSet;

    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("cache");
    let cache = SchemaCache::new(cache_dir.clone(), 3600);

    let srv_mixed = McpServerConfig {
        name: "mixed".to_string(),
        transport: McpTransportKind::Stdio {
            command: "bin".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "global".to_string(),
    };
    let srv_ephemeral = McpServerConfig {
        name: "ephemeral".to_string(),
        transport: McpTransportKind::Stdio {
            command: "bin2".to_string(),
            args: vec![],
            env: BTreeMap::new(),
        },
        source: "global".to_string(),
    };
    let make_tool = |name: &str, scope: Option<CacheScope>| McpToolDescriptor {
        id: format!("mcp:srv:{name}"),
        server_name: "srv".to_string(),
        name: name.to_string(),
        source: "global".to_string(),
        summary: "s".to_string(),
        description: "d".to_string(),
        input_schema: json!({ "type": "object" }),
        tags: vec![],
        estimated_tokens: 10,
        ttl_ms: None,
        cache_scope: scope,
    };

    // Ephemeral-only server does not create a cache file or .index-stamp.
    let none_only = vec![
        make_tool("t_none", Some(CacheScope::None)),
        make_tool("t_sess", Some(CacheScope::Session)),
    ];
    cache
        .store(&srv_ephemeral, &none_only, 1_000)
        .expect("store ephemeral");
    assert_eq!(cache.lookup(&srv_ephemeral, 1_001), CacheLookup::Miss);
    assert!(!cache_dir.join(INDEX_STAMP_FILENAME).exists());

    // Mixed server drops None/Session and keeps Public/Private/unspecified.
    let mixed_tools = vec![
        make_tool("t_pub", Some(CacheScope::Public)),
        make_tool("t_priv", Some(CacheScope::Private)),
        make_tool("t_none", Some(CacheScope::None)),
        make_tool("t_sess", Some(CacheScope::Session)),
        make_tool("t_default", None),
    ];
    cache
        .store(&srv_mixed, &mixed_tools, 1_000)
        .expect("store mixed");
    match cache.lookup(&srv_mixed, 1_001) {
        CacheLookup::Hit(tools) => {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, vec!["t_pub", "t_priv", "t_default"]);
        }
        other => panic!("expected Hit, got {other:?}"),
    }

    // Re-storing srv_mixed with all non-cacheable tools removes stale cache file and updates stamp.
    cache
        .store(&srv_mixed, &none_only, 2_000)
        .expect("store all non-cacheable removes stale file");
    assert_eq!(cache.lookup(&srv_mixed, 2_001), CacheLookup::Miss);
    let stamp = fs::read_to_string(cache_dir.join(INDEX_STAMP_FILENAME)).unwrap();
    assert!(stamp.starts_with("2000000:global:mixed"));

    // Store srv_mixed again, add an orphan <sha>.json, and prune orphans.
    cache
        .store(
            &srv_mixed,
            &[make_tool("t_pub", Some(CacheScope::Public))],
            3_000,
        )
        .expect("re-store mixed");
    let valid_key = cache_entry_key("global", "mixed");
    let orphan_file = cache_dir.join(format!("{}.json", "deadbeef".repeat(8)));
    fs::write(&orphan_file, "{}").unwrap();

    // Also populate health store so `.server-health.json` exists and is preserved by cache GC.
    let health = ServerHealthStore::new(cache_dir.clone());
    assert_eq!(
        health
            .prune_stale_servers(&BTreeSet::from(["mixed".to_string()]))
            .unwrap(),
        0
    );
    health.record_failure("mixed", "err", 3_000, 2, 60).unwrap();
    health
        .record_failure("gone-srv", "err", 3_000, 2, 60)
        .unwrap();

    let valid_keys = BTreeSet::from([valid_key.clone()]);
    let pruned_cache = prune_orphaned_cache_files(&cache_dir, &valid_keys).unwrap();
    assert_eq!(pruned_cache, 1);
    assert!(!orphan_file.exists());
    assert!(cache_dir.join(format!("{valid_key}.json")).is_file());
    assert!(cache_dir.join(INDEX_STAMP_FILENAME).is_file());
    assert!(cache_dir.join(SERVER_HEALTH_FILENAME).is_file());

    let pruned_health = health
        .prune_stale_servers(&BTreeSet::from(["mixed".to_string()]))
        .unwrap();
    assert_eq!(pruned_health, 1);
    let remaining = health.list_unhealthy(3_001);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].server_name, "mixed");

    // Missing cache dir returns 0 cleanly.
    assert_eq!(
        prune_orphaned_cache_files(&tmp.path().join("missing"), &valid_keys).unwrap(),
        0
    );
}

#[test]
fn detects_commands_workflows_nested_hooks_root_rules_mdc_and_manual_glob_rules() {
    let tmp = TempDir::new().unwrap();
    let global = tmp.path().join("global");

    write_file(&global.join("plugins/cmd-wf/commands/deploy.md"), "# Cmd");
    write_file(&global.join("plugins/cmd-wf/workflows/ship.md"), "# Wf");
    write_file(
        &global.join("plugins/cmd-wf/.antigravity-plugin/hooks.json"),
        "{}",
    );
    write_file(&global.join("plugins/cmd-wf/rules.md"), "# Root rules");

    write_file(&global.join("plugins/mdc-only/rules/cursor.mdc"), "rule");

    write_file(
        &global.join("plugins/rule-modes/rules/manual.md"),
        "\u{feff}\n\n---\ntrigger: manual\ndescription: On demand\n---\nHuge manual body\n",
    );
    write_file(
        &global.join("plugins/rule-modes/rules/globbed.md"),
        "---\ntrigger: glob\nglobs: \"*.rs\"\n---\nRust only\n",
    );
    write_file(
        &global.join("plugins/rule-modes/rules/always.md"),
        "---\ntrigger: always_on\n---\nAlways\n",
    );
    write_file(
        &global.join("plugins/rule-modes/rules/plain.md"),
        "# Triggerless\n",
    );

    let caps = scan_plugin_capabilities(&global, &BTreeMap::new()).expect("scan capabilities");
    let cmd_wf = caps.iter().find(|c| c.plugin_name == "cmd-wf").unwrap();
    assert!(cmd_wf.has_commands);
    assert!(cmd_wf.has_workflows);
    assert!(cmd_wf.has_hooks);
    assert!(cmd_wf.has_rules);

    let mdc_only = caps.iter().find(|c| c.plugin_name == "mdc-only").unwrap();
    assert!(mdc_only.has_rules);
    assert!(!mdc_only.has_commands);
    assert!(!mdc_only.has_workflows);

    // `trigger: manual` counts as 0 static bytes in both measure_plugin_rules_* helpers.
    let manual_raw = fs::read_to_string(global.join("plugins/rule-modes/rules/manual.md")).unwrap();
    assert_eq!(
        measure_rule_file_effective_bytes(
            &global.join("plugins/rule-modes/rules/manual.md"),
            &manual_raw
        ),
        (false, 0)
    );
    let files_map = measure_plugin_rules_files(&global, &["rule-modes".to_string()]);
    let rm_files = files_map.get("rule-modes").unwrap();
    assert_eq!(
        rm_files.get("plugins/rule-modes/rules/manual.md").copied(),
        Some(0)
    );
    let bytes_summary = measure_plugin_rules_bytes(&global, &["rule-modes".to_string()]);
    assert_eq!(bytes_summary.len(), 1);
    let expected_sum = rm_files.values().sum::<u64>();
    assert_eq!(bytes_summary[0].2, expected_sum);

    // Only `always_on` and triggerless rules are demotable; `manual` and `glob` are skipped.
    let demote = discover_plugin_rule_demote_targets(&global, &["rule-modes".to_string()], &[]);
    let rels: Vec<&str> = demote.iter().map(|t| t.rel_path.as_str()).collect();
    assert_eq!(
        rels,
        vec![
            "plugins/rule-modes/rules/always.md",
            "plugins/rule-modes/rules/plain.md",
        ]
    );
}
