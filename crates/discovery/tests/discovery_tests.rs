use agy_lazy_contracts::{
    CatalogDiscoveryPort, DiscoveryBundle, DiscoveryConfig, ErrorCode, ManagedInventory,
    McpServerConfig, McpToolDescriptor, McpTransportKind,
};
use agy_lazy_discovery::{
    current_unix_sec, discover_direct_skill_dirs, estimate_tokens, is_official_marketplace,
    is_self_server, merge_inventory, parse_agy_plugin_list_json, parse_mcp_config,
    parse_mcp_config_detailed, parse_plugins_manifest, parse_skill_markdown, parse_skills_manifest,
    read_disabled_plugins_from_config, scan_plugin_capabilities, AntigravityDiscovery, CacheLookup,
    DiscoveryOptions, PluginExternalMeta, SchemaCache, OFFICIAL_MARKETPLACES,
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

    assert_eq!(discover_direct_skill_dirs(root), vec!["alpha", "zeta"]);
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
