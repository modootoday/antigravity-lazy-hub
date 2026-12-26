use agy_lazy_contracts::{
    CatalogDiscoveryPort, DiscoveryConfig, ErrorCode, McpServerConfig, McpToolDescriptor,
    McpTransportKind,
};
use agy_lazy_discovery::{
    estimate_tokens, parse_mcp_config, parse_plugins_manifest, parse_skill_markdown,
    parse_skills_manifest, AntigravityDiscovery, CacheLookup, DiscoveryOptions, SchemaCache,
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
fn parses_stdio_and_streamable_http_and_rejects_legacy_server_url() {
    let json = r#"{
      "mcpServers": {
        "github": {
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-github"],
          "env": { "GITHUB_TOKEN": "redacted" }
        },
        "remote": {
          "url": "https://mcp.example.com/mcp",
          "headers": { "Authorization": "Bearer token" }
        }
      }
    }"#;
    let servers = parse_mcp_config(json, "workspace").expect("parse valid mcp_config");
    assert_eq!(servers.len(), 2);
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

    let legacy = r#"{ "mcpServers": { "old": { "serverUrl": "https://old.example.com/sse" } } }"#;
    let err = parse_mcp_config(legacy, "global").expect_err("must reject legacy serverUrl");
    assert_eq!(err.code, ErrorCode::DiscoveryParseError);
    assert!(err.message.contains("serverUrl"));

    let both = r#"{ "mcpServers": { "bad": { "command": "x", "url": "https://x" } } }"#;
    assert_eq!(
        parse_mcp_config(both, "global").unwrap_err().code,
        ErrorCode::DiscoveryParseError
    );

    let neither = r#"{ "mcpServers": { "bad": { "args": [] } } }"#;
    assert_eq!(
        parse_mcp_config(neither, "global").unwrap_err().code,
        ErrorCode::DiscoveryParseError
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
