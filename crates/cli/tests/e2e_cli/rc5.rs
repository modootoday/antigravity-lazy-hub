//! RC5 Phase 1–3 end-to-end integration tests and latency benchmarks.
//!
//! Covers all RC5 features through the real `agy-lazy` binary (`AGY_LAZY_BIN`):
//! 1. `capabilities_only` official marketplace policy + `auth.json` / `remote_auth.json` / `authProviderType` protection
//! 2. Dangling & live junction/symlink safe vaulting + byte-for-byte restore
//! 3. `lazy_find(include_schema=true)` one-shot + BM25F + KR/EN synonyms + typo + RRF + 200+ item latency
//! 4. Workspace-marker Lua profiles (`Cargo.toml` vs `firebase.json`) + `profile --set` persistence
//! 5. `lazy_call` `OutputGuard` (`select`, `max_result_chars`, offload) + Lua 5.4 `pipeline` batch + sandbox escapes
//! 6. `agy-lazy optimize --dry-run` & `--apply` session-boundary `OptimizationPlan` schema validation
//! 7. Deterministic 3-meta-tool `< 400 tokens` + byte-canonical prefix + `capabilities.tools.listChanged: true`
//! 8. `agy-lazy auth status` (secret-free) & `logout`

use super::{load_schema, AGY_LAZY_BIN, MOCK_ENV_FLAG, MOCK_SPAWN_LOG_ENV};
use agy_lazy_contracts::{McpServerConfig, McpToolDescriptor, McpTransportKind};
use agy_lazy_discovery::SchemaCache;
use chrono::{Duration, Utc};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub fn run_all() {
    test_official_marketplace_capabilities_only_and_auth_protection();
    test_vault_links_live_and_dangling_safe_sync_restore();
    test_lazy_find_include_schema_synonyms_typo_and_latency();
    test_workspace_marker_profiles_detect_and_set();
    test_output_guard_lua_pipeline_and_sandbox_rejection();
    test_optimize_dry_run_and_apply_session_boundary();
    test_meta_tool_budget_canonical_and_list_changed_capability();
    test_auth_status_secret_free_and_logout();
    e2e_rc6_double_sync_preserves_baseline_and_timestamped_history_restore();
    e2e_rc7_global_index_visible_from_different_workspace();
    e2e_rc8_subplugin_skill_vault_audit_and_restore();
    e2e_rc8_index_circuit_breaker_opens_and_force_resets();
    e2e_rc10_rule_demotion_subplugin_mcp_proxy_audit_and_restore();
}

// ---------------------------------------------------------------------------
// Shared local helpers (zero external deps, isolated fake HOME/USERPROFILE)
// ---------------------------------------------------------------------------

fn cmd_with_fake_home(workspace: &Path, config_path: Option<&Path>, fake_home: &Path) -> Command {
    let mut cmd = Command::new(AGY_LAZY_BIN);
    cmd.env("HOME", fake_home)
        .env("USERPROFILE", fake_home)
        .env(
            "AGY_LAZY_TRUST_FILE",
            fake_home.join(".agy-lazy-trust.json"),
        )
        .arg("--workspace")
        .arg(workspace);
    if let Some(cfg) = config_path {
        cmd.arg("--config").arg(cfg);
    }
    cmd
}

fn trust_workspace_with_fake_home(workspace: &Path, fake_home: &Path) {
    let out = cmd_with_fake_home(workspace, None, fake_home)
        .arg("trust")
        .output()
        .expect("trust workspace with fake home");
    assert!(
        out.status.success(),
        "trust workspace failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn spawn_serve(workspace: &Path, config_path: Option<&Path>, fake_home: &Path) -> McpSession {
    let mut child = cmd_with_fake_home(workspace, config_path, fake_home)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agy-lazy serve");
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    McpSession {
        child,
        stdin,
        stdout,
        next_id: 1,
    }
}

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpSession {
    fn send_raw(&mut self, frame: Value) {
        let line = format!("{}\n", serde_json::to_string(&frame).unwrap());
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv_line_and_value(&mut self) -> (String, Value) {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read RPC line");
        assert!(n > 0, "unexpected EOF from agy-lazy serve stdout");
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        let value = serde_json::from_str(&trimmed).expect("strict JSON-RPC NDJSON line");
        (trimmed, value)
    }

    fn request(&mut self, method: &str, params: Value) -> (String, Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        let (raw, resp) = self.recv_line_and_value();
        assert_eq!(resp["id"], json!(id), "mismatched JSON-RPC id");
        (raw, resp)
    }

    fn initialize(&mut self) -> Value {
        let (_, init) = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "rc5-e2e", "version": "0.1.0" }
            }),
        );
        self.send_raw(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        init
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let (_, resp) = self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        );
        resp
    }

    fn finish(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait agy-lazy serve");
        assert!(status.success(), "agy-lazy serve exited with {status}");
    }
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::with_capacity(keys.len());
            for k in keys {
                out.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn write_plugin_skill(plugin_dir: &Path, skill_name: &str, desc: &str, marketplace: Option<&str>) {
    let skill_dir = plugin_dir.join("skills").join(skill_name);
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        format!(
            "---\nname: {skill_name}\ndescription: {desc}\ntags: [\"rc5\"]\n---\n\n# {skill_name}\n{desc}\n"
        ),
    )
    .unwrap();
    if let Some(mp) = marketplace {
        fs::write(
            plugin_dir.join("plugin.json"),
            serde_json::to_vec_pretty(&json!({
                "name": plugin_dir.file_name().unwrap().to_string_lossy(),
                "marketplace": mp
            }))
            .unwrap(),
        )
        .unwrap();
    }
}

fn find_protected<'a>(arr: &'a [Value], name: &str) -> Option<&'a Value> {
    arr.iter().find(|p| p["plugin_name"] == name)
}

fn has_reason(record: &Value, reason: &str) -> bool {
    record["reasons"]
        .as_array()
        .is_some_and(|rs| rs.iter().any(|r| r == reason))
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn create_dir_link(link_path: &Path, target_path: &Path) {
    #[cfg(windows)]
    {
        let target_win = target_path.to_string_lossy().replace('/', "\\");
        let link_win = link_path.to_string_lossy().replace('/', "\\");
        let out = Command::new("cmd")
            .args(["/C", "mklink", "/J", &link_win, &target_win])
            .output()
            .expect("invoke mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target_path, link_path).expect("create symlink");
    }
}

fn read_link_target(link_path: &Path) -> PathBuf {
    fs::read_link(link_path).expect("read_link")
}

fn normalize_path_for_cmp(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let trimmed = stripped.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn write_rc5_mock_server_config(
    agents_dir: &Path,
    server_name: &str,
    spawn_log: &Path,
) -> McpServerConfig {
    let current_exe = std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned();
    let mut env = BTreeMap::new();
    env.insert(MOCK_ENV_FLAG.to_string(), "1".to_string());
    env.insert(
        MOCK_SPAWN_LOG_ENV.to_string(),
        spawn_log.to_string_lossy().into_owned(),
    );
    let mcp_cfg = json!({
        "mcpServers": {
            (server_name): {
                "command": current_exe,
                "args": [],
                "env": {
                    MOCK_ENV_FLAG: "1",
                    MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                }
            }
        }
    });
    fs::write(
        agents_dir.join("mcp_config.json"),
        serde_json::to_vec_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();
    McpServerConfig {
        name: server_name.to_string(),
        transport: McpTransportKind::Stdio {
            command: current_exe,
            args: vec![],
            env,
        },
        source: "workspace".to_string(),
    }
}

// ---------------------------------------------------------------------------
// 1. `capabilities_only` official marketplace + auth_provider protection
// ---------------------------------------------------------------------------

fn test_official_marketplace_capabilities_only_and_auth_protection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let global_root = fake_home.join(".gemini").join("config");
    let plugins_dir = global_root.join("plugins");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(&plugins_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    // Pure-skill official plugin (no hooks/rules/agents/auth/MCP)
    write_plugin_skill(
        &plugins_dir.join("official-pure-skill"),
        "pure-doc-helper",
        "Pure skill plugin from official marketplace.",
        Some("antigravity-plugins-official"),
    );

    // Official plugin with auth.json
    let auth_json_plugin = plugins_dir.join("official-auth-json");
    write_plugin_skill(
        &auth_json_plugin,
        "auth-json-skill",
        "Official plugin carrying auth.json.",
        Some("antigravity-plugins-official"),
    );
    fs::write(
        auth_json_plugin.join("auth.json"),
        serde_json::to_vec_pretty(&json!({
            "providers": {
                "google-oauth": { "token": "redacted-dummy" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Official plugin with remote_auth.json
    let remote_auth_plugin = plugins_dir.join("official-remote-auth");
    write_plugin_skill(
        &remote_auth_plugin,
        "remote-auth-skill",
        "Official plugin carrying remote_auth.json.",
        Some("antigravity-plugins-official"),
    );
    fs::write(
        remote_auth_plugin.join("remote_auth.json"),
        serde_json::to_vec_pretty(&json!({
            "providers": {
                "github-oauth": { "token": "redacted-dummy" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Official plugin with mcp_config.json containing authProviderType
    let mcp_auth_plugin = plugins_dir.join("official-mcp-auth-provider");
    write_plugin_skill(
        &mcp_auth_plugin,
        "mcp-auth-skill",
        "Official plugin carrying authProviderType in mcp_config.json.",
        Some("antigravity-plugins-official"),
    );
    fs::write(
        mcp_auth_plugin.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "vendor-auth-srv": {
                    "command": "node",
                    "args": ["index.js"],
                    "authProviderType": "google_credentials"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::write(global_root.join("config.json"), "{}\n").unwrap();
    fs::write(global_root.join("mcp_config.json"), "{\"mcpServers\":{}}\n").unwrap();
    let root_str = global_root.to_string_lossy().into_owned();

    // Default policy = capabilities_only
    let cfg_default = config_dir.join("config_default.toml");
    trust_workspace_with_fake_home(&workspace, &fake_home);
    fs::write(
        &cfg_default,
        r#"
schema_version = 1

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[adapter.protection]
official_marketplace_policy = "capabilities_only"
"#,
    )
    .unwrap();

    let out_cap = cmd_with_fake_home(&workspace, Some(&cfg_default), &fake_home)
        .args([
            "sync",
            "--dry-run",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("run sync --dry-run capabilities_only");
    assert!(
        out_cap.status.success(),
        "capabilities_only dry-run failed: {}",
        String::from_utf8_lossy(&out_cap.stderr)
    );
    let report_cap: Value = serde_json::from_slice(&out_cap.stdout).unwrap();
    let disable_cap = report_cap["would_disable_plugins"].as_array().unwrap();
    let protected_cap = report_cap["protected_plugins"].as_array().unwrap();

    assert!(
        disable_cap.iter().any(|p| p == "official-pure-skill"),
        "pure-skill official plugin must be disabled under capabilities_only: {report_cap}"
    );
    for expected_auth in [
        "official-auth-json",
        "official-remote-auth",
        "official-mcp-auth-provider",
    ] {
        let rec = find_protected(protected_cap, expected_auth)
            .unwrap_or_else(|| panic!("{expected_auth} must be protected: {report_cap}"));
        assert!(
            has_reason(rec, "auth_provider"),
            "{expected_auth} must record auth_provider reason: {rec}"
        );
        assert!(
            !disable_cap.iter().any(|p| p == expected_auth),
            "{expected_auth} must not be disabled"
        );
    }

    // Policy = all -> pure-skill official plugin IS kept with official_marketplace
    let cfg_all = config_dir.join("config_all.toml");
    fs::write(
        &cfg_all,
        r#"
schema_version = 1

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[adapter.protection]
official_marketplace_policy = "all"
"#,
    )
    .unwrap();

    let out_all = cmd_with_fake_home(&workspace, Some(&cfg_all), &fake_home)
        .args([
            "sync",
            "--dry-run",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("run sync --dry-run all");
    assert!(
        out_all.status.success(),
        "all policy dry-run failed: {}",
        String::from_utf8_lossy(&out_all.stderr)
    );
    let report_all: Value = serde_json::from_slice(&out_all.stdout).unwrap();
    let disable_all = report_all["would_disable_plugins"].as_array().unwrap();
    let protected_all = report_all["protected_plugins"].as_array().unwrap();

    assert!(
        !disable_all.iter().any(|p| p == "official-pure-skill"),
        "pure-skill official plugin must be kept under official_marketplace_policy=all"
    );
    let pure_rec = find_protected(protected_all, "official-pure-skill")
        .expect("official-pure-skill must be in protected_plugins under all");
    assert!(has_reason(pure_rec, "official_marketplace"));
}

// ---------------------------------------------------------------------------
// 2. Dangling & live junction/symlink safe vaulting + byte-for-byte restore
// ---------------------------------------------------------------------------

fn test_vault_links_live_and_dangling_safe_sync_restore() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let global_root = fake_home.join(".gemini").join("config");
    let skills_dir = global_root.join("skills");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(global_root.join("config.json"), "{}\n").unwrap();
    fs::write(global_root.join("mcp_config.json"), "{\"mcpServers\":{}}\n").unwrap();

    let live_target = tmp.path().join("live_skill_target");
    fs::create_dir_all(&live_target).unwrap();
    let sentinel_path = live_target.join("sentinel.txt");
    let sentinel_bytes = b"KEEP-ME-UNTOUCHED-100%-BYTES\n".to_vec();
    fs::write(&sentinel_path, &sentinel_bytes).unwrap();
    fs::write(
        live_target.join("SKILL.md"),
        "---\nname: live-linked\ndescription: Live linked skill target.\n---\n# Live\n",
    )
    .unwrap();

    let dangling_target = tmp.path().join("nonexistent_dangling_target");
    let live_link = skills_dir.join("live-link");
    let dangling_link = skills_dir.join("dangling-link");
    create_dir_link(&live_link, &live_target);
    create_dir_link(&dangling_link, &dangling_target);

    let orig_live_target_norm = normalize_path_for_cmp(&read_link_target(&live_link));
    let orig_dangling_target_norm = normalize_path_for_cmp(&read_link_target(&dangling_link));

    let cfg_path = config_dir.join("config.toml");
    trust_workspace_with_fake_home(&workspace, &fake_home);
    fs::write(
        &cfg_path,
        r#"
schema_version = 1

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[adapter.protection]
vault_links = true
vault_direct_skills = true
"#,
    )
    .unwrap();

    let root_str = global_root.to_string_lossy().into_owned();
    let sync_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["sync", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run global sync");
    assert!(
        sync_out.status.success(),
        "vault link sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    let snapshot_path = global_root
        .join(".agy-lazy")
        .join("snapshots")
        .join("snapshot.json");
    let snapshot: Value = serde_json::from_slice(&fs::read(&snapshot_path).unwrap()).unwrap();
    let snap_schema = load_schema("snapshot.schema.json");
    let snap_validator =
        jsonschema::draft202012::new(&snap_schema).expect("compile snapshot schema");
    assert!(
        snap_validator.is_valid(&snapshot),
        "snapshot.json failed Draft 2020-12 validation: {snapshot}"
    );

    let vault_links = snapshot["vault_links"]
        .as_array()
        .expect("vault_links array");
    assert_eq!(
        vault_links.len(),
        2,
        "expected 2 vaulted links: {vault_links:?}"
    );
    assert!(vault_links
        .iter()
        .any(|l| l["relative_path"] == "skills/live-link"));
    assert!(vault_links
        .iter()
        .any(|l| l["relative_path"] == "skills/dangling-link"));

    // Both links removed from skills/, sentinel file 100% untouched!
    assert!(
        fs::symlink_metadata(&live_link).is_err(),
        "live link must be removed from skills/ after sync"
    );
    assert!(
        fs::symlink_metadata(&dangling_link).is_err(),
        "dangling link must be removed from skills/ after sync"
    );
    assert_eq!(
        fs::read(&sentinel_path).unwrap(),
        sentinel_bytes,
        "target sentinel file must be 100% untouched after sync"
    );

    // Restore both links byte-for-byte
    let restore_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["restore", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run global restore");
    assert!(
        restore_out.status.success(),
        "vault link restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );

    assert!(fs::symlink_metadata(&live_link).is_ok());
    assert!(fs::symlink_metadata(&dangling_link).is_ok());
    assert_eq!(
        normalize_path_for_cmp(&read_link_target(&live_link)),
        orig_live_target_norm
    );
    assert_eq!(
        normalize_path_for_cmp(&read_link_target(&dangling_link)),
        orig_dangling_target_norm
    );
    assert_eq!(fs::read(&sentinel_path).unwrap(), sentinel_bytes);
}

// ---------------------------------------------------------------------------
// 3. `lazy_find(include_schema=true)` + BM25F + KR/EN synonyms + typo + 200+ item latency
// ---------------------------------------------------------------------------

fn test_lazy_find_include_schema_synonyms_typo_and_latency() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let agents_dir = workspace.join(".agents");
    let config_dir = workspace.join(".agy-lazy");
    let cache_dir = config_dir.join("cache");
    let spawn_log = workspace.join("find_bench_spawns.log");
    fs::create_dir_all(&agents_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    trust_workspace_with_fake_home(&workspace, &fake_home);

    let server = write_rc5_mock_server_config(&agents_dir, "bench-srv", &spawn_log);
    let mut tools = Vec::with_capacity(205);
    tools.push(McpToolDescriptor {
        id: "mcp:bench-srv:deploy_release".to_string(),
        server_name: "bench-srv".to_string(),
        name: "deploy_release".to_string(),
        source: "bench-srv".to_string(),
        summary: "Deploy a versioned release artifact to staging or production.".to_string(),
        description: "Deploy a versioned release artifact to staging or production.".to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["service", "version"],
            "properties": {
                "service": { "type": "string", "description": "Service name", "examples": ["api"] },
                "version": { "type": "string", "description": "SemVer tag" }
            },
            "example": { "service": "api", "version": "1.2.3" }
        }),
        tags: vec!["ops".to_string(), "deploy".to_string()],
        estimated_tokens: 80,
        ttl_ms: None,
        cache_scope: None,
    });
    tools.push(McpToolDescriptor {
        id: "mcp:bench-srv:calendar_events".to_string(),
        server_name: "bench-srv".to_string(),
        name: "calendar_events".to_string(),
        source: "bench-srv".to_string(),
        summary: "List upcoming calendar events and schedule meetings.".to_string(),
        description: "List upcoming calendar events and schedule meetings.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "range": { "type": "string" }
            }
        }),
        tags: vec!["productivity".to_string(), "calendar".to_string()],
        estimated_tokens: 60,
        ttl_ms: None,
        cache_scope: None,
    });
    for i in 0..203 {
        let name = format!("synthetic_tool_{i:03}");
        let desc =
            format!("Synthetic catalog utility number {i} for retrieval latency benchmarking.");
        tools.push(McpToolDescriptor {
            id: format!("mcp:bench-srv:{name}"),
            server_name: "bench-srv".to_string(),
            name,
            source: "bench-srv".to_string(),
            summary: desc.clone(),
            description: desc,
            input_schema: json!({
                "type": "object",
                "properties": { "idx": { "type": "integer" } }
            }),
            tags: vec!["bench".to_string(), format!("bucket-{}", i % 7)],
            estimated_tokens: 40,
            ttl_ms: None,
            cache_scope: None,
        });
    }

    let cache = SchemaCache::new(cache_dir, 3600);
    cache.store(&server, &tools, now_unix_sec()).unwrap();

    let cfg_path = config_dir.join("config.toml");
    fs::write(
        &cfg_path,
        r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = false
schema_cache_ttl_sec = 3600
"#,
    )
    .unwrap();

    let mut session = spawn_serve(&workspace, Some(&cfg_path), &fake_home);
    session.initialize();

    // 1. Korean synonym query ("배포") + include_schema=true one-shot
    let t_kr = Instant::now();
    let kr_resp = session.call_tool(
        "lazy_find",
        json!({ "query": "배포", "limit": 5, "include_schema": true }),
    );
    let kr_ms = t_kr.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(kr_resp["result"]["isError"], json!(false));
    let kr_items = kr_resp["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    let deploy_hit = kr_items
        .iter()
        .find(|i| i["id"] == "mcp:bench-srv:deploy_release")
        .unwrap_or_else(|| panic!("expected deploy_release for KR query '배포': {kr_items:?}"));
    let schema_obj = deploy_hit["input_schema"]
        .as_object()
        .expect("include_schema=true must populate input_schema");
    let schema_str = serde_json::to_string(schema_obj).unwrap();
    assert!(schema_str.contains("service"));
    assert!(!schema_str.contains("examples"));
    assert!(!schema_str.contains("\"example\""));

    // 2. Typo query ("calender") without include_schema
    let t_typo = Instant::now();
    let typo_resp = session.call_tool(
        "lazy_find",
        json!({ "query": "calender", "limit": 5, "include_schema": false }),
    );
    let typo_ms = t_typo.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(typo_resp["result"]["isError"], json!(false));
    let typo_items = typo_resp["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    let cal_hit = typo_items
        .iter()
        .find(|i| i["id"] == "mcp:bench-srv:calendar_events")
        .unwrap_or_else(|| panic!("expected calendar_events for typo 'calender': {typo_items:?}"));
    assert!(
        cal_hit.get("input_schema").is_none(),
        "include_schema=false must omit input_schema"
    );

    // 3. Steady-state 205-item warm search latency benchmark (median of 5 queries)
    let mut samples_ms = Vec::with_capacity(5);
    for q in [
        "deploy release",
        "calendar schedule",
        "배포",
        "calender",
        "synthetic utility bucket",
    ] {
        let start = Instant::now();
        let resp = session.call_tool("lazy_find", json!({ "query": q, "limit": 5 }));
        samples_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(resp["result"]["isError"], json!(false));
    }
    samples_ms.sort_by(f64::total_cmp);
    let median_ms = samples_ms[2];
    eprintln!(
        "RC5_SEARCH_BENCH={}",
        json!({
            "catalog_items": tools.len(),
            "kr_synonym_ms": format!("{kr_ms:.2}"),
            "typo_query_ms": format!("{typo_ms:.2}"),
            "warm_median_ms": format!("{median_ms:.2}"),
            "samples_ms": samples_ms.iter().map(|v| format!("{v:.2}")).collect::<Vec<_>>()
        })
    );
    assert!(
        median_ms < 50.0,
        "205-item lazy_find warm median IPC latency {median_ms:.2}ms >= 50ms"
    );

    assert!(
        !spawn_log.exists(),
        "lazy_find over cached 205 items must spawn 0 downstream MCP servers"
    );
    session.finish();
}

// ---------------------------------------------------------------------------
// 4. Workspace-marker Lua profiles (`Cargo.toml` vs `firebase.json` + `--set`)
// ---------------------------------------------------------------------------

fn test_workspace_marker_profiles_detect_and_set() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let rust_ws = tmp.path().join("rust-ws");
    let fb_ws = tmp.path().join("fb-ws");
    fs::create_dir_all(&rust_ws).unwrap();
    fs::create_dir_all(&fb_ws).unwrap();

    fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(fb_ws.join("firebase.json"), "{}\n").unwrap();

    let out_rust = cmd_with_fake_home(&rust_ws, None, &fake_home)
        .args(["profile", "--detect"])
        .output()
        .expect("profile --detect rust");
    assert!(out_rust.status.success());
    let rust_doc: Value = serde_json::from_slice(&out_rust.stdout).unwrap();
    assert_eq!(rust_doc["resolved_profile"], json!("rust-core"));
    assert!(rust_doc["detected_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "rust-core"));

    let out_fb = cmd_with_fake_home(&fb_ws, None, &fake_home)
        .args(["profile", "--detect"])
        .output()
        .expect("profile --detect firebase");
    assert!(out_fb.status.success());
    let fb_doc: Value = serde_json::from_slice(&out_fb.stdout).unwrap();
    assert_eq!(fb_doc["resolved_profile"], json!("firebase-app"));
    assert!(fb_doc["detected_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "firebase-app"));

    // Persist active_profile = design and confirm via subsequent --detect
    let out_set = cmd_with_fake_home(&rust_ws, None, &fake_home)
        .args(["profile", "--set", "design"])
        .output()
        .expect("profile --set design");
    assert!(
        out_set.status.success(),
        "profile --set failed: {}",
        String::from_utf8_lossy(&out_set.stderr)
    );
    let set_doc: Value = serde_json::from_slice(&out_set.stdout).unwrap();
    assert_eq!(set_doc["active_profile"], json!("design"));
    assert!(rust_ws.join(".agy-lazy").join("config.toml").is_file());

    let out_after = cmd_with_fake_home(&rust_ws, None, &fake_home)
        .args(["profile", "--detect"])
        .output()
        .expect("profile --detect after set");
    assert!(out_after.status.success());
    let after_doc: Value = serde_json::from_slice(&out_after.stdout).unwrap();
    assert_eq!(after_doc["configured_profile"], json!("design"));
    assert_eq!(after_doc["resolved_profile"], json!("design"));
}

// ---------------------------------------------------------------------------
// 5. `OutputGuard` (`select`, offload) + Lua 5.4 `pipeline` + sandbox escapes
// ---------------------------------------------------------------------------

fn test_output_guard_lua_pipeline_and_sandbox_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let agents_dir = workspace.join(".agents");
    let config_dir = workspace.join(".agy-lazy");
    let cache_dir = config_dir.join("cache");
    let spawn_log = workspace.join("rc5_call_spawns.log");
    fs::create_dir_all(&agents_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    trust_workspace_with_fake_home(&workspace, &fake_home);

    let server = write_rc5_mock_server_config(&agents_dir, "rc5-mock", &spawn_log);
    let tools = vec![
        McpToolDescriptor {
            id: "mcp:rc5-mock:rc5_items".to_string(),
            server_name: "rc5-mock".to_string(),
            name: "rc5_items".to_string(),
            source: "rc5-mock".to_string(),
            summary: "Return structured items array for select and pipeline tests.".to_string(),
            description: "Return structured items array for select and pipeline tests.".to_string(),
            input_schema: json!({ "type": "object" }),
            tags: vec!["rc5".to_string()],
            estimated_tokens: 30,
            ttl_ms: None,
            cache_scope: None,
        },
        McpToolDescriptor {
            id: "mcp:rc5-mock:rc5_large".to_string(),
            server_name: "rc5-mock".to_string(),
            name: "rc5_large".to_string(),
            source: "rc5-mock".to_string(),
            summary: "Return oversized JSON payload to trigger OutputGuard offloading.".to_string(),
            description: "Return oversized JSON payload to trigger OutputGuard offloading."
                .to_string(),
            input_schema: json!({ "type": "object" }),
            tags: vec!["rc5".to_string()],
            estimated_tokens: 30,
            ttl_ms: None,
            cache_scope: None,
        },
    ];
    let cache = SchemaCache::new(cache_dir, 3600);
    cache.store(&server, &tools, now_unix_sec()).unwrap();

    let cfg_path = config_dir.join("config.toml");
    fs::write(
        &cfg_path,
        r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = false
schema_cache_ttl_sec = 3600

[lua_policy]
enabled = true
instruction_limit = 50000
memory_limit_bytes = 4194304

[mcp_proxy]
idle_timeout_sec = 300
call_timeout_ms = 10000
max_concurrent_servers = 2
"#,
    )
    .unwrap();

    let mut session = spawn_serve(&workspace, Some(&cfg_path), &fake_home);
    session.initialize();

    // 5a. OutputGuard select dot-path projection (`structuredContent.items[].id`)
    let sel_resp = session.call_tool(
        "lazy_call",
        json!({
            "id": "mcp:rc5-mock:rc5_items",
            "arguments": { "tag": "proj" },
            "select": ["structuredContent.items[].id"]
        }),
    );
    assert_eq!(sel_resp["result"]["isError"], json!(false));
    let sel_body = &sel_resp["result"]["structuredContent"];
    assert_eq!(sel_body["ok"], json!(true));
    assert_eq!(
        sel_body["content"],
        json!({
            "structuredContent": {
                "items": [{ "id": "a" }, { "id": "b" }, { "id": "c" }]
            }
        })
    );
    assert_ne!(sel_body["truncated"], json!(true));

    // 5b. OutputGuard oversized payload -> truncated: true + offloaded_path containing full JSON
    let large_resp = session.call_tool(
        "lazy_call",
        json!({
            "id": "mcp:rc5-mock:rc5_large",
            "arguments": {},
            "max_result_chars": 256
        }),
    );
    assert_eq!(large_resp["result"]["isError"], json!(false));
    let large_body = &large_resp["result"]["structuredContent"];
    assert_eq!(large_body["ok"], json!(true));
    assert_eq!(large_body["truncated"], json!(true));
    assert!(large_body["original_chars"].as_u64().unwrap() > 256);
    let offload_path = large_body["offloaded_path"]
        .as_str()
        .expect("offloaded_path must be present");
    let offloaded_raw = fs::read_to_string(offload_path).expect("offloaded file must exist");
    let offloaded_json: Value = serde_json::from_str(&offloaded_raw).expect("valid offloaded JSON");
    assert_eq!(
        offloaded_json["structuredContent"]["records"]
            .as_array()
            .unwrap()
            .len(),
        60,
        "offloaded JSON file must contain the complete un-truncated payload"
    );

    // 5c. Sandboxed Lua 5.4 pipeline batch calling mock tool twice and aggregating
    let pipe_script = r#"
local r1 = call("mcp:rc5-mock:rc5_items", { tag = "first" })
local r2 = call("mcp:rc5-mock:rc5_items", { tag = "second" })
local s1 = r1.structuredContent
local s2 = r2.structuredContent
local total = 0
local ids = {}
for _, item in ipairs(s1.items) do
  total = total + item.val
  table.insert(ids, "1:" .. item.id)
end
for _, item in ipairs(s2.items) do
  total = total + item.val
  table.insert(ids, "2:" .. item.id)
end
return {
  tags = { s1.tag, s2.tag },
  total_val = total,
  count = #ids,
  ids = ids
}
"#;
    let pipe_resp = session.call_tool("lazy_call", json!({ "pipeline": pipe_script }));
    assert_eq!(
        pipe_resp["result"]["isError"],
        json!(false),
        "pipeline failed: {pipe_resp}"
    );
    let pipe_body = &pipe_resp["result"]["structuredContent"];
    assert_eq!(pipe_body["ok"], json!(true));
    assert_eq!(pipe_body["content"]["total_val"], json!(120));
    assert_eq!(pipe_body["content"]["count"], json!(6));
    assert_eq!(pipe_body["content"]["tags"], json!(["first", "second"]));

    // 5d. Malicious Lua pipelines rejected with AGY_LAZY_POLICY_SANDBOX_ERROR
    for (label, bad_script) in [
        ("os.execute", "return os.execute('echo pwned')"),
        ("io.open", "return io.open('secret.txt', 'r')"),
        ("infinite_loop", "while true do end"),
    ] {
        let bad_resp = session.call_tool("lazy_call", json!({ "pipeline": bad_script }));
        assert_eq!(
            bad_resp["result"]["isError"],
            json!(true),
            "{label} must be rejected: {bad_resp}"
        );
        let bad_body = &bad_resp["result"]["structuredContent"];
        assert_eq!(bad_body["ok"], json!(false));
        assert_eq!(
            bad_body["error"]["code"],
            json!("AGY_LAZY_POLICY_SANDBOX_ERROR"),
            "{label} must return AGY_LAZY_POLICY_SANDBOX_ERROR: {bad_body}"
        );
    }

    session.finish();
}

// ---------------------------------------------------------------------------
// 6. `agy-lazy optimize --dry-run` & `--apply`
// ---------------------------------------------------------------------------

fn test_optimize_dry_run_and_apply_session_boundary() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let agents_dir = workspace.join(".agents");
    let skills_dir = agents_dir.join("skills");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    for (name, desc) in [
        ("idle-pinned", "Pinned skill with zero recent usage."),
        (
            "hot-lazy",
            "Lazy skill called frequently across recent days.",
        ),
    ] {
        let d = skills_dir.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: {desc}\n---\n# {name}\n{desc}\n"),
        )
        .unwrap();
    }

    let cfg_path = config_dir.join("config.toml");
    let orig_cfg = r#"schema_version = 1

[pinning]
default_tier = "lazy"
pinned = ["skill:idle-pinned"]
excluded = []
max_pinned_tokens = 2000
max_meta_tool_tokens = 400

[telemetry]
enabled = true
baseline_turns = 5
min_net_savings_ratio = 0.3
promote_after_searches = 3
decay_half_life_days = 7.0
demote_after_idle_days = 14.0
promote_score_threshold = 3.0
"#;
    fs::write(&cfg_path, orig_cfg).unwrap();

    // Seed telemetry spanning 16 days: idle-pinned used 16 days ago; hot-lazy called 6 times today.
    let now = Utc::now();
    let mut lines = Vec::new();
    lines.push(
        serde_json::to_string(&json!({
            "event": "call",
            "timestamp": (now - Duration::days(16)).to_rfc3339(),
            "id": "skill:idle-pinned",
            "latency_ms": 5,
            "spawned_cold": false,
            "ok": true
        }))
        .unwrap(),
    );
    for i in 0..6 {
        lines.push(
            serde_json::to_string(&json!({
                "event": "call",
                "timestamp": (now - Duration::hours(i)).to_rfc3339(),
                "id": "skill:hot-lazy",
                "latency_ms": 4,
                "spawned_cold": false,
                "ok": true
            }))
            .unwrap(),
        );
    }
    fs::write(
        config_dir.join("telemetry.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    let opt_schema = load_schema("optimization-plan.schema.json");
    let validator =
        jsonschema::draft202012::new(&opt_schema).expect("compile optimization-plan schema");

    // 6a. --dry-run validates against schema and performs ZERO config mutation
    let dry_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args([
            "optimize",
            "--scope",
            "workspace",
            "--demote-explicit",
            "--dry-run",
        ])
        .output()
        .expect("run optimize --dry-run");
    assert!(
        dry_out.status.success(),
        "optimize --dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let plan: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert!(
        validator.is_valid(&plan),
        "OptimizationPlan failed Draft 2020-12 schema: {plan}"
    );
    assert_eq!(plan["apply_timing"], json!("session_boundary"));
    let recs = plan["recommendations"].as_array().unwrap();
    assert!(recs
        .iter()
        .any(|r| r["id"] == "skill:idle-pinned" && r["action"] == "demote"));
    assert!(recs
        .iter()
        .any(|r| r["id"] == "skill:hot-lazy" && r["action"] == "promote"));
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        orig_cfg,
        "optimize --dry-run must NOT mutate config.toml"
    );

    // 6b. --apply updates pinning.pinned atomically for the next session
    let apply_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args([
            "optimize",
            "--scope",
            "workspace",
            "--demote-explicit",
            "--apply",
        ])
        .output()
        .expect("run optimize --apply");
    assert!(
        apply_out.status.success(),
        "optimize --apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let updated_cfg = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        updated_cfg.contains("skill:hot-lazy"),
        "expected hot-lazy promoted in config.toml: {updated_cfg}"
    );
    assert!(
        !updated_cfg.contains("skill:idle-pinned"),
        "expected idle-pinned demoted from config.toml: {updated_cfg}"
    );
}

// ---------------------------------------------------------------------------
// 7. Deterministic 3-meta-tool < 400 tokens + byte-canonical + listChanged
// ---------------------------------------------------------------------------

fn test_meta_tool_budget_canonical_and_list_changed_capability() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();

    let mut session = spawn_serve(&workspace, None, &fake_home);
    let init = session.initialize();
    assert_eq!(
        init["result"]["capabilities"]["tools"]["listChanged"],
        json!(true),
        "initialize must advertise capabilities.tools.listChanged = true: {init}"
    );

    let (raw_list, list_resp) = session.request("tools/list", json!({}));
    let canonical_raw = serde_json::to_string(&canonicalize_json(&list_resp)).unwrap();
    assert_eq!(
        raw_list, canonical_raw,
        "tools/list response must be byte-canonical sorted JSON"
    );

    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["lazy_find", "lazy_inspect", "lazy_call"]);

    let tools_json = serde_json::to_string(tools).unwrap();
    let tokens_bytes = (tools_json.len() as f64 / 3.5).ceil() as u64;
    let tokens_chars = (tools_json.chars().count() as f64 / 3.5).ceil() as u64;
    assert!(tokens_bytes < 400, "tokens_bytes={tokens_bytes} >= 400");
    assert!(tokens_chars < 400, "tokens_chars={tokens_chars} >= 400");
    eprintln!(
        "RC5_META_TOOL_BUDGET={}",
        json!({
            "tool_count": tools.len(),
            "bytes": tools_json.len(),
            "tokens_bytes_div_3_5": tokens_bytes,
            "tokens_chars_div_3_5": tokens_chars
        })
    );

    session.finish();
}

// ---------------------------------------------------------------------------
// 8. `agy-lazy auth status` (secret-free) & `logout`
// ---------------------------------------------------------------------------

fn test_auth_status_secret_free_and_logout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let auth_dir = fake_home
        .join(".gemini")
        .join("config")
        .join(".agy-lazy")
        .join("auth");
    fs::create_dir_all(&workspace).unwrap();

    // 8a. Empty auth dir -> []
    let empty_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["auth", "status"])
        .output()
        .expect("run auth status empty");
    assert!(
        empty_out.status.success(),
        "auth status empty failed: {}",
        String::from_utf8_lossy(&empty_out.stderr)
    );
    let empty_arr: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_arr, json!([]));

    // 8b. Seed mock StoredToken file containing secrets; assert status is 100% secret-free
    fs::create_dir_all(&auth_dir).unwrap();
    let secret_access = "SUPER_SECRET_ACCESS_TOKEN_RC5_999";
    let secret_refresh = "SUPER_SECRET_REFRESH_TOKEN_RC5_888";
    let token_path = auth_dir.join("remote-demo.json");
    fs::write(
        &token_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_name": "remote-demo",
            "issuer": "https://auth.example.com",
            "resource": "https://mcp.example.com/mcp",
            "token_endpoint": "https://auth.example.com/token",
            "client_id": "demo-client",
            "access_token": secret_access,
            "token_type": "Bearer",
            "refresh_token": secret_refresh,
            "scope": "mcp:read mcp:write",
            "expires_at": (Utc::now() + Duration::hours(1)).to_rfc3339()
        }))
        .unwrap(),
    )
    .unwrap();

    let status_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["auth", "status"])
        .output()
        .expect("run auth status populated");
    assert!(
        status_out.status.success(),
        "auth status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&status_out.stdout);
    let stderr_str = String::from_utf8_lossy(&status_out.stderr);
    assert!(!stdout_str.contains(secret_access));
    assert!(!stdout_str.contains(secret_refresh));
    assert!(!stdout_str.contains("\"access_token\""));
    assert!(!stdout_str.contains("\"refresh_token\""));
    assert!(!stderr_str.contains(secret_access));
    assert!(!stderr_str.contains(secret_refresh));

    let statuses: Value = serde_json::from_str(&stdout_str).unwrap();
    let arr = statuses.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["server_name"], json!("remote-demo"));
    assert_eq!(arr[0]["authenticated"], json!(true));
    assert_eq!(arr[0]["has_refresh_token"], json!(true));

    // 8c. Logout deletes token file and subsequent status returns []
    let logout_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["auth", "logout", "remote-demo"])
        .output()
        .expect("run auth logout");
    assert!(logout_out.status.success());
    let logout_json: Value = serde_json::from_slice(&logout_out.stdout).unwrap();
    assert_eq!(logout_json["server_name"], json!("remote-demo"));
    assert_eq!(logout_json["removed"], json!(true));
    assert!(!token_path.exists());

    let after_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["auth", "status"])
        .output()
        .expect("run auth status after logout");
    assert!(after_out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&after_out.stdout).unwrap(),
        json!([])
    );

    let logout_again = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["auth", "logout", "remote-demo"])
        .output()
        .expect("run auth logout idempotent");
    assert!(logout_again.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&logout_again.stdout).unwrap()["removed"],
        json!(false)
    );
}

fn e2e_rc6_double_sync_preserves_baseline_and_timestamped_history_restore() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("workspace");
    let fake_home = tmp.path().join("home");
    let global_root = fake_home.join(".gemini").join("config");
    let skills_dir = global_root.join("skills");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(skills_dir.join("alpha")).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    let orig_mcp = b"{\"mcpServers\":{\"orig-srv\":{\"command\":\"node\",\"args\":[\"a.js\"]}}}\n";
    let orig_cfg = b"{\"plugins\":{\"demo-a\":{\"enabled\":true}}}\n";
    let orig_alpha = b"---\nname: alpha\ndescription: First vaulted skill.\n---\n# Alpha\n";
    fs::write(global_root.join("mcp_config.json"), orig_mcp).unwrap();
    fs::write(global_root.join("config.json"), orig_cfg).unwrap();
    fs::write(skills_dir.join("alpha").join("SKILL.md"), orig_alpha).unwrap();

    let cfg_path = config_dir.join("config.toml");
    trust_workspace_with_fake_home(&workspace, &fake_home);
    fs::write(
        &cfg_path,
        r#"
schema_version = 1

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[adapter.protection]
vault_direct_skills = true
vault_links = true
"#,
    )
    .unwrap();

    let root_str = global_root.to_string_lossy().into_owned();

    // Sync #1 vaults alpha.
    let sync1 = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["sync", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run sync #1");
    assert!(
        sync1.status.success(),
        "sync #1 failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    let m1: Value = serde_json::from_slice(&sync1.stdout).unwrap();
    assert_eq!(m1["version"], json!(2));
    let snap_id_1 = m1["snapshot_id"].as_str().unwrap().to_string();

    std::thread::sleep(std::time::Duration::from_millis(15));

    // Add beta between syncs.
    fs::create_dir_all(skills_dir.join("beta")).unwrap();
    let orig_beta = b"---\nname: beta\ndescription: Second vaulted skill.\n---\n# Beta\n";
    fs::write(skills_dir.join("beta").join("SKILL.md"), orig_beta).unwrap();

    // Sync #2 preserves baseline & merges beta into snapshot + inventory.
    let sync2 = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["sync", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run sync #2");
    assert!(
        sync2.status.success(),
        "sync #2 failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );
    let m2: Value = serde_json::from_slice(&sync2.stdout).unwrap();
    assert_eq!(m2["snapshot_id"], json!(snap_id_1));
    assert_eq!(m2["created_at"], m1["created_at"]);
    assert_eq!(m2["vault_entries"].as_array().unwrap().len(), 2);

    // Validate snapshot.json against Draft 2020-12 schema v2.
    let snap_schema = load_schema("snapshot.schema.json");
    let snap_validator =
        jsonschema::draft202012::new(&snap_schema).expect("compile snapshot schema");
    assert!(
        snap_validator.is_valid(&m2),
        "snapshot.json v2 failed Draft 2020-12 validation: {m2}"
    );

    // `restore --list` exposes 2 immutable timestamped checkpoints.
    let list_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args([
            "restore",
            "--scope",
            "global",
            "--config-root",
            &root_str,
            "--list",
        ])
        .output()
        .expect("run restore --list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);

    // Both vaulted skills remain searchable.
    let find_alpha = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["find", "alpha", "--kind", "skill"])
        .output()
        .expect("find alpha");
    assert!(find_alpha.status.success());
    assert!(String::from_utf8_lossy(&find_alpha.stdout).contains("skill:alpha"));

    let find_beta = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["find", "beta", "--kind", "skill"])
        .output()
        .expect("find beta");
    assert!(find_beta.status.success());
    assert!(String::from_utf8_lossy(&find_beta.stdout).contains("skill:beta"));

    // Restore restores pre-first-sync originals and both vaulted skills bit-for-bit.
    let restore_out = cmd_with_fake_home(&workspace, Some(&cfg_path), &fake_home)
        .args(["restore", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run restore");
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert_eq!(
        fs::read(global_root.join("mcp_config.json")).unwrap(),
        orig_mcp
    );
    assert_eq!(fs::read(global_root.join("config.json")).unwrap(), orig_cfg);
    assert!(!global_root.join("skills.json").exists());
    assert_eq!(
        fs::read(skills_dir.join("alpha").join("SKILL.md")).unwrap(),
        orig_alpha
    );
    assert_eq!(
        fs::read(skills_dir.join("beta").join("SKILL.md")).unwrap(),
        orig_beta
    );
}

fn e2e_rc7_global_index_visible_from_different_workspace() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws_a = tmp.path().join("workspace-a");
    let ws_b = tmp.path().join("workspace-b");
    let fake_home = tmp.path().join("home");
    let global_root = fake_home.join(".gemini").join("config");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    fs::create_dir_all(&global_root).unwrap();

    let current_exe = std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned();
    fs::write(
        global_root.join("mcp_config.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "global-mock": {
                    "command": current_exe,
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1"
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Index global server from workspace-a.
    let idx_out = cmd_with_fake_home(&ws_a, None, &fake_home)
        .args(["index", "--server", "global-mock"])
        .output()
        .expect("run index from workspace-a");
    assert!(
        idx_out.status.success(),
        "index from workspace-a failed: {}",
        String::from_utf8_lossy(&idx_out.stderr)
    );
    let summary: Value = serde_json::from_slice(&idx_out.stdout).unwrap();
    assert_eq!(summary["probed_servers"], json!(1));
    assert_eq!(summary["discovered_tools"], json!(2));

    // Schema cache & .index-stamp MUST reside under global config dir, NOT workspace-a.
    let global_cache = global_root.join(".agy-lazy").join("cache");
    assert!(global_cache.join(".index-stamp").is_file());
    assert!(
        !ws_a.join(".agy-lazy").join("cache").exists(),
        "global server schema cache must not be written into workspace-a"
    );

    // Search from a completely different workspace (simulating global `agy-lazy serve` cwd=$HOME).
    let find_out = cmd_with_fake_home(&ws_b, None, &fake_home)
        .args([
            "find",
            "live_echo",
            "--kind",
            "mcp-tool",
            "--include-schema",
        ])
        .output()
        .expect("run find from workspace-b");
    assert!(
        find_out.status.success(),
        "find from workspace-b failed: {}",
        String::from_utf8_lossy(&find_out.stderr)
    );
    let found: Value = serde_json::from_slice(&find_out.stdout).unwrap();
    let items = found["items"].as_array().unwrap();
    let echo = items
        .iter()
        .find(|item| item["id"] == "mcp:global-mock:live_echo")
        .expect("expected global-mock:live_echo to be visible from workspace-b");
    assert!(echo["input_schema"].is_object());
}

fn e2e_rc8_subplugin_skill_vault_audit_and_restore() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let global_root = fake_home.join(".gemini").join("config");
    let cf = global_root.join("plugins").join("cloudflare");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(cf.join("rules")).unwrap();
    fs::create_dir_all(cf.join("skills").join("wrangler")).unwrap();
    fs::create_dir_all(cf.join("skills").join("d1")).unwrap();

    let auth_bytes = b"{\"providers\":[\"cloudflare\"]}\n";
    let rules_bytes = b"# Cloudflare rules injected every turn\n";
    let wrangler_bytes =
        b"---\nname: wrangler\ndescription: Deploy Cloudflare Workers via wrangler CLI.\n---\n# Wrangler\n";
    let d1_bytes = b"---\nname: d1\ndescription: Manage Cloudflare D1 SQL databases.\n---\n# D1\n";

    fs::write(cf.join("plugin.json"), b"{\"name\":\"cloudflare\"}\n").unwrap();
    fs::write(cf.join("auth.json"), auth_bytes).unwrap();
    fs::write(cf.join("rules").join("AGENTS.md"), rules_bytes).unwrap();
    fs::write(
        cf.join("skills").join("wrangler").join("SKILL.md"),
        wrangler_bytes,
    )
    .unwrap();
    fs::write(cf.join("skills").join("d1").join("SKILL.md"), d1_bytes).unwrap();
    fs::write(global_root.join("config.json"), b"{\"plugins\":{}}\n").unwrap();
    fs::write(
        global_root.join("mcp_config.json"),
        b"{\"mcpServers\":{}}\n",
    )
    .unwrap();

    let root_str = global_root.to_string_lossy().into_owned();
    let sync_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["sync", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run sync");
    assert!(
        sync_out.status.success(),
        "rc8 sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    // Plugin stays enabled with auth.json and rules untouched; skills vaulted.
    assert!(cf.join("auth.json").is_file());
    assert!(cf.join("rules").join("AGENTS.md").is_file());
    assert!(!cf.join("skills").join("wrangler").exists());
    assert!(!cf.join("skills").join("d1").exists());
    let live_cfg: Value =
        serde_json::from_slice(&fs::read(global_root.join("config.json")).unwrap()).unwrap();
    assert_ne!(live_cfg["plugins"]["cloudflare"]["enabled"], json!(false));

    // Vaulted plugin skills are hydrated under canonical skill:<plugin>:<name> IDs.
    let find_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["find", "wrangler", "--kind", "skill"])
        .output()
        .expect("find wrangler");
    assert!(find_out.status.success());
    let find_json: Value = serde_json::from_slice(&find_out.stdout).unwrap();
    assert!(
        find_json["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "skill:cloudflare:wrangler"),
        "expected skill:cloudflare:wrangler in {find_json}"
    );

    // `agy-lazy audit` validates against Draft 2020-12 audit-report.schema.json.
    let audit_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["audit", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run audit");
    assert!(
        audit_out.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    let audit_schema = load_schema("audit-report.schema.json");
    let audit_validator =
        jsonschema::draft202012::new(&audit_schema).expect("compile audit schema");
    assert!(
        audit_validator.is_valid(&audit),
        "audit report failed schema validation: {audit}"
    );
    assert!(
        audit["before_per_turn"]["skill_index_tokens"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(audit["after_per_turn"]["skill_index_tokens"], json!(0));
    assert!(audit["after_per_turn"]["rules_tokens"].as_u64().unwrap() > 0);

    // Restore brings every plugin skill back bit-for-bit.
    let restore_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["restore", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("run restore");
    assert!(restore_out.status.success());
    assert_eq!(fs::read(cf.join("auth.json")).unwrap(), auth_bytes);
    assert_eq!(
        fs::read(cf.join("rules").join("AGENTS.md")).unwrap(),
        rules_bytes
    );
    assert_eq!(
        fs::read(cf.join("skills").join("wrangler").join("SKILL.md")).unwrap(),
        wrangler_bytes
    );
    assert_eq!(
        fs::read(cf.join("skills").join("d1").join("SKILL.md")).unwrap(),
        d1_bytes
    );
}

fn e2e_rc8_index_circuit_breaker_opens_and_force_resets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let global_root = fake_home.join(".gemini").join("config");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&global_root).unwrap();

    fs::write(
        global_root.join("mcp_config.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "missing-bin": {
                    "command": "definitely-nonexistent-binary-agy-lazy-rc8",
                    "args": []
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // First 2 failures open the circuit (default threshold = 2).
    // Explicit `--server` exits non-zero when the targeted probe fails.
    for attempt in 1..=2 {
        let out = cmd_with_fake_home(&workspace, None, &fake_home)
            .args(["index", "--server", "missing-bin"])
            .output()
            .expect("index fail attempt");
        assert!(
            !out.status.success(),
            "attempt {attempt} should fail for explicit --server"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("failed to index downstream MCP server 'missing-bin'"),
            "attempt {attempt} unexpected stderr: {stderr}"
        );
    }

    // 3rd call skips via open circuit without failing.
    let out3 = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["index", "--server", "missing-bin"])
        .output()
        .expect("index skipped");
    assert!(out3.status.success());
    let s3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(s3["skipped_circuit_open"], json!(1));
    assert_eq!(s3["failed_servers"], json!([]));

    // `--force` bypasses open circuit and probes again (exits non-zero on probe failure).
    let out4 = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["index", "--server", "missing-bin", "--force"])
        .output()
        .expect("index force");
    assert!(
        !out4.status.success(),
        "--force should probe again and exit non-zero for explicit --server"
    );
    let stderr4 = String::from_utf8_lossy(&out4.stderr);
    assert!(
        stderr4.contains("failed to index downstream MCP server 'missing-bin'"),
        "--force unexpected stderr: {stderr4}"
    );
}

fn e2e_rc10_rule_demotion_subplugin_mcp_proxy_audit_and_restore() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let workspace = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let global_root = fake_home.join(".gemini").join("config");
    let plugin_dir = global_root.join("plugins").join("docs-plug");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(plugin_dir.join("rules")).unwrap();

    fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
    fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();

    let orig_rule = format!(
        "---\ntrigger: always_on\ndescription: Docs plugin guidelines\n---\n\n# Docs Rules\n{}",
        "Always check upstream API docs before coding.\n".repeat(40)
    );
    fs::write(
        plugin_dir.join("rules").join("docs.md"),
        orig_rule.as_bytes(),
    )
    .unwrap();

    let self_bin = std::env::current_exe().expect("test runner exe");
    let orig_mcp = serde_json::to_vec_pretty(&json!({
        "mcpServers": {
            "docs-srv": {
                "command": self_bin,
                "args": [],
                "env": {
                    (MOCK_ENV_FLAG): "1"
                }
            },
            "unindexed-oauth": {
                "serverUrl": "https://oauth.invalid.local/mcp"
            }
        }
    }))
    .unwrap();
    fs::write(plugin_dir.join("mcp_config.json"), &orig_mcp).unwrap();

    let root_str = global_root.to_string_lossy().into_owned();

    // 1. Sync + index: demotes `docs.md` to `model_decision` and proxies `docs-srv` (leaving `unindexed-oauth` native!).
    let sync_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args([
            "sync",
            "--scope",
            "global",
            "--config-root",
            &root_str,
            "--index",
        ])
        .output()
        .expect("rc10 sync1");
    assert!(
        sync_out.status.success(),
        "rc10 sync1 failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    // 2. Re-sync is idempotent and picks up newly indexed `docs-srv` to proxy it!
    let sync_out2 = cmd_with_fake_home(&workspace, None, &fake_home)
        .args([
            "sync",
            "--scope",
            "global",
            "--config-root",
            &root_str,
            "--index",
        ])
        .output()
        .expect("rc10 sync2");
    assert!(
        sync_out2.status.success(),
        "rc10 sync2 failed: {}",
        String::from_utf8_lossy(&sync_out2.stderr)
    );

    let demoted = fs::read_to_string(plugin_dir.join("rules").join("docs.md")).unwrap();
    assert!(demoted.contains("trigger: model_decision"));
    assert_eq!(demoted.matches("trigger: model_decision").count(), 1);
    assert!(demoted.contains("Always check upstream API docs before coding."));

    let live_mcp: Value =
        serde_json::from_slice(&fs::read(plugin_dir.join("mcp_config.json")).unwrap()).unwrap();
    assert!(live_mcp["mcpServers"].get("docs-srv").is_none());
    assert!(live_mcp["mcpServers"].get("unindexed-oauth").is_some());

    // 3. Audit shows dramatic rules_tokens drop and 0 after_mcp_tokens for proxied `docs-srv`.
    let audit_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["audit", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("rc10 audit");
    assert!(audit_out.status.success());
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert!(
        audit["after_per_turn"]["rules_tokens"].as_u64().unwrap()
            < audit["before_per_turn"]["rules_tokens"].as_u64().unwrap(),
        "expected rules token drop in {audit}"
    );
    assert_eq!(audit["after_per_turn"]["mcp_schema_tokens"], json!(0));

    // 4. Doctor confirms SHA-256 snapshot integrity.
    let doc_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["doctor", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("rc10 doctor");
    assert!(
        doc_out.status.success(),
        "rc10 doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );

    // 5. Restore restores both rule markdown and plugin mcp_config.json bit-for-bit.
    let restore_out = cmd_with_fake_home(&workspace, None, &fake_home)
        .args(["restore", "--scope", "global", "--config-root", &root_str])
        .output()
        .expect("rc10 restore");
    assert!(restore_out.status.success());
    assert_eq!(
        fs::read(plugin_dir.join("rules").join("docs.md")).unwrap(),
        orig_rule.as_bytes()
    );
    assert_eq!(
        fs::read(plugin_dir.join("mcp_config.json")).unwrap(),
        orig_mcp
    );
}
