#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! End-to-end integration tests for `agy-lazy` CLI and MCP JSON-RPC 2.0 server,
//! plus the reproducible 5-turn token savings benchmark.
//!
//! Uses `harness = false` so the test binary itself acts as a zero-dependency,
//! cross-platform Stdio mock MCP server when `AGY_LAZY_RUN_MOCK_MCP=1` is set.

use agy_lazy_contracts::{McpServerConfig, McpToolDescriptor, McpTransportKind};
use agy_lazy_discovery::SchemaCache;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "e2e_cli/rc5.rs"]
mod rc5;
#[path = "e2e_cli/wave1.rs"]
mod wave1;

const AGY_LAZY_BIN: &str = env!("CARGO_BIN_EXE_agy-lazy");
const MOCK_ENV_FLAG: &str = "AGY_LAZY_RUN_MOCK_MCP";
const MOCK_SPAWN_LOG_ENV: &str = "AGY_LAZY_MOCK_SPAWN_LOG";
const MOCK_LABEL_ENV: &str = "AGY_LAZY_MOCK_LABEL";
const MOCK_RICH_TOOLS_ENV: &str = "AGY_LAZY_MOCK_RICH_TOOLS";

fn main() {
    if std::env::var_os(MOCK_ENV_FLAG).is_some() {
        run_mock_mcp_server();
        return;
    }

    let fixture = Fixture::create();

    test_doctor_checks(&fixture);
    test_mcp_stdio_roundtrip_and_lazy_spawn(&fixture);
    test_five_turn_token_benchmark(&fixture);
    test_sync_restore_and_tamper_fail_closed(&fixture);
    test_live_index_find_call_cache_skip_and_sync_index();
    test_idle_reaper_reaps_without_stalling_serve();
    test_global_scope_sync_inventory_and_restore();
    test_rc2_mixed_env_dry_run_vault_and_tamper_restore();
    test_sync_config_root_index_reloads_cache_and_proxies_plugin_mcp();
    test_plugin_cli_symmetric_lifecycle_and_drift_status();
    rc5::run_all();
    wave1::run_all();
    test_sync_workspace_custom_config_root_shares_cache_with_index();

    eprintln!("PASS: all 27 E2E integration suites succeeded");
}

// ---------------------------------------------------------------------------
// Cross-platform mock Stdio MCP server (JSON-RPC 2.0)
// ---------------------------------------------------------------------------

fn run_mock_mcp_server() {
    if let Ok(log_path) = std::env::var(MOCK_SPAWN_LOG_ENV) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let label = std::env::var(MOCK_LABEL_ENV).unwrap_or_else(|_| "mock".to_string());
            let _ = writeln!(file, "spawn label={label} pid={}", std::process::id());
        }
    }
    let rich_tools = std::env::var_os(MOCK_RICH_TOOLS_ENV).is_some();

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut call_seq: u64 = 0;

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            // Notification (e.g. notifications/initialized)
            continue;
        };
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "mock-mcp",
                        "version": "0.1.0"
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => {
                let cursor = msg
                    .get("params")
                    .and_then(|p| p.get("cursor"))
                    .and_then(Value::as_str);
                let result = if rich_tools {
                    match cursor {
                        None => json!({
                            "tools": [
                                {
                                    "name": "rich_media",
                                    "description": "Return rich media image + _meta.ui payload.",
                                    "inputSchema": { "type": "object", "properties": {} }
                                },
                                {
                                    "name": "error_tool",
                                    "description": "Always returns downstream isError: true.",
                                    "inputSchema": { "type": "object", "properties": {} }
                                }
                            ]
                        }),
                        Some(other) => {
                            let err_resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": format!("unknown cursor: {other}") }
                            });
                            let line = format!("{}\n", serde_json::to_string(&err_resp).unwrap());
                            let _ = stdout.write_all(line.as_bytes());
                            let _ = stdout.flush();
                            continue;
                        }
                    }
                } else {
                    match cursor {
                        None => json!({
                            "tools": [{
                                "name": "live_ping",
                                "description": "Ping the live mock MCP server.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "label": { "type": "string" }
                                    }
                                }
                            }],
                            "nextCursor": "page-2"
                        }),
                        Some("page-2") => json!({
                            "tools": [{
                                "name": "live_echo",
                                "description": "Echo payloads from the live mock MCP server.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "msg": { "type": "string" }
                                    }
                                }
                            }]
                        }),
                        Some(other) => {
                            let err_resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": format!("unknown cursor: {other}") }
                            });
                            let line = format!("{}\n", serde_json::to_string(&err_resp).unwrap());
                            let _ = stdout.write_all(line.as_bytes());
                            let _ = stdout.flush();
                            continue;
                        }
                    }
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })
            }
            "tools/call" => {
                call_seq += 1;
                let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if name == "rich_media" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "Here is the chart" },
                                {
                                    "type": "image",
                                    "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
                                    "mimeType": "image/png"
                                }
                            ],
                            "_meta": {
                                "ui": { "resourceUri": "ui://widget/chart" }
                            }
                        }
                    })
                } else if name == "error_tool" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "downstream tool failed" }
                            ],
                            "isError": true
                        }
                    })
                } else {
                    let payload = match name {
                        "rc5_items" => json!({
                            "tag": arguments.get("tag").cloned().unwrap_or(json!("default")),
                            "items": [
                                { "id": "a", "val": 10 },
                                { "id": "b", "val": 20 },
                                { "id": "c", "val": 30 }
                            ],
                            "call_seq": call_seq
                        }),
                        "rc5_large" => {
                            let records: Vec<Value> = (0..60)
                                .map(|i| {
                                    json!({
                                        "id": format!("rec-{i:03}"),
                                        "payload": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                                    })
                                })
                                .collect();
                            json!({ "records": records, "call_seq": call_seq })
                        }
                        _ => json!({
                            "tool": name,
                            "arguments": arguments,
                            "server_pid": std::process::id(),
                            "call_seq": call_seq
                        }),
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": serde_json::to_string(&payload).unwrap()
                                }
                            ],
                            "structuredContent": payload
                        }
                    })
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method: {method}") }
            }),
        };

        let line = format!("{}\n", serde_json::to_string(&response).unwrap());
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.flush();
    }
}

// ---------------------------------------------------------------------------
// Realistic Antigravity workspace fixture (12 skills + 12 MCP tools = 24 items)
// ---------------------------------------------------------------------------

struct Fixture {
    _tmp: tempfile::TempDir,
    _trust_tmp: tempfile::TempDir,
    fake_home: PathBuf,
    trust_file: PathBuf,
    workspace: PathBuf,
    agents_dir: PathBuf,
    config_path: PathBuf,
    spawn_log: PathBuf,
    orig_mcp_config: Vec<u8>,
    orig_skills_json: Vec<u8>,
    orig_plugins_json: Vec<u8>,
}

impl Fixture {
    fn create() -> Self {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let workspace = tmp.path().to_path_buf();
        let agents_dir = workspace.join(".agents");
        let skills_dir = agents_dir.join("skills");
        let config_dir = workspace.join(".agy-lazy");
        let cache_dir = config_dir.join("cache");
        let spawn_log = workspace.join("mock_spawns.log");

        fs::create_dir_all(&skills_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        // 12 realistic Antigravity SKILL.md entries with multi-paragraph runbooks.
        let skills = [
            (
                "git-workflow",
                "Git branching, commit conventions, and PR review checklist.",
                "git core",
            ),
            (
                "deploy-pipeline",
                "Deploy service releases to staging and production safely.",
                "ops deploy",
            ),
            (
                "db-migration",
                "Execute zero-downtime relational schema migrations and rollback checks.",
                "ops database",
            ),
            (
                "incident-triage",
                "Triage production outages, severity labels, and pager handoffs.",
                "ops incident",
            ),
            (
                "security-audit",
                "Review dependencies, secrets scanning, and least-privilege IAM policies.",
                "security audit",
            ),
            (
                "perf-profiling",
                "Profile CPU flamegraphs, allocations, and tail latency regressions.",
                "perf observability",
            ),
            (
                "api-contract",
                "Validate OpenAPI and JSON Schema Draft 2020-12 compatibility.",
                "api schema",
            ),
            (
                "release-notes",
                "Assemble SemVer changelog entries and release readiness summaries.",
                "release docs",
            ),
            (
                "docker-build",
                "Build multi-arch distroless container images with reproducible layers.",
                "infra docker",
            ),
            (
                "k8s-rollout",
                "Inspect Kubernetes deployment rollouts, probes, and pod logs.",
                "infra k8s",
            ),
            (
                "log-analysis",
                "Correlate structured JSONL logs and trace spans across services.",
                "observability logs",
            ),
            (
                "test-matrix",
                "Configure unit, contract, and cross-platform integration test matrices.",
                "qa testing",
            ),
        ];

        for (name, desc, tags) in skills {
            let dir = skills_dir.join(name);
            let refs = dir.join("references");
            fs::create_dir_all(&refs).unwrap();
            let body = format!(
                "# {name} Runbook\n\n\
                 ## Purpose\n{desc}\n\n\
                 ## Checklist\n\
                 1. Verify workspace preconditions, active environment target, and credentials before starting `{name}`.\n\
                 2. Run read-only dry-run diagnostics and capture structured evidence logs to attach to the change record.\n\
                 3. Execute the primary workflow step with bounded timeouts and monitor error budgets closely.\n\
                 4. Validate post-conditions, smoke-test affected endpoints, and inspect structured telemetry metrics.\n\
                 5. Document outcome, anomalies, and exact rollback commands if any invariant regresses.\n\n\
                 ## Safety Notes\n\
                 Always prefer minimal reversible edits, confirm blast radius with peers, and avoid destructive mutations \
                 without explicit human approval and verified backups.\n"
            );
            let tags_yaml = tags
                .split_whitespace()
                .map(|t| format!("\"{t}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let skill_md = format!(
                "---\nname: {name}\ndescription: {desc}\ntags: [{tags_yaml}]\n---\n\n{body}"
            );
            fs::write(dir.join("SKILL.md"), skill_md).unwrap();
            fs::write(
                refs.join("checklist.md"),
                format!("# {name} detailed checklist\n- Verify invariants\n"),
            )
            .unwrap();
        }

        let current_exe = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .into_owned();
        let mut mock_env = BTreeMap::new();
        mock_env.insert(MOCK_ENV_FLAG.to_string(), "1".to_string());
        mock_env.insert(
            MOCK_SPAWN_LOG_ENV.to_string(),
            spawn_log.to_string_lossy().into_owned(),
        );

        let server_ops = McpServerConfig {
            name: "mock-ops".to_string(),
            transport: McpTransportKind::Stdio {
                command: current_exe.clone(),
                args: vec![],
                env: mock_env.clone(),
            },
            source: "workspace".to_string(),
        };
        let server_docs = McpServerConfig {
            name: "mock-docs".to_string(),
            transport: McpTransportKind::Stdio {
                command: current_exe,
                args: vec![],
                env: mock_env,
            },
            source: "workspace".to_string(),
        };

        let mcp_config_val = json!({
            "mcpServers": {
                "mock-ops": {
                    "command": match &server_ops.transport {
                        McpTransportKind::Stdio { command, .. } => command.as_str(),
                        _ => unreachable!(),
                    },
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                    }
                },
                "mock-docs": {
                    "command": match &server_docs.transport {
                        McpTransportKind::Stdio { command, .. } => command.as_str(),
                        _ => unreachable!(),
                    },
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                    }
                }
            }
        });
        let orig_mcp_config = format!(
            "{}\n",
            serde_json::to_string_pretty(&mcp_config_val).unwrap()
        )
        .into_bytes();
        let orig_skills_json =
            b"{\n  \"skills\": [\"git-workflow\", \"deploy-pipeline\", \"db-migration\"]\n}\n"
                .to_vec();
        let orig_plugins_json = b"{\n  \"plugins\": [\"ops-pack\", \"docs-pack\"]\n}\n".to_vec();

        fs::write(agents_dir.join("mcp_config.json"), &orig_mcp_config).unwrap();
        fs::write(agents_dir.join("skills.json"), &orig_skills_json).unwrap();
        fs::write(agents_dir.join("plugins.json"), &orig_plugins_json).unwrap();

        // Populate schema cache with 12 realistic MCP tool descriptors (zero spawn discovery).
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cache = SchemaCache::new(cache_dir, 3600);

        let ops_tools = [
            (
                "deploy_service",
                "Deploy a versioned service artifact to the target environment.",
                "ops deploy",
            ),
            (
                "rollback_service",
                "Roll back a deployed service to a prior immutable digest.",
                "ops rollback",
            ),
            (
                "query_metrics",
                "Run a time-series aggregation query for latency and error rates.",
                "ops metrics",
            ),
            (
                "inspect_logs",
                "Fetch structured JSONL application logs filtered by severity.",
                "ops logs",
            ),
            (
                "scale_replicas",
                "Adjust deployment replica count within cluster safety caps.",
                "ops scale",
            ),
            (
                "danger_wipe",
                "Destructive wipe operation blocked by pinning policy.",
                "ops danger blocked",
            ),
        ]
        .into_iter()
        .map(|(name, desc, tags)| rich_tool("mock-ops", name, desc, tags))
        .collect::<Vec<_>>();

        let docs_tools = [
            (
                "search_rfc",
                "Search engineering RFC documents and architecture records.",
                "docs rfc",
            ),
            (
                "render_openapi",
                "Render validated OpenAPI specifications into markdown tables.",
                "docs api",
            ),
            (
                "check_links",
                "Verify internal and external markdown hyperlinks for rot.",
                "docs qa",
            ),
            (
                "diff_schema",
                "Compute semantic diffs between Draft 2020-12 JSON schemas.",
                "docs schema",
            ),
            (
                "summarize_pr",
                "Generate structured change summaries from pull request diffs.",
                "docs pr",
            ),
            (
                "lookup_runbook",
                "Retrieve operational runbooks matching a service alert code.",
                "docs runbook",
            ),
        ]
        .into_iter()
        .map(|(name, desc, tags)| rich_tool("mock-docs", name, desc, tags))
        .collect::<Vec<_>>();

        cache.store(&server_ops, &ops_tools, now_sec).unwrap();
        cache.store(&server_docs, &docs_tools, now_sec).unwrap();

        // Lua 5.4 dynamic policy script.
        let policy_path = config_dir.join("policy.lua");
        fs::write(
            &policy_path,
            r#"
function classify(item, ctx)
  if item.tags then
    for _, t in ipairs(item.tags) do
      if t == "blocked" then return "excluded" end
      if t == "core" then return "pinned" end
    end
  end
  return "lazy"
end
"#,
        )
        .unwrap();

        let config_path = config_dir.join("config.toml");
        let config_toml = r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = false
extra_skill_dirs = []
extra_mcp_configs = []
schema_cache_ttl_sec = 3600

[pinning]
default_tier = "lazy"
pinned = ["skill:git-workflow"]
excluded = ["mcp:mock-ops:danger_wipe"]
max_pinned_tokens = 2000
max_meta_tool_tokens = 400

[lua_policy]
enabled = true
script_path = "policy.lua"
instruction_limit = 100000
memory_limit_bytes = 4194304

[mcp_proxy]
idle_timeout_sec = 300
call_timeout_ms = 10000
max_concurrent_servers = 4

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[telemetry]
enabled = true
log_path = "telemetry.jsonl"
baseline_turns = 5
min_net_savings_ratio = 0.30
promote_after_searches = 3
"#;
        fs::write(&config_path, config_toml).unwrap();

        let trust_tmp = tempfile::tempdir().expect("create trust tempdir");
        let fake_home = trust_tmp.path().join("home");
        fs::create_dir_all(fake_home.join(".gemini").join("config"))
            .expect("create fake global config dir");
        let trust_file = trust_tmp.path().join("trusted-workspaces.json");
        let trust_out = Command::new(AGY_LAZY_BIN)
            .env("HOME", &fake_home)
            .env("USERPROFILE", &fake_home)
            .env("AGY_LAZY_TRUST_FILE", &trust_file)
            .arg("--workspace")
            .arg(&workspace)
            .arg("trust")
            .output()
            .expect("trust fixture workspace");
        assert!(
            trust_out.status.success(),
            "trust fixture workspace failed: {}",
            String::from_utf8_lossy(&trust_out.stderr)
        );

        Self {
            _tmp: tmp,
            _trust_tmp: trust_tmp,
            fake_home,
            trust_file,
            workspace,
            agents_dir,
            config_path,
            spawn_log,
            orig_mcp_config,
            orig_skills_json,
            orig_plugins_json,
        }
    }

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(AGY_LAZY_BIN);
        cmd.env("HOME", &self.fake_home)
            .env("USERPROFILE", &self.fake_home)
            .env("AGY_LAZY_TRUST_FILE", &self.trust_file)
            .arg("--workspace")
            .arg(&self.workspace)
            .arg("--config")
            .arg(&self.config_path);
        cmd
    }

    fn spawn_count(&self) -> usize {
        match fs::read_to_string(&self.spawn_log) {
            Ok(text) => text.lines().filter(|l| !l.trim().is_empty()).count(),
            Err(_) => 0,
        }
    }
}

fn rich_tool(server: &str, name: &str, desc: &str, tags: &str) -> McpToolDescriptor {
    let schema = json!({
        "type": "object",
        "required": ["target", "environment"],
        "additionalProperties": false,
        "properties": {
            "target": {
                "type": "string",
                "description": format!("Canonical identifier for the {name} operation target."),
                "examples": ["billing-api", "payments-worker"]
            },
            "environment": {
                "type": "string",
                "enum": ["dev", "staging", "production"],
                "description": "Execution environment enforcing policy checks and approval gates."
            },
            "dry_run": {
                "type": "boolean",
                "default": true,
                "description": "When true, simulate all changes without mutating downstream state."
            },
            "reason": {
                "type": "string",
                "description": "Audit log justification recorded alongside the execution trace."
            },
            "labels": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional routing metadata labels forwarded to the downstream server."
            }
        },
        "example": {
            "target": "billing-api",
            "environment": "staging",
            "dry_run": true,
            "reason": "scheduled release validation"
        }
    });
    let serialized = serde_json::to_string(&schema).unwrap();
    let est_tokens = ((desc.len() + serialized.len()) as f64 / 4.0).ceil() as u64;
    McpToolDescriptor {
        id: format!("mcp:{server}:{name}"),
        server_name: server.to_string(),
        name: name.to_string(),
        source: server.to_string(),
        summary: desc.to_string(),
        description: desc.to_string(),
        input_schema: schema,
        tags: tags.split_whitespace().map(str::to_string).collect(),
        estimated_tokens: est_tokens,
        ttl_ms: None,
        cache_scope: None,
    }
}

// ---------------------------------------------------------------------------
// Test 1: `doctor`
// ---------------------------------------------------------------------------

fn test_doctor_checks(fixture: &Fixture) {
    let output = fixture
        .base_cmd()
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(
        output.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout).expect("doctor JSON stdout");
    assert_eq!(doc["ok"], json!(true));
    assert_eq!(doc["version"], json!(env!("CARGO_PKG_VERSION")));
    let checks = doc["checks"].as_array().expect("checks array");
    let meta = checks
        .iter()
        .find(|c| c["name"] == "meta_tool_budget")
        .expect("meta_tool_budget check");
    assert_eq!(meta["tool_count"], json!(3));
    assert!(meta["estimated_tokens"].as_u64().unwrap() < 400);
    assert!(checks.iter().all(|c| c["ok"] == json!(true)));
}

// ---------------------------------------------------------------------------
// Test 2: `serve` MCP stdio round-trip, zero spawn, cold->warm reuse
// ---------------------------------------------------------------------------

fn test_mcp_stdio_roundtrip_and_lazy_spawn(fixture: &Fixture) {
    let mut child = fixture
        .base_cmd()
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agy-lazy serve");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send = |stdin: &mut std::process::ChildStdin, frame: Value| {
        let line = format!("{}\n", serde_json::to_string(&frame).unwrap());
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
    };
    let recv = |stdout: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read RPC line");
        assert!(n > 0, "unexpected EOF from agy-lazy serve stdout");
        serde_json::from_str(&line).expect("strict JSON-RPC line on stdout")
    };

    // 1. initialize + notifications/initialized + ping
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "0.1.0" }
            }
        }),
    );
    let init = recv(&mut stdout);
    assert_eq!(init["result"]["protocolVersion"], json!("2025-03-26"));
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );

    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    let ping = recv(&mut stdout);
    assert_eq!(ping["id"], json!(2));
    assert_eq!(ping["result"], json!({}));

    // 2. tools/list -> exact 3 meta-tools (< 400 tokens)
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    let list_resp = recv(&mut stdout);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(tool_names, vec!["lazy_find", "lazy_inspect", "lazy_call"]);

    let tools_json = serde_json::to_string(tools).unwrap();
    let bytes_est = (tools_json.len() as f64 / 3.5).ceil() as u64;
    let chars_est = (tools_json.chars().count() as f64 / 3.5).ceil() as u64;
    assert!(bytes_est < 400, "meta-tool bytes/3.5={bytes_est} >= 400");
    assert!(chars_est < 400, "meta-tool chars/3.5={chars_est} >= 400");
    eprintln!(
        "META_TOOL_METRICS={}",
        json!({
            "tool_count": tools.len(),
            "serialized_bytes": tools_json.len(),
            "tokens_bytes_div_3_5": bytes_est,
            "tokens_chars_div_3_5": chars_est
        })
    );

    // 3. lazy_find (shared keyword touching excluded tool -> total stays accurate)
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "lazy_find",
                "arguments": { "query": "ops", "limit": 20 }
            }
        }),
    );
    let find_ops = recv(&mut stdout);
    assert_eq!(find_ops["result"]["isError"], json!(false));
    let find_ops_body = &find_ops["result"]["structuredContent"];
    let ops_items = find_ops_body["items"].as_array().unwrap();
    assert!(ops_items
        .iter()
        .all(|i| i["id"] != "mcp:mock-ops:danger_wipe"));
    assert_eq!(
        find_ops_body["total"].as_u64().unwrap() as usize,
        ops_items.len()
    );

    // 4. lazy_find for deploy
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "lazy_find",
                "arguments": { "query": "deploy service", "limit": 5 }
            }
        }),
    );
    let find_deploy = recv(&mut stdout);
    assert_eq!(find_deploy["result"]["isError"], json!(false));

    // 5. lazy_inspect MCP tool (no examples) and Skill
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "lazy_inspect",
                "arguments": { "id": "mcp:mock-ops:deploy_service", "include_examples": false }
            }
        }),
    );
    let inspect_mcp = recv(&mut stdout);
    assert_eq!(inspect_mcp["result"]["isError"], json!(false));
    let schema_str =
        serde_json::to_string(&inspect_mcp["result"]["structuredContent"]["input_schema"]).unwrap();
    assert!(!schema_str.contains("examples"));
    assert!(!schema_str.contains("\"example\""));

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "lazy_inspect",
                "arguments": { "id": "skill:deploy-pipeline" }
            }
        }),
    );
    let inspect_skill = recv(&mut stdout);
    assert_eq!(inspect_skill["result"]["isError"], json!(false));

    // ZERO cold spawns during find and inspect!
    assert_eq!(
        fixture.spawn_count(),
        0,
        "lazy_find / lazy_inspect must never spawn downstream MCP servers"
    );

    // 6. lazy_call on skill -> zero spawn, spawned_cold: false
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": {
                    "id": "skill:deploy-pipeline",
                    "arguments": { "env": "staging" }
                }
            }
        }),
    );
    let call_skill = recv(&mut stdout);
    assert_eq!(call_skill["result"]["isError"], json!(false));
    assert_eq!(call_skill["result"]["structuredContent"]["ok"], json!(true));
    assert_eq!(
        call_skill["result"]["structuredContent"]["kind"],
        json!("skill")
    );
    assert_eq!(
        call_skill["result"]["structuredContent"]["spawned_cold"],
        json!(false)
    );
    assert_eq!(fixture.spawn_count(), 0);

    // 7. lazy_call on excluded tool -> AGY_LAZY_POLICY_DENIED, zero spawn
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": { "id": "mcp:mock-ops:danger_wipe", "arguments": {} }
            }
        }),
    );
    let call_excluded = recv(&mut stdout);
    assert_eq!(call_excluded["result"]["isError"], json!(true));
    assert_eq!(
        call_excluded["result"]["structuredContent"]["error"]["code"],
        json!("AGY_LAZY_POLICY_DENIED")
    );
    assert_eq!(
        call_excluded["result"]["structuredContent"]["spawned_cold"],
        json!(false)
    );
    assert_eq!(fixture.spawn_count(), 0);

    // 8. lazy_call #1 on mcp_tool -> cold spawn (spawned_cold: true)
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": {
                    "id": "mcp:mock-ops:deploy_service",
                    "arguments": { "target": "billing-api", "environment": "staging" }
                }
            }
        }),
    );
    let call1 = recv(&mut stdout);
    assert_eq!(call1["result"]["isError"], json!(false));
    assert_eq!(call1["result"]["structuredContent"]["ok"], json!(true));
    assert_eq!(
        call1["result"]["structuredContent"]["spawned_cold"],
        json!(true)
    );
    let pid1 = call1["result"]["structuredContent"]["content"]["structuredContent"]["server_pid"]
        .as_u64()
        .expect("server_pid");
    let seq1 = call1["result"]["structuredContent"]["content"]["structuredContent"]["call_seq"]
        .as_u64()
        .expect("call_seq");
    assert_eq!(seq1, 1);
    assert_eq!(fixture.spawn_count(), 1);

    // 9. lazy_call #2 on mcp_tool -> warm reuse (spawned_cold: false, same pid, seq 2)
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": {
                    "id": "mcp:mock-ops:deploy_service",
                    "arguments": { "target": "billing-api", "environment": "staging" }
                }
            }
        }),
    );
    let call2 = recv(&mut stdout);
    assert_eq!(call2["result"]["isError"], json!(false));
    assert_eq!(call2["result"]["structuredContent"]["ok"], json!(true));
    assert_eq!(
        call2["result"]["structuredContent"]["spawned_cold"],
        json!(false)
    );
    let pid2 = call2["result"]["structuredContent"]["content"]["structuredContent"]["server_pid"]
        .as_u64()
        .expect("server_pid");
    let seq2 = call2["result"]["structuredContent"]["content"]["structuredContent"]["call_seq"]
        .as_u64()
        .expect("call_seq");
    assert_eq!(pid1, pid2);
    assert_eq!(seq2, 2);
    assert_eq!(fixture.spawn_count(), 1);

    drop(stdin);
    let status = child.wait().expect("wait agy-lazy serve");
    assert!(status.success(), "agy-lazy serve exited with {status}");
}

// ---------------------------------------------------------------------------
// Test 3: 5-turn token savings benchmark & Draft 2020-12 schema conformance
// ---------------------------------------------------------------------------

fn test_five_turn_token_benchmark(fixture: &Fixture) {
    let output = fixture
        .base_cmd()
        .args(["report", "--scope", "workspace", "--turns", "5"])
        .output()
        .expect("run report");
    assert!(
        output.status.success(),
        "report failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value = serde_json::from_slice(&output.stdout).expect("report JSON");
    let schema = load_schema("telemetry-report.schema.json");
    let validator = jsonschema::draft202012::new(&schema).expect("compile telemetry schema");
    if let Err(err) = validator.validate(&report) {
        panic!("telemetry report failed Draft 2020-12 validation: {err}\n{report}");
    }

    assert_eq!(report["turns"], json!(5));
    assert_eq!(report["inversion_detected"], json!(false));
    let ratio = report["net_savings_ratio"].as_f64().expect("ratio");
    assert!(
        ratio >= 0.30,
        "expected net_savings_ratio >= 0.30, got {ratio}: {report}"
    );
    assert!(report["net_savings_tokens"].as_i64().unwrap() > 0);
    assert!(
        report["baseline_static_tokens"].as_u64().unwrap()
            > report["hybrid_tokens"].as_u64().unwrap()
    );

    eprintln!("BENCHMARK_JSON={}", serde_json::to_string(&report).unwrap());
}

// ---------------------------------------------------------------------------
// Test 4: `sync`, `restore` byte-for-byte, tampered SHA-256 fail-closed
// ---------------------------------------------------------------------------

fn test_sync_restore_and_tamper_fail_closed(fixture: &Fixture) {
    // sync
    let sync_out = fixture.base_cmd().arg("sync").output().expect("run sync");
    assert!(
        sync_out.status.success(),
        "sync failed: stderr={}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let manifest: Value = serde_json::from_slice(&sync_out.stdout).expect("manifest JSON");
    let snap_schema = load_schema("snapshot.schema.json");
    let snap_validator =
        jsonschema::draft202012::new(&snap_schema).expect("compile snapshot schema");
    if let Err(err) = snap_validator.validate(&manifest) {
        panic!("snapshot manifest failed Draft 2020-12 validation: {err}\n{manifest}");
    }

    // Verify projected files contain only agy-lazy MCP + pinned skill.
    let proj_mcp: Value =
        serde_json::from_slice(&fs::read(fixture.agents_dir.join("mcp_config.json")).unwrap())
            .unwrap();
    let mcp_keys: Vec<&String> = proj_mcp["mcpServers"].as_object().unwrap().keys().collect();
    assert_eq!(mcp_keys, vec!["agy-lazy"]);

    let proj_skills: Value =
        serde_json::from_slice(&fs::read(fixture.agents_dir.join("skills.json")).unwrap()).unwrap();
    let skill_entries = proj_skills["entries"]
        .as_array()
        .expect("official skills.json entries array");
    let included_skills: Vec<&str> = skill_entries
        .iter()
        .flat_map(|e| {
            e["include_only"]
                .as_array()
                .expect("include_only array")
                .iter()
                .map(|s| s.as_str().unwrap())
        })
        .collect();
    assert_eq!(included_skills, vec!["git-workflow"]);

    let proj_plugins: Value =
        serde_json::from_slice(&fs::read(fixture.agents_dir.join("plugins.json")).unwrap())
            .unwrap();
    assert!(
        proj_plugins["entries"].is_array(),
        "official plugins.json must use entries array"
    );

    // Post-sync `find` and `call` continue to work via persisted ManagedInventory.
    let post_sync_find = fixture
        .base_cmd()
        .args(["find", "deploy_service"])
        .output()
        .expect("post-sync find");
    assert!(post_sync_find.status.success());
    let post_sync_find_json: Value =
        serde_json::from_slice(&post_sync_find.stdout).expect("post-sync find JSON");
    assert!(post_sync_find_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "mcp:mock-ops:deploy_service"));

    let post_sync_call = fixture
        .base_cmd()
        .args([
            "call",
            "mcp:mock-ops:deploy_service",
            "--args",
            r#"{"target":"billing-api","environment":"staging"}"#,
        ])
        .output()
        .expect("post-sync call");
    assert!(post_sync_call.status.success());
    let post_sync_call_json: Value =
        serde_json::from_slice(&post_sync_call.stdout).expect("post-sync call JSON");
    assert_eq!(post_sync_call_json["ok"], json!(true));

    // restore -> byte-for-byte identical originals & inventory.json removed
    let snapshot_dir = fixture.agents_dir.join(".agy-lazy").join("snapshots");
    assert!(snapshot_dir.join("inventory.json").is_file());
    let restore_out = fixture
        .base_cmd()
        .arg("restore")
        .output()
        .expect("run restore");
    assert!(
        restore_out.status.success(),
        "restore failed: stderr={}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert!(!snapshot_dir.join("inventory.json").exists());
    assert_eq!(
        fs::read(fixture.agents_dir.join("mcp_config.json")).unwrap(),
        fixture.orig_mcp_config
    );
    assert_eq!(
        fs::read(fixture.agents_dir.join("skills.json")).unwrap(),
        fixture.orig_skills_json
    );
    assert_eq!(
        fs::read(fixture.agents_dir.join("plugins.json")).unwrap(),
        fixture.orig_plugins_json
    );

    // Re-sync, tamper a backup file, verify restore fails closed with zero partial restore.
    let resync_out = fixture.base_cmd().arg("sync").output().expect("re-sync");
    assert!(resync_out.status.success());
    let projected_mcp_bytes = fs::read(fixture.agents_dir.join("mcp_config.json")).unwrap();
    let projected_skills_bytes = fs::read(fixture.agents_dir.join("skills.json")).unwrap();
    let projected_plugins_bytes = fs::read(fixture.agents_dir.join("plugins.json")).unwrap();
    let manifest_disk: Value =
        serde_json::from_slice(&fs::read(snapshot_dir.join("snapshot.json")).unwrap()).unwrap();
    let backup_name = manifest_disk["entries"][0]["backup_file"]
        .as_str()
        .expect("backup_file");
    let backup_path = snapshot_dir.join(backup_name);
    let mut tampered = fs::read(&backup_path).unwrap();
    tampered.push(b'X');
    fs::write(&backup_path, &tampered).unwrap();

    let bad_restore = fixture
        .base_cmd()
        .arg("restore")
        .output()
        .expect("tampered restore");
    assert!(
        !bad_restore.status.success(),
        "restore must fail closed on tampered backup checksum"
    );
    let stderr_text = String::from_utf8_lossy(&bad_restore.stderr);
    assert!(
        stderr_text.contains("AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH"),
        "expected checksum mismatch error code, got: {stderr_text}"
    );
    assert_eq!(
        fs::read(fixture.agents_dir.join("mcp_config.json")).unwrap(),
        projected_mcp_bytes
    );
    assert_eq!(
        fs::read(fixture.agents_dir.join("skills.json")).unwrap(),
        projected_skills_bytes
    );
    assert_eq!(
        fs::read(fixture.agents_dir.join("plugins.json")).unwrap(),
        projected_plugins_bytes
    );
}

fn create_live_fixture(
    idle_timeout_sec: u64,
) -> (
    tempfile::TempDir,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    let tmp = tempfile::tempdir().expect("create live tempdir");
    let workspace = tmp.path().join("ws");
    let trust_file = tmp.path().join("trusted-workspaces.json");
    let agents_dir = workspace.join(".agents");
    let config_dir = workspace.join(".agy-lazy");
    let spawn_log = workspace.join("live_spawns.log");
    fs::create_dir_all(&agents_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    let current_exe = std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned();
    let mcp_config = json!({
        "mcpServers": {
            "live-mock": {
                "command": current_exe,
                "args": [],
                "env": {
                    MOCK_ENV_FLAG: "1",
                    MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                }
            },
            "agy-lazy": {
                "command": "agy-lazy",
                "args": ["serve"]
            }
        }
    });
    fs::write(
        agents_dir.join("mcp_config.json"),
        serde_json::to_vec_pretty(&mcp_config).unwrap(),
    )
    .unwrap();

    let config_path = config_dir.join("config.toml");
    let config_toml = format!(
        r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = false
extra_skill_dirs = []
extra_mcp_configs = []
schema_cache_ttl_sec = 3600

[pinning]
default_tier = "lazy"
pinned = []
excluded = []
max_pinned_tokens = 2000
max_meta_tool_tokens = 400

[lua_policy]
enabled = false
instruction_limit = 100000
memory_limit_bytes = 4194304

[mcp_proxy]
idle_timeout_sec = {idle_timeout_sec}
call_timeout_ms = 10000
max_concurrent_servers = 4

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[telemetry]
enabled = true
log_path = "telemetry.jsonl"
baseline_turns = 5
min_net_savings_ratio = 0.30
promote_after_searches = 3
"#
    );
    fs::write(&config_path, config_toml).unwrap();
    let trust_out = Command::new(AGY_LAZY_BIN)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("trust")
        .output()
        .expect("trust live fixture workspace");
    assert!(
        trust_out.status.success(),
        "trust live fixture failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );
    (
        tmp,
        workspace,
        agents_dir,
        config_path,
        spawn_log,
        trust_file,
    )
}

fn count_spawns(log_path: &Path) -> usize {
    match fs::read_to_string(log_path) {
        Ok(text) => text.lines().filter(|l| !l.trim().is_empty()).count(),
        Err(_) => 0,
    }
}

// ---------------------------------------------------------------------------
// Test 5: live `agy-lazy index`, cache skip, `--force`, `find`, `call`, `sync --index`
// ---------------------------------------------------------------------------

fn test_live_index_find_call_cache_skip_and_sync_index() {
    let (_tmp, workspace, _agents_dir, config_path, spawn_log, trust_file) =
        create_live_fixture(300);
    let cache_dir = workspace.join(".agy-lazy").join("cache");
    assert!(
        !cache_dir.exists(),
        "must start with zero pre-written cache"
    );

    let run = |args: &[&str]| {
        Command::new(AGY_LAZY_BIN)
            .env("AGY_LAZY_TRUST_FILE", &trust_file)
            .arg("--workspace")
            .arg(&workspace)
            .arg("--config")
            .arg(&config_path)
            .args(args)
            .output()
            .expect("run agy-lazy")
    };

    // 1. Live index probes mock server across 2 nextCursor pages and skips self-server `agy-lazy`.
    let idx1 = run(&["index"]);
    assert!(
        idx1.status.success(),
        "index failed: stderr={}",
        String::from_utf8_lossy(&idx1.stderr)
    );
    let summary1: Value = serde_json::from_slice(&idx1.stdout).expect("IndexSummary JSON");
    assert_eq!(summary1["probed_servers"], json!(1));
    assert_eq!(summary1["skipped_fresh"], json!(0));
    assert_eq!(summary1["discovered_tools"], json!(2));
    assert_eq!(summary1["failed_servers"], json!([]));
    assert!(cache_dir.is_dir(), "index must populate .agy-lazy/cache");
    let cache_files = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .count();
    assert_eq!(cache_files, 1, "expected 1 cached server schema file");
    let spawns_after_index = count_spawns(&spawn_log);
    assert_eq!(spawns_after_index, 1);

    // 2. `find` discovers live-probed tools with zero additional spawn.
    let found = run(&["find", "live_echo"]);
    assert!(
        found.status.success(),
        "find failed: stderr={}",
        String::from_utf8_lossy(&found.stderr)
    );
    let found_json: Value = serde_json::from_slice(&found.stdout).expect("find JSON");
    let items = found_json["items"].as_array().expect("items");
    assert!(
        items.iter().any(|i| i["id"] == "mcp:live-mock:live_echo"),
        "expected live_echo in find output: {found_json}"
    );
    assert_eq!(count_spawns(&spawn_log), spawns_after_index);

    // 3. `call` invokes the live-probed tool.
    let called = run(&[
        "call",
        "mcp:live-mock:live_echo",
        "--args",
        r#"{"msg":"hello-live"}"#,
    ]);
    assert!(
        called.status.success(),
        "call failed: stderr={}",
        String::from_utf8_lossy(&called.stderr)
    );
    let call_json: Value = serde_json::from_slice(&called.stdout).expect("call JSON");
    assert_eq!(call_json["ok"], json!(true));
    assert_eq!(call_json["spawned_cold"], json!(true));
    assert_eq!(
        call_json["content"]["structuredContent"]["arguments"]["msg"],
        json!("hello-live")
    );
    let spawns_after_call = count_spawns(&spawn_log);
    assert_eq!(spawns_after_call, 2);

    // 4. Second `index` skips fresh cache entry with zero spawns.
    let idx2 = run(&["index"]);
    assert!(idx2.status.success());
    let summary2: Value = serde_json::from_slice(&idx2.stdout).expect("IndexSummary JSON 2");
    assert_eq!(summary2["probed_servers"], json!(0));
    assert_eq!(summary2["skipped_fresh"], json!(1));
    assert_eq!(summary2["failed_servers"], json!([]));
    assert_eq!(count_spawns(&spawn_log), spawns_after_call);

    // 5. `index --force` re-probes despite fresh cache.
    let idx3 = run(&["index", "--server", "live-mock", "--force"]);
    assert!(
        idx3.status.success(),
        "index --force failed: stderr={}",
        String::from_utf8_lossy(&idx3.stderr)
    );
    let summary3: Value = serde_json::from_slice(&idx3.stdout).expect("IndexSummary JSON 3");
    assert_eq!(summary3["probed_servers"], json!(1));
    assert_eq!(summary3["skipped_fresh"], json!(0));
    assert_eq!(summary3["discovered_tools"], json!(2));
    assert_eq!(summary3["failed_servers"], json!([]));
    assert_eq!(count_spawns(&spawn_log), spawns_after_call + 1);

    // 6. `sync --scope workspace --index` on a brand-new no-cache workspace probes live before projecting.
    let (_tmp2, ws2, _agents2, cfg2, _log2, trust2) = create_live_fixture(300);
    let sync_idx = Command::new(AGY_LAZY_BIN)
        .env("AGY_LAZY_TRUST_FILE", &trust2)
        .arg("--workspace")
        .arg(&ws2)
        .arg("--config")
        .arg(&cfg2)
        .args(["sync", "--scope", "workspace", "--index"])
        .output()
        .expect("run sync --index");
    assert!(
        sync_idx.status.success(),
        "sync --index failed: stderr={}",
        String::from_utf8_lossy(&sync_idx.stderr)
    );
    let manifest: Value = serde_json::from_slice(&sync_idx.stdout).expect("manifest JSON");
    let snap_schema = load_schema("snapshot.schema.json");
    let snap_validator =
        jsonschema::draft202012::new(&snap_schema).expect("compile snapshot schema");
    if let Err(err) = snap_validator.validate(&manifest) {
        panic!("sync --index snapshot manifest invalid: {err}\n{manifest}");
    }
    assert!(
        ws2.join(".agy-lazy").join("cache").is_dir(),
        "sync --index must populate schema cache"
    );

    // Post-sync `find` and `call` discover the hidden live-mock tools via ManagedInventory.
    let post_find = Command::new(AGY_LAZY_BIN)
        .env("AGY_LAZY_TRUST_FILE", &trust2)
        .arg("--workspace")
        .arg(&ws2)
        .arg("--config")
        .arg(&cfg2)
        .args(["find", "live_echo"])
        .output()
        .expect("post-sync find");
    assert!(post_find.status.success());
    let post_find_json: Value = serde_json::from_slice(&post_find.stdout).expect("find JSON");
    assert!(post_find_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "mcp:live-mock:live_echo"));
}

// ---------------------------------------------------------------------------
// Test 6: Background idle reaper reaps idle connection without stalling `serve`
// ---------------------------------------------------------------------------

fn test_idle_reaper_reaps_without_stalling_serve() {
    let (_tmp, workspace, _agents_dir, config_path, spawn_log, trust_file) = create_live_fixture(1);

    // Populate cache via live index first (zero hand-written cache JSON).
    let idx = Command::new(AGY_LAZY_BIN)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--config")
        .arg(&config_path)
        .arg("index")
        .output()
        .expect("index for idle reaper test");
    assert!(idx.status.success());
    let base_spawns = count_spawns(&spawn_log);

    let mut child = Command::new(AGY_LAZY_BIN)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve for idle reaper");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send = |stdin: &mut std::process::ChildStdin, frame: Value| {
        let line = format!("{}\n", serde_json::to_string(&frame).unwrap());
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
    };
    let recv = |stdout: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read RPC line");
        assert!(n > 0, "unexpected EOF from serve");
        serde_json::from_str(&line).expect("JSON-RPC frame")
    };

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "reaper-test", "version": "0.1.0" }
            }
        }),
    );
    let _ = recv(&mut stdout);
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );

    // First call spawns downstream child #1.
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": { "id": "mcp:live-mock:live_ping", "arguments": { "label": "one" } }
            }
        }),
    );
    let call1 = recv(&mut stdout);
    assert_eq!(call1["result"]["isError"], json!(false));
    assert_eq!(
        call1["result"]["structuredContent"]["spawned_cold"],
        json!(true)
    );
    let pid1 = call1["result"]["structuredContent"]["content"]["structuredContent"]["server_pid"]
        .as_u64()
        .expect("pid1");

    // Wait longer than idle_timeout_sec (1s) + reaper tick interval (1s).
    std::thread::sleep(std::time::Duration::from_millis(3200));

    // Confirm `serve` remains responsive immediately after idle reaping.
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    );
    let ping = recv(&mut stdout);
    assert_eq!(ping["id"], json!(3));

    // Second call must cold-spawn a NEW downstream child because the idle reaper evicted child #1.
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "lazy_call",
                "arguments": { "id": "mcp:live-mock:live_ping", "arguments": { "label": "two" } }
            }
        }),
    );
    let call2 = recv(&mut stdout);
    assert_eq!(call2["result"]["isError"], json!(false));
    assert_eq!(
        call2["result"]["structuredContent"]["spawned_cold"],
        json!(true),
        "expected idle reaper to evict session before second call: {call2}"
    );
    let pid2 = call2["result"]["structuredContent"]["content"]["structuredContent"]["server_pid"]
        .as_u64()
        .expect("pid2");
    assert_ne!(
        pid1, pid2,
        "expected fresh downstream process after idle reap"
    );
    assert_eq!(count_spawns(&spawn_log), base_spawns + 2);

    drop(stdin);
    let status = child.wait().expect("wait serve");
    assert!(status.success(), "serve exited with {status}");
}

// ---------------------------------------------------------------------------
// Test 7: Global scope `sync --scope global --index` -> inventory -> `restore --scope global`
// ---------------------------------------------------------------------------

fn test_global_scope_sync_inventory_and_restore() {
    let tmp = tempfile::tempdir().expect("create global test tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let global_root = fake_home.join(".gemini").join("config");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(global_root.join("plugins").join("unused-pack")).unwrap();
    fs::create_dir_all(global_root.join("plugins").join("agy-lazy")).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    let current_exe = std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned();
    let orig_mcp = serde_json::to_vec_pretty(&json!({
        "mcpServers": {
            "global-mock": {
                "command": current_exe,
                "args": [],
                "env": { MOCK_ENV_FLAG: "1" }
            },
            "hub": {
                "command": "node",
                "args": ["/plugins/agy-lazy/scripts/agy-lazy-mcp.mjs", "serve"]
            }
        }
    }))
    .unwrap();
    let orig_config = serde_json::to_vec_pretty(&json!({
        "theme": "dark",
        "plugins": {
            "agy-lazy": { "enabled": true, "keep": 1 },
            "unused-pack": { "enabled": true, "opt": "x" }
        }
    }))
    .unwrap();
    fs::write(global_root.join("mcp_config.json"), &orig_mcp).unwrap();
    fs::write(global_root.join("config.json"), &orig_config).unwrap();

    let config_path = config_dir.join("config.toml");
    fs::write(
        &config_path,
        r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = true
extra_skill_dirs = []
extra_mcp_configs = []
schema_cache_ttl_sec = 3600

[pinning]
default_tier = "lazy"
pinned = []
excluded = []
max_pinned_tokens = 2000
max_meta_tool_tokens = 400

[lua_policy]
enabled = false
instruction_limit = 100000
memory_limit_bytes = 4194304

[mcp_proxy]
idle_timeout_sec = 300
call_timeout_ms = 10000
max_concurrent_servers = 4

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[telemetry]
enabled = true
log_path = "telemetry.jsonl"
baseline_turns = 5
min_net_savings_ratio = 0.30
promote_after_searches = 3
"#,
    )
    .unwrap();

    let trust_file = tmp.path().join("trusted-workspaces.json");
    let trust_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("trust")
        .output()
        .expect("trust global test workspace");
    assert!(
        trust_out.status.success(),
        "trust global test workspace failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    let run_global = |args: &[&str]| {
        Command::new(AGY_LAZY_BIN)
            .env("HOME", &fake_home)
            .env("USERPROFILE", &fake_home)
            .env("AGY_LAZY_TRUST_FILE", &trust_file)
            .arg("--workspace")
            .arg(&workspace)
            .arg("--config")
            .arg(&config_path)
            .args(args)
            .output()
            .expect("run agy-lazy global")
    };

    // 1. sync --scope global --index
    let sync_out = run_global(&["sync", "--scope", "global", "--index"]);
    assert!(
        sync_out.status.success(),
        "global sync --index failed: stderr={}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let manifest: Value = serde_json::from_slice(&sync_out.stdout).expect("manifest JSON");
    assert_eq!(manifest["entries"].as_array().unwrap().len(), 5);
    assert!(manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["relative_path"] == "plugins/agy-lazy/rules/catalog-index.md"));

    // Verify official projections & non-destructive global config.json merge.
    let proj_mcp: Value =
        serde_json::from_slice(&fs::read(global_root.join("mcp_config.json")).unwrap()).unwrap();
    let mcp_keys: Vec<&String> = proj_mcp["mcpServers"].as_object().unwrap().keys().collect();
    assert_eq!(mcp_keys, vec!["agy-lazy"]);

    let proj_skills: Value =
        serde_json::from_slice(&fs::read(global_root.join("skills.json")).unwrap()).unwrap();
    assert_eq!(proj_skills["entries"], json!([]));

    let proj_cfg: Value =
        serde_json::from_slice(&fs::read(global_root.join("config.json")).unwrap()).unwrap();
    assert_eq!(proj_cfg["theme"], json!("dark"));
    assert_eq!(proj_cfg["plugins"]["agy-lazy"]["enabled"], json!(true));
    assert_eq!(proj_cfg["plugins"]["agy-lazy"]["keep"], json!(1));
    assert_eq!(proj_cfg["plugins"]["unused-pack"]["enabled"], json!(false));
    assert_eq!(proj_cfg["plugins"]["unused-pack"]["opt"], json!("x"));

    // 2. Post-sync find discovers hidden global tool via global ManagedInventory.
    let found = run_global(&["find", "live_echo"]);
    assert!(
        found.status.success(),
        "global post-sync find failed: stderr={}",
        String::from_utf8_lossy(&found.stderr)
    );
    let found_json: Value = serde_json::from_slice(&found.stdout).expect("find JSON");
    assert!(found_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "mcp:global-mock:live_echo"));

    // 3. restore --scope global brings back exact originals and cleans created files & inventory.json.
    let restore_out = run_global(&["restore", "--scope", "global"]);
    assert!(
        restore_out.status.success(),
        "global restore failed: stderr={}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert_eq!(
        fs::read(global_root.join("mcp_config.json")).unwrap(),
        orig_mcp
    );
    assert_eq!(
        fs::read(global_root.join("config.json")).unwrap(),
        orig_config
    );
    assert!(!global_root.join("skills.json").exists());
    assert!(!global_root.join("plugins.json").exists());
    assert!(!global_root
        .join(".agy-lazy")
        .join("snapshots")
        .join("inventory.json")
        .exists());
}

// ---------------------------------------------------------------------------
// Test 8: RC.2 mixed-env `--dry-run`, protection, skill vaulting, & tamper fail-closed
// ---------------------------------------------------------------------------

fn write_plugin_skill(plugin_dir: &Path, skill_name: &str, desc: &str) {
    let dir = plugin_dir.join("skills").join(skill_name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("SKILL.md"),
        format!(
            "---\nname: {skill_name}\ndescription: {desc}\ntags: [\"rc2\"]\n---\n\n# {skill_name}\n{desc}\n"
        ),
    )
    .unwrap();
}

fn test_rc2_mixed_env_dry_run_vault_and_tamper_restore() {
    let tmp = tempfile::tempdir().expect("create rc2 mixed-env tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let global_root = fake_home.join(".gemini").join("config");
    let plugins_root = global_root.join("plugins");
    let config_dir = workspace.join(".agy-lazy");
    let spawn_log = workspace.join("rc2_spawns.log");

    fs::create_dir_all(&plugins_root).unwrap();
    fs::create_dir_all(&config_dir).unwrap();

    // 1. Self plugin with mcp_config.json (must never be disabled; omits duplicate top-level agy-lazy)
    let self_plugin = plugins_root.join("agy-lazy");
    fs::create_dir_all(&self_plugin).unwrap();
    fs::write(
        self_plugin.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "hub": {
                    "command": "node",
                    "args": ["/plugins/agy-lazy/scripts/agy-lazy-mcp.mjs", "serve"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. Pure skill plugin (MUST be disabled)
    write_plugin_skill(
        &plugins_root.join("pure-skills"),
        "pure-helper",
        "Pure skill plugin eligible for disabling.",
    );

    // 3. Capability-protected plugins (hooks / rules / agents / sidecars / themes)
    let current_exe = std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned();
    let hooked = plugins_root.join("hooked-plugin");
    write_plugin_skill(&hooked, "hooked-skill", "Plugin with hooks.");
    fs::create_dir_all(hooked.join("hooks")).unwrap();
    fs::write(hooked.join("hooks").join("hooks.json"), "{}\n").unwrap();
    fs::write(
        hooked.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "hooked-srv": {
                    "command": current_exe,
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 3b. Pre-disabled plugin in config.json (must be skipped entirely)
    let pre_disabled = plugins_root.join("pre-disabled-plugin");
    write_plugin_skill(
        &pre_disabled,
        "pre-disabled-skill",
        "Already disabled plugin.",
    );
    fs::write(
        pre_disabled.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "pre-disabled-srv": {
                    "command": current_exe,
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let ruled = plugins_root.join("ruled-plugin");
    write_plugin_skill(&ruled, "ruled-skill", "Plugin with rules.");
    fs::create_dir_all(ruled.join("rules")).unwrap();
    fs::write(ruled.join("rules").join("style.md"), "# Rule\n").unwrap();

    let agent = plugins_root.join("agent-plugin");
    write_plugin_skill(&agent, "agent-skill", "Plugin with agents.");
    fs::create_dir_all(agent.join("agents")).unwrap();
    fs::write(agent.join("agents").join("reviewer.md"), "# Agent\n").unwrap();

    let sidecar = plugins_root.join("sidecar-plugin");
    write_plugin_skill(&sidecar, "sidecar-skill", "Plugin with sidecars.");
    fs::create_dir_all(sidecar.join("sidecars").join("companion")).unwrap();
    fs::write(
        sidecar
            .join("sidecars")
            .join("companion")
            .join("sidecar.json"),
        "{}\n",
    )
    .unwrap();

    let theme = plugins_root.join("theme-plugin");
    write_plugin_skill(&theme, "theme-skill", "Plugin with themes.");
    fs::create_dir_all(theme.join("themes")).unwrap();
    fs::write(theme.join("themes").join("dark.json"), "{}\n").unwrap();

    // 4. OAuth / serverUrl managed MCP plugin (protected + native ownership, not duplicated)
    let oauth_plugin = plugins_root.join("oauth-mcp-plugin");
    write_plugin_skill(&oauth_plugin, "oauth-skill", "Plugin with OAuth MCP.");
    fs::write(
        oauth_plugin.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "oauth-remote": {
                    "serverUrl": "http://127.0.0.1:1/mcp"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 4b. Remote https:// plugin server with url only (no static auth headers -> oauth_managed_mcp)
    let https_oauth_plugin = plugins_root.join("https-oauth-plugin");
    write_plugin_skill(
        &https_oauth_plugin,
        "https-oauth-skill",
        "Plugin with remote HTTPS MCP without static auth.",
    );
    fs::write(
        https_oauth_plugin.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "https-oauth-remote": {
                    "url": "https://remote-vendor.example.com/mcp"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 5. Explicitly allowlisted pure skill plugin
    write_plugin_skill(
        &plugins_root.join("explicit-keep"),
        "kept-skill",
        "Explicitly allowlisted plugin.",
    );

    // 6. Loose direct skills/ directory (vaulted during live sync, still callable)
    let loose_skill_dir = global_root.join("skills").join("loose-runbook");
    let loose_refs_dir = loose_skill_dir.join("references");
    fs::create_dir_all(&loose_refs_dir).unwrap();
    let orig_loose_skill_md = b"---\nname: loose-runbook\ndescription: Loose direct global runbook vaulted on sync.\ntags: [\"rc2\", \"vault\"]\n---\n\n# Loose Runbook\nVerify vault hydration works seamlessly.\n".to_vec();
    let orig_loose_ref_md = b"# Vaulted Reference\nExact bytes preserved.\n".to_vec();
    fs::write(loose_skill_dir.join("SKILL.md"), &orig_loose_skill_md).unwrap();
    fs::write(loose_refs_dir.join("notes.md"), &orig_loose_ref_md).unwrap();

    // 7. Global configs (mcp_config.json, skills.json, plugins.json, config.json)
    let orig_mcp = serde_json::to_vec_pretty(&json!({
        "mcpServers": {
            "GitKraken": {
                "command": "gk",
                "args": ["mcp"],
                "disabled": true
            },
            "global-mock": {
                "command": current_exe,
                "args": [],
                "env": {
                    MOCK_ENV_FLAG: "1",
                    MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                }
            },
            "pinned-keep-srv": {
                "command": current_exe,
                "args": [],
                "env": {
                    MOCK_ENV_FLAG: "1",
                    MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned()
                }
            },
            "hub": {
                "command": "node",
                "args": ["/plugins/agy-lazy/scripts/agy-lazy-mcp.mjs", "serve"]
            }
        }
    }))
    .unwrap();
    let orig_skills = serde_json::to_vec_pretty(&json!({
        "entries": [{ "path": "skills", "include_only": ["loose-runbook"] }]
    }))
    .unwrap();
    let orig_plugins = serde_json::to_vec_pretty(&json!({
        "entries": [{ "path": "plugins", "include_only": ["pure-skills", "hooked-plugin"] }]
    }))
    .unwrap();
    let orig_config = serde_json::to_vec_pretty(&json!({
        "theme": "light",
        "plugins": {
            "agy-lazy": { "enabled": true },
            "pure-skills": { "enabled": true },
            "hooked-plugin": { "enabled": true },
            "pre-disabled-plugin": { "enabled": false },
            "ruled-plugin": { "enabled": true },
            "agent-plugin": { "enabled": true },
            "sidecar-plugin": { "enabled": true },
            "theme-plugin": { "enabled": true },
            "oauth-mcp-plugin": { "enabled": true },
            "https-oauth-plugin": { "enabled": true },
            "explicit-keep": { "enabled": true }
        }
    }))
    .unwrap();
    fs::write(global_root.join("mcp_config.json"), &orig_mcp).unwrap();
    fs::write(global_root.join("skills.json"), &orig_skills).unwrap();
    fs::write(global_root.join("plugins.json"), &orig_plugins).unwrap();
    fs::write(global_root.join("config.json"), &orig_config).unwrap();

    let config_path = config_dir.join("config.toml");
    fs::write(
        &config_path,
        r#"
schema_version = 1

[discovery]
include_workspace = true
include_global = true
extra_skill_dirs = []
extra_mcp_configs = []
schema_cache_ttl_sec = 3600

[pinning]
default_tier = "lazy"
pinned = []
excluded = []
max_pinned_tokens = 2000
max_meta_tool_tokens = 400

[lua_policy]
enabled = false
instruction_limit = 100000
memory_limit_bytes = 4194304

[mcp_proxy]
idle_timeout_sec = 300
call_timeout_ms = 10000
max_concurrent_servers = 4

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"
verify_checksums_on_restore = true

[adapter.protection]
protect_hooks_rules_agents = true
official_marketplace_policy = "all"
vault_direct_skills = true
protected_plugins = ["explicit-keep"]
protected_servers = ["pinned-keep-srv"]

[telemetry]
enabled = true
log_path = "telemetry.jsonl"
baseline_turns = 5
min_net_savings_ratio = 0.30
promote_after_searches = 3
"#,
    )
    .unwrap();

    let trust_file = tmp.path().join("trusted-workspaces.json");
    let trust_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("trust")
        .output()
        .expect("trust rc2 test workspace");
    assert!(
        trust_out.status.success(),
        "trust rc2 test workspace failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    let run_rc2 = |args: &[&str]| {
        Command::new(AGY_LAZY_BIN)
            .env("HOME", &fake_home)
            .env("USERPROFILE", &fake_home)
            .env("AGY_LAZY_TRUST_FILE", &trust_file)
            .arg("--workspace")
            .arg(&workspace)
            .arg("--config")
            .arg(&config_path)
            .args(args)
            .output()
            .expect("run agy-lazy rc2")
    };
    let config_root_str = global_root.to_string_lossy().into_owned();
    let snapshot_dir = global_root.join(".agy-lazy").join("snapshots");

    // 1. `--dry-run` (also with `--index` to verify zero spawn & zero cache write)
    let dry_out = run_rc2(&[
        "sync",
        "--scope",
        "global",
        "--config-root",
        &config_root_str,
        "--index",
        "--dry-run",
    ]);
    assert!(
        dry_out.status.success(),
        "dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let report: Value = serde_json::from_slice(&dry_out.stdout).expect("SyncDryRunReport JSON");
    assert_eq!(report["scope"], json!("global"));
    assert!(report["would_disable_plugins"].is_array());
    assert!(report["protected_plugins"].is_array());
    assert!(report["would_proxy_servers"].is_array());
    assert!(report["whitelisted_servers"].is_array());
    assert!(report["would_vault_skills"].is_array());
    assert!(report["estimated_tokens_before"].is_u64());
    assert!(report["estimated_tokens_after"].is_u64());
    assert!(report["estimated_tokens_saved"].is_i64());

    let would_disable: Vec<&str> = report["would_disable_plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        would_disable.contains(&"pure-skills"),
        "expected pure-skills in would_disable_plugins: {report}"
    );
    for protected in [
        "agy-lazy",
        "hooked-plugin",
        "pre-disabled-plugin",
        "ruled-plugin",
        "agent-plugin",
        "sidecar-plugin",
        "theme-plugin",
        "oauth-mcp-plugin",
        "https-oauth-plugin",
        "explicit-keep",
    ] {
        assert!(
            !would_disable.contains(&protected),
            "protected/pre-disabled plugin '{protected}' must never appear in would_disable_plugins: {report}"
        );
    }

    let protected_plugin_names: Vec<&str> = report["protected_plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["plugin_name"].as_str().unwrap())
        .collect();
    assert!(
        !protected_plugin_names.contains(&"pre-disabled-plugin"),
        "pre-disabled plugin must not appear in protected_plugins: {report}"
    );
    let https_plugin_rec = report["protected_plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["plugin_name"] == "https-oauth-plugin")
        .expect("https-oauth-plugin must be protected");
    assert!(https_plugin_rec["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "oauth_managed_mcp"));

    let would_vault: Vec<&str> = report["would_vault_skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        would_vault.contains(&"loose-runbook"),
        "expected loose-runbook in would_vault_skills: {report}"
    );

    let whitelisted: Vec<&str> = report["whitelisted_servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["server_name"].as_str().unwrap())
        .collect();
    assert!(
        whitelisted.contains(&"pinned-keep-srv"),
        "expected pinned-keep-srv in whitelisted_servers: {report}"
    );
    assert!(
        whitelisted.contains(&"oauth-remote"),
        "expected oauth-remote in whitelisted_servers: {report}"
    );
    assert!(
        whitelisted.contains(&"https-oauth-remote"),
        "expected https-oauth-remote in whitelisted_servers: {report}"
    );
    assert!(
        whitelisted.contains(&"hooked-srv"),
        "expected hooked-srv in whitelisted_servers: {report}"
    );
    assert!(
        !whitelisted.contains(&"pre-disabled-srv"),
        "pre-disabled-srv must not appear in whitelisted_servers: {report}"
    );

    let would_proxy: Vec<&str> = report["would_proxy_servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        would_proxy,
        vec!["global-mock"],
        "only global-mock should be proxied: {report}"
    );

    // Zero mutation check after `--dry-run`
    assert!(
        !snapshot_dir.exists(),
        "dry-run must not create snapshot dir"
    );
    assert!(
        !workspace.join(".agy-lazy").join("cache").exists(),
        "dry-run --index must not populate cache"
    );
    assert_eq!(count_spawns(&spawn_log), 0, "dry-run must not spawn MCP");
    assert_eq!(
        fs::read(global_root.join("mcp_config.json")).unwrap(),
        orig_mcp
    );
    assert_eq!(
        fs::read(global_root.join("skills.json")).unwrap(),
        orig_skills
    );
    assert_eq!(
        fs::read(global_root.join("plugins.json")).unwrap(),
        orig_plugins
    );
    assert_eq!(
        fs::read(global_root.join("config.json")).unwrap(),
        orig_config
    );
    assert!(loose_skill_dir.join("SKILL.md").is_file());

    // 2. Live `sync --scope global --config-root <tmp> --index`
    let sync_out = run_rc2(&[
        "sync",
        "--scope",
        "global",
        "--config-root",
        &config_root_str,
        "--index",
    ]);
    assert!(
        sync_out.status.success(),
        "rc2 live sync failed: stderr={}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let manifest: Value = serde_json::from_slice(&sync_out.stdout).expect("SnapshotManifest JSON");
    let snap_schema = load_schema("snapshot.schema.json");
    let snap_validator =
        jsonschema::draft202012::new(&snap_schema).expect("compile snapshot schema");
    if let Err(err) = snap_validator.validate(&manifest) {
        panic!("rc2 snapshot manifest invalid: {err}\n{manifest}");
    }

    let proj_cfg: Value =
        serde_json::from_slice(&fs::read(global_root.join("config.json")).unwrap()).unwrap();
    assert_eq!(proj_cfg["plugins"]["pure-skills"]["enabled"], json!(false));
    assert_eq!(
        proj_cfg["plugins"]["pre-disabled-plugin"]["enabled"],
        json!(false)
    );
    for protected in [
        "agy-lazy",
        "hooked-plugin",
        "ruled-plugin",
        "agent-plugin",
        "sidecar-plugin",
        "theme-plugin",
        "oauth-mcp-plugin",
        "https-oauth-plugin",
        "explicit-keep",
    ] {
        assert_eq!(
            proj_cfg["plugins"][protected]["enabled"],
            json!(true),
            "protected plugin '{protected}' must remain enabled"
        );
    }

    // Wave 1: `sync --index` probes ONLY proxy-eligible servers (`global-mock` and proxyable
    // sub-plugin `hooked-srv` == 2 spawns), skipping whitelisted `pinned-keep-srv`,
    // `oauth_managed_mcp` (`oauth-remote`, `https-oauth-remote`), and pre-disabled servers.
    assert_eq!(
        count_spawns(&spawn_log),
        2,
        "sync --index must probe only proxy-eligible servers (skipping whitelisted/oauth/pre-disabled)"
    );

    let proj_mcp: Value =
        serde_json::from_slice(&fs::read(global_root.join("mcp_config.json")).unwrap()).unwrap();
    let mcp_servers = proj_mcp["mcpServers"].as_object().unwrap();
    assert!(
        !mcp_servers.contains_key("agy-lazy"),
        "global sync must omit duplicate top-level agy-lazy when plugins/agy-lazy/mcp_config.json exists"
    );
    assert!(mcp_servers.contains_key("pinned-keep-srv"));
    assert_eq!(
        mcp_servers["GitKraken"],
        json!({ "command": "gk", "args": ["mcp"], "disabled": true })
    );
    assert!(!mcp_servers.contains_key("oauth-remote"));
    assert!(!mcp_servers.contains_key("https-oauth-remote"));
    assert!(!mcp_servers.contains_key("hooked-srv"));
    assert!(!mcp_servers.contains_key("pre-disabled-srv"));
    assert!(!mcp_servers.contains_key("global-mock"));

    // Loose direct skill was vaulted (content-addressed blob) and removed from active skills/
    assert!(!loose_skill_dir.exists());
    let vaulted_entry = manifest["vault_entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["relative_path"] == "skills/loose-runbook/SKILL.md")
        .expect("loose-runbook vault entry in manifest");
    let vaulted_skill_md = snapshot_dir.join(vaulted_entry["vault_rel_path"].as_str().unwrap());
    assert!(vaulted_skill_md.is_file());

    // Vaulted skill remains searchable, inspectable, and callable via CLI / MCP router
    let found = run_rc2(&["find", "loose-runbook"]);
    assert!(found.status.success());
    let found_json: Value = serde_json::from_slice(&found.stdout).unwrap();
    assert!(found_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "skill:loose-runbook"));

    let inspected = run_rc2(&["inspect", "skill:loose-runbook"]);
    assert!(inspected.status.success());
    let inspected_json: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert!(inspected_json["skill_body"]
        .as_str()
        .unwrap()
        .contains("Verify vault hydration works seamlessly."));

    let called = run_rc2(&[
        "call",
        "skill:loose-runbook",
        "--args",
        r#"{"target":"rc2"}"#,
    ]);
    assert!(called.status.success());
    let called_json: Value = serde_json::from_slice(&called.stdout).unwrap();
    assert_eq!(called_json["ok"], json!(true));
    assert_eq!(called_json["kind"], json!("skill"));
    assert!(called_json["content"]["instructions"]
        .as_str()
        .unwrap()
        .contains("Verify vault hydration works seamlessly."));

    // Hidden global-mock MCP tool remains discoverable via ManagedInventory
    let found_mcp = run_rc2(&["find", "live_echo"]);
    assert!(found_mcp.status.success());
    let found_mcp_json: Value = serde_json::from_slice(&found_mcp.stdout).unwrap();
    assert!(found_mcp_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "mcp:global-mock:live_echo"));

    // 3. Byte-for-byte `restore --scope global --config-root <tmp>`
    let restore_out = run_rc2(&[
        "restore",
        "--scope",
        "global",
        "--config-root",
        &config_root_str,
    ]);
    assert!(
        restore_out.status.success(),
        "rc2 restore failed: stderr={}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert_eq!(
        fs::read(global_root.join("mcp_config.json")).unwrap(),
        orig_mcp
    );
    assert_eq!(
        fs::read(global_root.join("skills.json")).unwrap(),
        orig_skills
    );
    assert_eq!(
        fs::read(global_root.join("plugins.json")).unwrap(),
        orig_plugins
    );
    assert_eq!(
        fs::read(global_root.join("config.json")).unwrap(),
        orig_config
    );
    assert_eq!(
        fs::read(loose_skill_dir.join("SKILL.md")).unwrap(),
        orig_loose_skill_md
    );
    assert_eq!(
        fs::read(loose_refs_dir.join("notes.md")).unwrap(),
        orig_loose_ref_md
    );
    assert!(!snapshot_dir.join("inventory.json").exists());

    // 4. Tampered vault file SHA-256 fails closed with zero partial restore
    let resync_out = run_rc2(&[
        "sync",
        "--scope",
        "global",
        "--config-root",
        &config_root_str,
    ]);
    assert!(resync_out.status.success());
    let projected_mcp = fs::read(global_root.join("mcp_config.json")).unwrap();
    let projected_skills = fs::read(global_root.join("skills.json")).unwrap();
    let projected_plugins = fs::read(global_root.join("plugins.json")).unwrap();
    let projected_config = fs::read(global_root.join("config.json")).unwrap();

    let mut tampered = fs::read(&vaulted_skill_md).unwrap();
    tampered.push(b'!');
    fs::write(&vaulted_skill_md, &tampered).unwrap();

    let bad_restore = run_rc2(&[
        "restore",
        "--scope",
        "global",
        "--config-root",
        &config_root_str,
    ]);
    assert!(
        !bad_restore.status.success(),
        "restore must fail closed on tampered vault skill file"
    );
    let stderr_text = String::from_utf8_lossy(&bad_restore.stderr);
    assert!(
        stderr_text.contains("AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH"),
        "expected AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH, got: {stderr_text}"
    );
    assert_eq!(
        fs::read(global_root.join("mcp_config.json")).unwrap(),
        projected_mcp
    );
    assert_eq!(
        fs::read(global_root.join("skills.json")).unwrap(),
        projected_skills
    );
    assert_eq!(
        fs::read(global_root.join("plugins.json")).unwrap(),
        projected_plugins
    );
    assert_eq!(
        fs::read(global_root.join("config.json")).unwrap(),
        projected_config
    );
    assert!(!loose_skill_dir.exists());
    assert!(snapshot_dir.join("inventory.json").is_file());
}

fn test_sync_config_root_index_reloads_cache_and_proxies_plugin_mcp() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let custom_root = tmp.path().join("custom-global-root");
    let plugin_dir = custom_root.join("plugins").join("custom-plug");
    fs::create_dir_all(fake_home.join(".gemini").join("config")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&plugin_dir).unwrap();

    fs::write(custom_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
    fs::write(custom_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
    fs::write(plugin_dir.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();

    let self_bin = std::env::current_exe().expect("current_exe");
    let orig_plugin_mcp = serde_json::to_vec_pretty(&json!({
        "mcpServers": {
            "custom-mock": {
                "command": self_bin,
                "args": [],
                "env": {
                    (MOCK_ENV_FLAG): "1"
                }
            }
        }
    }))
    .unwrap();
    fs::write(plugin_dir.join("mcp_config.json"), &orig_plugin_mcp).unwrap();

    let custom_root_str = custom_root.to_string_lossy().into_owned();
    let sync_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "sync",
            "--scope",
            "global",
            "--config-root",
            &custom_root_str,
            "--index",
        ])
        .output()
        .expect("run sync --config-root --index");
    assert!(
        sync_out.status.success(),
        "sync --config-root --index failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    let cache_dir = custom_root.join(".agy-lazy").join("cache");
    assert!(
        cache_dir.is_dir(),
        "expected cache dir at {}",
        cache_dir.display()
    );
    let has_cached_json = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"));
    assert!(
        has_cached_json,
        "expected cached schema JSON in {}",
        cache_dir.display()
    );

    let live_plugin_mcp: Value =
        serde_json::from_slice(&fs::read(plugin_dir.join("mcp_config.json")).unwrap()).unwrap();
    assert!(
        live_plugin_mcp["mcpServers"].get("custom-mock").is_none(),
        "expected custom-mock to be proxied after post-index reload, got: {live_plugin_mcp}"
    );

    let live_global_mcp: Value =
        serde_json::from_slice(&fs::read(custom_root.join("mcp_config.json")).unwrap()).unwrap();
    assert!(live_global_mcp["mcpServers"].get("agy-lazy").is_some());

    let restore_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "restore",
            "--scope",
            "global",
            "--config-root",
            &custom_root_str,
        ])
        .output()
        .expect("run restore");
    assert!(restore_out.status.success());
    assert_eq!(
        fs::read(plugin_dir.join("mcp_config.json")).unwrap(),
        orig_plugin_mcp
    );
}

fn test_plugin_cli_symmetric_lifecycle_and_drift_status() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    let global_root = tmp.path().join("global-root");
    let plugin_dir = global_root.join("plugins").join("alpha");
    fs::create_dir_all(fake_home.join(".gemini").join("config")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(plugin_dir.join("skills").join("a1")).unwrap();
    fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();
    fs::write(global_root.join("mcp_config.json"), r#"{"mcpServers":{}}"#).unwrap();
    fs::write(plugin_dir.join("plugin.json"), r#"{"name":"alpha"}"#).unwrap();
    fs::write(plugin_dir.join("hooks.json"), r#"{"hooks":{}}"#).unwrap();
    fs::write(
        plugin_dir.join("skills").join("a1").join("SKILL.md"),
        "---\nname: a1\ndescription: Alpha skill.\n---\n# A1\nBody\n",
    )
    .unwrap();

    // Build a tiny mock AGY_BIN script so we never touch the real Antigravity installation.
    let mock_bin = if cfg!(windows) {
        let p = tmp.path().join("mock-agy.cmd");
        fs::write(&p, "@echo off\r\necho mock-agy %*\r\nexit /b 0\r\n").unwrap();
        p
    } else {
        let p = tmp.path().join("mock-agy.sh");
        fs::write(&p, "#!/bin/sh\necho \"mock-agy $*\"\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
        p
    };

    let root_str = global_root.to_string_lossy().into_owned();

    // 1. Before sync: plugin status reports drift on `alpha` WITHOUT spawning `agy`!
    let st_before = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_BIN", tmp.path().join("nonexistent-agy-bin"))
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "status",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("plugin status before sync");
    assert!(
        st_before.status.success(),
        "{}",
        String::from_utf8_lossy(&st_before.stderr)
    );
    let before_json: Value = serde_json::from_slice(&st_before.stdout).unwrap();
    assert_eq!(before_json["has_drift"], json!(true));
    assert!(before_json["unabsorbed_plugins"]
        .as_array()
        .unwrap()
        .contains(&json!("alpha")));

    // 2. plugin install with --no-sync invokes mock AGY_BIN without creating snapshot.
    let inst_no_sync = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "install",
            "alpha",
            "--scope",
            "global",
            "--config-root",
            &root_str,
            "--no-sync",
        ])
        .output()
        .expect("plugin install --no-sync");
    assert!(
        inst_no_sync.status.success(),
        "{}",
        String::from_utf8_lossy(&inst_no_sync.stderr)
    );
    let inst_ns_json: Value = serde_json::from_slice(&inst_no_sync.stdout).unwrap();
    assert_eq!(inst_ns_json["synced"], json!(false));
    assert!(inst_ns_json["agy_stdout"]
        .as_str()
        .unwrap()
        .contains("mock-agy plugin install alpha"));

    // 3. plugin install (auto-sync, --no-index) absorbs `alpha`.
    let inst_sync = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "install",
            "alpha",
            "--scope",
            "global",
            "--config-root",
            &root_str,
            "--no-index",
        ])
        .output()
        .expect("plugin install auto-sync");
    assert!(
        inst_sync.status.success(),
        "{}",
        String::from_utf8_lossy(&inst_sync.stderr)
    );
    let inst_json: Value = serde_json::from_slice(&inst_sync.stdout).unwrap();
    assert_eq!(inst_json["synced"], json!(true));
    assert!(inst_json["vault_entries"].as_u64().unwrap() >= 1);

    // 4. After sync: plugin status reports has_drift == false and plugin list marks absorbed_surgical.
    let st_after = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "status",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("plugin status after sync");
    assert!(st_after.status.success());
    let after_json: Value = serde_json::from_slice(&st_after.stdout).unwrap();
    assert_eq!(
        after_json["has_drift"],
        json!(false),
        "unexpected drift: {after_json}"
    );

    let list_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "list",
            "--json",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("plugin list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let alpha_entry = list_json["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "alpha")
        .expect("alpha in plugin list");
    assert_eq!(alpha_entry["agy_lazy_state"], json!("absorbed_surgical"));

    // 5. Self-plugin uninstall guard & disable guard must fail closed with PolicyDenied.
    let uninst_self = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "uninstall",
            "agy-lazy",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("plugin uninstall agy-lazy");
    assert!(!uninst_self.status.success());
    assert!(
        String::from_utf8_lossy(&uninst_self.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied: {}",
        String::from_utf8_lossy(&uninst_self.stderr)
    );

    let dis_self = Command::new(AGY_LAZY_BIN)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args(["plugin", "disable", "agy-lazy"])
        .output()
        .expect("plugin disable agy-lazy");
    assert!(!dis_self.status.success());
    assert!(
        String::from_utf8_lossy(&dis_self.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied: {}",
        String::from_utf8_lossy(&dis_self.stderr)
    );

    let dis_self_path = Command::new(AGY_LAZY_BIN)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args(["plugin", "disable", "./plugins/agy-lazy"])
        .output()
        .expect("plugin disable ./plugins/agy-lazy");
    assert!(!dis_self_path.status.success());
    assert!(
        String::from_utf8_lossy(&dis_self_path.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied for path form: {}",
        String::from_utf8_lossy(&dis_self_path.stderr)
    );

    // 6. Uninstalling `alpha` prunes ghost vaulted skills from active snapshot & inventory.
    let uninst_alpha = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_BIN", &mock_bin)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "plugin",
            "uninstall",
            "alpha",
            "--scope",
            "global",
            "--config-root",
            &root_str,
        ])
        .output()
        .expect("plugin uninstall alpha");
    assert!(
        uninst_alpha.status.success(),
        "{}",
        String::from_utf8_lossy(&uninst_alpha.stderr)
    );
    let uninst_json: Value = serde_json::from_slice(&uninst_alpha.stdout).unwrap();
    assert_eq!(uninst_json["pruned"], json!(true));
}

fn test_sync_workspace_custom_config_root_shares_cache_with_index() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    let custom_root = tmp.path().join("custom-agents");
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted-workspaces.json");
    fs::create_dir_all(workspace.join(".agents")).unwrap();
    fs::create_dir_all(&custom_root).unwrap();
    fs::create_dir_all(fake_home.join(".gemini").join("config")).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mcp_cfg = json!({
        "mcpServers": {
            "mock-custom": {
                "command": exe.to_string_lossy(),
                "args": [],
                "env": {
                    MOCK_ENV_FLAG: "1"
                }
            }
        }
    });
    fs::write(
        workspace.join(".agents").join("mcp_config.json"),
        serde_json::to_string_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();

    // Untrusted workspace sync must fail closed (M5).
    let untrusted = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "sync",
            "--scope",
            "workspace",
            "--config-root",
            custom_root.to_str().unwrap(),
        ])
        .output()
        .expect("run untrusted sync");
    assert!(!untrusted.status.success());
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied for untrusted workspace sync: {}",
        String::from_utf8_lossy(&untrusted.stderr)
    );

    // Trust workspace, then sync --scope workspace --config-root <custom> --index.
    let trust_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .arg("trust")
        .output()
        .expect("trust workspace");
    assert!(
        trust_out.status.success(),
        "{}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    let sync_out = Command::new(AGY_LAZY_BIN)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("AGY_LAZY_TRUST_FILE", &trust_file)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "sync",
            "--scope",
            "workspace",
            "--config-root",
            custom_root.to_str().unwrap(),
            "--index",
        ])
        .output()
        .expect("run workspace sync with custom config-root and --index");
    assert!(
        sync_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    // Cache files must land under custom_root/.agy-lazy/cache, NOT workspace/.agy-lazy/cache.
    let custom_cache = custom_root.join(".agy-lazy").join("cache");
    let ws_cache = workspace.join(".agy-lazy").join("cache");
    assert!(
        custom_cache.is_dir(),
        "expected cache dir under custom config-root: {}",
        custom_cache.display()
    );
    let custom_cache_files: Vec<_> = fs::read_dir(&custom_cache).unwrap().flatten().collect();
    assert!(
        !custom_cache_files.is_empty(),
        "expected indexed cache files in custom config-root cache dir"
    );
    assert!(
        !ws_cache.exists() || fs::read_dir(&ws_cache).unwrap().count() == 0,
        "workspace default cache dir must not be polluted when --config-root is set"
    );
}

fn load_schema(filename: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(filename);
    let raw = fs::read_to_string(&path).expect("schema file must exist");
    serde_json::from_str(&raw).expect("schema JSON must parse")
}
