//! Wave 1 end-to-end integration tests through the real `agy-lazy` binary (`AGY_LAZY_BIN`):
//! 1. `lazy_inspect --resource` + MCP `resources/list` & `resources/read` on vaulted companion blobs + SHA-256 tamper rejection
//! 2. MCP `tools/call` lifting `image` + `_meta.ui` without base64 duplication & propagating `isError: true`
//! 3. Cross-scope non-leakage (`sync --scope global` vs workspace)
//! 4. `sync --index` skips whitelisted, OAuth, and protected-plugin non-proxyable servers
//! 5. Untrusted workspace rejects forbidden/escaping config and skips workspace MCP servers; `agy-lazy trust` allows them

use super::{AGY_LAZY_BIN, MOCK_ENV_FLAG, MOCK_LABEL_ENV, MOCK_RICH_TOOLS_ENV, MOCK_SPAWN_LOG_ENV};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub fn run_all() {
    test_wave1_skill_resource_inspect_mcp_resources_and_tamper_rejection();
    test_wave1_mcp_tools_call_rich_media_lifting_and_is_error();
    test_wave1_cross_scope_non_leakage();
    test_wave1_sync_index_skips_whitelisted_oauth_and_protected_non_proxyable();
    test_wave1_workspace_trust_gate_and_trust_cli();
}

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpSession {
    fn spawn(
        workspace: &Path,
        config_path: Option<&Path>,
        fake_home: &Path,
        trust_file: &Path,
    ) -> Self {
        let mut cmd = Command::new(AGY_LAZY_BIN);
        cmd.env("HOME", fake_home)
            .env("USERPROFILE", fake_home)
            .env("AGY_LAZY_TRUST_FILE", trust_file)
            .arg("--workspace")
            .arg(workspace);
        if let Some(cfg) = config_path {
            cmd.arg("--config").arg(cfg);
        }
        let mut child = cmd
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn agy-lazy serve");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send_raw(&mut self, frame: Value) {
        let line = format!("{}\n", serde_json::to_string(&frame).unwrap());
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read RPC line");
        assert!(n > 0, "unexpected EOF from agy-lazy serve");
        let resp: Value = serde_json::from_str(&line).expect("valid JSON-RPC frame");
        assert_eq!(resp["id"], json!(id));
        resp
    }

    fn initialize(&mut self) -> Value {
        let resp = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "wave1-e2e", "version": "0.1.0" }
            }),
        );
        self.send_raw(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        resp
    }

    fn finish(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait agy-lazy serve");
        assert!(status.success(), "agy-lazy serve exited with {status}");
    }
}

fn cmd_isolated(
    workspace: &Path,
    config_path: Option<&Path>,
    fake_home: &Path,
    trust_file: &Path,
) -> Command {
    let mut cmd = Command::new(AGY_LAZY_BIN);
    cmd.env("HOME", fake_home)
        .env("USERPROFILE", fake_home)
        .env("AGY_LAZY_TRUST_FILE", trust_file)
        .arg("--workspace")
        .arg(workspace);
    if let Some(cfg) = config_path {
        cmd.arg("--config").arg(cfg);
    }
    cmd
}

// ---------------------------------------------------------------------------
// 1. `lazy_inspect --resource` + MCP `resources/list` & `resources/read` + tamper rejection
// ---------------------------------------------------------------------------

fn test_wave1_skill_resource_inspect_mcp_resources_and_tamper_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted.json");
    let workspace = tmp.path().join("ws");
    let skill_dir = workspace.join(".agents").join("skills").join("vault-guide");
    fs::create_dir_all(skill_dir.join("references")).unwrap();
    fs::create_dir_all(skill_dir.join("assets")).unwrap();
    fs::create_dir_all(skill_dir.join("templates")).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: vault-guide\ndescription: Skill with vaulted companion files.\n---\n\n# Vault Guide\nUse companion resources.\n",
    )
    .unwrap();
    let checklist_bytes = b"# Checklist\n1. Check checksum\n2. Verify output\n";
    let template_bytes = b"{\"ok\":true}\n";
    let png_bytes: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00];
    fs::write(
        skill_dir.join("references").join("checklist.md"),
        checklist_bytes,
    )
    .unwrap();
    fs::write(
        skill_dir.join("templates").join("sample.json"),
        template_bytes,
    )
    .unwrap();
    fs::write(skill_dir.join("assets").join("badge.png"), png_bytes).unwrap();

    // Trust workspace so `AppRuntime` loads workspace inventory and hydrated vaulted companion blobs.
    let trust_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("trust")
        .output()
        .expect("trust vault-guide workspace");
    assert!(
        trust_out.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    // Sync workspace so `vault-guide` and ALL its non-SKILL.md companion files are vaulted as blobs.
    let sync_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["sync", "--scope", "workspace"])
        .output()
        .expect("sync workspace");
    assert!(
        sync_out.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert!(
        !skill_dir.exists(),
        "vaulted skill dir should be removed from active skills/"
    );
    let manifest: Value = serde_json::from_slice(&sync_out.stdout).unwrap();

    // CLI `inspect --resource` reads vaulted companion text file.
    let insp_cli = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args([
            "inspect",
            "skill:vault-guide",
            "--resource",
            "references/checklist.md",
        ])
        .output()
        .expect("inspect --resource");
    assert!(
        insp_cli.status.success(),
        "inspect --resource failed: {}",
        String::from_utf8_lossy(&insp_cli.stderr)
    );
    let insp_json: Value = serde_json::from_slice(&insp_cli.stdout).unwrap();
    assert_eq!(
        insp_json["skill_body"],
        json!(String::from_utf8_lossy(checklist_bytes))
    );
    assert_eq!(insp_json["references"], json!(["references/checklist.md"]));

    // MCP server advertises `resources`, lists all vaulted companion files, and reads text + binary blob.
    let mut session = McpSession::spawn(&workspace, None, &fake_home, &trust_file);
    let init = session.initialize();
    assert!(
        init["result"]["capabilities"]["resources"].is_object(),
        "initialize must advertise capabilities.resources: {init}"
    );

    let list_resp = session.request("resources/list", json!({}));
    let resources: Vec<&Value> = list_resp["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["uri"]
                .as_str()
                .is_some_and(|u| u.starts_with("agy-lazy://skill/skill%3Avault-guide/"))
        })
        .collect();
    let names: Vec<&str> = resources
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "assets/badge.png",
            "references/checklist.md",
            "templates/sample.json"
        ]
    );

    let checklist_uri = resources
        .iter()
        .find(|r| r["name"] == "references/checklist.md")
        .unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();
    let png_uri = resources
        .iter()
        .find(|r| r["name"] == "assets/badge.png")
        .unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();

    let read_text = session.request("resources/read", json!({ "uri": checklist_uri }));
    assert_eq!(
        read_text["result"]["contents"][0]["mimeType"],
        json!("text/markdown")
    );
    assert_eq!(
        read_text["result"]["contents"][0]["text"],
        json!(String::from_utf8_lossy(checklist_bytes))
    );

    let read_blob = session.request("resources/read", json!({ "uri": png_uri }));
    assert_eq!(
        read_blob["result"]["contents"][0]["mimeType"],
        json!("image/png")
    );
    assert!(
        read_blob["result"]["contents"][0]["blob"]
            .as_str()
            .is_some_and(|b| !b.is_empty()),
        "binary resource must return base64 blob: {read_blob}"
    );

    // Traversal URI -> -32602; missing resource -> -32002.
    let bad_uri = session.request(
        "resources/read",
        json!({ "uri": "agy-lazy://skill/skill%3Avault-guide/../secret.txt" }),
    );
    assert_eq!(bad_uri["error"]["code"], json!(-32602));

    let missing_uri = session.request(
        "resources/read",
        json!({ "uri": "agy-lazy://skill/skill%3Avault-guide/references/missing.md" }),
    );
    assert_eq!(missing_uri["error"]["code"], json!(-32002));

    // `lazy_inspect` via MCP with `resource`.
    let mcp_inspect = session.request(
        "tools/call",
        json!({
            "name": "lazy_inspect",
            "arguments": {
                "id": "skill:vault-guide",
                "resource": "templates/sample.json"
            }
        }),
    );
    assert_eq!(mcp_inspect["result"]["isError"], json!(false));
    assert_eq!(
        mcp_inspect["result"]["structuredContent"]["skill_body"],
        json!(String::from_utf8_lossy(template_bytes))
    );
    session.finish();

    // Tamper vaulted blob on disk -> CLI inspect & MCP resources/read both fail closed with checksum mismatch!
    let checklist_vault_rel = manifest["vault_entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["relative_path"] == "skills/vault-guide/references/checklist.md")
        .unwrap()["vault_rel_path"]
        .as_str()
        .unwrap();
    let blob_path = workspace
        .join(".agents")
        .join(".agy-lazy")
        .join("snapshots")
        .join(checklist_vault_rel);
    fs::write(&blob_path, b"TAMPERED BYTES").unwrap();

    let tampered_cli = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args([
            "inspect",
            "skill:vault-guide",
            "--resource",
            "references/checklist.md",
        ])
        .output()
        .expect("tampered inspect");
    assert!(!tampered_cli.status.success());
    assert!(
        String::from_utf8_lossy(&tampered_cli.stderr)
            .contains("AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH"),
        "expected checksum mismatch on tampered blob: {}",
        String::from_utf8_lossy(&tampered_cli.stderr)
    );

    let mut session2 = McpSession::spawn(&workspace, None, &fake_home, &trust_file);
    session2.initialize();
    let tampered_read = session2.request("resources/read", json!({ "uri": checklist_uri }));
    assert!(
        tampered_read["error"]["message"]
            .as_str()
            .unwrap()
            .contains("AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH"),
        "expected checksum mismatch in MCP resources/read: {tampered_read}"
    );
    session2.finish();
}

// ---------------------------------------------------------------------------
// 2. MCP `tools/call` lifting `image` + `_meta.ui` without base64 duplication & `isError: true`
// ---------------------------------------------------------------------------

fn test_wave1_mcp_tools_call_rich_media_lifting_and_is_error() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted.json");
    let workspace = tmp.path().join("ws");
    let agents_dir = workspace.join(".agents");
    let config_dir = workspace.join(".agy-lazy");
    fs::create_dir_all(&agents_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    let current_exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        agents_dir.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "rich-mock": {
                    "command": current_exe,
                    "args": [],
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_RICH_TOOLS_ENV: "1"
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_path = config_dir.join("config.toml");
    fs::write(
        &cfg_path,
        "schema_version = 1\n\n[discovery]\ninclude_global = false\n",
    )
    .unwrap();

    let trust_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("trust")
        .output()
        .expect("trust rich-mock workspace");
    assert!(trust_out.status.success());

    let idx = cmd_isolated(&workspace, Some(&cfg_path), &fake_home, &trust_file)
        .arg("index")
        .output()
        .expect("index rich-mock");
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let mut session = McpSession::spawn(&workspace, Some(&cfg_path), &fake_home, &trust_file);
    session.initialize();

    let rich_resp = session.request(
        "tools/call",
        json!({
            "name": "lazy_call",
            "arguments": {
                "id": "mcp:rich-mock:rich_media",
                "arguments": {}
            }
        }),
    );
    let result = &rich_resp["result"];
    assert_eq!(
        result["isError"],
        json!(false),
        "unexpected error: {rich_resp}"
    );
    assert_eq!(
        result["_meta"]["ui"]["resourceUri"],
        json!("ui://widget/chart"),
        "expected lifted _meta.ui on outer CallToolResult: {rich_resp}"
    );
    let outer_blocks = result["content"].as_array().unwrap();
    assert_eq!(outer_blocks.len(), 2);
    assert_eq!(outer_blocks[0]["type"], json!("text"));
    assert_eq!(outer_blocks[1]["type"], json!("image"));
    assert_eq!(outer_blocks[1]["mimeType"], json!("image/png"));
    let b64 = outer_blocks[1]["data"].as_str().unwrap();
    assert!(b64.starts_with("iVBORw0KGgo"));

    // Base64 media and `_meta` must NEVER be duplicated in slimmed text or structuredContent!
    let slim_text = outer_blocks[0]["text"].as_str().unwrap();
    assert!(
        !slim_text.contains(b64),
        "base64 image payload duplicated in content[0].text: {slim_text}"
    );
    let structured_inner = &result["structuredContent"]["content"];
    assert!(structured_inner.get("_meta").is_none());
    assert_eq!(
        structured_inner["content"][1],
        json!({ "type": "image", "_lifted": true })
    );

    // Downstream `isError: true` must propagate to outer `CallToolResult.isError = true`.
    let err_resp = session.request(
        "tools/call",
        json!({
            "name": "lazy_call",
            "arguments": {
                "id": "mcp:rich-mock:error_tool",
                "arguments": {}
            }
        }),
    );
    assert_eq!(err_resp["result"]["isError"], json!(true));
    assert_eq!(err_resp["result"]["structuredContent"]["ok"], json!(false));
    assert_eq!(
        err_resp["result"]["structuredContent"]["error"]["message"],
        json!("downstream tool failed")
    );

    session.finish();
}

// ---------------------------------------------------------------------------
// 3. Cross-scope non-leakage (`sync --scope global` vs workspace)
// ---------------------------------------------------------------------------

fn test_wave1_cross_scope_non_leakage() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted.json");
    let workspace = tmp.path().join("ws");
    let ws_agents = workspace.join(".agents");
    let global_root = fake_home.join(".gemini").join("config");
    fs::create_dir_all(ws_agents.join("skills").join("ws-only-skill")).unwrap();
    fs::create_dir_all(global_root.join("skills").join("global-only-skill")).unwrap();
    fs::create_dir_all(global_root.join("plugins").join("agy-lazy").join("rules")).unwrap();

    fs::write(
        ws_agents
            .join("skills")
            .join("ws-only-skill")
            .join("SKILL.md"),
        "---\nname: ws-only-skill\ndescription: Workspace only skill.\n---\n# WS\n",
    )
    .unwrap();
    fs::write(
        global_root
            .join("skills")
            .join("global-only-skill")
            .join("SKILL.md"),
        "---\nname: global-only-skill\ndescription: Global only skill.\n---\n# Global\n",
    )
    .unwrap();

    let current_exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        ws_agents.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "ws-only-srv": {
                    "command": current_exe,
                    "args": [],
                    "env": { MOCK_ENV_FLAG: "1" }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        global_root.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "global-only-srv": {
                    "command": current_exe,
                    "args": [],
                    "env": { MOCK_ENV_FLAG: "1" }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

    // Trust workspace so BOTH workspace and global MCP/skills are loaded in AppRuntime.
    let trust_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("trust")
        .output()
        .expect("trust workspace");
    assert!(trust_out.status.success());

    // Global sync must NOT leak workspace MCP servers or skills into global inventory or catalog-index.md.
    let global_root_str = global_root.to_string_lossy().into_owned();
    let sync_global = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args([
            "sync",
            "--scope",
            "global",
            "--config-root",
            &global_root_str,
        ])
        .output()
        .expect("sync global");
    assert!(
        sync_global.status.success(),
        "sync global failed: {}",
        String::from_utf8_lossy(&sync_global.stderr)
    );

    let global_inv: Value = serde_json::from_slice(
        &fs::read(
            global_root
                .join(".agy-lazy")
                .join("snapshots")
                .join("inventory.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let global_srv_names: Vec<&str> = global_inv["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    let global_skill_names: Vec<&str> = global_inv["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(global_srv_names.contains(&"global-only-srv"));
    assert!(!global_srv_names.contains(&"ws-only-srv"));
    assert!(global_skill_names.contains(&"global-only-skill"));
    assert!(!global_skill_names.contains(&"ws-only-skill"));

    let catalog_idx = fs::read_to_string(
        global_root
            .join("plugins")
            .join("agy-lazy")
            .join("rules")
            .join("catalog-index.md"),
    )
    .unwrap();
    assert!(catalog_idx.contains("global-only-srv"));
    assert!(!catalog_idx.contains("ws-only-srv"));
    assert!(!catalog_idx.contains("ws-only-skill"));

    // Workspace sync must NOT leak global MCP servers or skills into workspace inventory.json.
    let sync_ws = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["sync", "--scope", "workspace"])
        .output()
        .expect("sync workspace");
    assert!(
        sync_ws.status.success(),
        "sync workspace failed: {}",
        String::from_utf8_lossy(&sync_ws.stderr)
    );
    let ws_inv: Value = serde_json::from_slice(
        &fs::read(
            ws_agents
                .join(".agy-lazy")
                .join("snapshots")
                .join("inventory.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let ws_srv_names: Vec<&str> = ws_inv["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    let ws_skill_names: Vec<&str> = ws_inv["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(ws_srv_names.contains(&"ws-only-srv"));
    assert!(!ws_srv_names.contains(&"global-only-srv"));
    assert!(ws_skill_names.contains(&"ws-only-skill"));
    assert!(!ws_skill_names.contains(&"global-only-skill"));
}

// ---------------------------------------------------------------------------
// 4. `sync --index` skips whitelisted, OAuth, and protected-plugin non-proxyable servers
// ---------------------------------------------------------------------------

fn test_wave1_sync_index_skips_whitelisted_oauth_and_protected_non_proxyable() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted.json");
    let workspace = tmp.path().join("ws");
    let global_root = tmp.path().join("global-root");
    let plugins_dir = global_root.join("plugins");
    let spawn_log = tmp.path().join("sync_index_spawns.log");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&plugins_dir).unwrap();

    let current_exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mk_srv = |label: &str| {
        json!({
            "command": current_exe,
            "args": [],
            "env": {
                MOCK_ENV_FLAG: "1",
                MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned(),
                MOCK_LABEL_ENV: label
            }
        })
    };

    fs::write(
        global_root.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "proxy-srv": mk_srv("proxy-srv"),
                "whitelisted-srv": mk_srv("whitelisted-srv")
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // auth.json plugin (non-proxyable)
    let auth_plug = plugins_dir.join("auth-plug");
    fs::create_dir_all(&auth_plug).unwrap();
    fs::write(
        auth_plug.join("auth.json"),
        r#"{"providers":{"google":{}}}"#,
    )
    .unwrap();
    fs::write(
        auth_plug.join("mcp_config.json"),
        serde_json::to_vec_pretty(
            &json!({ "mcpServers": { "auth-json-srv": mk_srv("auth-json-srv") } }),
        )
        .unwrap(),
    )
    .unwrap();

    // explicit protected_plugins plugin (non-proxyable)
    let excl_plug = plugins_dir.join("excl-plug");
    fs::create_dir_all(&excl_plug).unwrap();
    fs::write(
        excl_plug.join("mcp_config.json"),
        serde_json::to_vec_pretty(
            &json!({ "mcpServers": { "excl-plug-srv": mk_srv("excl-plug-srv") } }),
        )
        .unwrap(),
    )
    .unwrap();

    // authProviderType plugin (non-proxyable)
    let prov_plug = plugins_dir.join("prov-plug");
    fs::create_dir_all(&prov_plug).unwrap();
    fs::write(
        prov_plug.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "auth-prov-srv": {
                    "command": current_exe,
                    "args": [],
                    "authProviderType": "google",
                    "env": {
                        MOCK_ENV_FLAG: "1",
                        MOCK_SPAWN_LOG_ENV: spawn_log.to_string_lossy().into_owned(),
                        MOCK_LABEL_ENV: "auth-prov-srv"
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // oauth_managed_mcp plugin
    let oauth_plug = plugins_dir.join("oauth-plug");
    fs::create_dir_all(&oauth_plug).unwrap();
    fs::write(
        oauth_plug.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "oauth-srv": { "serverUrl": "http://127.0.0.1:1/mcp" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::write(global_root.join("config.json"), r#"{"plugins":{}}"#).unwrap();

    let cfg_path = tmp.path().join("sync-index.toml");
    fs::write(
        &cfg_path,
        r#"
schema_version = 1

[discovery]
include_workspace = false
include_global = true

[adapter]
mode = "projection"
snapshot_dir = ".agy-lazy/snapshots"

[adapter.protection]
protected_servers = ["whitelisted-srv"]
protected_plugins = ["excl-plug"]
"#,
    )
    .unwrap();

    let global_root_str = global_root.to_string_lossy().into_owned();
    let sync_out = cmd_isolated(&workspace, Some(&cfg_path), &fake_home, &trust_file)
        .args([
            "sync",
            "--scope",
            "global",
            "--config-root",
            &global_root_str,
            "--index",
        ])
        .output()
        .expect("sync --index");
    assert!(
        sync_out.status.success(),
        "sync --index failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    let log_text = fs::read_to_string(&spawn_log).unwrap_or_default();
    let spawned_labels: Vec<&str> = log_text.lines().collect();
    assert_eq!(
        spawned_labels.len(),
        1,
        "expected only proxy-srv to be spawned, got: {log_text}"
    );
    assert!(log_text.contains("label=proxy-srv"));
    assert!(!log_text.contains("label=whitelisted-srv"));
    assert!(!log_text.contains("label=auth-json-srv"));
    assert!(!log_text.contains("label=excl-plug-srv"));
    assert!(!log_text.contains("label=auth-prov-srv"));
}

// ---------------------------------------------------------------------------
// 5. Untrusted workspace rejects dangerous/escaping config & skips workspace MCP; `trust` allows
// ---------------------------------------------------------------------------

fn test_wave1_workspace_trust_gate_and_trust_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let trust_file = tmp.path().join("trusted-workspaces.json");
    let workspace = tmp.path().join("untrusted-ws");
    let agents_dir = workspace.join(".agents");
    let cfg_dir = workspace.join(".agy-lazy");
    let extra_dir = tmp.path().join("extra-skills");
    let extra_mcp = tmp.path().join("extra_mcp.json");
    let lua_script = tmp.path().join("policy.lua");
    let spawn_log = tmp.path().join("trust_spawns.log");
    fs::create_dir_all(agents_dir.join("skills").join("safe-md-skill")).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    fs::write(&extra_mcp, r#"{"mcpServers":{}}"#).unwrap();
    fs::write(
        &lua_script,
        "function classify(item, ctx) return 'lazy' end\n",
    )
    .unwrap();

    fs::write(
        agents_dir
            .join("skills")
            .join("safe-md-skill")
            .join("SKILL.md"),
        "---\nname: safe-md-skill\ndescription: Safe markdown skill.\n---\n# Safe\n",
    )
    .unwrap();

    let current_exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        agents_dir.join("mcp_config.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "ws-untrusted-srv": {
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

    let cfg_path = cfg_dir.join("config.toml");

    // 5a. Forbidden config fields & escaping paths must fail closed with PolicyDenied when untrusted.
    let bad_configs = [
        format!(
            "schema_version = 1\n[discovery]\ninclude_global = false\nextra_mcp_configs = [\"{}\"]\n",
            extra_mcp.to_string_lossy().replace('\\', "/")
        ),
        format!(
            "schema_version = 1\n[discovery]\ninclude_global = false\nextra_skill_dirs = [\"{}\"]\n",
            extra_dir.to_string_lossy().replace('\\', "/")
        ),
        format!(
            "schema_version = 1\n[discovery]\ninclude_global = false\n[lua_policy]\nenabled = true\nscript_path = \"{}\"\ninstruction_limit = 100000\nmemory_limit_bytes = 4194304\n",
            lua_script.to_string_lossy().replace('\\', "/")
        ),
        "schema_version = 1\n[discovery]\ninclude_global = false\n[output_guard]\noffload_dir = \"../../outside-offload\"\n".to_string(),
        "schema_version = 1\n[discovery]\ninclude_global = false\n[telemetry]\nlog_path = \"../outside.jsonl\"\n".to_string(),
        "schema_version = 1\n[discovery]\ninclude_global = false\n[adapter]\nmode = \"projection\"\nsnapshot_dir = \"../outside-snap\"\n".to_string(),
        "schema_version = 1\n[discovery]\ninclude_global = false\n[retrieval]\nembeddings_path = \"../outside-emb.json\"\n".to_string(),
    ];
    for (idx, body) in bad_configs.iter().enumerate() {
        fs::write(&cfg_path, body).unwrap();
        for explicit in [None, Some(cfg_path.as_path())] {
            let out = cmd_isolated(&workspace, explicit, &fake_home, &trust_file)
                .args(["find", "safe-md-skill"])
                .output()
                .expect("run untrusted find");
            assert!(
                !out.status.success(),
                "case {idx} (explicit={}) must fail closed on untrusted workspace",
                explicit.is_some()
            );
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("AGY_LAZY_POLICY_DENIED"),
                "case {idx} expected AGY_LAZY_POLICY_DENIED, got: {err}"
            );
        }
    }

    // 5b. Safe config on untrusted workspace (even with explicit `--config <ws>/...`)
    //     allows safe markdown skills while skipping workspace MCP.
    fs::write(
        &cfg_path,
        "schema_version = 1\n[discovery]\ninclude_global = false\n",
    )
    .unwrap();
    let find_safe = cmd_isolated(&workspace, Some(&cfg_path), &fake_home, &trust_file)
        .args(["find", "safe-md-skill"])
        .output()
        .expect("find safe skill on untrusted ws");
    assert!(
        find_safe.status.success(),
        "find safe skill failed: {}",
        String::from_utf8_lossy(&find_safe.stderr)
    );
    let safe_json: Value = serde_json::from_slice(&find_safe.stdout).unwrap();
    assert!(safe_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "skill:safe-md-skill"));
    assert!(
        String::from_utf8_lossy(&find_safe.stderr).contains("ws-untrusted-srv"),
        "expected stderr warning about skipped workspace MCP server"
    );

    let untrusted_index = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("index")
        .output()
        .expect("index untrusted ws");
    assert!(untrusted_index.status.success());
    let untrusted_idx_json: Value = serde_json::from_slice(&untrusted_index.stdout).unwrap();
    assert_eq!(untrusted_idx_json["probed_servers"], json!(0));
    assert!(!spawn_log.exists());

    // Untrusted `sync --scope workspace` (and `--dry-run`) must fail closed with PolicyDenied (M5).
    let untrusted_sync = cmd_isolated(&workspace, Some(&cfg_path), &fake_home, &trust_file)
        .args(["sync", "--scope", "workspace"])
        .output()
        .expect("sync untrusted ws");
    assert!(
        !untrusted_sync.status.success(),
        "untrusted workspace sync must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&untrusted_sync.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied on untrusted workspace sync: {}",
        String::from_utf8_lossy(&untrusted_sync.stderr)
    );
    let untrusted_dry = cmd_isolated(&workspace, Some(&cfg_path), &fake_home, &trust_file)
        .args(["sync", "--scope", "workspace", "--dry-run"])
        .output()
        .expect("sync dry-run untrusted ws");
    assert!(!untrusted_dry.status.success());
    assert!(
        String::from_utf8_lossy(&untrusted_dry.stderr).contains("AGY_LAZY_POLICY_DENIED"),
        "expected PolicyDenied on untrusted workspace sync --dry-run: {}",
        String::from_utf8_lossy(&untrusted_dry.stderr)
    );
    let proj_mcp: Value =
        serde_json::from_slice(&fs::read(agents_dir.join("mcp_config.json")).unwrap()).unwrap();
    assert!(
        proj_mcp["mcpServers"].get("agy-lazy").is_none(),
        "untrusted sync must not mutate mcp_config.json: {proj_mcp}"
    );

    // 5c. `agy-lazy trust` trusts workspace -> `trust --list` shows it -> index & extra_mcp_configs work!
    fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\n[discovery]\ninclude_global = false\nextra_mcp_configs = [\"{}\"]\n",
            extra_mcp.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let trust_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("trust")
        .output()
        .expect("agy-lazy trust");
    assert!(
        trust_out.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );
    let trust_report: Value = serde_json::from_slice(&trust_out.stdout).unwrap();
    assert_eq!(trust_report["action"], json!("trust"));
    assert_eq!(
        trust_report["trusted_workspaces"].as_array().unwrap().len(),
        1
    );

    let list_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["trust", "--list"])
        .output()
        .expect("agy-lazy trust --list");
    assert!(list_out.status.success());
    let list_report: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_report["action"], json!("list"));
    assert_eq!(
        list_report["trusted_workspaces"],
        trust_report["trusted_workspaces"]
    );

    let trusted_index = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .arg("index")
        .output()
        .expect("index trusted ws");
    assert!(
        trusted_index.status.success(),
        "trusted index failed: {}",
        String::from_utf8_lossy(&trusted_index.stderr)
    );
    let trusted_idx_json: Value = serde_json::from_slice(&trusted_index.stdout).unwrap();
    assert_eq!(trusted_idx_json["probed_servers"], json!(1));
    assert_eq!(trusted_idx_json["discovered_tools"], json!(2));

    let trusted_find = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["find", "live_echo"])
        .output()
        .expect("find trusted ws mcp tool");
    assert!(trusted_find.status.success());
    let tf_json: Value = serde_json::from_slice(&trusted_find.stdout).unwrap();
    assert!(tf_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "mcp:ws-untrusted-srv:live_echo"));

    // 5d. `agy-lazy trust --revoke` revokes trust again.
    let revoke_out = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["trust", "--revoke"])
        .output()
        .expect("agy-lazy trust --revoke");
    assert!(revoke_out.status.success());
    let revoke_report: Value = serde_json::from_slice(&revoke_out.stdout).unwrap();
    assert_eq!(revoke_report["action"], json!("revoke"));
    assert_eq!(revoke_report["trusted_workspaces"], json!([]));

    let revoked_find = cmd_isolated(&workspace, None, &fake_home, &trust_file)
        .args(["find", "safe-md-skill"])
        .output()
        .expect("find after revoke");
    assert!(!revoked_find.status.success());
    assert!(String::from_utf8_lossy(&revoked_find.stderr).contains("AGY_LAZY_POLICY_DENIED"));
}
