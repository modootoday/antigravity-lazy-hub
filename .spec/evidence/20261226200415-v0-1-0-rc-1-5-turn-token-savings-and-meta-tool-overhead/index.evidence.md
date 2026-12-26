---
id: evidence:agy-lazy/20261226200415
title: v0.1.0-rc.1 5-Turn Token Savings and Meta-Tool Overhead Benchmark
status: active
created: 2026-12-26T20:04:15Z
updated: 2026-12-26T21:48:05Z
---

# v0.1.0-rc.1 5-Turn Token Savings and Meta-Tool Overhead Benchmark

Governing specs: [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]].

## What was measured

Executed the reproducible cross-platform E2E integration suite (`crates/cli/tests/e2e_cli.rs`, `cargo test --workspace --locked -- --nocapture`) against the real `agy-lazy` binary (`0.1.0-rc.1`) on Windows with a realistic 24-item Antigravity workspace fixture (`12` `SKILL.md` runbooks + `12` cached MCP tool descriptors across 2 Stdio mock MCP servers, `1` pinned core skill `skill:git-workflow`, `1` excluded destructive tool `mcp:mock-ops:danger_wipe`, `22` lazy items, and an active sandboxed Lua 5.4 `policy.lua` script).

### 1. Unified Meta-Tool Definition Overhead (`tools/list`)

| Metric | Measured Value | Budget / Gate | Status |
| --- | --- | --- | --- |
| Exposed meta-tools | `3` (`lazy_find`, `lazy_inspect`, `lazy_call`) | Exactly `3` | `[확인]` |
| Serialized JSON bytes | `856` bytes | — | `[확인]` |
| Conservative estimate (`ceil(bytes / 3.5)`) | `245` tokens | `< 400` tokens | `[확인]` |
| Character estimate (`ceil(chars / 3.5)`) | `245` tokens | `< 400` tokens | `[확인]` |

### 2. 5-Turn Hybrid vs. Static Token Accounting (`agy-lazy report --turns 5`)

Session workload executed over MCP `stdin`/`stdout` JSON-RPC 2.0 before reporting: `lazy_find("ops", limit=20)`, `lazy_find("deploy service", limit=5)`, `lazy_inspect("mcp:mock-ops:deploy_service", include_examples=false)`, `lazy_inspect("skill:deploy-pipeline")`, `lazy_call("skill:deploy-pipeline")`, `lazy_call("mcp:mock-ops:danger_wipe")` (denied), and 2 `lazy_call("mcp:mock-ops:deploy_service")` invocations.

| Field (`schemas/telemetry-report.schema.json`) | Measured Value | Target / Gate | Status |
| --- | --- | --- | --- |
| `schema_version` | `1` | `const: 1` | `[확인]` |
| `turns` | `5` | `5` | `[확인]` |
| `baseline_static_tokens` | `53920` | — | `[확인]` |
| `hybrid_tokens` | `5469` | — | `[확인]` |
| `breakdown.pinned_tokens_total` | `1060` | `<= 5 * 2000` | `[확인]` |
| `breakdown.meta_tool_tokens_total` | `1225` | `< 5 * 400` | `[확인]` |
| `breakdown.search_turn_tokens_total` | `2750` | — | `[확인]` |
| `breakdown.lazy_loaded_tokens_total` | `434` | — | `[확인]` |
| `net_savings_tokens` | `48451` | `> 0` | `[확인]` |
| `net_savings_ratio` | `0.8985719584569732` (`89.86%`) | `>= 0.30` | `[확인]` |
| `break_even_turn` | `1` | `>= 1` | `[확인]` |
| `inversion_detected` | `false` | `false` | `[확인]` |
| Draft 2020-12 schema validation | Passed (`jsonschema::draft202012`) | Zero violations | `[확인]` |

### 3. Lazy Spawn & Non-Destructive Restore Verification

- **Zero cold spawn on discovery/search/inspect/skill call:** Mock server spawn log count remained `0` after `lazy_find`, `lazy_inspect`, `lazy_call` (`kind: "skill"`), and excluded-tool `AGY_LAZY_POLICY_DENIED` (`[확인]`).
- **Cold spawn then warm reuse:** First `mcp_tool` call returned `spawned_cold: true` (`call_seq: 1`, spawn count `1`); second call returned `spawned_cold: false` (`call_seq: 2`, identical `server_pid`, spawn count `1`) (`[확인]`).
- **SHA-256 tamper protection:** `sync` -> `restore` returned byte-for-byte identical `mcp_config.json`, `skills.json`, and `plugins.json`; tampering a backup byte caused `restore` to fail closed with `AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH` and zero partial restore (`[확인]`).

### 4. Refreshed Live-Indexed E2E, Plugin Validation, and Wrapper Verification

| Check | Measured Result | Gate | Status |
| --- | --- | --- | --- |
| Rust workspace tests (`cargo test --workspace --locked`) | `65` harnessed tests + `7/7` `e2e_cli` suites passed (`0` failed; `fmt` & `clippy -D warnings` clean) | All green | `[확인]` |
| Live 2-page `tools/list` indexing (`e2e_cli` test 5) | `index` probed `live-mock` across 2 `nextCursor` pages (`probed_servers: 1`, `discovered_tools: 2`, self-server `agy-lazy` skipped, `failed_servers: []`); repeat `index` skipped fresh cache (`skipped_fresh: 1`, `0` extra spawns); `--force` re-probed; `sync --scope workspace --index` populated cache and served post-sync `find` via `ManagedInventory` | Live index + cache hygiene + zero self-recursion | `[확인]` |
| Background idle reaper (`e2e_cli` test 6) | With `idle_timeout_sec = 1`, `serve` answered `ping` immediately after idle expiry and cold-spawned a new downstream PID on the next `lazy_call` (`spawned_cold: true`, `pid1 != pid2`) | Reaps idle connections without stalling `serve` | `[확인]` |
| Global scope `sync`/`restore` (`e2e_cli` test 7) | `sync --scope global --index` emitted official `mcp_config.json` (only `agy-lazy`), `skills.json` (`entries: []`), and non-destructively merged `config.json` (preserving unrelated keys/plugin options while disabling `unused-pack`); post-sync `find` discovered `mcp:global-mock:live_echo` via global `ManagedInventory`; `restore --scope global` restored exact bytes and removed created files + `inventory.json` | Non-destructive global round-trip | `[확인]` |
| `agy plugin validate --json .` (root plugin) | Exit `0`, `name: "agy-lazy"`, `components: { mcpServers: 1, rules: 1 }`, `0` errors (multi-tool root files `AGENTS.md`/`CLAUDE.md` ignored per Antigravity spec) | `0` errors | `[확인]` |
| Node.js wrapper tests (`node --test`) | `wrappers/node`: `7/7` passed; `tests/plugin-bootstrap.test.mjs`: `9/9` passed (`16/16` total, `0` failed) | All green | `[확인]` |
| JSON Schema Draft 2020-12 (`schemas/*.json`) | `5/5` valid (`config`, `inventory`, `meta-tools`, `snapshot`, `telemetry-report`) | Zero violations | `[확인]` |

## How to read it

- `baseline_static_tokens` sums all `23` non-excluded catalog items per turn multiplied by `5` turns (`53920`). `hybrid_tokens` charges `pinned` (`1060`) + unified 3-meta-tool overhead (`1225`) across all `5` turns plus one-time `lazy_find` (`2750`) and `lazy_inspect` (`434`) payloads (`5469`).
- Because the conservative `bytes / 3.5` estimator over-approximates real BPE token counts for compact JSON schemas, the real overhead of the 3 meta-tools is bounded at `245` tokens (`38.75%` below the `400`-token budget).
- Actual savings in production sessions vary with the number of installed skills/tools and search frequency; `agy-lazy report` continuously checks `inversion_detected` and emits `pin_candidates` once `search_hits >= promote_after_searches` (`[추정]`).
- Reproduction commands:
  - `cargo test -p agy-lazy-cli --test e2e_cli --locked -- --nocapture`
  - `node --test wrappers/node/test/*.test.mjs tests/plugin-bootstrap.test.mjs`
  - `agy plugin validate --json .`
