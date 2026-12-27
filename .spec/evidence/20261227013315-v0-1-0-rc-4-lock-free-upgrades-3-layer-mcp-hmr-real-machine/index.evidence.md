---
id: evidence:agy-lazy/20261227013315
title: "v0.1.0-rc.4 lock-free upgrades, 3-layer MCP HMR, real-machine dry-run, and 5-turn benchmark"
status: active
created: 2026-12-27T01:33:15Z
updated: 2026-12-27T01:33:15Z
---

# v0.1.0-rc.4 lock-free upgrades, 3-layer MCP HMR, real-machine dry-run, and 5-turn benchmark

Governing specs: [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]].

## What was measured

Verified the release binary (`cargo build --release -p agy-lazy-cli --locked`, `agy-lazy 0.1.0-rc.4` at `b93518d`, incorporating PR #24 `aa29643` and PR #25 `b93518d`) and full workspace test suites on Windows against: (1) lock-free NTFS rename-aside swaps and plugin-dir handle release, (2) the 3-layer live MCP stdio HMR supervisor runtime (`Loader` -> `HMR Supervisor` -> `Versioned Worker`) with FIFO reload ordering and crash recovery, (3) the real global Antigravity config root strictly read-only via `sync --scope global --dry-run` for zero regression vs `v0.1.0-rc.3` ([[evidence:agy-lazy/20261227004734]]), and (4) the reproducible 5-turn token savings benchmark (`crates/cli/tests/e2e_cli.rs`).

### 1. Real-Machine Read-Only Preview (`agy-lazy sync --scope global --dry-run`)

Executed without `--index` and with zero mutation to the real global Antigravity config root (`config.json`, `mcp_config.json`, and `plugins.json` timestamps and lengths identical before and after). Zero secrets, tokens, or raw config contents were printed or stored.

| Metric | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Exit status | `0` | Exit `0` | `[확인]` |
| Global config root timestamps unchanged | `true` (`config.json` `9667` bytes, `mcp_config.json` `1229` bytes, `plugins.json` `20` bytes) | Unchanged | `[확인]` |
| Pre-disabled plugins leaked (`enabled: false` in real `config.json`) | `0` (`9/9` excluded across `would_disable_plugins`, `protected_plugins`, `whitelisted_servers`) | `0` | `[확인]` |
| Mandatory protected plugin violations | `0` (`12/12` protected, `[]` missing or in `would_disable_plugins`) | `0` | `[확인]` |
| `would_disable_plugins` | `6` (`dev-engineering-kit`, `dev-web-kit`, `media-studio`, `personal-infra`, `tweaks-studio`, `x-mod-skills`) | Exact RC3 parity | `[확인]` |
| `protected_plugins` | `26` (`official_marketplace`: `16`, `has_rules`: `9`, `has_hooks`: `6`, `oauth_managed_mcp`: `5`, `has_agents`: `4`, `has_sidecars`: `1`, `self_plugin`: `1`) | Exact RC3 parity | `[확인]` |
| `would_proxy_servers` | `3` (`cua-driver`, `tweaks-studio`, `windows-mcp`) | Exact RC3 parity | `[확인]` |
| `whitelisted_servers` | `8` (`StitchMCP` / `stitch`, `arks` / `arks`, `cloudflare` / `cloudflare`, `developer-knowledge` / `google-cloud-developer`, `gemini-api-docs` / `gemini-api`, `knowledge` / `google-developer-knowledge`, `ledger` / `ultra-core`, `modoo-today-skills` / `modootoday-suite`) | Exact RC3 parity | `[확인]` |
| `would_vault_skills` | `1` (`stitch`) | Exact RC3 parity | `[확인]` |
| `estimated_tokens_before` | `1485620` | — | `[확인]` |
| `estimated_tokens_after` | `221932` | `< before` | `[확인]` |
| `estimated_tokens_saved` | `1263688` (`85.06%`) | `>= 30%` | `[확인]` |
| `warnings` | `1` (`existing snapshot.json detected; running sync will overwrite the current snapshot`) | Expected (pre-existing snapshot dir untouched) | `[확인]` |

All `12/12` mandatory protected plugins (`agent-guard`, `ultra-core`, `ultra-relay`, `arks`, `context-weaver`, `model-router`, `x-ws-github`, `cloudflare`, `gemini-api`, `google-cloud-developer`, `google-developer-knowledge`, `stitch`) plus active remote HTTPS OAuth plugin `modootoday-suite` (`oauth_managed_mcp`) remain protected and absent from `would_disable_plugins`.

### 2. Lock-Free Upgrade & Plugin-Dir Handle Release Verification (PR #24)

| Scenario | Verified Behavior | Status |
| --- | --- | --- |
| Windows NTFS rename-aside swap (`wrappers/shell/install.ps1`) | Sweeps stale `.old-*` / `.new-*` artifacts, stages into `.new-<id>`, atomically renames running binary aside to `.old-<id>` and promotes `.new-<id>`, rolls back on failure, and best-effort deletes `.old-<id>` (`tests/plugin-bootstrap.test.mjs`) | `[확인]` |
| Race-safe staged cache rename (`scripts/agy-lazy-mcp.mjs`, `wrappers/node/bin/agy-lazy.mjs`) | Handles `EPERM`/`EACCES`/`EEXIST`/`EBUSY` only after constant-time SHA-256 verification (`digestsEqual`) confirms identical target contents; fails closed on digest mismatch (`tests/plugin-bootstrap.test.mjs`, `wrappers/node/test/wrapper.test.mjs`) | `[확인]` |
| Plugin-dir `cwd` release & strict `PATH` version match (`scripts/agy-lazy-mcp.mjs`, `crates/cli/src/main.rs`) | `releasePluginRootCwd()` shifts `cwd` inside `PLUGIN_ROOT` to `os.homedir()` (case-insensitive on Windows); `binaryMatchesVersion()` enforces exact `agy-lazy <manifest-version>` match; `is_inside_self_plugin_dir` shifts `agy-lazy serve` `cwd`/default `workspace` out of `plugins/agy-lazy` when `--workspace` is omitted | `[확인]` |
| POSIX atomic installer replacement (`wrappers/shell/install.sh`) | Stages to `.agy-lazy.new.$$` (`chmod 0755`, removed by `cleanup()` trap) and replaces `${INSTALL_DIR}/agy-lazy` atomically via `mv -f` | `[확인]` |

### 3. 3-Layer Live MCP Stdio HMR Supervisor Verification (PR #25)

Verified via `node --test tests/plugin-bootstrap.test.mjs` (`20/20` passed) with zero `fs.watch`/`fs.watchFile` handles and `node:*` built-ins only:

| Scenario | Verified Behavior | Status |
| --- | --- | --- |
| Static hygiene | `scripts/agy-lazy-mcp.mjs` and `scripts/agy-lazy-hmr.mjs` import only `node:*` built-ins and use zero `fs.watch`/`fs.watchFile` handles | `[확인]` |
| Live `v1` -> `v2` worker swap | Zero-drop swap with in-flight request draining, `pendingQueue` buffering, cached `initialize`/`notifications/initialized` replay (swallowing synthetic init replies), and `500` ms old-worker shutdown | `[확인]` |
| `inventory.json` change reload | Hot-reloads worker when global or workspace `inventory.json` fingerprint changes | `[확인]` |
| Broken candidate rollback | Preserves active worker when a candidate binary fails handshake | `[확인]` |
| Unexpected crash recovery | Emits synthetic `-32000` error frames, auto-respawns (capped at `5` respawns per `60` s), and replays `initialize` | `[확인]` |
| Live HMR self-reload & rollback | Cache-busted dynamic import of `agy-lazy-hmr.mjs` reloads live and rolls back on syntax errors without dropping the worker or session | `[확인]` |
| FIFO ordering across reload | `runHmrSession` flushes `pendingQueue` strictly before `lineBus` buffered lines | `[확인]` |
| Fingerprint resilience | `collectWatchFingerprint` tracks version, binary, `PATH` binary, inventory, and `hmrModulePath` changes without throwing on `ENOENT` | `[확인]` |

### 4. 5-Turn Token Savings Benchmark and Meta-Tool Overhead (`e2e_cli.rs`)

| Metric | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Exposed meta-tools | `3` (`lazy_find`, `lazy_inspect`, `lazy_call`) | Exactly `3` | `[확인]` |
| Serialized JSON bytes / conservative estimate | `856` bytes / `245` tokens (`ceil(bytes / 3.5)`) | `< 400` tokens | `[확인]` |
| `baseline_static_tokens` / `hybrid_tokens` (`5` turns) | `53920` / `5469` | — | `[확인]` |
| `breakdown` (`pinned` / `meta` / `search` / `lazy`) | `1060` / `1225` / `2750` / `434` | — | `[확인]` |
| `net_savings_tokens` / `net_savings_ratio` | `48451` / `0.8985719584569732` (`89.86%`) | `>= 0.30` | `[확인]` |
| `break_even_turn` / `inversion_detected` | `1` / `false` | `>= 1` / `false` | `[확인]` |

### 5. Suite Verification Summary

| Check | Measured Result | Status |
| --- | --- | --- |
| Rust workspace tests (`cargo test --workspace --locked`) | `82` harnessed unit/integration tests + `8/8` `e2e_cli` suites passed (`0` failed; `adapter 14`, `cli 6`, `contracts 7`, `discovery 13`, `pinning 6`, `policy-lua 9`, `registry 7`, `router 14`, `telemetry 6`, `doc-tests 0`) | `[확인]` |
| `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets -- -D warnings` | Exit `0`, zero warnings | `[확인]` |
| Node.js wrapper & bootstrap tests (`node --test`) | `28/28` passed (`wrappers/node/test/*.test.mjs`: `8/8`, `tests/plugin-bootstrap.test.mjs`: `20/20`) | `[확인]` |
| JSON Schema Draft 2020-12 (`schemas/*.json`) | `5/5` valid (`config`, `inventory`, `meta-tools`, `snapshot`, `telemetry-report`) | `[확인]` |
| `agy plugin validate --json .` | Exit `0`, `0` errors (`1` pre-existing warning for root `AGENTS.md`) | `[확인]` |

## How to read it

- Real-machine `--dry-run` confirms zero regression compared with `v0.1.0-rc.3` ([[evidence:agy-lazy/20261227004734]]): `9/9` pre-disabled plugins excluded (`0` leaks), `26` protected plugins (`12/12` mandatory + `modootoday-suite`), `6` `would_disable_plugins`, `8` `whitelisted_servers`, `3` `would_proxy_servers`, `1` `would_vault_skills` (`stitch`), and `1,485,620` -> `221,932` estimated tokens (`1,263,688` saved / `85.06%`) with zero mutation to the real global config root.
- Token estimates in `--dry-run` are static heuristics and will vary in live sessions depending on active plugins, pinned items, and MCP server startup counts (`[추정]`).
- Both lock-free Windows/POSIX upgrades (PR #24) and the 3-layer live MCP stdio HMR supervisor (PR #25) pass all automated suites (`82` Rust harnessed tests + `8/8` `e2e_cli` suites, `28/28` Node.js tests, `5/5` Draft 2020-12 schemas, `agy plugin validate --json .` exit `0` with `0` errors).
- Post-release live proofs (remote `agy plugin validate`, isolated bootstrap download of `v0.1.0-rc.4`, and live NTFS rename-aside swap of the running installed `agy-lazy.exe`) are executed immediately after publishing the `v0.1.0-rc.4` pre-release tag.
- Reproduction commands:
  - `cargo build --release -p agy-lazy-cli --locked`
  - `agy-lazy sync --scope global --dry-run`
  - `cargo test --workspace --locked`
  - `node --test wrappers/node/test/*.test.mjs tests/plugin-bootstrap.test.mjs`
  - `agy plugin validate --json .`
