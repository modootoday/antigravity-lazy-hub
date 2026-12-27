---
id: evidence:agy-lazy/20261227004734
title: "v0.1.0-rc.3 real-machine dry-run, sanitized clone round-trip, and 5-turn benchmark"
status: active
created: 2026-12-27T00:47:34Z
updated: 2026-12-27T00:47:34Z
---

# v0.1.0-rc.3 real-machine dry-run, sanitized clone round-trip, and 5-turn benchmark

Governing specs: [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]].

## What was measured

Verified the release binary (`cargo build --release -p agy-lazy-cli --locked`, `agy-lazy 0.1.0-rc.3` at `592e595`) and full workspace test suites on Windows against: (1) the real global Antigravity config root strictly read-only via `sync --scope global --dry-run`, (2) a sanitized temp clone executing full `sync` -> vaulted `find`/`inspect` -> `restore` round-trip with SHA-256 verification across every pre-sync file, (3) an isolated clone sub-check verifying `apps-in-toss` OAuth classification when enabled, and (4) the reproducible 5-turn token savings benchmark (`crates/cli/tests/e2e_cli.rs`).

### 1. Real-Machine Read-Only Preview (`agy-lazy sync --scope global --dry-run`)

Executed without `--index` and with zero mutation to the real global Antigravity config root (`config.json`, `mcp_config.json`, and `plugins.json` timestamps and lengths identical before and after). Zero secrets, tokens, or raw config contents were printed or stored.

| Metric | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Exit status | `0` | Exit `0` | `[확인]` |
| Global config root timestamps unchanged | `true` | Unchanged | `[확인]` |
| Pre-disabled plugins leaked (`enabled: false` in real `config.json` & `agy plugin list --json`) | `0` (`9/9` excluded: `apps-in-toss`, `chemistry`, `datalab-extension-mcp`, `genomics`, `google-home-developer`, `science-overview`, `scientific-literature`, `structural-biology`, `windows-computer-use`) | `0` | `[확인]` |
| Mandatory protected plugin violations | `0` (`[]`) | `0` | `[확인]` |
| `would_disable_plugins` | `6` (`dev-engineering-kit`, `dev-web-kit`, `media-studio`, `personal-infra`, `tweaks-studio`, `x-mod-skills`) | Active non-protected plugins only | `[확인]` |
| `protected_plugins` | `26` (`official_marketplace`: `16`, `has_rules`: `9`, `has_hooks`: `6`, `oauth_managed_mcp`: `5`, `has_agents`: `4`, `has_sidecars`: `1`, `self_plugin`: `1`) | Disjoint from disable & pre-disabled lists | `[확인]` |
| `would_proxy_servers` | `3` (`cua-driver`, `tweaks-studio`, `windows-mcp`) | Active non-pinned top-level + disabled local plugin servers only | `[확인]` |
| `whitelisted_servers` | `8` (`StitchMCP` / `stitch`, `arks` / `arks`, `cloudflare` / `cloudflare`, `developer-knowledge` / `google-cloud-developer`, `gemini-api-docs` / `gemini-api`, `knowledge` / `google-developer-knowledge`, `ledger` / `ultra-core`, `modoo-today-skills` / `modootoday-suite`) | Protected-plugin MCP servers kept native | `[확인]` |
| `would_vault_skills` | `1` (`stitch`; 6 reparse-point skill entries skipped) | Reversible vaulting | `[확인]` |
| `estimated_tokens_before` | `1485620` | — | `[확인]` |
| `estimated_tokens_after` | `221932` | `< before` | `[확인]` |
| `estimated_tokens_saved` | `1263688` (`85.06%`) | `>= 30%` | `[확인]` |
| `warnings` | `1` (`existing snapshot.json detected; running sync will overwrite the current snapshot`) | Expected (pre-existing global snapshot dir untouched) | `[확인]` |

Mandatory protected plugin check (all `12/12` retained in `protected_plugins`, `0` in `would_disable_plugins`): `agent-guard` (`has_hooks`), `ultra-core` (`has_hooks`, `has_rules`, `has_agents`), `ultra-relay` (`has_hooks`), `arks` (`has_hooks`, `has_rules`, `has_agents`), `context-weaver` (`has_hooks`), `model-router` (`has_hooks`, `has_rules`, `has_agents`), `x-ws-github` (`has_rules`), `cloudflare` (`has_rules`, `official_marketplace`, `oauth_managed_mcp`), `gemini-api` (`official_marketplace`, `oauth_managed_mcp`), `google-cloud-developer` (`has_rules`, `official_marketplace`, `oauth_managed_mcp`), `google-developer-knowledge` (`official_marketplace`, `oauth_managed_mcp`), `stitch` (`official_marketplace`). Active remote HTTPS OAuth plugin `modootoday-suite` is also protected (`oauth_managed_mcp`) and NOT in `would_disable_plugins`.

Note on `apps-in-toss` and `datalab-extension-mcp`: both are currently set to `enabled: false` in the real global `config.json` (confirmed via `agy plugin list --json`), so RC3 Fix #1 correctly excludes them from `protected_plugins`, `would_disable_plugins`, `whitelisted_servers`, and `would_proxy_servers`. In the real `config.json` state, `apps-in-toss` defines a remote `https://` server (`apps-in-toss-console`) with no static auth headers.

### 2. Sanitized Real-Machine Clone Round-Trip (`sync` -> `find`/`inspect` -> `restore`)

Constructed an isolated temp clone under `%TEMP%\agy-real-clone-full-*` containing all plugin directories (dereferencing top-level plugin junctions cleanly while skipping nested symlinks, `node_modules`, `.git`, `target`, `dist`, `auth.json`, `.env*`, credential/secret/token/key files), sanitized `mcp_config.json` / `mcp.json` files (harmless dummy `node -e "process.exit(0)"` stdio commands, origin+pathname HTTPS URLs, stripped `env`/`headers`), sanitized top-level `mcp_config.json` (matching real 4 `disabled: true` entries `GitKraken`, `context7`, `korean-law`, `shadcn` + 2 active dummy stdio entries `cua-driver`, `windows-mcp`), synthetic `config.json` with ONLY the 9 real `enabled: false` boolean entries, and the direct `stitch` skill directory (6 reparse-point skill entries skipped). `plugins/agy-lazy/mcp_config.json` was included in the clone.

| Check | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Pre-sync hashed files | `2471` | — | `[확인]` |
| Pre-disabled plugins leaked in clone dry-run | `0` (`[]`) | `0` | `[확인]` |
| Post-sync top-level `mcp_config.json` keys | `["GitKraken","context7","korean-law","shadcn"]` | Only the 4 preserved `disabled: true` entries | `[확인]` |
| Exact verbatim deep-equality of 4 preserved `disabled: true` entries | `true` | Byte/value identical | `[확인]` |
| Plugin-owned server copies or duplicate top-level `agy-lazy` | `0` (`HAS_DUPLICATE_AGY_LAZY: false`) | `0` | `[확인]` |
| Newly disabled plugins match clone dry-run | `true` (`pre_disabled_untouched: true`) | Exact parity | `[확인]` |
| Vaulted skill moved out of `skills` | `true` (`stitch` removed; `19` files vaulted verified in initial clone pass) | Reversible move | `[확인]` |
| Post-sync discovery (`find` / `inspect`) with redirected `USERPROFILE`/`HOME` | `find stitch` returned `skill:stitch`; `inspect skill:stitch` returned `id: skill:stitch`, `refs: 16` | Zero capability loss | `[확인]` |
| Post-restore SHA-256 verification | `2471/2471` matched (`mismatched: 0`, `missing: 0`, `unexpected: 0`) | 100% equality | `[확인]` |
| `apps-in-toss` enabled sub-check (Fix #2) | `protected_plugins`: `apps-in-toss` (`oauth_managed_mcp`); `whitelisted_servers`: `apps-in-toss-console` (`oauth_managed_mcp`); `in_would_disable: false`; `in_would_proxy: false` | Broad HTTPS OAuth protection | `[확인]` |
| Temp clone cleanup | `true` (deleted completely) | Clean workspace | `[확인]` |

Because `--config-root` disables external `agy plugin list --json` metadata calls for test isolation (`use_external_meta = config_root_override.is_none() && scope == Global`), the clone dry-run omits `official_marketplace` metadata and therefore produces a conservative subset of protections (`16` protected vs `26` on the real machine); an additional clone run with top-level junctions skipped verified `1875/1875` SHA-256 round-trip equality and `19` vaulted `stitch` files.

### 3. 5-Turn Token Savings Benchmark and Meta-Tool Overhead (`e2e_cli.rs`)

| Metric | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Exposed meta-tools | `3` (`lazy_find`, `lazy_inspect`, `lazy_call`) | Exactly `3` | `[확인]` |
| Serialized JSON bytes / conservative estimate | `856` bytes / `245` tokens (`ceil(bytes / 3.5)`) | `< 400` tokens | `[확인]` |
| `baseline_static_tokens` / `hybrid_tokens` (`5` turns) | `53920` / `5469` | — | `[확인]` |
| `breakdown` (`pinned` / `meta` / `search` / `lazy`) | `1060` / `1225` / `2750` / `434` | — | `[확인]` |
| `net_savings_tokens` / `net_savings_ratio` | `48451` / `0.8985719584569732` (`89.86%`) | `>= 0.30` | `[확인]` |
| `break_even_turn` / `inversion_detected` | `1` / `false` | `>= 1` / `false` | `[확인]` |

### 4. Suite Verification Summary

| Check | Measured Result | Status |
| --- | --- | --- |
| Rust workspace tests (`cargo test --workspace --locked`) | `79` harnessed unit/integration tests + `8/8` `e2e_cli` suites passed (`0` failed; `adapter 14`, `cli 3`, `contracts 7`, `discovery 13`, `pinning 6`, `policy-lua 9`, `registry 7`, `router 14`, `telemetry 6`, `doc-tests 0`) | `[확인]` |
| `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets -- -D warnings` | Exit `0`, zero warnings | `[확인]` |
| Node.js wrapper & bootstrap tests (`node --test`) | `16/16` passed (`wrappers/node`: `7/7`, `tests/plugin-bootstrap.test.mjs`: `9/9`) | `[확인]` |
| JSON Schema Draft 2020-12 (`schemas/*.json`) | `5/5` valid (`config`, `inventory`, `meta-tools`, `snapshot`, `telemetry-report`) | `[확인]` |
| `agy plugin validate --json .` | Exit `0`, `0` errors (`1` pre-existing warning for root `AGENTS.md`) | `[확인]` |

## How to read it

- The real-machine `--dry-run` proves all 5 RC3 fixes together: `9/9` pre-disabled plugins are excluded cleanly, all `12/12` mandatory protected plugins and active remote HTTPS OAuth plugin `modootoday-suite` remain protected with their `8` MCP servers whitelisted natively, `would_proxy_servers` is narrowed to strictly `3` servers (`cua-driver`, `tweaks-studio`, `windows-mcp`), and estimated static tokens drop by `85.06%` (`1,485,620` -> `221,932`, saving `1,263,688` tokens).
- Token estimates in `--dry-run` are static heuristics and will vary in live sessions depending on active plugins, pinned items, and MCP server startup counts (`[추정]`).
- The sanitized clone round-trip proves zero duplication in top-level `mcp_config.json`, verbatim preservation of all `4` pre-existing `disabled: true` entries, intact discovery of vaulted `skill:stitch` (`16` references), and `2471/2471` byte-for-byte SHA-256 restoration with zero secrets exposed and zero mutation to the real global config root.
- Reproduction commands:
  - `cargo build --release -p agy-lazy-cli --locked`
  - `agy-lazy sync --scope global --dry-run`
  - `cargo test --workspace --locked`
  - `node --test wrappers/node/test/*.test.mjs tests/plugin-bootstrap.test.mjs`
  - `agy plugin validate --json .`
