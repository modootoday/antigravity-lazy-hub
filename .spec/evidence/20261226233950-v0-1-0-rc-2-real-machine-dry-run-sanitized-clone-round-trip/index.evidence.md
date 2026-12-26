---
id: evidence:agy-lazy/20261226233950
title: "v0.1.0-rc.2 real-machine dry-run, sanitized clone round-trip, and 5-turn benchmark"
status: active
created: 2026-12-26T23:39:50Z
updated: 2026-12-26T23:40:21Z
---

# v0.1.0-rc.2 real-machine dry-run, sanitized clone round-trip, and 5-turn benchmark

Governing specs: [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]].

## What was measured

Verified the release binary (`cargo build --release -p agy-lazy-cli --locked`, `agy-lazy 0.1.0-rc.2` at `9226aa2`) and full workspace test suites on Windows against: (1) the real global Antigravity config root strictly read-only via `sync --scope global --dry-run`, (2) a sanitized temp clone executing full `sync` -> vaulted `find`/`inspect` -> `restore` round-trip with SHA-256 verification across every pre-sync file, and (3) the reproducible 5-turn token savings benchmark (`crates/cli/tests/e2e_cli.rs`).

### 1. Real-Machine Read-Only Preview (`agy-lazy sync --scope global --dry-run`)

Executed without `--index` and with zero mutation to the real global Antigravity config root (all top-level timestamps identical before and after; no snapshot or cache directories created). Zero secrets, tokens, or raw config contents were printed or stored.

| Metric | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Exit status | `0` | Exit `0` | `[확인]` |
| Global config root timestamps unchanged | `true` | Unchanged | `[확인]` |
| Mandatory protected plugin violations | `0` (`[]`) | `0` | `[확인]` |
| `would_disable_plugins` | `9` (`apps-in-toss`, `datalab-extension-mcp`, `dev-engineering-kit`, `dev-web-kit`, `media-studio`, `modootoday-suite`, `personal-infra`, `tweaks-studio`, `x-mod-skills`) | Pure-skill plugins only | `[확인]` |
| `protected_plugins` | `32` (`official_marketplace`: `22`, `has_rules`: `11`, `has_hooks`: `6`, `has_agents`: `5`, `oauth_managed_mcp`: `5`, `has_sidecars`: `3`, `self_plugin`: `1`) | Disjoint from disable list | `[확인]` |
| `would_proxy_servers` | `8` | Non-whitelisted servers | `[확인]` |
| `whitelisted_servers` | `9` (`HomeDevelopers`, `StitchMCP`, `citations_viewer_mcp`, `cloudflare`, `dataset_viewer`, `developer-knowledge`, `gemini-api-docs`, `knowledge`, `structure_viewer`) | Official / OAuth MCP kept native | `[확인]` |
| `would_vault_skills` | `1` (`stitch`; 6 reparse-point skill entries skipped) | Reversible vaulting | `[확인]` |
| `estimated_tokens_before` | `2086340` | — | `[확인]` |
| `estimated_tokens_after` | `391041` | `< before` | `[확인]` |
| `estimated_tokens_saved` | `1695299` (`81.26%`) | `>= 30%` | `[확인]` |
| `warnings` | `0` (`[]`) | Clean preview | `[확인]` |

Mandatory protected plugin check (all `12/12` retained in `protected_plugins`, `0` in `would_disable_plugins`): `agent-guard` (`has_hooks`), `ultra-core` (`has_hooks`, `has_rules`, `has_agents`), `ultra-relay` (`has_hooks`), `arks` (`has_hooks`, `has_rules`, `has_agents`), `context-weaver` (`has_hooks`), `model-router` (`has_hooks`, `has_rules`, `has_agents`), `x-ws-github` (`has_rules`), `cloudflare` (`has_rules`, `official_marketplace`, `oauth_managed_mcp`), `gemini-api` (`official_marketplace`, `oauth_managed_mcp`), `google-cloud-developer` (`has_rules`, `official_marketplace`, `oauth_managed_mcp`), `google-developer-knowledge` (`official_marketplace`, `oauth_managed_mcp`), `stitch` (`official_marketplace`).

### 2. Sanitized Real-Machine Clone Round-Trip (`sync` -> `find`/`inspect` -> `restore`)

Constructed an isolated temp clone under `%TEMP%\agy-real-clone-*` with `40` sanitized plugin directories (structural manifests, `SKILL.md` files, dummy capability markers for hooks/rules/agents/sidecars/themes, sanitized `mcp_config.json` with harmless dummy stdio commands and stripped `env`/`headers`/credentials, and a minimal synthetic `config.json`), plus the `19`-file direct `stitch` skill directory (6 reparse-point directories excluded).

| Check | Measured Value | Gate | Status |
| --- | --- | --- | --- |
| Pre-sync hashed files | `303` | — | `[확인]` |
| `sync` manifest entries / vault entries | `4` config entries / `19` vault entries (`1` vaulted skill: `stitch`) | Complete snapshot | `[확인]` |
| Disabled plugins match dry-run | `9` (`true`, `cfg_plugins_disabled_count: 9`, `violated_protected: []`) | Exact parity | `[확인]` |
| Native servers retained in `mcp_config.json` | `10` (`agy-lazy` + all `9` whitelisted servers) | Zero dropped OAuth/official MCP | `[확인]` |
| Vaulted skill moved out of `skills` | `vault/skills/stitch/SKILL.md` present, original removed | Reversible move | `[확인]` |
| Post-sync discovery (`find` / `inspect`) | `find "stitch" --kind skill` returned `skill:stitch` (+ 4 plugin skills); `find "apps" --kind skill` returned `5` hits; `inspect "skill:stitch" --max-chars 1000` returned `1000` chars and `16` references | Zero capability loss | `[확인]` |
| Post-restore SHA-256 verification | `303/303` files byte-for-byte identical (`missing: 0`, `unexpected: 0`, `mismatched: 0`) | 100% equality | `[확인]` |
| Post-restore cleanup | `inventory.json` removed, vault directory cleaned, temp clone deleted, real global config untouched | Clean rollback | `[확인]` |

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
| Rust workspace tests (`cargo test --workspace --locked`) | `75` harnessed unit/integration tests + `8/8` `e2e_cli` suites passed (`0` failed; `adapter 13`, `cli 3`, `contracts 7`, `discovery 11`, `pinning 6`, `policy-lua 9`, `registry 7`, `router 13`, `telemetry 6`, `doc-tests 0`) | `[확인]` |
| `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets -- -D warnings` | Exit `0`, zero warnings | `[확인]` |
| Node.js wrapper & bootstrap tests (`node --test`) | `16/16` passed (`wrappers/node`: `7/7`, `tests/plugin-bootstrap.test.mjs`: `9/9`) | `[확인]` |
| JSON Schema Draft 2020-12 (`schemas/*.json`) | `5/5` valid (`config`, `inventory`, `meta-tools`, `snapshot`, `telemetry-report`) | `[확인]` |
| `agy plugin validate --json .` | Exit `0`, `0` errors (`1` pre-existing warning for root `AGENTS.md`) | `[확인]` |

## How to read it

- The real-machine `--dry-run` demonstrates that capability protection (`hooks`/`rules`/`agents`/`sidecars`/`themes` + `agy-lazy`) and official/partner marketplace + OAuth/managed MCP whitelisting preserve all `12/12` mandatory plugins and `9` native MCP servers while still projecting an estimated `81.26%` static token reduction (`1,695,299` tokens saved across `2,086,340` estimated baseline tokens).
- Token estimates in `--dry-run` use conservative static heuristics and will vary in live sessions depending on active plugins, pinned items, and MCP server startup counts (`[추정]`).
- The sanitized clone round-trip proves byte-for-byte rollback safety across `303` files and `19` vaulted direct-skill files without ever exposing credentials or touching the real global Antigravity config root.
- Reproduction commands:
  - `cargo build --release -p agy-lazy-cli --locked`
  - `agy-lazy sync --scope global --dry-run`
  - `cargo test --workspace --locked`
  - `node --test wrappers/node/test/*.test.mjs tests/plugin-bootstrap.test.mjs`
  - `agy plugin validate --json .`
