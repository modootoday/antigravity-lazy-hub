---
id: change:agy-lazy/20261226200416
title: "v0.1.0-rc.1 initial hybrid lazy-loading core, Lua sandbox, Antigravity adapter, and thin wrappers"
status: active
created: 2026-12-26T20:04:16Z
updated: 2026-12-26T21:48:05Z
---

# v0.1.0-rc.1 initial hybrid lazy-loading core, Lua sandbox, Antigravity adapter, and thin wrappers

Governing specs: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]]. Evidence: [[evidence:agy-lazy/20261226200415]].

## Change

Initial `v0.1.0-rc.1` prerelease delivering the complete bounded-context Rust core, sandboxed Lua 5.4 policy engine, non-destructive Google Antigravity adapter, CLI Composition Root, and thin wrappers under the Pre-1.0 Zero-Legacy policy:

- **`crates/contracts` (`agy-lazy-contracts`):** Pure Shared Kernel DTOs, canonical `AGY_LAZY_*` error codes, Hexagonal Ports (incl. `list_tools`), `ManagedInventory` contract, and Draft 2020-12 contract tests across `5` schemas (`6` passed) (`[확인]`).
- **`crates/discovery` (`agy-lazy-discovery`):** `SKILL.md` frontmatter parser, `mcp_config.json` / `skills.json` / `plugins.json` manifest discovery with workspace walk-up precedence, `ManagedInventory` merging, self-server anti-recursion filtering, and TTL/fingerprint-keyed schema cache (`8` passed) (`[확인]`).
- **`crates/registry` (`agy-lazy-registry`):** Precedence-aware catalog index, Lucene-IDF BM25 ranked search, deterministic pagination cursors, and excluded-tier omission keeping `total` exact (`7` passed) (`[확인]`).
- **`crates/pinning` (`agy-lazy-pinning`):** 3-tier hybrid pinning engine (`pinned`, `lazy`, `excluded`) with `max_pinned_tokens` budget demotion and `AGY_LAZY_POLICY_DENIED` enforcement (`6` passed) (`[확인]`).
- **`crates/policy-lua` (`agy-lazy-policy-lua`):** Vendored Lua 5.4 sandbox executing `classify(item, ctx)` with read-only inputs, stripped unsafe stdlib, instruction/memory limits, and fail-closed `lazy` fallback (`9` passed) (`[확인]`).
- **`crates/router` (`agy-lazy-router`):** Unified 3-meta-tool dispatcher (`lazy_find`, `lazy_inspect`, `lazy_call` at `245` estimated tokens `< 400`), lazy Stdio + Streamable HTTP (`rustls-tls`) MCP transport pool with cold/warm reuse and idle eviction, and ephemeral paginated `tools/list` probing (`13` passed) (`[확인]`).
- **`crates/telemetry` (`agy-lazy-telemetry`):** Net token savings calculator, break-even turn estimator, token-inversion detector, pin candidate promoter, and thread-safe JSONL sink (`6` passed) (`[확인]`).
- **`crates/agy-adapter` (`agy-lazy-adapter`):** Official Antigravity JSON projection (`mcp_config.json`, `skills.json` `entries`, `plugins.json` `entries`, non-destructive global `config.json`), `ManagedInventory` (`inventory.json`) persistence, self-disable blocking, and two-phase SHA-256 verified rollback (`restore`) rejecting traversal, ADS, NUL, duplicates, and tampered backups (`8` passed) (`[확인]`).
- **`crates/cli` (`agy-lazy`):** Composition Root wiring all 7 concrete crates with `clap` subcommands (`serve`, `index`, `sync`, `restore`, `find`, `inspect`, `call`, `report`, `doctor`), live `index [--server <name>] [--force]` and `sync --index`, background `idle_timeout_sec` reaper task in `serve`, strict `stdout`/`stderr` separation, and cross-platform E2E suite + 5-turn benchmark (`2` unit tests + `7/7` E2E suites passed; `89.86%` net savings) (`[확인]`).
- **Root Antigravity plugin & thin wrappers (`.antigravity-plugin`, `mcp_config.json`, `rules`, `scripts`, `assets`, `wrappers/node`, `wrappers/shell`):** Self-bootstrapping `agy-lazy` plugin at repository root (`agy plugin install https://github.com/modootoday/antigravity-lazy-hub`, `assets/logo.svg`, `${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs`, `9/9` passed), zero-dependency Node.js ESM bootstrapper (`7/7` passed), and POSIX/PowerShell checksum-verifying installers (`[확인]`).

## Migration

Initial prerelease (`v0.1.0-rc.1`); no prior released version exists. Pre-1.0 Zero-Legacy guarantees zero compatibility shims, deprecated aliases, or legacy schema fallbacks (`[[sot:agy-lazy/versioning-and-release]]`).
