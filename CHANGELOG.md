# Changelog

All notable changes to `antigravity-lazy-hub` (`agy-lazy`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Pre-1.0 versions (`v0.x`, `v0.x-rc`) enforce the **Zero-Legacy** policy defined in [[sot:agy-lazy/versioning-and-release]].

## [Unreleased]

## [0.1.0-rc.2] - 2026-12-27

Second prerelease candidate hardening real-machine global `sync`/`restore` safety with plugin capability protection, official/partner marketplace & OAuth/managed MCP whitelisting, reversible direct skill vaulting, resilient third-party discovery, and zero-mutation `sync --dry-run` ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[change:agy-lazy/20261226233950]], [[evidence:agy-lazy/20261226233950]]).

### Added
- **Draft 2020-12 Schema Contracts (`schemas/`):**
  - `config.schema.json`: added `adapter.protection` (`protect_hooks_rules_agents`, `whitelist_official_marketplace`, `vault_direct_skills`, `protected_plugins`, `protected_servers`).
  - `inventory.schema.json`: added `vaulted_skills` (`vaultedSkillEntry` with SHA-256 digest and relative source/vault paths).
  - `snapshot.schema.json`: added `vault_entries` with strict 64-character lowercase hex SHA-256 validation (`^[0-9a-f]{64}$`).
- **Canonical SoTs:** updated [[sot:agy-lazy/agy-adapter-contract]] and [[sot:agy-lazy/hybrid-pinning-policy]] for official marketplace & OAuth/managed MCP whitelisting, capability protection (hooks/rules/agents/sidecars/themes + `agy-lazy`), reversible `<snapshot_dir>/vault/skills/<name>` vaulting, resilient third-party `mcp_config.json` discovery, and `sync --dry-run`.
- **Shared Kernel (`crates/contracts`, `7` passed):** added `AdapterProtectionConfig`, `ProtectionReason`, `PluginCapabilitySummary`, `ProtectedPluginRecord`, `WhitelistedServerRecord`, `VaultedSkillEntry`, `VaultSnapshotEntry`, and `SyncDryRunReport`; extended `AdapterConfig`, `ManagedInventory`, `SnapshotManifest`, `ProjectionPlan`, and `AdapterProjectionPort::dry_run_sync`; tightened strict relative-path and SHA-256 validation across snapshot and vault entries.
- **Resilient Discovery (`crates/discovery`, `11` passed):** added `${PLUGIN_ROOT}` expansion, `serverUrl` and unknown-key tolerance, OAuth/managed MCP marker detection, disabled `plugin.json` skipping, non-fatal malformed plugin warnings, read-only `agy plugin list --json` metadata parsing, plugin capability scanning, and symlink-safe direct skill directory discovery.
- **Protection Engine, Skill Vault & Dry-Run (`crates/agy-adapter`, `13` passed):** added single-SSOT `evaluate_protection`, native retention of whitelisted servers in `mcp_config.json`, SHA-256 verified direct skill vaulting and byte-for-byte rollback under `<snapshot_dir>/vault/skills/<name>`, fail-closed tamper rejection, and zero-mutation `dry_run_sync`.
- **CLI Dry-Run & Vault Hydration (`crates/cli`, `3` unit tests + `8/8` `e2e_cli` suites passed):** added `agy-lazy sync --dry-run` (skips `--index` for zero mutation and zero downstream MCP spawns), wired plugin capability/marketplace scanning and direct skill discovery into projection planning, and added `hydrate_vaulted_skills` so vaulted skills remain discoverable via `find` and `inspect` after `sync`.
- **Version SSOT:** bumped workspace package, root plugin manifest, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap tests, wrapper test fixtures, and bug report template placeholder to `0.1.0-rc.2`.

### Verified
- **Real-machine read-only `sync --scope global --dry-run`:** `9` pure-skill plugins to disable, `32` protected plugins (`12/12` mandatory plugins protected), `9` whitelisted native MCP servers, `8` proxied servers, `1` vaulted direct skill (`stitch`), `2,086,340` -> `391,041` estimated tokens (`1,695,299` saved / `81.26%`), `0` warnings, zero filesystem mutations.
- **Sanitized real-machine clone round-trip:** `303` pre-sync files, `19` vaulted direct-skill files, vaulted `find`/`inspect` verified (`skill:stitch`, `16` references), and `303/303` SHA-256 byte-for-byte equality on `restore`.
- **5-turn benchmark & full suites:** `3` meta-tools (`245` estimated tokens `< 400`), `89.86%` net savings (`break_even_turn: 1`, `inversion_detected: false`), `75` Rust harnessed tests + `8/8` `e2e_cli` suites, `16/16` Node.js tests, `5/5` Draft 2020-12 schemas, and `agy plugin validate --json .` exit `0` (`0` errors).

## [0.1.0-rc.1] - 2026-12-26

First prerelease candidate delivering the complete hybrid lazy-loading hub for Google Antigravity (`agy`) under the Pre-1.0 Zero-Legacy policy ([[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261226200416]], [[evidence:agy-lazy/20261226200415]]).

### Added
- **Spec-First Canon & Governance:** SpecFold canonical documents (8 SoTs, 4 ADRs, 1 Plan), 5 JSON Schema Draft 2020-12 contracts (`meta-tools`, `config`, `inventory`, `telemetry-report`, `snapshot`), AI execution assets, and GitHub CI/Release/Ruleset definitions.
- **Shared Kernel (`crates/contracts`):** Pure domain DTOs, canonical `AGY_LAZY_*` error codes, `ManagedInventory` contract, and Hexagonal Port traits (incl. `list_tools`) with Draft 2020-12 contract tests.
- **Discovery & Catalog (`crates/discovery`, `crates/registry`):** Non-spawning `SKILL.md` / `mcp_config.json` / `skills.json` / `plugins.json` discovery with workspace walk-up precedence, `ManagedInventory` merging, self-server anti-recursion filtering, TTL/fingerprint schema cache, and Lucene-IDF BM25 ranked search with deterministic cursors and excluded-tier `total` consistency.
- **Hybrid Pinning & Lua 5.4 Sandbox (`crates/pinning`, `crates/policy-lua`, `crates/telemetry`):** 3-tier pinning (`pinned`, `lazy`, `excluded`) with token budget demotion, vendored Lua 5.4 sandbox (`classify(item, ctx)`) with instruction/memory limits and fail-closed `lazy` fallback, net token savings calculator, break-even estimator, inversion detector, and JSONL telemetry sink.
- **Meta-Tool Router & Antigravity Adapter (`crates/router`, `crates/agy-adapter`):** Exact 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call` — `245` estimated tokens `< 400` budget), lazy Stdio + Streamable HTTP (`rustls-tls`) MCP transport pool with idle eviction and ephemeral paginated `tools/list` probing (`nextCursor` pagination, cleanup), official Antigravity JSON projection (`mcp_config.json`, `skills.json` `entries`, `plugins.json` `entries`, non-destructive global `config.json`) with `ManagedInventory` (`inventory.json`) and self-recursion blocking, and two-phase SHA-256 verified `sync`/`restore` with atomic writes.
- **CLI Composition Root & E2E Suite (`crates/cli`):** `agy-lazy` binary providing `serve`, `index [--server <name>] [--force]`, `sync [--scope workspace|global] [--index]`, `restore [--scope workspace|global]`, `find`, `inspect`, `call`, `report`, and `doctor` subcommands, live MCP `tools/list` schema probing, background `idle_timeout_sec` reaper task inside `serve`, strict `stdout` (MCP JSON-RPC 2.0 / query JSON) and `stderr` (logs/errors) separation, plus cross-platform E2E tests (`7/7` suites) and 5-turn token savings benchmark (`89.86%` net savings, `break_even_turn: 1`, `inversion_detected: false`).
- **Root Antigravity Plugin & Thin Wrappers (`.antigravity-plugin`, `mcp_config.json`, `rules`, `scripts`, `assets`, `wrappers/node`, `wrappers/shell`):** Self-bootstrapping `agy-lazy` plugin promoted to repository root for direct remote install (`agy plugin install https://github.com/modootoday/antigravity-lazy-hub`, `assets/logo.svg`, `${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs`), zero-dependency `@modootoday/agy-lazy` Node.js ESM bootstrapper, and SHA-256 verifying `install.sh` / `install.ps1` installers aligned to `0.1.0-rc.1`.
