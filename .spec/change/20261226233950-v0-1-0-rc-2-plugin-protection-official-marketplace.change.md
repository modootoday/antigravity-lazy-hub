---
id: change:agy-lazy/20261226233950
title: "v0.1.0-rc.2 plugin protection, official marketplace whitelisting, direct skill vaulting, and dry-run"
status: active
created: 2026-12-26T23:39:50Z
updated: 2026-12-26T23:40:21Z
---

# v0.1.0-rc.2 plugin protection, official marketplace whitelisting, direct skill vaulting, and dry-run

Governing specs: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]]. Evidence: [[evidence:agy-lazy/20261226233950]].

## Change

Prerelease `v0.1.0-rc.2` hardens real-machine global `sync`/`restore` safety on top of `v0.1.0-rc.1` (PRs #18, #19, #20, and this evidence PR) under the Pre-1.0 Zero-Legacy policy:

- **Contracts, Draft 2020-12 Schemas & Version SSOT (#18):**
  - Updated `schemas/config.schema.json` (`adapter.protection`), `schemas/inventory.schema.json` (`vaulted_skills`), and `schemas/snapshot.schema.json` (`vault_entries` with 64-char lowercase hex SHA-256 validation).
  - Updated [[sot:agy-lazy/agy-adapter-contract]] and [[sot:agy-lazy/hybrid-pinning-policy]] with capability protection, official/partner marketplace and OAuth/managed MCP whitelisting, reversible direct skill vaulting, resilient third-party discovery, and zero-mutation `sync --dry-run`.
  - Extended `crates/contracts` (`7` passed) with `AdapterProtectionConfig`, `ProtectionReason`, `PluginCapabilitySummary`, `ProtectedPluginRecord`, `WhitelistedServerRecord`, `VaultedSkillEntry`, `VaultSnapshotEntry`, and `SyncDryRunReport`, plus strict relative-path and SHA-256 validation (`[확인]`).
  - Bumped version SSOT across workspace crates, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, and bootstrap/wrapper fixtures to `0.1.0-rc.2` (`[확인]`).
- **Resilient Discovery, Protection Engine, Skill Vault & Dry-Run (#19):**
  - Extended `crates/discovery` (`11` passed) with `${PLUGIN_ROOT}` expansion, `serverUrl` / unknown-key tolerance, OAuth/managed MCP detection, `plugin.json` disabled skipping, non-fatal malformed plugin warnings, read-only `agy plugin list --json` metadata parsing, plugin capability scanning, and symlink-safe direct skill directory discovery (`[확인]`).
  - Extended `crates/agy-adapter` (`13` passed) with single-SSOT `evaluate_protection`, native whitelisted server retention in `mcp_config.json`, SHA-256 verified direct skill vaulting/rollback under `<snapshot_dir>/vault/skills/<name>`, fail-closed tamper rejection, and zero-mutation `dry_run_sync` (`[확인]`).
- **CLI Dry-Run, Capability Wiring, Vault Hydration & E2E (#20):**
  - Added `agy-lazy sync --dry-run` (skips `--index` to guarantee zero mutation and zero downstream MCP spawns), wired `scan_plugin_capabilities` / `load_agy_plugin_metadata` and `discover_direct_skill_dirs` into `build_projection_plan`, and added `hydrate_vaulted_skills` in `AppRuntime::load` with path-escape rejection and deduplication (`crates/cli`: `3` unit tests + `8/8` `e2e_cli` suites passed) (`[확인]`).
- **Real-Machine Verification & Minor SSOT Cleanup (this change):**
  - Verified read-only global `--dry-run` (`9` pure-skill plugins to disable, `32` protected incl. `12/12` mandatory plugins, `9` whitelisted servers, `8` proxied servers, `1` vaulted direct skill `stitch`, `2,086,340` -> `391,041` estimated tokens = `81.26%` savings, `0` warnings, `0` mutations) (`[확인]`).
  - Verified sanitized clone round-trip (`303` pre-sync files, `19` vaulted files, post-sync vaulted `find`/`inspect`, `303/303` SHA-256 byte-for-byte restore equality) (`[확인]`).
  - Updated `0.1.0-rc.1` fixture/placeholder strings in `wrappers/node/test/wrapper.test.mjs` and `.github/ISSUE_TEMPLATE/bug_report.yml` to `0.1.0-rc.2` (`[확인]`).

## Migration

- Pre-1.0 Zero-Legacy applies (`[[sot:agy-lazy/versioning-and-release]]`): no compatibility shims or legacy schema fallbacks are kept.
- Existing `v0.1.0-rc.1` snapshots created before `vault_entries` / `vaulted_skills` should be restored cleanly before re-syncing with `v0.1.0-rc.2`.
- All new `adapter.protection` fields default to safe values (`protect_hooks_rules_agents: true`, `whitelist_official_marketplace: true`, `vault_direct_skills: true`, `protected_plugins: []`, `protected_servers: []`).
