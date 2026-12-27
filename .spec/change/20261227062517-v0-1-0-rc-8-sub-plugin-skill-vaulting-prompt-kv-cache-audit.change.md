---
id: change:agy-lazy/20261227062517
title: "v0.1.0-rc.8 sub-plugin skill vaulting, prompt/KV-cache audit, and indexing circuit breaker"
status: active
created: 2026-12-27T06:25:17Z
updated: 2026-12-27T06:25:17Z
---

# v0.1.0-rc.8 sub-plugin skill vaulting, prompt/KV-cache audit, and indexing circuit breaker

## Change

Prerelease `v0.1.0-rc.8` implements [[adr:agy-lazy/20261227062117]]:

1. **Sub-Plugin Surgical Skill Vaulting (`adapter.protection.vault_plugin_skills`, `vault_plugin_skills_exclude`):**
   - Keeps protected enabled plugins intact (`auth.json`, `hooks.json`, `rules/`, `agents/`, `sidecars`, OAuth MCP) while reversibly vaulting non-pinned skills under `plugins/<P>/skills/` (nested and flat-root layouts) using `SNAPSHOT_MANIFEST_VERSION = 2` SHA-256 checksums and immutable history archives.
   - Hydrates vaulted plugin skills under canonical `skill:<plugin>:<name>` IDs so `lazy_find` / `lazy_inspect` / `lazy_call` retain full discoverability.
2. **Real System-Prompt & KV-Cache Cost Auditor (`agy-lazy audit`, `schemas/audit-report.schema.json`):**
   - Computes real per-turn Antigravity prompt token budgets (skill index lines, full `rules/*.md`, MCP JSON schemas, meta-tools), multi-turn KV-Cache effective token comparisons, ranked `top_remaining_hogs`, and `unhealthy_servers`.
3. **Persistent Indexing Circuit Breaker (`mcp_proxy.{ignore_servers, circuit_breaker_threshold, circuit_breaker_cooldown_sec}`):**
   - Tracks secret-free failure state in `<cache_dir>/.server-health.json`, opens circuit after `2` consecutive failures for `1800s` (`skipped_circuit_open`, bypassed by `--force`), supports explicit `ignore_servers` (`skipped_ignored`), and reports open circuits in `agy-lazy doctor`.

## Migration

- Zero-Legacy pre-1.0 addition (`[[sot:agy-lazy/versioning-and-release]]`): run `agy-lazy sync --scope global --index` once after upgrading to apply surgical sub-plugin skill vaulting and initialize `.server-health.json`.
- Version SSOT updated to `0.1.0-rc.8` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and JS test suites.
