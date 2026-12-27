---
id: change:agy-lazy/20261227074100
title: "v0.1.0-rc.10 surgical plugin rule demotion to model_decision and verified sub-plugin MCP proxying"
status: active
created: 2026-12-27T07:41:00Z
updated: 2026-12-27T07:41:00Z
---

# v0.1.0-rc.10 surgical plugin rule demotion to `model_decision` and verified sub-plugin MCP proxying

## Change

Prerelease `v0.1.0-rc.10` implements [[adr:agy-lazy/20261227074000]]:

1. **Surgical Plugin Rule Demotion (`adapter.protection.demote_plugin_rules`, `demote_plugin_rules_exclude`):**
   - Converts non-junction, non-`"agy-lazy"`, enabled plugin `rules/*.md` files to Antigravity's native `trigger: model_decision` conditional pointer format, backing up every original file in `snapshot.json` `entries[]` with SHA-256 verification.
   - Upgrades `agy-lazy audit` and `measure_plugin_rules_bytes` to score `trigger: model_decision` files at their 1-line conditional index cost and derive `before_rules_tokens` from snapshot backups when present.
2. **Verified-Indexable Sub-Plugin MCP Proxying (`adapter.protection.proxy_plugin_mcp_servers`, `proxy_plugin_mcp_exclude`):**
   - Proxies non-whitelisted, non-`"agy-lazy"`, non-junction, non-`auth.json` plugin MCP servers **only when `>= 1` verified tool is cached in `SchemaCache`**, backing up `plugins/<P>/mcp_config.json` in `snapshot.json` `entries[]` while preserving OAuth/unindexed servers natively.

## Migration

- Zero-Legacy pre-1.0 addition (`[[sot:agy-lazy/versioning-and-release]]`): existing v2 snapshots remain restorable bit-for-bit; run `agy-lazy sync --scope global --index` twice after upgrading to apply reversible rule demotion and verified sub-plugin MCP proxying.
- Version SSOT updated to `0.1.0-rc.10` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and JS test suites.
