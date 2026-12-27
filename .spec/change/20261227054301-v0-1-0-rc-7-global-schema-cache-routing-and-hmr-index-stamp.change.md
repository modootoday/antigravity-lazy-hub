---
id: change:agy-lazy/20261227054301
title: v0.1.0-rc.7 global schema cache routing and HMR index-stamp reload
status: active
created: 2026-12-27T05:43:01Z
updated: 2026-12-27T05:43:01Z
---

# v0.1.0-rc.7 global schema cache routing and HMR index-stamp reload

## Change

Prerelease `v0.1.0-rc.7` fixes global `SchemaCache` routing discovered in live Antigravity verification after `v0.1.0-rc.6`:

1. **Scope-Partitioned Global `SchemaCache` (`crates/discovery`, `crates/cli`, `[[sot:agy-lazy/agy-adapter-contract]]`):**
   - `global`-scoped MCP servers (`source == "global"` or `global:*`) now read and write `~/.gemini/config/.agy-lazy/cache/` exclusively (never `<workspace>/.agy-lazy/cache/`), ensuring MCP tools indexed from any repository are immediately visible to Antigravity's global `agy-lazy serve` (`cwd = $HOME`).
   - `workspace` and `extra` servers continue reading and writing `<workspace>/.agy-lazy/cache/`.
2. **HMR `.index-stamp` Auto-Reload (`crates/discovery`, `scripts/agy-lazy-hmr.mjs`):**
   - `SchemaCache::store_scoped` atomically writes `<cache_dir>/.index-stamp` on every store.
   - `defaultInventoryPaths()` polls both global and workspace `.index-stamp` files alongside `inventory.json` (zero `fs.watch` handles) so `index` and `sync --index` automatically reload the running MCP worker.

## Migration

- Zero-Legacy pre-1.0 fix (`[[sot:agy-lazy/versioning-and-release]]`): run `agy-lazy sync --scope global --index` once after upgrading to populate `~/.gemini/config/.agy-lazy/cache/` and `.index-stamp`.
- Version SSOT updated to `0.1.0-rc.7` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and JS test suites.
