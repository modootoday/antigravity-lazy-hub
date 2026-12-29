---
id: change:agy-lazy/20261229103600
title: "Release v1.1.3: Fix junction plugin black hole, multi-MCP and mdc flip-flop, and catalog-index proxied MCPs"
status: active
created: 2026-12-29T10:36:00Z
updated: 2026-12-29T10:36:00Z
---

# Release v1.1.3: Fix junction plugin black hole, multi-MCP and mdc flip-flop, and catalog-index proxied MCPs

## Change

- `[확인]` Fixed junction/symlink plugin black hole in `crates/cli/src/commands.rs` (`collect_disabled_plugins`) by checking `fs::symlink_metadata` + `is_symlink_or_reparse` and dropping symlink/reparse entries carried over in `prev_inventory.disabled_plugins`, with a cross-platform symlink/junction regression test.
- `[확인]` Fixed multi-MCP file re-sync flip-flop in `crates/discovery/src/capabilities.rs` (`discover_plugin_mcp_proxy_targets`) by tracking `was_empty_on_disk` per candidate file and reassigning eligible `inventory_servers` to every empty candidate (including half-restored recovery), with unit and adapter idempotency tests.
- `[확인]` Fixed `.mdc` rule demotion re-sync flip-flop in `crates/agy-adapter/src/adapter.rs` (`keep_already_demoted_rule`) by matching both `.md` and `.mdc` (lowercased), with a back-to-back re-sync regression test for `workers.mdc`.
- `[확인]` Fixed `catalog-index.md` omission of proxied MCPs owned by rule/hook-protected plugins in `crates/agy-adapter/src/projection.rs` (`render_catalog_index_markdown`) by splitting `is_self_or_explicitly_kept` from `is_kept_or_whitelisted`, with a regression test verifying `arks` (`HasRules`) is listed while OAuth-protected servers remain excluded.
- `[확인]` Bumped version SSOT from `1.1.2` to `1.1.3` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and `tests/plugin-bootstrap.test.mjs`.

## Migration

- `[확인]` No schema or config breaking changes. Running `agy-lazy sync --scope global --index` after upgrading to `v1.1.3` re-enables previously black-holed junction/symlink plugins in `config.json`, re-proxies half-restored sibling MCP files (e.g., `arks/mcp.json`) without flip-flop, keeps demoted `.mdc` rules demoted, and lists rule-protected proxied MCPs in `catalog-index.md`.
