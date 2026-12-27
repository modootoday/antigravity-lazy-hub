---
id: change:agy-lazy/20261227043001
title: "v0.1.0-rc.6 timestamped snapshot history, idempotent re-sync, and live in-place plugin update"
status: active
created: 2026-12-27T04:30:01Z
updated: 2026-12-27T04:30:01Z
---

# v0.1.0-rc.6 timestamped snapshot history, idempotent re-sync, and live in-place plugin update

## Change

Prerelease `v0.1.0-rc.6` resolves two real-world defects discovered on Windows after upgrading to `v0.1.0-rc.5`:

1. **Timestamped Immutable Backups & Point-in-Time Restore (`[[sot:agy-lazy/agy-adapter-contract]]`):**
   - Bumped `SNAPSHOT_MANIFEST_VERSION` from `1` to `2` (Zero-Legacy; v1 manifests rejected by both Draft 2020-12 `schemas/snapshot.schema.json` and Rust `SnapshotManifest::validate()`).
   - Added `snapshot_id` (`YYYYMMDDTHHMMSSmmmZ[-NN]`), `created_at`, `updated_at`, and per-entry `backed_up_at` timestamps across `entries[]`, `vault_entries[]`, and `vault_links[]` (optional on `inventory.json` `vaulted_links[]`).
   - Changed backup filenames to `<snapshot_id>__<idx>_<sanitized>.bak` and persisted immutable checkpoints under `<snapshot_dir>/history/<checkpoint_id>.snapshot.json`.
   - Added `agy-lazy restore --list` and `agy-lazy restore --snapshot <snapshot_id>`.
2. **Idempotent Re-Sync (`crates/agy-adapter`):**
   - When both `inventory.json` and `snapshot.json` exist, `sync()` fails closed if any existing backup or vaulted file is missing/tampered, preserves original `.bak` files and `backed_up_at` timestamps verbatim, reconciles `config.json` baseline for previously disabled plugins (preserving unrelated live edits), merges pre-existing `disabled: true` `mcp_config.json` entries, and unions `vault_entries`, `vault_links`, `vaulted_skills`, and `vaulted_links`.
3. **In-Place Live Plugin Update (`.github/workflows/release.yml`, `install.ps1`, `install.sh`):**
   - Release archives bundle `plugin/` (6 runtime files covered by `SHA256SUMS`).
   - Installers update an already-installed `plugins/agy-lazy` in-place (never renaming the directory so Windows Antigravity directory watchers do not throw `Access is denied`), writing `.antigravity-plugin/plugin.json` last for clean HMR reload.

## Migration

- Zero-Legacy pre-1.0 cutover (`[[sot:agy-lazy/versioning-and-release]]`): existing v1 snapshots must be restored with `v0.1.0-rc.5` before running `v0.1.0-rc.6` `sync`.
- Version SSOT updated to `0.1.0-rc.6` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and JS test suites.
