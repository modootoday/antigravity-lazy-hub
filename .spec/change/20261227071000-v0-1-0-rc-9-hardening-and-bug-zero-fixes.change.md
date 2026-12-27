---
id: change:agy-lazy/20261227071000
title: "v0.1.0-rc.9 hardening and bug-zero fixes across vault, audit, router, Lua, HMR, and installers"
status: active
created: 2026-12-27T07:10:00Z
updated: 2026-12-27T07:10:00Z
---

# v0.1.0-rc.9 hardening and bug-zero fixes across vault, audit, router, Lua, HMR, and installers

## Change

Prerelease `v0.1.0-rc.9` closes Critical, High, and Medium findings identified by a three-track adversarial audit across all crates, HMR scripts, installers, and release workflows (`[[sot:agy-lazy/agy-adapter-contract]]`, `[[sot:agy-lazy/versioning-and-release]]`):

1. **Track A — Snapshot v2, Content-Addressed Vault & Discovery Safety:**
   - Stores newly vaulted files under immutable `vault/blobs/<sha256>` (preserving legacy `vault/<rel_path>` read compatibility).
   - Merges active `snapshot.json` vault entries/links when restoring older history snapshots so later vaulted files are never deleted.
   - Adds `path_map_key()`, `source_rel_path` keying, `vault_links`/`vault_entries` collision checks, `verify_no_symlink_ancestors()`, pre-write manifest validation, best-effort removal rollback, `validate_snapshot_id` OOB panic fix, frontmatter-name Pin matching, junction warnings, and pre-vault flat-root `SKILL.md` discovery.
2. **Track B — Audit Accuracy, Hydration, Router, Lua Sandbox & Doctor:**
   - Hydrates `inventory.vaulted_links` and content-addressed `vault/blobs/<sha256>` (via `snapshot.json`), counts active plugin MCP servers in `agy-lazy audit`, redacts secrets in `.server-health.json`, aligns `sync --index` with standalone `index` and `--config-root`, hardens `oauth.rs`/`transport.rs`/`dispatcher.rs`, adds Lua `rawset` ban + C-side ReDoS guard + outer pipeline timeout + `bm25f_weights` validation, and adds `--scope` + SHA-256 `snapshot_integrity` to `agy-lazy doctor`.
3. **Track C — HMR Loader, Installers & Release Hygiene:**
   - Adds `stdout.pause()`/`resume()` around detach/reattach, drain-timeout `-32000` errors + `inFlightIds` cleanup, duplicate `initialize` prevention, rollback retry preservation, 16 MiB line cap, `SIGKILL`/`taskkill /T /F` escalation, `fetch` timeouts + HTTPS post-redirect checks, atomic `install.ps1` updates, hardened `install.sh` signal/checksum handling, `release.yml` preflight extension, and `.gitattributes`.

## Migration

- Zero-Legacy pre-1.0 hardening release (`[[sot:agy-lazy/versioning-and-release]]`): existing v2 snapshots remain restorable and hydrate transparently alongside new `vault/blobs/<sha256>` blobs.
- Version SSOT updated to `0.1.0-rc.9` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and JS test suites.
