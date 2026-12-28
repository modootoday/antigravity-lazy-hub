---
id: change:agy-lazy/20261228221831
title: "Release v1.1.2: Full 4-track Zero-Bug hardening sweep"
status: active
created: 2026-12-28T22:18:31Z
updated: 2026-12-28T22:18:31Z
---

# Release v1.1.2: Full 4-track Zero-Bug hardening sweep

## Change

- `[확인]` Resolved all 53 findings (`8 High`, `22 Medium`, `23 Low`) from the `v1.1.1` 4-track deep audit across `crates/contracts/`, `crates/discovery/`, `crates/registry/`, `crates/pinning/`, `crates/policy-lua/`, `crates/router/`, `crates/agy-adapter/`, `crates/cli/`, `policies/`, `scripts/`, `wrappers/`, `.github/workflows/`, `schemas/snapshot.schema.json`, and `tests/`.
- `[확인]` Added backwards-compatible optional `unix_mode` (`<= 0o777`) to `SnapshotEntry` and `VaultSnapshotEntry` in `crates/contracts/src/snapshot.rs` and `schemas/snapshot.schema.json` to preserve Unix executable bits across `sync`/`restore`.
- `[확인]` Replaced `Invoke-WebRequest` with `[System.Net.HttpWebRequest]` (`AllowAutoRedirect = $false`) in `wrappers/shell/install.ps1` for reliable Windows PowerShell 5.1 downloads across GitHub Releases 302 redirects.
- `[확인]` Bumped version SSOT from `1.1.1` to `1.1.2` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and `tests/plugin-bootstrap.test.mjs`.
- `[확인]` Related canonical documents: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]].

## Migration

- Zero breaking changes; optional `unix_mode` defaults to `null`/`None` for existing v2 snapshots.
