---
id: change:agy-lazy/20261228115435
title: "Release v1.1.1: Windows ZipFile extraction hardening"
status: active
created: 2026-12-28T11:54:35Z
updated: 2026-12-28T11:54:35Z
---

# Release v1.1.1: Windows ZipFile extraction hardening

## Change

- `[확인]` Replaced the last two `Expand-Archive` call sites (`crates/cli/src/upgrade.rs` and `wrappers/shell/install.ps1`) with single-parser `.NET` `[System.IO.Compression.ZipFile]::ExtractToDirectory` so Windows PowerShell 5.1 (inheriting PowerShell 7 `PSModulePath`) and PowerShell 7 use the same parser for inspection and extraction.
- `[확인]` Hardened Windows `list_and_extract_archive` in `crates/cli/src/upgrade.rs` with `to_absolute_path` normalization and entry-level rejection of control characters, Unix symlinks (`0xA000`), and Windows reparse points (`0x400`) mapped to `ErrorCode::PolicyDenied`, plus pure-Rust stored-ZIP unit tests covering valid multi-entry, PS 5.1/pwsh 7 extraction, and all 6 malicious entry cases.
- `[확인]` Resolved offline `-ArchivePath` and `-Sha256SumsPath` via `(Resolve-Path -LiteralPath ...).ProviderPath` and replaced `Get-FileHash` with `[System.Security.Cryptography.SHA256]::Create()` in `wrappers/shell/install.ps1` so relative paths and SHA-256 verification work in Windows PowerShell 5.1 inheriting PowerShell 7 `PSModulePath` regardless of `[Environment]::CurrentDirectory`; added an end-to-end Windows PowerShell 5.1 relative offline test in `tests/plugin-bootstrap.test.mjs`.
- `[확인]` Bumped version SSOT from `1.1.0` to `1.1.1` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, and `tests/plugin-bootstrap.test.mjs`.
- `[확인]` Related canonical documents: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]].

## Migration

- Zero breaking changes; patch release compatible with `v1.1.0`.
