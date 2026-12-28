---
id: sot:agy-lazy/versioning-and-release
title: "Versioning and Release: SemVer 2.0.0, Pre-1.0 Zero-Legacy, RC-to-GA Gates, and GitHub Releases"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-27T02:00:00Z
owners: [role:project-owner]
verify: [manual]
rel:
  governs: [CHANGELOG.md, .github/workflows/release.yml, .github/rulesets/release-tags-protected.json]
---

# Versioning and Release: SemVer 2.0.0, Pre-1.0 Zero-Legacy, RC-to-GA Gates, and GitHub Releases

## Rule

Governing decision: [[adr:agy-lazy/20261226190934]]. Applies Semantic Versioning 2.0.0 (`https://semver.org/spec/v2.0.0.html`) strictly across every release, tag, and artifact.

### 1. Stage-by-Stage Lifecycle Matrix

| Stage | Tag Pattern | GitHub Release Type | Legacy / Compatibility Policy | Allowed Changes |
| --- | --- | --- | --- | --- |
| **Pre-1.0 RC** | `v0.x.y-rc.N` | `prerelease: true` (draft first) | **Zero-Legacy mandatory** (SemVer §4: zero shims, zero `deprecated` aliases, zero old config/schema fallbacks, zero dead code; replace/delete in same PR). | Features, contract refinements, breaking changes allowed. |
| **Pre-1.0 Stable** | `v0.x.y` | Regular pre-1.0 draft release | **Zero-Legacy retained.** Breaking changes permitted on `0.x` -> `0.(x+1)` with mandatory `CHANGELOG.md` entry. | Immutable promotion of the exact commit verified in `v0.x.y-rc.N` (no extra features). |
| **GA Freeze RC** | `v1.0.0-rc.N` | `prerelease: true` (draft first) | **Public Surface Frozen** (meta-tool schema, config schema, CLI flags, error codes, Lua API). Zero legacy code permitted. | Bug fixes, security patches, docs, packaging fixes only. |
| **GA & Post-1.0** | `v1.0.0`, `vX.Y.Z` | Regular `latest` draft release | **Strict SemVer 2.0.0 compatibility:** `PATCH` = fixes, `MINOR` = backwards-compatible features (deprecation notices allowed), `MAJOR` = breaking changes + removal of deprecated items. | Post-1.0 `vX.Y.Z-rc.N` required before every `MINOR` or `MAJOR` promotion. |

### 2. Mandatory RC-First & Immutable Promotion

1. Every `v0.x.0`, `v1.0.0`, and post-1.0 `vX.Y.0` release MUST be preceded by at least one `-rc.N` pre-release passing all CI and cross-OS smoke checks.
2. If any defect is fixed during an RC cycle, increment to `-rc.(N+1)` and re-verify before promoting to the non-RC tag.
3. Published `v*` tags are immutable: `.github/rulesets/release-tags-protected.json` blocks tag deletion, updates, and non-fast-forward moves. Never reuse or move a released tag; issue a new patch or RC number instead.

### 3. Single Version SSOT & Fail-Closed Preflight

- `Cargo.toml` `[workspace.package].version` is the single version source of truth (Phase 2+).
- `.github/workflows/release.yml` fails closed when:
  - `Cargo.toml` is missing (blocks accidental pre-Phase-2 releases).
  - Tag does not match `^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`.
  - Tag version differs from `Cargo.toml`, `wrappers/node/package.json`, `.antigravity-plugin/plugin.json`, `wrappers/shell/install.ps1`, or `wrappers/shell/install.sh`.
  - `CHANGELOG.md` lacks a non-empty `## [<version>]` section.
  - `specfold --no-local check` or `specfold check --guards` reports any error.

### 4. Standard GitHub Releases Artifacts

- Target matrix (8 targets): `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-apple-darwin`. All crates maintain `#![forbid(unsafe_code)]` and zero native OpenSSL / `native-tls` / ONNX dependencies (`rustls-tls` only) so every target cross-compiles cleanly (`[[adr:agy-lazy/20261227015809]]`, `[[adr:agy-lazy/20261227015810]]`).
- Supply-chain hardening: CI & release workflows pin GitHub Actions to full commit SHAs, CI runs the Node bootstrap/wrapper test suite alongside Rust and SpecFold checks, and release publishing generates an SPDX 2.3 `SBOM.spdx.json` (covered by `SHA256SUMS`) and SLSA build provenance attestations (`actions/attest-build-provenance`).
- `agy-lazy upgrade [--version <X.Y.Z>] [--check] [--no-plugin-update] [--base-url <https-url>]` provides SHA-256-verified self-upgrade of both the CLI binary and in-place Antigravity plugin bundle.
- Pre-1.0 Zero-Legacy RC replacements (no shims/aliases): `v0.1.0-rc.5` replaces `whitelist_official_marketplace` with `official_marketplace_policy`, bumps `SchemaCache` `1 -> 2`, and bumps `CURSOR_VERSION` `1 -> 2` (`[[adr:agy-lazy/20261227015807]]`, `[[adr:agy-lazy/20261227015809]]`, `[[adr:agy-lazy/20261227015810]]`).
- Pre-1.0 Zero-Legacy RC replacement: `v0.1.0-rc.6` bumps `SNAPSHOT_MANIFEST_VERSION` `1 -> 2` (adding `snapshot_id`, `updated_at`, and per-entry `backed_up_at` timestamps with immutable timestamped `.bak` files and `<snapshot_dir>/history/` archives; no v1 fallback shim) and bundles `plugin/` in release archives for in-place live plugin updates (`[[sot:agy-lazy/agy-adapter-contract]]`).
- Pre-1.0 RC addition: `v0.1.0-rc.8` introduces surgical sub-plugin skill vaulting (`adapter.protection.vault_plugin_skills`), real system-prompt & KV-Cache auditing (`agy-lazy audit`, `schemas/audit-report.schema.json`), and persistent indexing circuit breaking (`mcp_proxy.{ignore_servers, circuit_breaker_threshold, circuit_breaker_cooldown_sec}`) (`[[adr:agy-lazy/20261227062117]]`).
- Standard release assets: per-target `.tar.gz` / `.zip` archive, unified `SHA256SUMS`, and extracted `CHANGELOG.md` release notes, uploaded as a **Draft GitHub Release** (`--prerelease` for `-rc.*`).
- Lock-free RC-to-RC upgrades: Windows CLI installer (`install.ps1`) uses NTFS atomic rename-aside swap (`agy-lazy.exe` -> `.old-<id>`, `.new-<id>` -> `agy-lazy.exe`, rollback on failure, sweep stale `.old-*`/`.new-*` on next install); POSIX installer (`install.sh`) stages a `mktemp` temp file and atomically `mv -f`s; plugin launcher releases `PLUGIN_ROOT` `cwd`, verifies `PATH` binary `--version` matches the manifest version before reuse, and uses SHA-256-verified race-safe cache renames (shared with the Node.js wrapper); `agy-lazy serve` defensively shifts `cwd` out of `plugins/agy-lazy` (`[[sot:agy-lazy/agy-adapter-contract]]`).

### 5. GA (`v1.0.0`) Gate 3 Checklist

1. All core SoTs and ADRs are `active` with zero lingering `draft` contracts.
2. Meta-tool, config, telemetry, Lua API, and Antigravity adapter contracts are frozen.
3. Net token savings evidence (`>= 30%` at 5-turn baseline) committed under `.spec/evidence/`.
4. Zero legacy shims, `deprecated` markers, or dead code paths remain.
5. `v1.0.0-rc.N` passes full 8-target release build, `SHA256SUMS` verification, SPDX 2.3 `SBOM.spdx.json`, SLSA provenance attestation, and wrapper install/restore smoke.

## Why

- Enforcing SemVer 2.0.0 with Zero-Legacy pre-1.0 avoids early compatibility bloat while giving users predictable stability guarantees from `v1.0.0` onward.

## Verification

- `.github/workflows/release.yml` enforces tag regex, SSOT version parity, `CHANGELOG.md` section extraction, and SpecFold checks before any build starts.
- `.github/rulesets/release-tags-protected.json` enforces immutable `refs/tags/v*`.
