---
id: change:agy-lazy/20261228091957
title: "v1.1.0-rc.1 Supply-Chain SBOM, Cross-Platform CI, and Parity"
status: active
created: 2026-12-28T09:19:57Z
updated: 2026-12-28T09:19:57Z
---

# v1.1.0-rc.1 Supply-Chain SBOM, Cross-Platform CI, and Parity

## Change

- `[확인]` Version SSOT bumped from `1.0.1` to `1.1.0-rc.1` (`Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`).
- `[확인]` Upgraded `.github/workflows/release.yml` `SBOM.spdx.json` to full SPDX 2.3 / NTIA compliance (`230` packages, `550` relationships, `217` crates.io deps, `3` bundled JS plugin scripts with SHA-256, vendored Lua `5.4.7`, `0` slash licenses, `DESCRIBES`/`DEPENDS_ON`/`CONTAINS` edges, `pkg:cargo/` PURLs).
- `[확인]` Hardened `.github/workflows/{ci,release}.yml`, `deny.toml`, and `.gitattributes`: Node 24 SHA-pinned Actions (`actions/checkout@v5`, `actions/upload-artifact@v6`, `actions/download-artifact@v7`, `actions/attest-build-provenance@v3`), pinned `SPECFOLD_SHA256` with HTTPS-only `curl`, `cross-platform-test` (`windows-2025`, `macos-15`), `jsonschema[format-nongpl]` `date-time` checker, reproducible tar + `gzip -n`, exact native `--version` smoke check, pinned `rust-toolchain` in `publish`, fail-closed `wrappers/node/package.json`, idempotent draft release upload, `deny.toml` (`advisory-dbs`), and LF normalization (`.ps1` CRLF).
- `[확인]` Aligned telemetry/pinning/registry/config parity (`crates/telemetry/`, `crates/registry/`, `crates/cli/src/runtime.rs`, `schemas/config.schema.json`): shared `ServerEagerAccounting`, per-event `Find.returned_ids` dedup across `calculator.rs`/`optimizer.rs`/`runtime.rs`, deterministic `catalog_epoch()` covering `doc.tf`, canonical `input_schema`, `EmbeddingsPack::digest()`, and `RetrievalConfig`, and finite upper bounds (`decay_half_life_days <= 3650`, `demote_after_idle_days <= 3650`, `promote_score_threshold <= 1000000`, `bm25f_weights.* <= 100`).
- `[확인]` Cleaned up `specfold audit` (`15 -> 11`: `0` `openitem`, `0` `orphan`; `11` expected cross-owner crate/wrapper `gap` items governed by active root SoTs) and reconciled `.index-stamp` docs.
- `[확인]` Independent two-round `pro` delta verification converged to `0 High, 0 Medium` on both tracks (R1: B1 `0H/3M`, B2 `0H/3M` -> R2: B1 `0H/0M/4L`, B2 `0H/0M/3L`).
- `[확인]` Related governance/contracts: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/agy-adapter-contract]].

## Migration

- Backwards-compatible SemVer 2.0.0 `MINOR` release candidate (prior to immutable promotion to `v1.1.0`).
- Pre-`v1.1.0` pagination cursors are cleanly rejected after upgrade because `cursor::query_fingerprint` now includes `catalog_epoch()`.
- Config values exceeding finite upper bounds (`decay_half_life_days > 3650`, `demote_after_idle_days > 3650`, `promote_score_threshold > 1000000`, `bm25f_weights.* > 100`) are now rejected by both `schemas/config.schema.json` and `validate_config_bounds`.
