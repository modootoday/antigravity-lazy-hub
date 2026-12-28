---
id: change:agy-lazy/20261228070746
title: v1.0.0 General Availability (GA) Immutable Promotion
status: active
created: 2026-12-28T07:07:46Z
updated: 2026-12-28T07:07:46Z
---

# v1.0.0 General Availability (GA) Immutable Promotion

## Change

Immutable promotion of verified **`v1.0.0-rc.1`** (`5c1f5f4`, PR #59, `release.yml` run `52243905197`) to **`v1.0.0` General Availability (GA)** with zero production code or contract changes:

- All 8 target archives, `SHA256SUMS`, SPDX 2.3 `SBOM.spdx.json`, and SLSA provenance attestations passed in `v1.0.0-rc.1`.
- Live workstation smoke verification on `v1.0.0-rc.1` succeeded (`agy-lazy doctor --scope global`: `ok: true`, `meta_tool_budget: 303/400`, `plugin_version_skew: false`, `telemetry: ok`).
- Version SSOT bumped `1.0.0-rc.1` -> `1.0.0` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `CHANGELOG.md`.
- Linked evidence and roadmap: [[evidence:agy-lazy/20261228065109]], [[change:agy-lazy/20261228065109]], [[plan:agy-lazy/20261226190935]], and [[sot:agy-lazy/versioning-and-release]].

## Migration

Strict SemVer 2.0.0 post-1.0 compatibility guarantees now apply. Existing `v1.0.0-rc.1` users can upgrade directly via `agy-lazy upgrade`.
