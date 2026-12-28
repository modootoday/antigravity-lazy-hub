---
id: change:agy-lazy/20261228065109
title: v1.0.0-rc.1 GA Surface Freeze and Canonical Sign-Off
status: active
created: 2026-12-28T06:51:09Z
updated: 2026-12-28T06:51:09Z
---

# v1.0.0-rc.1 GA Surface Freeze and Canonical Sign-Off

## Change

Freezes the `agy-lazy` public surface for **`v1.0.0-rc.1`** under Gate 3 ([[sot:agy-lazy/versioning-and-release]], [[plan:agy-lazy/20261226190935]]):

- Cleared `tags: [ai-drafted]` across all 17 canonical SoTs, ADRs, and plans upon project-owner approval (`tags: [two-person-pending]` retained on [[sot:agy-lazy/project-governance]] and [[sot:agy-lazy/agent-governance]]).
- Froze public contracts: 3 meta-tools (`schemas/meta-tools.schema.json`), config/telemetry/optimization/snapshot/inventory/audit schemas, CLI commands (`serve`, `sync`, `restore`, `find`, `inspect`, `call`, `report`, `doctor`, `gc`, `audit`, `optimize`, `profile`, `auth`, `plugin`, `trust`, `upgrade`), `AGY_LAZY_*` error codes, and Lua 5.4 sandbox API.
- Aligned [[sot:agy-lazy/versioning-and-release]] §5 to the 8-target matrix + SPDX 2.3 `SBOM.spdx.json` + SLSA provenance attestation.
- Retained `wrappers/node/` (`@modootoday/agy-lazy`) as an active CI-tested zero-dependency ESM thin wrapper and updated its README to cover all 8 targets, `AGY_LAZY_BASE_URL`, and optional npm OIDC Trusted Publishing.
- Bumped version SSOT to `1.0.0-rc.1` across `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `CHANGELOG.md`.
- Verification recorded in [[evidence:agy-lazy/20261228065109]].

## Migration

No breaking API changes relative to `v0.4.0`. Once `v1.0.0-rc.1` passes the 8-target release build and live smoke check, it is promoted immutably to `v1.0.0` with strict SemVer 2.0.0 compatibility guarantees.
