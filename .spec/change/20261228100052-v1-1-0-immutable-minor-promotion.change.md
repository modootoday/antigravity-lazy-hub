---
id: change:agy-lazy/20261228100052
title: v1.1.0 Immutable Minor Promotion
status: active
created: 2026-12-28T10:00:52Z
updated: 2026-12-28T10:00:52Z
---

# v1.1.0 Immutable Minor Promotion

## Change

- `[확인]` Immutable SemVer 2.0.0 minor promotion of `v1.1.0-rc.1` (`4311200`) to `v1.1.0` with **zero production code changes** (`git diff main -- crates/ scripts/ wrappers/node/bin/` empty).
- `[확인]` Version SSOT bumped from `1.1.0-rc.1` to `1.1.0` (`Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`).
- `[확인]` Verified `v1.1.0-rc.1` release (`52269224063`, `10/10` assets): SPDX 2.3/NTIA `SBOM.spdx.json` validated live (`230` packages, `550` relationships: `DESCRIBES: 1`, `DEPENDS_ON: 545`, `CONTAINS: 4`, `218` PURLs, `0` slash licenses) and live workstation smoke check passed (`agy-lazy upgrade --version 1.1.0-rc.1` `1.0.1 -> 1.1.0-rc.1`, `sha256: 9d3057c0977eba26e5fca49c374705f8a0c68092a64987e4ee07e7d2a0dac0d1`, `doctor --scope global`: `ok: true`, `meta_tool_budget: 303/400`, `plugin_version_skew: false`).
- `[확인]` Related governance/release note: [[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261228091957]].

## Migration

- Zero breaking changes; see `v1.1.0-rc.1` ([[change:agy-lazy/20261228091957]]) for cursor epoch and config upper-bound details.
