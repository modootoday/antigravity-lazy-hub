---
id: plan:agy-lazy/20261226190935
title: "Phase 0-4 Roadmap: Spec-First Bootstrap to v1.0.0 GA"
status: active
created: 2026-12-26T19:09:35Z
updated: 2026-12-28T09:10:00Z
owners: [role:project-owner]
---

# Phase 0-4 Roadmap: Spec-First Bootstrap to v1.0.0 GA

## Milestones

| Phase | Gate | Deliverable | Target Version | Status |
| --- | --- | --- | --- | --- |
| **Phase 0** | Gate 0 | Org standards survey, `git`/`gh` & runner verification, Spec-First/Zero-Legacy approval | — | Completed (`[확인]`) |
| **Phase 1** | Gate 1 | `spec.toml`, 8 SoTs, 4 ADRs, 1 Plan, 4 JSON Schemas, root entry docs, `.agents/`, `.github/` CI/Release/Rulesets promoted to `active` | — | Completed (`[확인]`) |
| **Phase 2** | Gate 2 | Rust workspace (`contracts`, `discovery`, `registry`, `pinning`, `policy-lua`, `router`, `telemetry`, `cli`) + Lua 5.4 sandbox + unit/contract tests (Zero-Legacy) | `v0.1.0-rc.1` | Completed (`[확인]`) |
| **Phase 3** | — | `agy-adapter` (`sync`/`restore`), root Antigravity plugin (`.antigravity-plugin/` + `mcp_config.json`/`rules`/`scripts`/`assets`), thin wrappers (`node`, `shell`), mock MCP integration tests, 5-turn net token savings evidence (`>= 30%`) | `v0.1.0-rc.1` -> `v0.4.0` | Completed (`v0.1.0` - `v0.4.0`) (`[확인]`) |
| **Phase 4** | Gate 3 | Surface freeze, `v1.0.0-rc.N` -> `v1.0.0` GA release | `v1.0.0` | Completed (`v1.0.0` GA) (`[확인]`) |

## Record

- **2026-12-26 (Phase 0 -> Phase 1):** User approved all Gate 0 recommendations ("전부 권장안으로 승인"), mandating standard `git`/`gh` CLI (no `arks`) and SemVer 2.0.0 Pre-1.0 Zero-Legacy + strict RC/GA versioning procedures. Repo `modootoday/antigravity-lazy-hub` created with squash-only linear history, auto-merge, and branch auto-delete.
- **2026-12-26 (Phase 1 Public Open-Source Switch):** User confirmed the project is open source and directed switching `modootoday/antigravity-lazy-hub` to Public in Phase 1. CI automatically routes to GitHub-hosted `ubuntu-24.04` while retaining the `github.event.repository.private` dual-runner expression.
- **2026-12-26 (Gate 1 Canon Activation):** PR #1 (`spec/bootstrap-governance`) squash-merged to `main`. All 8 SoTs, 4 ADRs, and this Plan promoted from `draft` to `active`. Tightened edge-case implementation contracts (`lazy_call` skill vs MCP semantics, Lua `classify(item, ctx)` contract, and `snapshot.json` manifest contract with `schemas/snapshot.schema.json`) before writing any production code under `crates/`.
- **2026-12-26 (Phase 2 & 3 `v0.1.0-rc.1` Readiness):** Merged PRs #6 (`contracts`), #7 (`wrappers`), #8 (`discovery` + `registry`), #9 (`pinning` + `policy-lua` + `telemetry`), and #10 (`router` + `agy-adapter`). Stage D wired `crates/cli` Composition Root, resolved excluded-tier `total` consistency, passed cross-platform E2E tests (`4` suites) + 53 Rust unit/contract/security tests + 7 Node wrapper tests, and recorded real 5-turn token savings evidence (`89.86%` savings, `245` meta-tool tokens, `break_even_turn: 1`, `inversion_detected: false`) in [[evidence:agy-lazy/20261226200415]] and [[change:agy-lazy/20261226200416]].
- **Next Gate (Tag & Release Approval):** Verify `release.yml` 6-target `dry_run=true` workflow on `main`, then obtain explicit human confirmation before pushing Git tag `v0.1.0-rc.1`.
- **2026-12-28 (Milestones 1–3 Shipped: `v0.2.0` → `v0.3.0` → `v0.4.0`):** Shipped Wave 1 (`v0.2.0`, PR #55 / `bf8dad2`: skill companion resources, rich MCP media, OS file locks, refcounted blob GC, workspace trust gate, JS `.sha256` sidecars), Wave 2 (`v0.3.0`, PR #56 / `2940654`: global telemetry anchor, `agy-lazy gc`, layered config merge, in-process live reload, MCP 2025/2026 negotiation, Hangul compound retrieval, Lua `call`/`try_call`), and Wave 3 (`v0.4.0`, PR #57 / `058cfa9` + PS 7 redirect hotfix PR #58 / `9c02ed0`: `agy-lazy upgrade`, `plugin_version_skew`, 8 release targets, SHA-pinned Actions, SPDX 2.3 `SBOM.spdx.json`, SLSA provenance) (`[확인]`). Earlier `v0.1.0-rc.x` stabilization milestones recorded in [[change:agy-lazy/20261227043001]], [[change:agy-lazy/20261227054301]], and [[change:agy-lazy/20261227071000]].
- **2026-12-28 (Gate 3 `v1.0.0-rc.1` GA Surface Freeze):** Project owner approved clearing `ai-drafted` across all 17 canonical documents (retaining `two-person-pending` on [[sot:agy-lazy/project-governance]] and [[sot:agy-lazy/agent-governance]] per solo-operator rule), retaining `wrappers/node/` (`@modootoday/agy-lazy`) as an active CI-tested thin wrapper with optional npm OIDC Trusted Publishing, freezing public contracts for `v1.0.0-rc.1`, and recording verification evidence in [[evidence:agy-lazy/20261228065109]] and [[change:agy-lazy/20261228065109]] (`[확인]`).
- **2026-12-28 (Gate 3 `v1.0.0` GA Immutable Promotion):** `v1.0.0-rc.1` (PR #59 / `5c1f5f4`, `release.yml` run `52243905197`) passed all 8 targets, SPDX 2.3 `SBOM.spdx.json`, SLSA provenance, and live workstation smoke check (`doctor --scope global` `ok: true`, `meta_tool_budget: 303/400`, `plugin_version_skew: false`) with zero defects. Promoted immutably to `v1.0.0` GA (zero production code delta) per [[change:agy-lazy/20261228070746]] (`[확인]`).
