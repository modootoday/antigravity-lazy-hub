---
id: sot:agy-lazy/project-governance
title: "Project Governance: Spec-First Gates, Roles, git/gh PR Workflow, and Runners"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:38:28Z
owners: [role:project-owner]
tags: [ai-drafted, two-person-pending]
verify: [manual]
rel:
  governs: [spec.toml, GOVERNANCE.md, .github]
---

# Project Governance: Spec-First Gates, Roles, git/gh PR Workflow, and Runners

## Rule

Governing decision: [[adr:agy-lazy/20261226190934]]. Agent boundaries: [[sot:agy-lazy/agent-governance]]. Document layers: [[sot:agy-lazy/documentation-architecture]]. Versioning and releases: [[sot:agy-lazy/versioning-and-release]].

### 1. Spec-First & Canonicalization Gates (0th Priority)

| Gate | Requirement | Exit Criteria |
| --- | --- | --- |
| **Gate 0** | Research & Bootstrap Proposal | Org standards surveyed; stack, SpecFold version, protocol, and release model approved by `role:project-owner` (`[확인]`). |
| **Gate 1** | Spec Canon Freeze | All 8 core SoTs, 4 ADRs, and Draft 2020-12 JSON schemas pass `specfold --no-local check` and `specfold check --guards` with 0 errors and are promoted from `draft` to `active` by a human decision maker. **No production code (`src/`, `crates/`, `wrappers/`) may be authored before Gate 1 passes.** |
| **Gate 2** | Implementation & Verification | Bounded-context crates and thin wrappers built per [[sot:agy-lazy/conventions]] with Zero-Legacy enforcement ([[sot:agy-lazy/versioning-and-release]]). |
| **Gate 3** | GA Release (`v1.0.0`) | `v1.0.0-rc.N` passes cross-OS matrix, token net savings evidence (`>= 30%` at 5-turn baseline) recorded, zero open drafts/legacy paths. |

### 2. Roles & Ownership

| Role ID | Scope | Current Assignment |
| --- | --- | --- |
| `role:project-owner` | Roadmap, visibility/licensing, governance, final gate approval, unassigned role fallback | Project owner (`myso-kr`) |
| `role:architecture-lead` | Bounded-context boundaries, Rust/Lua/Wrapper contracts, ADR approval | Unassigned (covered by `role:project-owner`) |
| `role:security-lead` | Lua sandbox, secret scanning, credential isolation, ruleset audits | Unassigned (covered by `role:project-owner`) |
| `role:release-maintainer` | SemVer tagging, RC-to-GA promotion, GitHub Releases, `SHA256SUMS` verification | Unassigned (covered by `role:project-owner`) |

- AI agents may never hold a role or promote a `draft` ADR/SoT to `active`.
- Canonical reversals never overwrite history: create a successor with `specfold new <type> --from <id>` and mark the prior record `superseded`.

### 3. Git & PR Governance (`git` / `gh` Only)

- This repository uses standard **`git` and `gh` CLI** exclusively (no `arks` tooling or `Arks-Change-Id` trailers).
- Direct commits, direct pushes, force pushes, and deletions on `main` are strictly prohibited (enforced by `.github/rulesets/main-protected.json`).
- All changes enter `main` through purpose-named branches (`spec/*`, `docs/*`, `feat/*`, `fix/*`, `chore/*`) and Pull Requests using squash merge (linear history, auto-delete merged branch).
- Every PR must complete `.github/PULL_REQUEST_TEMPLATE.md` including `[[id]]` spec/ADR citations, verification output, and the Pre-1.0 Zero-Legacy checklist.

### 4. Temporary Solo-Operator Mode

Until a second human maintainer is assigned to a role, `role:project-owner` may self-merge PRs only when:
1. All required status checks pass green (`specfold canon & guards`, `schema & repo hygiene`).
2. The PR description records the solo-operator self-approval reason and attaches a read-only `spec-reviewer` report.
3. Two-person governance changes retain the `two-person-pending` label and tag.

### 5. CI Runners & Dual-Visibility Compatibility

- PR-gated CI triggers only on `pull_request` (`main`) and `workflow_dispatch` (no duplicate `push: [main]`).
- Every CI job switches automatically via `github.event.repository.private`:
  - **Public (current):** GitHub-hosted `ubuntu-24.04` (required because org runner groups forbid public repos `[확인]`).
  - **Private (fork/mirror compatibility):** `modootoday` org self-hosted Linux runner (`vars.CI_GENERAL_RUNNER_LABEL || vars.CI_RUNNER_LABEL || 'datalab-general-ci'`, `\$0/min` when on `datalab`).
- Default job timeout is `10` minutes. Release builds follow [[sot:agy-lazy/versioning-and-release]].

## Why

- Enforcing Spec-First gates and `specfold` mechanical validation before writing code prevents architectural drift, token-inversion regressions, and unreviewed changes (`[[adr:agy-lazy/20261226190934]]`).

## Verification

- `specfold --no-local check` passes with 0 errors (rules `S6`, `X2`, `L1`, `L2`, `L6`).
- `specfold check --guards` passes with 0 errors (size, secrets, `.spec.local/`, flat-dir, evidence-mark guards).
- `.github/rulesets/main-protected.json` required status check names match `.github/workflows/ci.yml` job names exactly.
