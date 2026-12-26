---
id: sot:agy-lazy/agent-governance
title: "Agent Governance: AI Boundaries, Separation of Duties, and Forbidden Actions"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:38:28Z
owners: [role:project-owner]
tags: [ai-drafted, two-person-pending]
verify: [manual]
rel:
  governs: [AGENTS.md, CLAUDE.md, .agents]
---

# Agent Governance: AI Boundaries, Separation of Duties, and Forbidden Actions

## Rule

Governing decision: [[adr:agy-lazy/20261226190934]]. Parent governance: [[sot:agy-lazy/project-governance]].

### 1. Authority Tiers

| Tier | Permitted Actions |
| --- | --- |
| **G0 (Read-Only)** | Read files, inspect specs via `specfold`, run read-only verification (`specfold check`, schema checks). |
| **G1 (Workspace Draft)** | Author `draft` SpecFold docs, edit docs/schemas/AI assets on a feature branch, run tests. |
| **G2 (Human Approval Required)** | Promote `draft` -> `active` / `superseded`, push to remote, open/merge PRs, create `v*` release tags, change `spec.toml` / rulesets / CI / security guards, cross Gate 1 into production code. |
| **G3 (Strictly Forbidden)** | Direct push/force-push to `main`, `--no-verify` hook bypass, committing secrets/tokens/credentials, committing `.spec.local/`, writing production code before Gate 1 approval, retaining legacy shims/dead code on `v0.x`/`v0.x-rc`. |

### 2. Separation of Duties (SoD)

- Writers (authoring specs, schemas, or code) and verifiers (`.agents/agents/spec-reviewer.md`) must stay logically separated.
- Reviewer agents remain strictly read-only and verify compliance with `[[sot:agy-lazy/conventions]]`, `[[sot:agy-lazy/versioning-and-release]]`, and SpecFold guards.

### 3. Tooling Discipline

- Use standard **`git` and `gh` CLI** exclusively in this repository. Do not introduce `arks` dependencies or `Arks-Change-Id` trailers.
- Use `specfold` (`0.7.2`) to create/edit/move/verify documents under `.spec/` and `[[id]]` references everywhere.
- Tag AI-authored canonical documents with `ai-drafted` until a human reviewer clears the tag.

## Why

- Clear agent boundaries protect `main`, prevent premature production coding before spec approval, and preserve human accountability over canonical decisions.

## Verification

- `specfold --no-local check` validates `A1`–`A4`, `L6`, and `S6`.
- `specfold check --guards` enforces `ai-entry-size` (`AGENTS.md <= 12 KiB`), `ai-doc-size` (`<= 6 KiB`), `secrets-and-credentials`, and `local-tier`.
