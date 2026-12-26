# AGENTS.md — `antigravity-lazy-hub` (`agy-lazy`) AI Instructions

Canonical rules live exclusively in `.spec/` ([[sot:agy-lazy/documentation-architecture]]). Do not invent rules here.

## 1. Canonical Map
- Governance & Lifecycle: [[sot:agy-lazy/project-governance]], [[sot:agy-lazy/agent-governance]], [[sot:agy-lazy/versioning-and-release]]
- Architecture & Conventions: [[sot:agy-lazy/conventions]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]]
- Decisions & Plan: [[adr:agy-lazy/20261226190928]], [[adr:agy-lazy/20261226190930]], [[adr:agy-lazy/20261226190932]], [[adr:agy-lazy/20261226190934]], [[plan:agy-lazy/20261226190935]]

## 2. Hard Rules
- **Spec-First Gate 1:** Do NOT write production code (core crates, source trees, or wrapper implementations) until human approval promotes the Phase 1 SoTs and ADRs to `active` ([[sot:agy-lazy/project-governance]]).
- **`git` and `gh` Only:** Use standard `git` and `gh` CLI exclusively; do NOT use `arks` or add `Arks-Change-Id` trailers ([[sot:agy-lazy/agent-governance]]).
- **Pre-1.0 Zero-Legacy:** On `v0.x` and `v0.x-rc`, never leave compatibility shims, `deprecated` aliases, old schema fallbacks, or dead code paths ([[sot:agy-lazy/versioning-and-release]]).
- **Forbidden (G3):** Direct push/force-push to `main`, `--no-verify`, secret commits, committing the local SpecFold draft tier, or creating flat technical-layer directories (`utils`, `helpers`, `common`, `misc`).
- **Citations & Evidence:** Use `[[id]]` references (never raw `.spec/` paths) and strictly `[확인]`, `[추정]`, `[확인필요]`, `[실험]` marks ([[sot:agy-lazy/conventions]]).

## 3. Verification Loop
Before opening or updating any PR, run:
- `specfold --no-local check`
- `specfold check --guards`
- Validate `schemas/*.json` against JSON Schema Draft 2020-12.
