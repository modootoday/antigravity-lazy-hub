---
id: adr:agy-lazy/20261226190934
title: "ADR-004: Repository Governance, git/gh Workflow, Runner Switching CI, SemVer/RC/GA, and Releases"
status: active
created: 2026-12-26T19:09:34Z
updated: 2026-12-26T19:38:32Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-004: Repository Governance, git/gh Workflow, Runner Switching CI, SemVer/RC/GA, and Releases

## Context

`modootoday/antigravity-lazy-hub` is a public open-source repository from Phase 1. All `modootoday` org self-hosted runner groups forbid public repositories (`allows_public_repositories: false` `[확인]`), so public CI runs on GitHub-hosted `ubuntu-24.04` while keeping the `github.event.repository.private` dual-runner expression for private forks/mirrors. The project also requires strict Spec-First gating, standard `git`/`gh` tooling (no `arks`), SemVer 2.0.0 versioning with Zero-Legacy pre-1.0 development, and GitHub Releases distribution.

## Decision

1. **Tooling:** Standard **`git` and `gh` CLI** only (no `arks` CLI or `Arks-Change-Id` trailers).
2. **Branch & PR Protection:** Protect `main` via `.github/rulesets/main-protected.json` (no direct/force push, squash-only linear history, auto-delete merged branches, required checks `specfold canon & guards` and `schema & repo hygiene`).
3. **SpecFold Canonicalization:** Pin **`specfold 0.7.2`** matching the local workstation and `modootoday-org-runner:latest` image (`[확인]`). Keep root `GOVERNANCE.md`, `CONVENTIONS.md`, and `SOT_INDEX.md` as thin entry pointers to `.spec/sot/*.sot.md`.
4. **Dual-Visibility Runner Switching CI:** Follow `modootoday/x.ws.github` standards — `pull_request` (`main`) + `workflow_dispatch` only (no duplicate `push: [main]`), `timeout-minutes: 10`, and dynamic runner expression:
   `github.event.repository.private && (vars.CI_GENERAL_RUNNER_LABEL || vars.CI_RUNNER_LABEL || 'datalab-general-ci') || 'ubuntu-24.04'`.
   Public repositories run on `ubuntu-24.04`, while any private fork/mirror automatically targets `modootoday` self-hosted Linux runners.
5. **SemVer 2.0.0, Zero-Legacy & GitHub Releases:** Enforce [[sot:agy-lazy/versioning-and-release]] — Zero-Legacy for all `v0.x` / `v0.x-rc`, mandatory `-rc.N` pre-release before promotion, immutable `refs/tags/v*` ruleset, single version SSOT (`Cargo.toml` == wrappers == tag), and 6-target GitHub Releases with `SHA256SUMS` and `CHANGELOG.md` release notes (PR CI runs on Linux self-hosted; full cross-OS matrix runs only on `v*` tag push or manual dry-run).

## Consequences

- Public open-source CI runs on `ubuntu-24.04` with zero workflow edits while remaining compatible with private `modootoday` self-hosted runners.
- Fail-closed release preflight prevents accidental premature releases, version drift, or legacy code accumulation prior to `v1.0.0`.
- Governed in detail by [[sot:agy-lazy/project-governance]], [[sot:agy-lazy/agent-governance]], and [[sot:agy-lazy/versioning-and-release]].
