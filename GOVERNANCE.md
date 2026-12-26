# Governance (`antigravity-lazy-hub` / `agy-lazy`)

This file is a thin root entry pointer. The **single source of truth** resides in SpecFold canonical documents:

- **Project Governance & Gates (Gate 0–3, Roles, `git`/`gh`, PRs, Runners):** [[sot:agy-lazy/project-governance]]
- **AI Agent Boundaries (Authority Tiers G0–G3, SoD, Forbidden Actions):** [[sot:agy-lazy/agent-governance]]
- **SemVer 2.0.0, Pre-1.0 Zero-Legacy, RC-to-GA & GitHub Releases:** [[sot:agy-lazy/versioning-and-release]]
- **Documentation Layering & `.spec.local/` Isolation:** [[sot:agy-lazy/documentation-architecture]]
- **Governing Decision:** [[adr:agy-lazy/20261226190934]]

## Quick Summary

1. **Spec-First Gate 1:** No production code (`src/`, `crates/`, `wrappers/`) may be authored before Gate 1 approval promotes the canonical specs to `active`.
2. **`git` & `gh` Only:** Use standard `git` and `gh` CLI (no `arks` tooling). Direct commits/pushes to `main` are blocked; squash-merged PRs only.
3. **Pre-1.0 Zero-Legacy:** During `v0.x` and `v0.x-rc`, leave zero compatibility shims, `deprecated` aliases, old schema fallbacks, or dead code paths.
4. **Dual-Visibility Runner Switching:** Public open-source PR CI runs on GitHub-hosted `ubuntu-24.04`, while the `github.event.repository.private` conditional keeps private forks/mirrors compatible with `modootoday` self-hosted Linux runners.
5. **Immutable Releases:** Release tags follow `vX.Y.Z` / `vX.Y.Z-rc.N`, require RC verification first, and publish Draft GitHub Releases with `SHA256SUMS`.
