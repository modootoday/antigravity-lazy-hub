# `antigravity-lazy-hub` (`agy-lazy`)

Hybrid lazy-loading hub for **Google Antigravity (`agy`)** skills (`SKILL.md`) and MCP tools. Exposes high-frequency essentials natively (`pinned`) and routes the remaining catalog through **3 unified meta-tools** (`lazy_find`, `lazy_inspect`, `lazy_call`) to reduce system prompt bloat without causing token inversion.

> **Current Phase: Phase 2 (Gate 1 passed — canonical specs `active`).** Implementation proceeds under bounded-context crates and thin wrappers per [[sot:agy-lazy/conventions]] and [[plan:agy-lazy/20261226190935]].

## Canonical Documentation Map

- **Sources of Truth (`sot`):** <!-- spec:count find type=sot -->8<!-- /spec:count --> documents (see [SOT_INDEX.md](SOT_INDEX.md))
- **Architecture Decisions (`adr`):** <!-- spec:count find type=adr -->4<!-- /spec:count --> records (see [SOT_INDEX.md](SOT_INDEX.md))
- **Roadmaps (`plan`):** <!-- spec:count find type=plan -->1<!-- /spec:count --> active plan ([[plan:agy-lazy/20261226190935]])

| Entry Document | Canonical Source | Purpose |
| --- | --- | --- |
| [GOVERNANCE.md](GOVERNANCE.md) | [[sot:agy-lazy/project-governance]], [[sot:agy-lazy/agent-governance]], [[sot:agy-lazy/versioning-and-release]] | Spec-First gates, roles, `git`/`gh` PR rules, SemVer/RC/GA & Zero-Legacy policy, runners |
| [CONVENTIONS.md](CONVENTIONS.md) | [[sot:agy-lazy/conventions]] | Naming, Bounded Contexts, SRP, Dependency Rule, language boundaries, testing |
| [SOT_INDEX.md](SOT_INDEX.md) | [[sot:agy-lazy/documentation-architecture]] | Single-source registry mapping all SoTs, ADRs, plans, and JSON Schemas |
| [CHANGELOG.md](CHANGELOG.md) | [[sot:agy-lazy/versioning-and-release]] | Release notes source extracted by GitHub Releases workflow |

## Verification

```bash
specfold --no-local check
specfold check --guards
```
