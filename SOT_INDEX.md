# Source of Truth Index (`SOT_INDEX.md`)

Central registry mapping every canonical specification, ADR, plan, and machine-readable JSON Schema in `antigravity-lazy-hub` (`agy-lazy`).

- **SoT count:** <!-- spec:count find type=sot -->8<!-- /spec:count -->
- **ADR count:** <!-- spec:count find type=adr -->9<!-- /spec:count -->
- **Evidence count:** <!-- spec:count find type=evidence -->5<!-- /spec:count -->
- **Change count:** <!-- spec:count find type=change -->10<!-- /spec:count -->
- **Plan count:** <!-- spec:count find type=plan -->2<!-- /spec:count -->

## 1. Canonical Sources of Truth (`.spec/sot/`)

| Spec ID | Scope / Governed Paths | Owner | Verify |
| --- | --- | --- | --- |
| [[sot:agy-lazy/project-governance]] | `spec.toml`, `GOVERNANCE.md`, `.github` | `role:project-owner` | `specfold --no-local check` |
| [[sot:agy-lazy/agent-governance]] | `AGENTS.md`, `CLAUDE.md`, `.agents` | `role:project-owner` | `specfold check --guards` |
| [[sot:agy-lazy/documentation-architecture]] | `README.md`, `SOT_INDEX.md`, `.spec` | `role:project-owner` | `specfold --no-local check` |
| [[sot:agy-lazy/conventions]] | `CONVENTIONS.md` | `role:project-owner` | `specfold check --guards` |
| [[sot:agy-lazy/versioning-and-release]] | `CHANGELOG.md`, `.github/workflows/release.yml`, `.github/rulesets/release-tags-protected.json` | `role:project-owner` | Release preflight |
| [[sot:agy-lazy/meta-tool-protocol]] | `schemas/meta-tools.schema.json`, `crates/contracts/`, `crates/router/` | `role:project-owner` | Draft 2020-12 CI & workspace tests |
| [[sot:agy-lazy/hybrid-pinning-policy]] | `schemas/config.schema.json`, `schemas/telemetry-report.schema.json`, `schemas/optimization-plan.schema.json`, `crates/pinning/`, `crates/policy-lua/`, `crates/telemetry/` | `role:project-owner` | Draft 2020-12 CI & Lua security tests |
| [[sot:agy-lazy/agy-adapter-contract]] | `schemas/snapshot.schema.json`, `schemas/inventory.schema.json`, `crates/agy-adapter/`, `crates/discovery/`, `crates/registry/`, `crates/cli/`, `.antigravity-plugin/`, `mcp_config.json`, `rules/`, `scripts/`, `assets/`, `wrappers/node/`, `wrappers/shell/` | `role:project-owner` | E2E integration suite & wrapper tests |

## 2. Architecture Decision Records (`.spec/adr/`)

| ADR ID | Decision |
| --- | --- |
| [[adr:agy-lazy/20261226190928]] | ADR-001: Rust Core + Embedded Lua 5.4 + Thin Wrapper Strategy |
| [[adr:agy-lazy/20261226190930]] | ADR-002: Unified Meta-Tool Protocol & Hybrid Pinning / Net Token Savings |
| [[adr:agy-lazy/20261226190932]] | ADR-003: Antigravity Non-Destructive Snapshot Projection Adapter |
| [[adr:agy-lazy/20261226190934]] | ADR-004: Governance, `git`/`gh`, Runner Switching CI, SemVer/RC/GA & Releases |
| [[adr:agy-lazy/20261227015807]] | ADR-005: Component-Level Protection, Workspace-Marker Lua Profiles & Reparse-Point Safe Vaulting |
| [[adr:agy-lazy/20261227015809]] | ADR-006: Hybrid Retrieval (`BM25F` + TDWA + `RRF`), One-Shot Schema, `OutputGuard` & Lua Pipeline Execution |
| [[adr:agy-lazy/20261227015810]] | ADR-007: MCP 2025/2026 Extensions, Pure-Rust OAuth 2.1 + PKCE Broker & Exponential-Decay LFU Loop |

## 3. Roadmaps, Evidence & Changes

| ID | Scope |
| --- | --- |
| [[plan:agy-lazy/20261226190935]] | Phase 0–4 Roadmap: Spec-First Bootstrap to `v1.0.0` GA |
| [[plan:agy-lazy/20261227015812]] | `v0.1.0-rc.5` Phase 1–3 Full Optimization Suite |
| [[evidence:agy-lazy/20261226200415]] | `v0.1.0-rc.1` 5-Turn Token Savings & Meta-Tool Overhead Benchmark |
| [[change:agy-lazy/20261226200416]] | `v0.1.0-rc.1` Initial Hybrid Core, Lua Sandbox, Adapter & Thin Wrappers |

## 4. Machine-Readable Contracts (`schemas/`)

| Schema Path | Canonical SoT | Purpose |
| --- | --- | --- |
| `schemas/meta-tools.schema.json` | [[sot:agy-lazy/meta-tool-protocol]] | `lazy_find`, `lazy_inspect`, `lazy_call` I/O & `AGY_LAZY_*` error envelope |
| `schemas/config.schema.json` | [[sot:agy-lazy/hybrid-pinning-policy]] | Pinning tiers, Lua sandbox quotas, MCP proxy timeouts, adapter snapshot settings |
| `schemas/telemetry-report.schema.json` | [[sot:agy-lazy/hybrid-pinning-policy]] | Net savings ratio, break-even turn, inversion flag, pin candidates |
| `schemas/optimization-plan.schema.json` | [[sot:agy-lazy/hybrid-pinning-policy]] | Session-boundary-only Exponential-Decay LFU `OptimizationPlan` & recommendations |
| `schemas/snapshot.schema.json` | [[sot:agy-lazy/agy-adapter-contract]] | `snapshot.json` manifest created by `sync` and verified by `restore` |
| `schemas/inventory.schema.json` | [[sot:agy-lazy/agy-adapter-contract]] | `inventory.json` pre-sync managed inventory preventing `sync` -> `serve` self-recursion |

## Maintenance

Use `specfold new`, `specfold mv`, and `specfold fix --write` to update counts and references ([[sot:agy-lazy/documentation-architecture]]).
