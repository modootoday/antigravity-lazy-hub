---
id: sot:agy-lazy/conventions
title: "Conventions: Naming, Bounded Contexts, SRP, Zero-Legacy, and Module Boundaries"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:38:29Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [CONVENTIONS.md]
---

# Conventions: Naming, Bounded Contexts, SRP, Zero-Legacy, and Module Boundaries

## Rule

Governing decisions: [[adr:agy-lazy/20261226190928]], [[adr:agy-lazy/20261226190934]]. Release/versioning rules: [[sot:agy-lazy/versioning-and-release]].

### 1. Identifier Registry

| Item | Pattern / Name | Notes |
| --- | --- | --- |
| GitHub Repository | `modootoday/antigravity-lazy-hub` | Public open-source repository (switched in Phase 1). |
| CLI / Crate / Plugin ID | `agy-lazy` | Antigravity plugin IDs forbid `antigravity-`, `gemini-`, `claude-`, `cursor-` prefixes `[확인]`. |
| npm Wrapper Package | `@modootoday/agy-lazy` | Zero-dependency ESM thin bootstrapper. |
| SpecFold Root Owner | `agy-lazy` | Child kinds: `crate.<name>`, `wrapper.<name>`. |
| Error Codes | `AGY_LAZY_<DOMAIN>_<CODE>` | Uppercase snake-case namespaced in `schemas/meta-tools.schema.json`. |
| Role IDs | `role:<kebab-case>` | Defined in [[sot:agy-lazy/project-governance]]. |

### 2. Bounded-Context Directory Layout (No Flat `utils/` Layers)

Flat technical-layer directories (`utils/`, `helpers/`, `common/`, `misc/`) are prohibited and mechanically blocked by the `no-utils-dirs` guard in `spec.toml` and CI.

Planned Phase 2+ workspace contexts:
- `crates/contracts/` — Shared Kernel (SSOT domain types, error codes, Port traits; zero I/O).
- `crates/discovery/` — `SKILL.md`, `mcp_config.json`, `skills.json`, and `plugins/` scanner adapter.
- `crates/registry/` — Unified catalog index, BM25/tag/alias search, deduplication.
- `crates/pinning/` — 3-Tier pinning engine, token budget checks, inversion detection.
- `crates/policy-lua/` — Sandboxed Lua 5.4 runtime and fixed Rust-Lua API surface.
- `crates/router/` — Unified meta-tool dispatcher and lazy Stdio / Streamable HTTP MCP proxy.
- `crates/telemetry/` — Net token savings calculator, break-even estimator, JSONL reporter.
- `crates/agy-adapter/` — Non-destructive Antigravity projection (`sync`) and snapshot restore (`restore`).
- `crates/cli/` — `agy-lazy` executable binary (Composition Root only).
- `.antigravity-plugin/`, `mcp_config.json`, `rules/`, `scripts/`, `assets/` — Native root Antigravity plugin bundle (`agy plugin install https://github.com/modootoday/antigravity-lazy-hub`).
- `wrappers/node/`, `wrappers/shell/` — Thin CLI distribution wrappers.

### 3. SRP, DRY & Dependency Rule

1. Every crate, module, file, and function has a single reason to change.
2. Core domain logic never performs direct filesystem, network, subprocess, or environment I/O; it communicates through `contracts` Port traits (Hexagonal boundary).
3. **Dependency direction:**
   - `contracts` depends on nothing in the workspace.
   - Feature crates (`discovery`, `registry`, `pinning`, `policy-lua`, `router`, `telemetry`, `agy-adapter`) depend only on `contracts` (no lateral sibling coupling).
   - Only `cli` wires concrete adapters together.
4. Shared types, schemas, error codes, and config parsing rules live solely in `schemas/` and `crates/contracts/` (SSOT).

### 4. Language & Module Boundary Rules

- **Rust (Core):** Cargo Workspace, `pub(crate)` by default, `#![deny(warnings, dead_code, unused_imports, deprecated)]`, no `unsafe` without a dedicated ADR.
- **C++20 (Only if introduced via ADR):** C++20 Modules or strict Public Header / PIMPL split, CMake target encapsulation, `extern "C"` ABI boundary only.
- **Lua 5.4 (Policy Sandbox):** Disable `io`, `os`, `debug`, and `package.loadlib`; enforce instruction and memory quotas from `schemas/config.schema.json`.
- **Thin Wrappers:** Zero reimplementation of domain logic; verify `SHA256SUMS` for GitHub Releases binaries and forward Stdio/IPC only.

### 5. Pre-1.0 Zero-Legacy Coding Rule (`v0.x` / `v0.x-rc`)

Per [[sot:agy-lazy/versioning-and-release]]:
- Never leave compatibility shims, `deprecated` aliases, legacy config/schema fallback branches, commented-out old code, or unused flags during `v0.x` and `v0.x-rc`.
- Replace and delete superseded implementations, schema fields, and tests in the same PR.

### 6. Git Branches, Commits, Streams & Testing

- **Branches:** `spec/<slug>`, `docs/<slug>`, `feat/<slug>`, `fix/<slug>`, `chore/<slug>`.
- **Commits:** Conventional Commits (`spec(governance): ...`, `feat(pinning): ...`, `fix(router): ...`). No secrets in commit messages.
- **I/O Streams:** `stdout` is strictly reserved for MCP JSON-RPC frames; structured logs go to `stderr` only.
- **Testing Pyramid:** Unit (pure domain, mocked Ports) -> Contract (Draft 2020-12 schemas + Lua sandbox limits) -> Integration (mock MCP server + `SKILL.md` fixtures).

### 7. Evidence Certainty Marks (4 Fixed Tags)

| Mark | Meaning |
| --- | --- |
| `[확인]` | Verified directly via official docs, CLI execution, or source inspection. |
| `[추정]` | Reasoned inference not yet directly measured. |
| `[확인필요]` | Requires live account/environment confirmation. |
| `[실험]` | Prototype or experimental finding. |

## Why

- Enforcing bounded contexts, dependency direction, Zero-Legacy pre-1.0 discipline, and strict language boundaries keeps the codebase small, auditable, and free of drift as implementation begins.

## Verification

- `specfold check --guards` runs `no-utils-dirs` and `evidence-marks`.
- CI runs `schema & repo hygiene` (and conditional `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test` in Phase 2+).
