# Conventions (`antigravity-lazy-hub` / `agy-lazy`)

This file is a thin root entry pointer. The **single source of truth** resides in [[sot:agy-lazy/conventions]] and [[sot:agy-lazy/versioning-and-release]].

## Key Highlights

- **Naming:** Repo `antigravity-lazy-hub`; CLI, crate, and Antigravity plugin ID `agy-lazy` (forbids `antigravity-` plugin prefix); npm wrapper `@modootoday/agy-lazy`.
- **Bounded Contexts (Zero Flat `utils/`):** `contracts`, `discovery`, `registry`, `pinning`, `policy-lua`, `router`, `telemetry`, `agy-adapter`, `cli`. Flat `utils/`, `helpers/`, `common/`, `misc/` directories are blocked by `specfold check --guards` and CI.
- **SRP & Dependency Rule:** Core domain uses `contracts` Ports (zero direct I/O); feature crates never depend laterally on siblings; only `cli` wires adapters.
- **Languages:** Rust core (`pub(crate)`, `#![deny(warnings, dead_code, unused_imports, deprecated)]`) + sandboxed Lua 5.4 (`io`/`os`/`debug`/`package.loadlib` disabled) + Thin Wrappers (`wrappers/`). See [[adr:agy-lazy/20261226190928]].
- **Zero-Legacy (`v0.x` / `v0.x-rc`):** Replace and delete superseded code, schemas, and tests in the same PR.
- **Branches & Commits:** `spec/*`, `docs/*`, `feat/*`, `fix/*`, `chore/*` with Conventional Commits (`git` / `gh` only).
- **Evidence Marks:** Strictly `[확인]`, `[추정]`, `[확인필요]`, `[실험]`.
