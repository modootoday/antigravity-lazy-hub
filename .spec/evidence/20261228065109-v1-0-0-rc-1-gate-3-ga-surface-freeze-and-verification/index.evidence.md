---
id: evidence:agy-lazy/20261228065109
title: v1.0.0-rc.1 Gate 3 GA Surface Freeze and Verification
status: active
created: 2026-12-28T06:51:09Z
updated: 2026-12-28T09:10:00Z
---

# v1.0.0-rc.1 Gate 3 GA Surface Freeze and Verification

## What was measured

Gate 3 GA surface freeze verification executed ahead of `v1.0.0-rc.1` ([[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/project-governance]]):

- **5-Turn Net Token Savings (`[확인]`):** `baseline_static_tokens = 59,770`, `hybrid_tokens = 4,025`, `net_savings_tokens = 55,745`, `net_savings_ratio = 0.9327` (`93.27% >= 30%` Gate 3 threshold), `break_even_turn = 1`, `inversion_detected = false`.
- **Meta-Tool Overhead (`[확인]`):** `3` tools (`lazy_find`, `lazy_inspect`, `lazy_call`), `serialized_bytes = 1,059 B`, conservative token estimate `303 tokens < 400`.
- **Test & Schema Matrix (`[확인]`):** `299` Rust unit/integration tests + `26/26` E2E integration suites + `63/63` Node bootstrap/wrapper tests (`pwsh` and `powershell.exe` strict-mode checks included), `7/7` Draft 2020-12 JSON schemas, and `cargo fmt --all -- --check` + `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- **Zero-Legacy Scan (`[확인]`):** Zero `#[deprecated]` items, zero `unsafe` blocks (`unsafe` text matches are validation error messages only), zero deferred task-marker or fix-me comments; every workspace crate enforces `#![deny(warnings, dead_code, unused_imports, deprecated)]`. Two platform-gated `#[cfg_attr(not(windows), allow(dead_code))]` guards live in `crates/agy-adapter/src/vault.rs`, and one trait-ownership field `telemetry_sink` carries `#[allow(dead_code)]` in `crates/cli/src/runtime.rs`.
- **Supply Chain & Release Matrix (`[확인]`):** 8 release targets (`linux-gnu`/`linux-musl` x64 & arm64, `windows-msvc` x64 & arm64, `apple-darwin` x64 & arm64), SHA-pinned GitHub Actions, SPDX 2.3 `SBOM.spdx.json` (checksummed in `SHA256SUMS`), and SLSA provenance attestations verified on `v0.4.0` (run `52234015374`, 10/10 assets).
- **Canonical Governance (`[확인]`):** `ai-drafted` cleared from all 17 canonical documents on project-owner sign-off; `two-person-pending` retained on [[sot:agy-lazy/project-governance]] and [[sot:agy-lazy/agent-governance]] while operating in solo-operator mode. `wrappers/node/` (`@modootoday/agy-lazy`) retained as an active CI-tested thin wrapper.

## How to read it

All Gate 3 pre-GA technical criteria are satisfied (`[확인]`). Final promotion to immutable `v1.0.0` proceeds only after `v1.0.0-rc.1` completes the 8-target release pipeline and live workstation smoke check.
