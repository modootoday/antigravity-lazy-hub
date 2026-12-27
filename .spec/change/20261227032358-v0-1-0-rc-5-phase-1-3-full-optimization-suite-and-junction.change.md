---
id: change:agy-lazy/20261227032358
title: v0.1.0-rc.5 Phase 1-3 full optimization suite and junction preservation
status: active
created: 2026-12-27T03:23:58Z
updated: 2026-12-27T03:23:58Z
---

# v0.1.0-rc.5 Phase 1-3 full optimization suite and junction preservation

Governing specs: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]], [[plan:agy-lazy/20261227015812]]. Evidence: [[evidence:agy-lazy/20261227032357]].

## Change

Prerelease `v0.1.0-rc.5` delivers the complete Phase 1–3 optimization suite across 13 merged PRs (`#27`–`#39`, ending at `73e490f`) under the Pre-1.0 Zero-Legacy policy:

- **Canon, Schemas & Shared Kernel (`#27` `7c0a879`, `#28` `06b8d8f`):** Added ADR-005/006/007, RC5 plan, canonical SoT updates, `6` Draft 2020-12 JSON schemas (incl. `optimization-plan.schema.json`), shared kernel RC5 DTOs, atomic zero-legacy cutover from `whitelist_official_marketplace` to `official_marketplace_policy` (`"all" | "capabilities_only" | "none"`, default `"capabilities_only"`), pure-Rust workspace dependencies (`tokio` `"net"`, `base64`, `url`, `getrandom`), and Version SSOT bump to `0.1.0-rc.5` `[확인]`.
- **HMR & Plugin Routing Docs (`#29` `07a642d`, `#30` `094fafc`):** Layer 2 HMR runtime emits `notifications/tools/list_changed` after live worker swaps; updated plugin routing rules and `README.md` for RC5 features `[확인]`.
- **Telemetry Decay Optimizer (`#31` `5e9d676`):** Added exponential-decay LFU `TelemetryOptimizer` generating `session_boundary` `OptimizationPlan` recommendations `[확인]`.
- **Discovery & SchemaCache v2 (`#32` `56e4cae`):** Added auth manifest detection, workspace marker scanning, skill symlink/junction link discovery, and `SchemaCache` v2 `[확인]`.
- **Adapter Protection, Safe Link Vaulting & Junction Preservation (`#33` `e03de1b`, `#39` `73e490f`):** Added `AuthProvider` protection, safe link vaulting (including dangling targets), duplicate skill deduplication, and Windows NTFS junction reparse-tag detection (`fsutil reparsepoint query`, `0xA000_0003` -> `Junction`, `0xA000_000C` -> `Symlink`) fixing the Rust std `is_symlink()` downgrade caught by the sanitized clone round-trip `[확인]`.
- **Hybrid Retrieval Registry (`#34` `7d8d3e3`):** Implemented pre-indexed BM25F, TDWA dense vectors, reciprocal rank fusion (RRF), KR synonym expansion, and cursor v2 `[확인]`.
- **Router, OutputGuard & Pure-Rust OAuth 2.1 (`#35` `81b299d`):** Byte-canonical sorted meta-tools (`1,006` B / `288` conservative tokens `< 400`), `OutputGuard` truncation/offload, MCP 2025/2026 hints (`capabilities.tools.listChanged: true`), and pure-Rust OAuth 2.1 broker `[확인]`.
- **Domain Profiles & Sandboxed Pipeline (`#36` `3ec9207`):** Added workspace-marker domain profiles (`rust-core` detected on `[".spec", "Cargo.toml"]`) and sandboxed `LuaPipelineExecutor` `[확인]`.
- **CLI Wiring & EOF Drain Fix (`#37` `d04cd8f`, `#39` `73e490f`):** Wired Phase 1–3 crates into `agy-lazy`, added `optimize`, `profile`, and `auth` subcommands, multiplexed `notifications/tools/list_changed`, and drained pending `notify_rx` frames on EOF in `crates/cli/src/mcp_server.rs` `[확인]`.
- **RC5 E2E & Benchmarks (`#38` `6c00a77`):** Added `8` new RC5 E2E suites (`16/16` total), 205-item debug search benchmark (`warm_median_ms=4.12–4.40`), meta-tool budget assertion, and 5-turn token savings benchmark (`53,920 -> 5,877`, `89.1%` net savings, `break_even_turn: 1`) `[확인]`.
- **Real-Machine Verification & Evidence (this change):** Recorded scrubbed real-machine `--dry-run` (`capabilities_only` `86.60%` vs `all` `85.06%`), `2,469`-file + `6`-junction sanitized clone round-trip, `#39` live junction fix proof, and full automated suite results (`149` Rust unit/integration + `16/16` E2E + `29/29` Node.js tests) in [[evidence:agy-lazy/20261227032357]] `[확인]`.

## Migration

- Pre-1.0 Zero-Legacy applies ([[sot:agy-lazy/versioning-and-release]]): `adapter.protection.whitelist_official_marketplace` is removed with zero compatibility shims; use `adapter.protection.official_marketplace_policy` (`"all" | "capabilities_only" | "none"`, default `"capabilities_only"`).
- Users upgrading from `v0.1.0-rc.4` on Windows should run `agy-lazy sync --scope global` after upgrade so existing NTFS junctions are recorded with `link_type: "junction"` instead of `"symlink"`.
