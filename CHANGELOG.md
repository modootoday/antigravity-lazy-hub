# Changelog

All notable changes to `antigravity-lazy-hub` (`agy-lazy`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Pre-1.0 versions (`v0.x`, `v0.x-rc`) enforce the **Zero-Legacy** policy defined in [[sot:agy-lazy/versioning-and-release]].

## [Unreleased]

## [0.1.0-rc.1] - 2026-12-26

First prerelease candidate delivering the complete hybrid lazy-loading hub for Google Antigravity (`agy`) under the Pre-1.0 Zero-Legacy policy ([[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261226200416]], [[evidence:agy-lazy/20261226200415]]).

### Added
- **Spec-First Canon & Governance:** SpecFold canonical documents (8 SoTs, 4 ADRs, 1 Plan), 4 JSON Schema Draft 2020-12 contracts (`meta-tools`, `config`, `telemetry-report`, `snapshot`), AI execution assets, and GitHub CI/Release/Ruleset definitions.
- **Shared Kernel (`crates/contracts`):** Pure domain DTOs, canonical `AGY_LAZY_*` error codes, and Hexagonal Port traits with Draft 2020-12 contract tests.
- **Discovery & Catalog (`crates/discovery`, `crates/registry`):** Non-spawning `SKILL.md` / `mcp_config.json` / `skills.json` / `plugins.json` discovery with workspace walk-up precedence, TTL/fingerprint schema cache, and Lucene-IDF BM25 ranked search with deterministic cursors and excluded-tier `total` consistency.
- **Hybrid Pinning & Lua 5.4 Sandbox (`crates/pinning`, `crates/policy-lua`, `crates/telemetry`):** 3-tier pinning (`pinned`, `lazy`, `excluded`) with token budget demotion, vendored Lua 5.4 sandbox (`classify(item, ctx)`) with instruction/memory limits and fail-closed `lazy` fallback, net token savings calculator, break-even estimator, inversion detector, and JSONL telemetry sink.
- **Meta-Tool Router & Antigravity Adapter (`crates/router`, `crates/agy-adapter`):** Exact 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call` — `245` estimated tokens `< 400` budget), lazy Stdio + Streamable HTTP (`rustls-tls`) MCP transport pool with idle eviction, and non-destructive `sync`/`restore` projection with two-phase SHA-256 verification and atomic writes.
- **CLI Composition Root & E2E Suite (`crates/cli`):** `agy-lazy` binary providing `serve`, `sync`, `restore`, `find`, `inspect`, `call`, `report`, and `doctor` subcommands with strict `stdout` (MCP JSON-RPC 2.0 / query JSON) and `stderr` (logs/errors) separation, plus cross-platform E2E tests and 5-turn token savings benchmark (`89.86%` net savings, `break_even_turn: 1`, `inversion_detected: false`).
- **Thin Wrappers (`wrappers/agy-plugin`, `wrappers/node`, `wrappers/shell`):** Native `agy-lazy` plugin manifest, zero-dependency `@modootoday/agy-lazy` Node.js ESM bootstrapper, and SHA-256 verifying `install.sh` / `install.ps1` installers aligned to `0.1.0-rc.1`.
