---
id: plan:agy-lazy/20261227015812
title: v0.1.0-rc.5 Phase 1-3 Full Optimization Suite
status: active
created: 2026-12-27T01:58:12Z
updated: 2026-12-27T01:59:25Z
owners: [role:project-owner]
tags: [ai-drafted]
---

# v0.1.0-rc.5 Phase 1-3 Full Optimization Suite

Governing ADRs: [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]]. Builds on [[plan:agy-lazy/20261226190935]].

## Wave Breakdown & Exit Gates

| Wave | Scope | Governing Spec / ADR | Exit Gate |
| --- | --- | --- | --- |
| **Wave 0A** | 8 read-only scout audits (semantic, router-mcp, vault, telemetry, lua-batch, bm25f, oauth, antigravity) | — | Completed (`[확인]`): briefs recorded before any spec/code edits |
| **Wave 0B** | Canonical ADRs (`ADR-005`, `ADR-006`, `ADR-007`), this Plan, SoT updates (`meta-tool-protocol`, `hybrid-pinning-policy`, `agy-adapter-contract`, `versioning-and-release`), Draft 2020-12 JSON Schemas (`6/6`), `SOT_INDEX.md` / `README.md` | [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]] | `specfold --no-local check` (`0` errors), `specfold check --guards` (`0/0`), `jsonschema` Draft 2020-12 (`6/6`), verifier `[PASS]`, CI green, squash-merged to `main` |
| **Wave 1A** | `contracts` DTOs & schema alignment (`official_marketplace_policy`, `ProtectionReason::AuthProvider`, `VaultLinkEntry`, `OptimizationPlan`, `LazyFindInput.include_schema`, `LazyCallInput.{max_result_chars,select,pipeline}`, `PolicyContext.{workspace_markers,active_profile}`) | [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]] | Workspace unit & schema parity tests green, zero legacy aliases |
| **Wave 1B** | `discovery` + `agy-adapter` (`auth.json` / `remote_auth.json` / `authProviderType` / `.antigravity-plugin/plugin.json`, `SchemaCache` v2 `ttl_ms`/`cache_scope`, `detect_workspace_markers`, safe dangling-tolerant `vault_links` & duplicate skill dedup) | [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015810]] | Adapter & discovery tests pass including Windows junction/reparse-point safety and dangling-link restore |
| **Wave 1C** | `registry` (`BM25F` + acronym splitter + `args` indexing + `u64` trigram typo rescue + KR/EN synonyms + TDWA 256-dim dense vectors + optional `embeddings.json` + `RRF k=60` + `CURSOR_VERSION = 2`) | [[adr:agy-lazy/20261227015809]] | Existing 7 registry tests pass + acronym, `args`, typo, KR/EN synonym, embeddings fallback, and `< 5ms` on 250-item perf tests |
| **Wave 1D** | `pinning` + `policy-lua` (`ctx.workspace_markers` / `ctx.active_profile` domain profiles + ephemeral `LuaPipelineExecutor` via `spawn_blocking`) | [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]] | Lua security & sandbox quota tests pass (including `max_calls=16`, cyclic table, timeout, and `Excluded` blocking) |
| **Wave 1E** | `router` + `cli` (byte-canonical 3 meta-tools `1,006 B / 288 tokens`, `include_schema`, `OutputGuard` dot-path `select` + offload, `listChanged: true` multiplexed stdio, `ttlMs`/`cacheScope` extraction, pure-Rust OAuth 2.1 + PKCE broker) | [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]] | `< 400` token assertion, canonical JSON order test, OAuth loopback/PKCE/redaction tests, zero OpenSSL/`native-tls` |
| **Wave 1F** | `telemetry` (`Exponential-Decay LFU`, `OptimizationPlan` generation, session-boundary-only guard) | [[adr:agy-lazy/20261227015810]] | Decay math, idle guard, budget-aware promote/demote, and Draft 2020-12 `optimization-plan.schema.json` validation |
| **Wave 2** | Full E2E integration, real-machine dry-run & sanitized evidence, 6-target `release.yml` dry-run, `v0.1.0-rc.5` release gate | [[sot:agy-lazy/versioning-and-release]] | All workspace/wrapper/spec tests green, evidence committed under `.spec/evidence/`, human release approval |

## Record

- **2026-12-27 (Wave 0A -> Wave 0B):** Completed 8 parallel read-only scout audits (`#124`–`#131`) against clean `main` (`1d17966`) and authored `ADR-005`, `ADR-006`, `ADR-007`, and this Plan prior to any production code edits.
