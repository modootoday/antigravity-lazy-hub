---
id: adr:agy-lazy/20261226190930
title: "ADR-002: Unified Meta-Tool Protocol and Hybrid Pinning with Net Token Savings"
status: active
created: 2026-12-26T19:09:30Z
updated: 2026-12-26T19:38:31Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-002: Unified Meta-Tool Protocol and Hybrid Pinning with Net Token Savings

## Context

Statically injecting dozens of Antigravity skills (`SKILL.md`) and MCP tool definitions inflates the base system prompt on every turn. However, pure lazy-loading forces extra search/inspect turns for frequently used tools, which can consume **more** tokens overall (token inversion).

## Options Considered

1. **Option A: Full lazy-loading (zero pinned items, single search tool).**
   - Minimizes idle prompt size, but causes repeated search-turn overhead and frequent token inversion on core developer workflows.
2. **Option B (Selected): 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call`) + 3-Tier hybrid pinning + quantitative net-savings telemetry.**
   - Keeps meta-tool prompt overhead `< 400 tokens`.
   - Exposes high-frequency essentials natively as `pinned` (0 extra search turns).
   - Measures net savings across turns and flags inversion automatically with promotion candidates.
3. **Option C: 4+ meta-tools (adding runtime `lazy_pin`).**
   - Increases baseline prompt overhead and risks unreviewed prompt mutation mid-session; pinning changes belong in deterministic config/Lua policy.

## Decision

Adopt **Option B**:
1. Expose exactly **3 unified meta-tools** (`lazy_find`, `lazy_inspect`, `lazy_call`) governed by [[sot:agy-lazy/meta-tool-protocol]] and `schemas/meta-tools.schema.json`.
2. Classify every discovered skill/MCP tool into `pinned`, `lazy` (default), or `excluded` per [[sot:agy-lazy/hybrid-pinning-policy]].
3. Measure `net_savings_ratio` at a 5-turn baseline with a target bar of **`>= 0.30` (30%+)** and emit `pin_candidates[]` when search hits cross `promote_after_searches`.

## Consequences

- Predictable prompt savings without breaking latency/token efficiency on frequently invoked core tools.
- Objective telemetry prevents speculative optimization and backs the Gate 3 (`v1.0.0` GA) evidence requirement.
