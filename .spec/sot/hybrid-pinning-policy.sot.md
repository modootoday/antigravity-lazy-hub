---
id: sot:agy-lazy/hybrid-pinning-policy
title: "Hybrid Pinning Policy, Lua Sandbox Quotas, and Net Token Savings"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:38:30Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/config.schema.json, schemas/telemetry-report.schema.json, crates/pinning, crates/policy-lua, crates/telemetry]
---

# Hybrid Pinning Policy, Lua Sandbox Quotas, and Net Token Savings

## Rule

Governing decisions: [[adr:agy-lazy/20261226190928]], [[adr:agy-lazy/20261226190930]]. Machine-readable contracts: `schemas/config.schema.json`, `schemas/telemetry-report.schema.json`.

### 1. Three-Tier Hybrid Exposure Policy

| Tier | Exposure | Turn Overhead | Use Case |
| --- | --- | --- | --- |
| **`pinned`** (Tier 0) | Projected directly into Antigravity native surface | `0` extra search turns | High-frequency core skills/tools used across most sessions (capped by `max_pinned_tokens`, default `2000`). |
| **`lazy`** (Tier 1, default) | Indexed by `agy-lazy`; reachable via `lazy_find`/`lazy_inspect`/`lazy_call` | Search/inspect cost on first use | Long-tail plugins, MCP servers, and specialized runbooks. |
| **`excluded`** (Tier 2) | Hidden from search and blocked from execution | `0` | Disabled, unsafe, or out-of-scope tools. |

### 2. Net Token Savings & Token-Inversion Detection

For an evaluation window of $N$ turns:

- Static baseline: `baseline_static_tokens = N * T_all_static`
- Hybrid total: `hybrid_tokens = N * (T_pinned + T_meta) + search_turn_tokens_total + lazy_loaded_tokens_total`
- Net savings ratio: `net_savings_ratio = (baseline_static_tokens - hybrid_tokens) / baseline_static_tokens`

Target bar for MVP and GA: **`net_savings_ratio >= 0.30` (30%+) at the 5-turn baseline (`baseline_turns = 5`)**.

- If `net_savings_tokens < 0`, telemetry sets `inversion_detected: true`.
- Any `lazy` item searched at least `promote_after_searches` times (default `3`) is emitted in `pin_candidates[]` so operators can promote it to `pinned`.

### 3. Embedded Lua 5.4 Policy Sandbox

Dynamic pinning/filtering rules execute inside a sandboxed Lua 5.4 runtime (`policy-lua`):
- Disabled libraries/globals: `io`, `os`, `debug`, `package.loadlib`, arbitrary filesystem/network access.
- Resource quotas (configurable within `schemas/config.schema.json` bounds):
  - `instruction_limit`: default `100000` (max `10000000`)
  - `memory_limit_bytes`: default `4194304` (4 MiB, max 64 MiB)
- **Fixed Policy Function Contract:**
  ```lua
  classify(item, ctx) -> "pinned" | "lazy" | "excluded"
  ```
  - `item` table fields (read-only snapshot per item):
    - `id` (`string`): unique catalog identifier
    - `kind` (`"skill" | "mcp_tool"`): catalog item kind
    - `name` (`string`): display/tool name
    - `source` (`string`): plugin, workspace, or MCP server namespace
    - `estimated_tokens` (`integer`): estimated prompt token footprint
    - `search_hits` (`integer`): observed `lazy_find` hit count
  - `ctx` table fields (read-only evaluation context):
    - `pinned_tokens_used` (`integer`): cumulative tokens already assigned to `pinned`
    - `max_pinned_tokens` (`integer`): configured Tier 0 token budget cap
    - `promote_after_searches` (`integer`): configured search-hit threshold for promotion suggestions
    - `baseline_turns` (`integer`): configured evaluation turn window
  - Return value MUST be strictly one of the strings `"pinned"`, `"lazy"`, or `"excluded"`.
- **Fail-Closed & Precedence:** Explicit static config `excluded` entries always win before Lua evaluation. On Lua syntax error, runtime error, instruction-limit timeout, memory-limit exhaustion, missing `classify` function, or invalid return type/value, the engine fails closed to `"lazy"` (never silently promoting to `"pinned"` or bypassing `excluded`).

## Why

- Pure lazy-loading causes token inversion when frequent tools require extra search turns every session. Hybrid pinning plus quantitative net-savings telemetry prevents regressions (`[[adr:agy-lazy/20261226190930]]`).

## Verification

- `schemas/config.schema.json` and `schemas/telemetry-report.schema.json` validate against Draft 2020-12 in CI.
- Phase 2/3 telemetry fixtures assert break-even turn math, inversion flags, and Lua quota enforcement.
