---
id: sot:agy-lazy/hybrid-pinning-policy
title: "Hybrid Pinning Policy, Lua Sandbox Quotas, and Net Token Savings"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-27T02:00:00Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/config.schema.json, schemas/telemetry-report.schema.json, schemas/optimization-plan.schema.json, crates/pinning, crates/policy-lua, crates/telemetry]
---

# Hybrid Pinning Policy, Lua Sandbox Quotas, and Net Token Savings

## Rule

Governing decisions: [[adr:agy-lazy/20261226190928]], [[adr:agy-lazy/20261226190930]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]]. Machine-readable contracts: `schemas/config.schema.json`, `schemas/telemetry-report.schema.json`, `schemas/optimization-plan.schema.json`.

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
- **Exponential-Decay LFU Optimization Loop (`[[adr:agy-lazy/20261227015810]]`):**
  - Default telemetry anchors globally at `~/.gemini/config/.agy-lazy/telemetry.jsonl` (with `--scope global|workspace` on `report`/`optimize`/`gc` and `NoopTelemetrySink` when `telemetry.enabled = false`). Runtime hydration populates `search_hits` from telemetry prior to pinning; `lazy_find` records serialized hit-summary tokens rather than full bodies; corrupt JSONL lines are skipped leniently with warnings.
  - Layered config merging resolves `defaults <- global ~/.gemini/config/.agy-lazy/config.{toml,json} <- trusted workspace config <- --config`. Auto-pinning prioritizes `(search_hits DESC, estimated_tokens ASC, id ASC)` with server-level eager cost accounting (pinning one tool on an unpinned MCP server charges all non-excluded sibling tools on that server against `max_pinned_tokens`). All crates share the unified conservative token estimator `ceil(bytes / 3.5)`.
  - `score(item, now) = sum(weight(e) * 2^(-age_days(e, now) / decay_half_life_days))` with defaults `decay_half_life_days = 7.0`, `Call(ok=true) = 1.0`, `Call(ok=false) = 0.0`, `Inspect = 0.5`, and `Find = 0.25`.
  - Promotes `lazy` items when `decayed_score >= promote_score_threshold` (default `3.0`, budget-aware against `max_pinned_tokens`, ordering demotions first) and demotes `pinned` items when `idle_days >= demote_after_idle_days` (default `14.0`, tracking `Inspect`/`Call(ok=true)` only, treating never-used items as `idle_days = history_span_days` once the guard opens, and protecting explicit `pinning.pinned` entries unless `--demote-explicit` is passed).
  - Emits `OptimizationPlan` (`schemas/optimization-plan.schema.json`) with `apply_timing: "session_boundary"`. Live `pinned` sets and MCP tool lists MUST NOT mutate mid-session.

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
    - `workspace_markers` (`string[]`): sorted, deduplicated shallow root markers exposed as a read-only 1-indexed array (`[[adr:agy-lazy/20261227015807]]`)
    - `active_profile` (`string | nil`): optional normalized workspace profile ID overriding or guiding marker-based rules (`rust-core`, `cloudflare-worker`, `firebase-app`, `android`, `design`)
  - Return value MUST be strictly one of the strings `"pinned"`, `"lazy"`, or `"excluded"`.
- **Fail-Closed & Precedence:** Explicit static config `excluded` entries always win before Lua evaluation. On Lua syntax error, runtime error, instruction-limit timeout, memory-limit exhaustion, missing `classify` function, or invalid return type/value, the engine fails closed to `"lazy"` (never silently promoting to `"pinned"` or bypassing `excluded`).
- **Workspace Domain Profiles:** Multi-marker repositories union their active plugin sets; shared core plugins (`agy-lazy`, `agent-guard`, `x-ws-github`, `dev-engineering-kit`, `context-weaver`) stay active-eligible; unmatched Workspace Google and science/bio plugins default to `"lazy"`; unmatched workspaces fall back conservatively (`[[adr:agy-lazy/20261227015807]]`).

### 4. Adapter Protection & Whitelist Precedence (`adapter.protection`)

Pinning classification governs catalog exposure; projection safety overlays non-negotiable protection rules defined in [[sot:agy-lazy/agy-adapter-contract]] (`schemas/config.schema.json`):
- `protect_hooks_rules_agents` (default `true`): plugins declaring hooks, rules, agents, sidecars, or themes (plus `agy-lazy` itself) are never auto-disabled during `sync`. Already-disabled plugins in `config.json` (`plugins.<name>.enabled == false`) or `agy plugin list` are excluded from discovery and capability scanning.
- `official_marketplace_policy` (`"all" | "capabilities_only" | "none"`, default `"capabilities_only"`): replaces the legacy boolean flag with zero compatibility shims (`[[adr:agy-lazy/20261227015807]]`). Under `"all"`, official-marketplace plugins (`antigravity-plugins-official`, `antigravity-plugins-partners`) are protected wholesale (`official_marketplace`). Under `"capabilities_only"` (default), only plugins/servers bearing OAuth-managed MCP markers (`oauth_managed_mcp`) or auth-provider manifests (`auth_provider` from `auth.json`, `remote_auth.json`, or `mcp_config.json` `authProviderType`) are auto-protected alongside `protect_hooks_rules_agents`, `self_plugin`, and explicit allowlists. Under `"none"`, official/OAuth/auth auto-protection is skipped. Protected plugins retain native ownership of their MCP servers (never counted as `would_proxy_servers` and never duplicated into top-level `mcp_config.json`).
- `vault_direct_skills` (default `true`): non-pinned loose direct skill directories are reversibly vaulted under `<snapshot_dir>/vault/skills/<name>` with SHA-256 verification instead of being left exposed or deleted.
- `vault_links` (default `true`): direct reparse-point/junction/symlink entries (including dangling targets) are recorded in `vault_links[]` / `vaulted_links[]` and unlinked safely without `remove_dir_all` (`[[adr:agy-lazy/20261227015807]]`).
- `protected_plugins` and `protected_servers` (default `[]`): explicit operator allowlists protecting named plugins and MCP servers regardless of marketplace origin or search frequency.
- `sync --dry-run` evaluates all protection, whitelist, and vaulting rules with zero filesystem mutation and emits a `SyncDryRunReport`. `sync --index` probes ONLY `would_proxy_servers`.

## Why

- Pure lazy-loading causes token inversion when frequent tools require extra search turns every session. Hybrid pinning plus quantitative net-savings telemetry prevents regressions (`[[adr:agy-lazy/20261226190930]]`).

## Verification

- `schemas/config.schema.json` and `schemas/telemetry-report.schema.json` validate against Draft 2020-12 in CI.
- Phase 2/3 telemetry fixtures assert break-even turn math, inversion flags, and Lua quota enforcement.
