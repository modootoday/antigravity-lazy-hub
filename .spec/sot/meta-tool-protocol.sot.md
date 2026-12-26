---
id: sot:agy-lazy/meta-tool-protocol
title: "Unified Meta-Tool Protocol: lazy_find, lazy_inspect, lazy_call"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T21:35:00Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/meta-tools.schema.json, crates/contracts, crates/router]
---

# Unified Meta-Tool Protocol: lazy_find, lazy_inspect, lazy_call

## Rule

Governing decision: [[adr:agy-lazy/20261226190930]]. Machine-readable contract: `schemas/meta-tools.schema.json` (JSON Schema Draft 2020-12).

### 1. Minimal Unified Surface (3 Tools)

All non-pinned skills (`SKILL.md`) and MCP tools are hidden from the static system prompt and exposed exclusively through 3 meta-tools whose combined definition overhead MUST remain **`< 400 tokens`**:

| Tool | Purpose | Input Key Fields | Output Key Fields |
| --- | --- | --- | --- |
| `lazy_find` | Ranked search across skills and MCP tools | `query`, `kind` (`all`/`skill`/`mcp_tool`), `source`, `limit` (default `5`, max `20`), `cursor` | `items[]` (`id`, `kind`, `name`, `summary <= 200 chars`, `tier`, `score`, `estimated_tokens`), `total`, `truncated`, `next_cursor` |
| `lazy_inspect` | Load full `input_schema` (MCP) or `SKILL.md` body (skill) on demand | `id`, `include_examples` (default `false`), `max_chars` (default `8192`) | `id`, `kind`, `name`, `description`, `input_schema` or `skill_body`, `references[]`, `truncated`, `estimated_tokens` |
| `lazy_call` | Execute a skill runbook lookup or forward an MCP tool call | `id`, `arguments`, `timeout_ms` (default `30000`) | `ok`, `id`, `kind`, `content` or `error`, `latency_ms`, `spawned_cold` |

### 2. Deterministic Pagination & Truncation

- `lazy_find` caps `summary` at 200 characters and returns opaque `next_cursor` tokens whenever `total > limit`.
- `lazy_inspect` enforces `max_chars` and sets `truncated: true` rather than silently dumping oversized schemas or skill bodies into context.

### 3. `lazy_call` Semantics (`skill` vs `mcp_tool`)

- **`kind: "skill"`:** Resolves purely from the indexed `SKILL.md` runbook and **never spawns a downstream MCP process** (`spawned_cold: false`). Returns `ok: true` with `content` conforming to `$defs/skillCallContent`:
  - `instructions` (`string`): runbook body loaded from `SKILL.md` (subject to bounded size checks).
  - `references` (`string[]`): associated reference paths declared or discovered alongside the skill.
  - `arguments` (`object`): echoed caller arguments for agent execution context.
  - `source` (`string`, optional): plugin or workspace namespace owning the skill.
- **`kind: "mcp_tool"`:** Validates that the item is not `excluded`, lazily spawns the downstream MCP server if not already running (recording `spawned_cold: true` on cold start, `false` when reusing a warm server), forwards `arguments` with `timeout_ms`, and returns the downstream JSON result in `content`.
- On failure (`ok: false`), `error` is required and conforms to `$defs/errorEnvelope`.

### 4. Standard Error Envelope

- Failures return `ok: false` with `error: { code, message, retryable, details? }` conforming to `^AGY_LAZY_[A-Z0-9]+_[A-Z0-9_]+$`:
  - `AGY_LAZY_ROUTER_NOT_FOUND` (unknown `id`)
  - `AGY_LAZY_ROUTER_TIMEOUT` (`retryable: true`)
  - `AGY_LAZY_ROUTER_SPAWN_FAILED` (downstream MCP startup failure)
  - `AGY_LAZY_ROUTER_CONCURRENCY_LIMIT` (`retryable: true`, active server cap reached)
  - `AGY_LAZY_ROUTER_TRANSPORT_ERROR` (`retryable: true`, Stdio or Streamable HTTP failure)
  - `AGY_LAZY_POLICY_DENIED` (excluded tier or Lua policy block)
  - `AGY_LAZY_POLICY_SANDBOX_ERROR` (Lua sandbox error/quota failure surfaced when explicitly requested)
  - `AGY_LAZY_SCHEMA_INVALID` (argument or payload validation failure)
  - `AGY_LAZY_DISCOVERY_PARSE_ERROR` (malformed `SKILL.md` or MCP config fixture)
  - `AGY_LAZY_CONFIG_INVALID` (configuration schema violation)
  - `AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH` (`restore` SHA-256 verification failure)
  - `AGY_LAZY_ADAPTER_SNAPSHOT_INVALID` (missing or malformed `snapshot.json` manifest)
  - `AGY_LAZY_ADAPTER_IO_ERROR` (snapshot or projection filesystem failure)

### 5. Lifecycle Commands & Background Idle Reaper

- **`agy-lazy index [--server <name>] [--force]`** probes downstream MCP servers via `McpTransportPort::list_tools` (`tools/list`) and refreshes `SchemaCache` entries so `lazy_find` and `lazy_inspect` remain zero-spawn.
- **`agy-lazy sync --scope <workspace|global> [--index]`** and **`agy-lazy restore --scope <workspace|global>`** follow the official Antigravity projection and `<snapshot_dir>/inventory.json` contracts in [[sot:agy-lazy/agy-adapter-contract]].
- When running **`agy-lazy serve`**, a background `idle_timeout_sec` reaper task periodically invokes `shutdown_idle()` to reclaim idle downstream MCP servers without blocking stdio JSON-RPC framing.
- When loaded via the root self-bootstrapping plugin bundle (`.antigravity-plugin/plugin.json` + root `mcp_config.json`), the MCP server is exposed under key `"hub"` via `"command": "node"` and `"args": ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"]` with `logo: "assets/logo.svg"`.

## Why

- Collapsing skills and MCP tools into one 3-tool protocol minimizes base system-prompt bloat and eliminates redundant discovery interfaces (`[[adr:agy-lazy/20261226190930]]`).

## Verification

- `schemas/meta-tools.schema.json` validates against JSON Schema Draft 2020-12 in CI (`schema & repo hygiene`).
- Phase 2 contract tests verify combined tool-definition token count stays `< 400 tokens`.
