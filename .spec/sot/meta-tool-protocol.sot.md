---
id: sot:agy-lazy/meta-tool-protocol
title: "Unified Meta-Tool Protocol: lazy_find, lazy_inspect, lazy_call"
status: draft
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:09:20Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/meta-tools.schema.json]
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

### 3. Standard Error Envelope

- Failures return `ok: false` with `error: { code, message, retryable, details? }` conforming to `^AGY_LAZY_[A-Z0-9]+_[A-Z0-9_]+$`:
  - `AGY_LAZY_ROUTER_NOT_FOUND` (unknown `id`)
  - `AGY_LAZY_ROUTER_TIMEOUT` (`retryable: true`)
  - `AGY_LAZY_ROUTER_SPAWN_FAILED` (downstream MCP startup failure)
  - `AGY_LAZY_POLICY_DENIED` (excluded tier or Lua policy block)
  - `AGY_LAZY_SCHEMA_INVALID` (argument validation failure)

## Why

- Collapsing skills and MCP tools into one 3-tool protocol minimizes base system-prompt bloat and eliminates redundant discovery interfaces (`[[adr:agy-lazy/20261226190930]]`).

## Verification

- `schemas/meta-tools.schema.json` validates against JSON Schema Draft 2020-12 in CI (`schema & repo hygiene`).
- Phase 2 contract tests verify combined tool-definition token count stays `< 400 tokens`.
