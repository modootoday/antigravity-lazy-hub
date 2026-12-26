---
id: sot:agy-lazy/agy-adapter-contract
title: "Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn"
status: draft
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T19:09:20Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
---

# Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn

## Rule

Governing decision: [[adr:agy-lazy/20261226190932]]. Planned governed paths in Phase 2+: `crates/agy-adapter/`, `crates/discovery/`, `crates/router/`, `wrappers/agy-plugin/`.

### 1. Antigravity Discovery & Precedence Alignment

Discovery respects official Antigravity precedence order (`[확인]`):
1. Workspace project walk-up (`.agents/`, `AGENTS.md`, `GEMINI.md`, `.agents/skills/*/SKILL.md`, `.agents/skills.json`, `.agents/plugins.json`).
2. Global discovery (`~/.gemini/config/` including `mcp_config.json` and `plugins/<name>/`).
3. Built-in customizations and declared JSON configs.

Plugin naming constraint: native Antigravity plugins forbid `antigravity-`, `gemini-`, `claude-`, and `cursor-` prefixes; the bundled plugin ID is **`agy-lazy`** with `hooks.json` (if present) strictly at the plugin root (`[확인]`).

### 2. Non-Destructive Snapshot-Backed Projection (`sync` / `restore`)

- **`agy-lazy sync`** never deletes or mutates user originals without first writing a SHA-256-checksummed snapshot under `adapter.snapshot_dir`.
- Projected Antigravity configuration exposes only:
  1. The `agy-lazy` unified MCP server (Stdio transport serving `lazy_find`, `lazy_inspect`, `lazy_call`).
  2. Items classified as `pinned` in [[sot:agy-lazy/hybrid-pinning-policy]].
- **`agy-lazy restore`** verifies snapshot SHA-256 checksums before restoring original `mcp_config.json`, `skills.json`, and `plugins.json` bit-for-bit.

### 3. Schema Caching & Lazy Downstream MCP Spawn

- `discovery` caches downstream MCP tool descriptors (TTL: `schema_cache_ttl_sec`, default `3600`) so `lazy_find` and `lazy_inspect` do not spawn downstream MCP processes.
- `router` spawns a downstream MCP server only on its first `lazy_call`, enforcing `max_concurrent_servers` (default `8`), `call_timeout_ms` (default `30000`), and idle shutdown after `idle_timeout_sec` (default `300`).
- Supported transports match Antigravity MCP support (`[확인]`): **Stdio** and **Streamable HTTP** (MCP 2025-03-26; legacy HTTP+SSE is unsupported).

## Why

- Non-destructive snapshot projection lets users adopt and roll back `agy-lazy` safely with zero risk of losing existing Antigravity configurations (`[[adr:agy-lazy/20261226190932]]`).

## Verification

- Phase 3 integration tests assert `sync` -> verify projected files -> `restore` produces byte-identical original fixtures and catches corrupted snapshot checksums.
- Phase 3 mock MCP tests verify zero cold spawns during `lazy_find` and clean idle shutdown after `lazy_call`.
