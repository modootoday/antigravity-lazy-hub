---
id: sot:agy-lazy/agy-adapter-contract
title: "Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-26T21:35:00Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/snapshot.schema.json, schemas/inventory.schema.json, crates/agy-adapter, crates/discovery, crates/registry, crates/cli, .antigravity-plugin, mcp_config.json, rules, scripts, assets, wrappers/node, wrappers/shell]
---

# Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn

## Rule

Governing decision: [[adr:agy-lazy/20261226190932]]. Governed paths: `schemas/snapshot.schema.json`, `schemas/inventory.schema.json`, `crates/agy-adapter/`, `crates/discovery/`, `crates/registry/`, `crates/cli/`, `.antigravity-plugin/`, `mcp_config.json`, `rules/`, `scripts/`, `assets/`, `wrappers/node/`, `wrappers/shell/`.

### 1. Antigravity Discovery & Precedence Alignment

Discovery respects official Antigravity precedence order (`[확인]`):
1. Workspace project walk-up (`.agents/`, `AGENTS.md`, `GEMINI.md`, `.agents/skills/*/SKILL.md`, `.agents/skills.json`, `.agents/plugins.json`).
2. Global discovery (`~/.gemini/config/` including `mcp_config.json`, `config.json`, and `plugins/<name>/`).
3. Built-in customizations and declared JSON configs.

Plugin naming constraint: native Antigravity plugins forbid `antigravity-`, `gemini-`, `claude-`, and `cursor-` prefixes; the bundled plugin ID is **`agy-lazy`** with `hooks.json` (if present) strictly at the plugin root (`[확인]`).

### 2. Non-Destructive Snapshot-Backed Projection (`sync` / `restore`)

- **`agy-lazy sync --scope <workspace|global> [--index]`** never deletes or mutates user originals without first writing a SHA-256-checksummed snapshot under `adapter.snapshot_dir`.
- Official Antigravity projection formats (`[확인]`):
  1. **`mcp_config.json`:** `{"mcpServers": { ... }}` exposing the unified `meta_server` plus all pinned MCP servers.
  2. **`skills.json`:** `{"entries": [{"path": "<parent-dir>", "include_only": ["<skill-folder>", ...]}]}` (`{"entries": []}` when no skills are pinned).
  3. **`plugins.json`:** `{"entries": [...]}` (`{"entries": []}` when no plugins are pinned).
  4. **Global `config.json` (`scope == "global"` only):** non-destructively preserves unrelated top-level and plugin keys while setting `plugins.<name>.enabled = false` for non-pinned plugins. Hard rule: `agy-lazy` MUST NEVER be disabled.
- **`ManagedInventory` (`<snapshot_dir>/inventory.json`, `schemas/inventory.schema.json`, Draft 2020-12):**
  - Captures pre-sync `schema_version` (`const: 1`), `created_at` (RFC 3339 date-time), `scope` (`"workspace" | "global"`), `baseline_static_tokens` (integer `>= 0`), `servers[]` (full `McpServerConfig` objects), `skills[]` (full `SkillDescriptor` objects), and `disabled_plugins[]` (unique strings, never containing `"agy-lazy"`).
  - Eliminates `sync` -> `serve` self-recursion by letting `serve` load managed servers and skills from `inventory.json` instead of re-reading the projected `mcp_config.json`, while preserving pre-sync `baseline_static_tokens` for accurate telemetry reporting.
- **`agy-lazy restore --scope <workspace|global>`** verifies snapshot SHA-256 checksums before restoring original `mcp_config.json`, `skills.json`, `plugins.json`, and (for global scope) `config.json` bit-for-bit. If `original_exists` was `false`, `restore` removes the projected file only after verifying the manifest structure.
- **`snapshot.json` Manifest Contract** (`schemas/snapshot.schema.json`, JSON Schema Draft 2020-12):
  - `version` (`integer`, `const: 1`): manifest format version.
  - `created_at` (`string`, RFC 3339 date-time): UTC timestamp when snapshot was captured.
  - `entries` (`array`): ordered list of backed-up target files, each containing:
    - `relative_path` (`string`): path relative to the Antigravity config root (e.g., `mcp_config.json`, `skills.json`, `plugins.json`, `config.json`); path traversal (`..`) and absolute paths are forbidden.
    - `original_exists` (`boolean`): whether the file existed before `sync`.
    - `sha256` (`string | null`): lowercase 64-character hex SHA-256 digest of the original bytes when `original_exists` is `true`, otherwise `null`.
    - `backup_file` (`string | null`): relative filename inside `adapter.snapshot_dir` storing the backup bytes when `original_exists` is `true`, otherwise `null`.

### 3. Self-Bootstrapping Root Plugin Bundle (`.antigravity-plugin/` + repo root)

- The repository root IS the native Antigravity plugin root so users can install directly via `agy plugin install https://github.com/modootoday/antigravity-lazy-hub` (`[확인]`).
- `.antigravity-plugin/plugin.json` declares `logo: "assets/logo.svg"` and plugin ID `agy-lazy` (avoiding shadowing root contributor docs).
- `mcp_config.json` registers the MCP server under key `"hub"` using `"command": "node"` and `"args": ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"]` so the plugin self-bootstraps without requiring a pre-installed global binary on `PATH`.
- `rules/AGENTS.md` holds the concise end-user meta-tool routing rule; Antigravity ignores the repository-root contributor `AGENTS.md` (`[확인]`).

### 4. Schema Indexing, Caching & Lazy Downstream MCP Spawn

- **`agy-lazy index [--server <name>] [--force]`** probes downstream MCP servers via live `tools/list` requests and writes discovered descriptors into `SchemaCache`.
- `discovery` caches downstream MCP tool descriptors (TTL: `schema_cache_ttl_sec`, default `3600`) so `lazy_find` and `lazy_inspect` do not spawn downstream MCP processes.
- `router` spawns a downstream MCP server only on its first `lazy_call`, enforcing `max_concurrent_servers` (default `8`), `call_timeout_ms` (default `30000`), and idle shutdown after `idle_timeout_sec` (default `300`).
- `serve` runs a background `idle_timeout_sec` reaper task that periodically calls `shutdown_idle()` without blocking MCP JSON-RPC stdio traffic.
- Supported transports match Antigravity MCP support (`[확인]`): **Stdio** and **Streamable HTTP** (MCP 2025-03-26; legacy HTTP+SSE is unsupported).

## Why

- Non-destructive snapshot projection lets users adopt and roll back `agy-lazy` safely with zero risk of losing existing Antigravity configurations (`[[adr:agy-lazy/20261226190932]]`).

## Verification

- Phase 3 integration tests assert `sync` -> verify projected files -> `restore` produces byte-identical original fixtures and catches corrupted snapshot checksums.
- Phase 3 mock MCP tests verify zero cold spawns during `lazy_find` and clean idle shutdown after `lazy_call`.
