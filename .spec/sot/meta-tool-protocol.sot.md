---
id: sot:agy-lazy/meta-tool-protocol
title: "Unified Meta-Tool Protocol: lazy_find, lazy_inspect, lazy_call"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-27T02:00:00Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/meta-tools.schema.json, crates/contracts, crates/router]
---

# Unified Meta-Tool Protocol: lazy_find, lazy_inspect, lazy_call

## Rule

Governing decisions: [[adr:agy-lazy/20261226190930]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]]. Machine-readable contract: `schemas/meta-tools.schema.json` (JSON Schema Draft 2020-12).

### 1. Minimal Unified Surface (3 Tools)

All non-pinned skills (`SKILL.md`) and MCP tools are hidden from the static system prompt and exposed exclusively through 3 meta-tools serialized in byte-canonical ASCII key order (`description`, `inputSchema`, `name`) for Prompt Caching prefix stability. Combined definition overhead is `1,059` bytes (`303` conservative tokens at `ceil(bytes/3.5)`), remaining strictly **`< 400 tokens`** (`[[adr:agy-lazy/20261227015809]]`):

| Tool | Purpose | Input Key Fields | Output Key Fields |
| --- | --- | --- | --- |
| `lazy_find` | Hybrid search (`BM25F` + TDWA 256-dim dense vectors + `RRF k=60`) across skills and MCP tools | `query`, `kind` (`all`/`skill`/`mcp_tool`), `source`, `limit` (default `5`, max `20`), `cursor`, `include_schema` (default `false`) | `items[]` (`id`, `kind`, `name`, `summary <= 200 chars`, `tier`, `score`, `estimated_tokens`, optional `input_schema`), `total`, `truncated`, `next_cursor` |
| `lazy_inspect` | Load full `input_schema` (MCP), `SKILL.md` body (skill), or companion skill resource file on demand | `id`, `include_examples` (default `false`), `max_chars` (default `8192`), optional `resource` (relative companion path) | `id`, `kind`, `name`, `description`, `input_schema` or `skill_body`, `references[]`, `truncated`, `estimated_tokens` |
| `lazy_call` | Execute a skill runbook lookup, forward an MCP tool call, or run a sandboxed Lua 5.4 pipeline | XOR (`id` + `arguments`) vs `pipeline`; optional `cwd` (`string`), `timeout_ms` (default `30000`), `max_result_chars` (`256..=65536`, default `16384`), `select` (`string[]`) | `ok`, `id`, `kind`, `content` or `error`, `latency_ms`, `spawned_cold`, optional `truncated`, `offloaded_path`, `original_chars` |

### 2. Deterministic Pagination & Truncation

- `lazy_find` caps `summary` at 200 characters, uses `CURSOR_VERSION = 2` opaque `next_cursor` tokens whenever `total > limit`, and optionally embeds stripped/bounded `input_schema` when `include_schema: true` (`[[adr:agy-lazy/20261227015809]]`).
- Hybrid ranking fuses pre-indexed `BM25F` (`name` 3.0x, `tags` 2.5x, `summary` 1.5x, `args` 1.0x), acronym-aware identifier tokens, Unicode `u64` char-trigram typo rescue (`Dice >= 0.40`), 1-hop KR/EN synonyms (literal `1.0` > synonym `0.65`), and ScaleMCP TDWA 256-dim dense vectors (or validated external `embeddings.json`) via `RRF (k = 60)` anchored by exact-match tier (`[[adr:agy-lazy/20261227015809]]`).
- `lazy_inspect` enforces `max_chars` and sets `truncated: true` rather than silently dumping oversized schemas or skill bodies into context.

### 3. `lazy_call` Semantics (`skill` vs `mcp_tool`)

- **`kind: "skill"`:** Resolves purely from the indexed `SKILL.md` runbook and **never spawns a downstream MCP process** (`spawned_cold: false`). Returns `ok: true` with `content` conforming to `$defs/skillCallContent`:
  - `instructions` (`string`): runbook body loaded from `SKILL.md` (subject to bounded size checks).
  - `references` (`string[]`): associated reference paths declared or discovered alongside the skill.
  - `arguments` (`object`): echoed caller arguments for agent execution context.
  - `source` (`string`, optional): plugin or workspace namespace owning the skill.
- **`kind: "mcp_tool"`:** Validates that the item is not `excluded`, lazily spawns the downstream MCP server if not already running (recording `spawned_cold: true` on cold start, `false` when reusing a warm server), forwards `arguments` with `timeout_ms`, and returns the downstream JSON result in `content`. When downstream returns `isError: true`, `lazy_call` propagates `ok: false`, emits `AGY_LAZY_ROUTER_TOOL_ERROR` (`retryable: false`), preserves the downstream `content`, and records telemetry `ok: false`.
- **Rich MCP Content & Apps Preservation:** `OutputGuard` guards only `text` blocks and `structuredContent`, preserving non-text blocks (`image`, `audio`, `resource`, `resource_link`) and top-level `_meta` (including `_meta.ui`) verbatim without truncating or stringifying base64 media. `tools/call` lifts non-text blocks and `_meta` directly onto the outer MCP `CallToolResult` without duplicating base64 payloads inside `content[0].text` or `structuredContent`.
- **Skill Companion Resources (`lazy_inspect.resource` & MCP `resources/*`):** All non-`SKILL.md` companion files (`references/*`, `flows/*`, `assets/*`, etc.) are indexed and exposed both via `lazy_inspect` with optional `resource` (text files, bounded by `max_chars`) and via MCP `resources/list` + `resources/read` (`agy-lazy://skill/<percent-encoded-skill-id>/<rel_path>`) backed by SHA-256-verified `vault/blobs/<sha256>` (or confined canonical disk reads for unvaulted/link skills).
- **`pipeline` mode (`LuaPipelineExecutor`):** Wire schema omits `required: ["id", "arguments"]`; XOR between (`id` + `arguments`) and `pipeline` is enforced in `schemas/meta-tools.schema.json` and the dispatcher. Scripts run inside a fresh ephemeral Lua 5.4 VM (`spawn_blocking`, `max_calls = 16`, `instruction_limit`, `memory_limit_bytes`, `max_value_depth = 16`, no `io`/`os`/`debug`/`package`/`require`/`load`/`coroutine`). The injected `call(id, args, opts?)` and safe `try_call(id, args, opts?)` host callbacks enforce `excluded` blocking, accept optional `{ cwd, timeout_ms }`, cooperate with cancellation on timeout, and forbid recursive pipelines (`[[adr:agy-lazy/20261227015809]]`).
- **`OutputGuard`:** Applies dot-path `select` projection (keys, numeric indices, `[]` wildcards; max `32` selectors, depth `16`), UTF-8-safe `max_result_chars` bounding, and oversized JSON offloading with structural summary metadata (`truncated`, `offloaded_path`, `original_chars`) before returning `lazyCallOutput` (`[[adr:agy-lazy/20261227015809]]`).
- On failure (`ok: false`), `error` is required and conforms to `$defs/errorEnvelope`.

### 4. Standard Error Envelope

- Failures return `ok: false` with `error: { code, message, retryable, details? }` conforming to `^AGY_LAZY_[A-Z0-9]+_[A-Z0-9_]+$`:
  - `AGY_LAZY_ROUTER_NOT_FOUND` (unknown `id`)
  - `AGY_LAZY_ROUTER_TIMEOUT` (`retryable: true`)
  - `AGY_LAZY_ROUTER_SPAWN_FAILED` (downstream MCP startup failure)
  - `AGY_LAZY_ROUTER_CONCURRENCY_LIMIT` (`retryable: true`, active server cap reached)
  - `AGY_LAZY_ROUTER_TRANSPORT_ERROR` (`retryable: true`, Stdio or Streamable HTTP failure)
  - `AGY_LAZY_ROUTER_TOOL_ERROR` (`retryable: false`, downstream MCP tool returned `isError: true`)
  - `AGY_LAZY_POLICY_DENIED` (excluded tier, Lua policy block, or untrusted workspace restriction)
  - `AGY_LAZY_POLICY_SANDBOX_ERROR` (Lua sandbox error/quota failure surfaced when explicitly requested)
  - `AGY_LAZY_SCHEMA_INVALID` (argument or payload validation failure)
  - `AGY_LAZY_DISCOVERY_PARSE_ERROR` (malformed `SKILL.md` or MCP config fixture)
  - `AGY_LAZY_CONFIG_INVALID` (configuration schema violation)
  - `AGY_LAZY_ADAPTER_CHECKSUM_MISMATCH` (`restore` SHA-256 verification failure)
  - `AGY_LAZY_ADAPTER_SNAPSHOT_INVALID` (missing or malformed `snapshot.json` manifest)
  - `AGY_LAZY_ADAPTER_IO_ERROR` (snapshot or projection filesystem failure)

### 5. Lifecycle Commands & Background Idle Reaper

- **`agy-lazy index [--server <name>] [--force]`** probes downstream MCP servers via `McpTransportPort::list_tools` (`tools/list`), captures optional `ttlMs` / `cacheScope` hints, and refreshes `SchemaCache` v2 entries so `lazy_find` and `lazy_inspect` remain zero-spawn (`[[adr:agy-lazy/20261227015810]]`).
- **MCP 2025/2026 Protocol Negotiation & `listChanged`:** `agy-lazy serve` negotiates `protocolVersion` (`2025-11-25`, `2025-06-18`, `2025-03-26`), sends `MCP-Protocol-Version` on post-initialize Streamable HTTP requests, handles `notifications/cancelled` (aborting in-flight request tasks), `logging/setLevel`, and `notifications/roots/list_changed`, advertises `capabilities.tools.listChanged: true`, and emits `notifications/tools/list_changed` strictly when the SHA-256 digest of the exposed byte-canonical `tools/list` surface changes (enforced in both `serve` and `agy-lazy-hmr.mjs`; `[[adr:agy-lazy/20261227015810]]`).
- **In-Process Live Reload:** `agy-lazy serve` reloads catalog, pinning, and skill resources in-process on `inventory.json`, `.index-stamp`, and config changes using a shared persistent `LazyMcpTransport` (evicting only modified servers so unaffected warm MCP sessions survive).
- **Pure-Rust OAuth 2.1 + PKCE:** Remote Streamable HTTP endpoints returning `401 Unauthorized` resolve RFC 9728 / RFC 8414 metadata, fail closed on refresh errors, perform a single reactive 401 refresh-and-retry, and authenticate via `S256` PKCE + loopback `127.0.0.1:0` callback using `rustls-tls` (zero OpenSSL / `native-tls`; `[[adr:agy-lazy/20261227015810]]`).
- **`agy-lazy sync --scope <workspace|global> [--index]`** and **`agy-lazy restore --scope <workspace|global>`** follow the official Antigravity projection and `<snapshot_dir>/inventory.json` contracts in [[sot:agy-lazy/agy-adapter-contract]].
- When running **`agy-lazy serve`**, a background `idle_timeout_sec` reaper task periodically invokes `shutdown_idle()` to reclaim idle downstream MCP servers without blocking stdio JSON-RPC framing.
- When loaded via the root self-bootstrapping plugin bundle (`.antigravity-plugin/plugin.json` + root `mcp_config.json`), the MCP server is exposed under key `"hub"` via `"command": "node"` and `"args": ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"]` with `logo: "assets/logo.svg"`.

## Why

- Collapsing skills and MCP tools into one 3-tool protocol minimizes base system-prompt bloat and eliminates redundant discovery interfaces (`[[adr:agy-lazy/20261226190930]]`).

## Verification

- `schemas/meta-tools.schema.json` validates against JSON Schema Draft 2020-12 in CI (`schema & repo hygiene`).
- Phase 2 contract tests verify combined tool-definition token count stays `< 400 tokens`.
