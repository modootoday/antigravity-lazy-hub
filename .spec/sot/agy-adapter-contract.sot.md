---
id: sot:agy-lazy/agy-adapter-contract
title: "Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn"
status: active
created: 2026-12-26T19:09:20Z
updated: 2026-12-27T02:00:00Z
owners: [role:project-owner]
tags: [ai-drafted]
verify: [manual]
rel:
  governs: [schemas/snapshot.schema.json, schemas/inventory.schema.json, crates/agy-adapter, crates/discovery, crates/registry, crates/cli, .antigravity-plugin, mcp_config.json, rules, scripts, assets, wrappers/node, wrappers/shell]
---

# Google Antigravity Adapter Contract: Projection, Restore, and Lazy MCP Spawn

## Rule

Governing decisions: [[adr:agy-lazy/20261226190932]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015810]]. Governed paths: `schemas/snapshot.schema.json`, `schemas/inventory.schema.json`, `crates/agy-adapter/`, `crates/discovery/`, `crates/registry/`, `crates/cli/`, `.antigravity-plugin/`, `mcp_config.json`, `rules/`, `scripts/`, `assets/`, `wrappers/node/`, `wrappers/shell/`.

### 1. Antigravity Discovery & Precedence Alignment

Discovery respects official Antigravity precedence order (`[확인]`):
1. Workspace project walk-up (`.agents/`, `AGENTS.md`, `GEMINI.md`, `.agents/skills/*/SKILL.md`, `.agents/skills.json`, `.agents/plugins.json`).
2. Global discovery (`~/.gemini/config/` including `mcp_config.json`, `config.json`, and `plugins/<name>/`).
3. Built-in customizations and declared JSON configs.

Plugin naming constraint: native Antigravity plugins forbid `antigravity-`, `gemini-`, `claude-`, and `cursor-` prefixes; the bundled plugin ID is **`agy-lazy`** with `hooks.json` (if present) strictly at the plugin root (`[확인]`).

### 2. Non-Destructive Snapshot-Backed Projection (`sync` / `restore`)

- **`agy-lazy sync --scope <workspace|global> [--index]`** never deletes or mutates user originals without first writing a SHA-256-checksummed snapshot under `adapter.snapshot_dir`.
- Official Antigravity projection formats (`[확인]`):
  1. **`mcp_config.json`:** `{"mcpServers": { ... }}` exposing the unified `meta_server` (omitted from global top-level `mcp_config.json` when `plugins/agy-lazy/mcp_config.json` is already installed to avoid duplicate registration) plus retained top-level MCP servers. Existing top-level entries marked `disabled: true` are preserved verbatim unless overwritten by an active kept server or `meta_server`. Plugin-owned servers (`workspace:plugin:*`, `global:plugin:*`) are NEVER copied into top-level `mcp_config.json`.
  2. **`skills.json`:** `{"entries": [{"path": "<parent-dir>", "include_only": ["<skill-folder>", ...]}]}` (`{"entries": []}` when no skills are pinned).
  3. **`plugins.json`:** `{"entries": [...]}` (`{"entries": []}` when no plugins are pinned).
  4. **Global `config.json` (`scope == "global"` only):** non-destructively preserves unrelated top-level and plugin keys while setting `plugins.<name>.enabled = false` for non-pinned plugins. Hard rule: `agy-lazy` MUST NEVER be disabled.
- **`ManagedInventory` (`<snapshot_dir>/inventory.json`, `schemas/inventory.schema.json`, Draft 2020-12):**
  - Captures pre-sync `schema_version` (`const: 1`), `created_at` (RFC 3339 date-time), `scope` (`"workspace" | "global"`), `baseline_static_tokens` (integer `>= 0`), `servers[]` (full `McpServerConfig` objects), `skills[]` (full `SkillDescriptor` objects), `disabled_plugins[]` (unique strings, never containing `"agy-lazy"`), optional `vaulted_skills[]` (metadata, relative source/vault paths, file counts, and lowercase 64-character hex SHA-256 digests for vaulted direct skills), and optional `vaulted_links[]` (`link_type: "junction" | "symlink"`, `relative_path`, `target_path`) for vaulted reparse-point entries (`[[adr:agy-lazy/20261227015807]]`).
  - Eliminates `sync` -> `serve` self-recursion by letting `serve` load managed servers and skills from `inventory.json` instead of re-reading the projected `mcp_config.json`, while preserving pre-sync `baseline_static_tokens` for accurate telemetry reporting.
- **Protection, Official Marketplace Policy & Direct Skill / Link Vaulting (`adapter.protection`):**
  - **Self & Capability Protection (`protect_hooks_rules_agents`, default `true`):** `agy-lazy` itself (`self_plugin`) and any plugin containing hooks, rules, agents, sidecars, or themes (`has_hooks`, `has_rules`, `has_agents`, `has_sidecars`, `has_themes`) are never automatically disabled during `sync`. Capability discovery MUST inspect both `plugin.json` and `.antigravity-plugin/plugin.json`, plus sibling `auth.json` (`$.providers.*`), `remote_auth.json` (`$.providers.*`), and `mcp_config.json` `authProviderType` (`[[adr:agy-lazy/20261227015807]]`). Already-disabled plugins in `config.json` (`plugins.<name>.enabled == false`) or `agy plugin list` are excluded from discovery and capability scanning so `agy-lazy` never claims or mutates user-disabled plugins.
  - **Official Marketplace Policy & Auth Protection (`official_marketplace_policy`, default `"capabilities_only"`):** Replaces legacy `whitelist_official_marketplace` with zero shims (`"all" | "capabilities_only" | "none"`). Under `"all"`, official-marketplace plugins (`antigravity-plugins-official`, `antigravity-plugins-partners`) are protected wholesale (`official_marketplace`). Under `"capabilities_only"` (default) and `"all"`, OAuth-managed MCP servers (`oauth_managed_mcp`) and auth-provider plugins (`auth_provider`) are protected alongside explicit allowlists (`explicit_plugin_allowlist`, `explicit_server_allowlist`). Under `"none"`, official/OAuth/auth auto-protection is skipped. Protected plugins retain native ownership of their MCP servers: those servers are recorded in `whitelisted_servers`, excluded from `would_proxy_servers`, and never copied into top-level `mcp_config.json`.
  - **Reversible Direct Skill Vaulting (`vault_direct_skills`, default `true`):** Loose non-pinned skill directories directly under `skills` are copied into `<snapshot_dir>/vault/skills/<name>` with strict relative-path validation (rejecting `..`, leading `/` or `\`, `:`, and `\0`) and SHA-256 digest verification before any original directory is removed. `restore` verifies every `vault_entries[]` SHA-256 digest before restoring vaulted directories bit-for-bit.
  - **Safe Reparse-Point / Junction Vaulting (`vault_links`, default `true`):** Detects junctions/symlinks via pure-safe `is_reparse_or_symlink(meta)` (`FILE_ATTRIBUTE_REPARSE_POINT` on Windows, `is_symlink()` on Unix), including inside recursive regular-file collectors. Allows **dangling** targets cleanly (rejecting traversal, `\0`, control chars, ADS `:`, device prefixes, and shell metacharacters `& | < > ^ % ! "`). Commits `snapshot.json` and `inventory.json` first, re-verifies link metadata immediately before unlink, and removes links solely via `fs::remove_dir` / `fs::remove_file` (never `remove_dir_all`). Restore recreates links via `cmd /C mklink /J` (Windows) or POSIX `symlink`. Duplicate direct `skills/` entries matching plugin skills prefer plugin-scoped entries in `skills.json` (`[[adr:agy-lazy/20261227015807]]`).
- **Zero-Mutation Dry-Run (`sync --dry-run`):**
  - `AdapterProjectionPort::dry_run_sync` returns a `SyncDryRunReport` describing `would_disable_plugins`, `protected_plugins`, `would_proxy_servers`, `whitelisted_servers`, `would_vault_skills`, estimated before/after tokens and savings, and `warnings` without mutating any config or snapshot file.
- **`agy-lazy restore --scope <workspace|global>`** verifies snapshot SHA-256 checksums (including `vault_entries[]` when present) before restoring original `mcp_config.json`, `skills.json`, `plugins.json`, vaulted direct skill directories, and (for global scope) `config.json` bit-for-bit. If `original_exists` was `false`, `restore` removes the projected file only after verifying the manifest structure.
- **`snapshot.json` Manifest Contract** (`schemas/snapshot.schema.json`, JSON Schema Draft 2020-12):
  - `version` (`integer`, `const: 1`): manifest format version.
  - `created_at` (`string`, RFC 3339 date-time): UTC timestamp when snapshot was captured.
  - `entries` (`array`): ordered list of backed-up target files, each containing:
    - `relative_path` (`string`): path relative to the Antigravity config root (e.g., `mcp_config.json`, `skills.json`, `plugins.json`, `config.json`); path traversal (`..`), absolute paths, `:`, and `\0` are forbidden.
    - `original_exists` (`boolean`): whether the file existed before `sync`.
    - `sha256` (`string | null`): lowercase 64-character hex SHA-256 digest of the original bytes when `original_exists` is `true`, otherwise `null`.
    - `backup_file` (`string | null`): relative filename inside `adapter.snapshot_dir` storing the backup bytes when `original_exists` is `true`, otherwise `null`.
  - `vault_entries` (`array`, optional, default `[]`): per-file manifest for vaulted direct skill files, each containing `relative_path`, `vault_rel_path`, lowercase 64-character hex `sha256` (`^[0-9a-f]{64}$`), and `size_bytes`.
  - `vault_links` (`array`, optional, default `[]`): manifest for vaulted reparse-point entries, each containing `link_type` (`"junction" | "symlink"`), `relative_path`, and `target_path` (dangling targets permitted when path validation passes).

### 3. Self-Bootstrapping Root Plugin Bundle (`.antigravity-plugin/` + repo root)

- The repository root IS the native Antigravity plugin root so users can install directly via `agy plugin install https://github.com/modootoday/antigravity-lazy-hub` (`[확인]`).
- `.antigravity-plugin/plugin.json` declares `logo: "assets/logo.svg"` and plugin ID `agy-lazy` (avoiding shadowing root contributor docs).
- `mcp_config.json` registers the MCP server under key `"hub"` using `"command": "node"` and `"args": ["${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs", "serve"]` so the plugin self-bootstraps without requiring a pre-installed global binary on `PATH`.
- `rules/AGENTS.md` holds the concise end-user meta-tool routing rule; Antigravity ignores the repository-root contributor `AGENTS.md` (`[확인]`).
- **Plugin Launcher Lock-Free & Version-Strict Bootstrap (`scripts/agy-lazy-mcp.mjs`):**
  - Before resolving or spawning `agy-lazy`, `releasePluginRootCwd` checks whether the process `cwd` sits inside `PLUGIN_ROOT` (case-insensitive on Windows) and shifts it to `os.homedir()` so the child process does not hold an open handle that blocks plugin updates or removal.
  - When a candidate binary is found on `PATH`, the launcher executes `--version` and reuses it ONLY when stdout strictly equals `agy-lazy <manifest-version>`; otherwise it falls back to the versioned cache directory (`%LOCALAPPDATA%\agy-lazy\cache\v<version>\<target>\agy-lazy.exe` on Windows, OS cache root on POSIX).
  - Concurrent cache population handles Windows rename contention (`EPERM`, `EACCES`, `EEXIST`, `EBUSY`) via `installStagedBinary`: it accepts the existing target file only after constant-time SHA-256 verification confirms byte equality with the staged binary, removes the staged copy, and fails closed on any mismatch or missing target.
- **Defensive Server `cwd` Release (`agy-lazy serve`):** When invoked without an explicit `--workspace` from inside its own `plugins/agy-lazy` directory (case-insensitive on Windows), `agy-lazy serve` best-effort shifts `cwd` and default `workspace` to the user home directory (`HOME` / `USERPROFILE`).
- **3-Layer Live MCP Stdio HMR Architecture (`serve` mode):**
  - When invoked with `args[0] === "serve"` and `AGY_LAZY_NO_HMR !== "1"`, the launcher runs a 3-layer stack that hot-reloads both the HMR runtime and the `agy-lazy` Rust worker without restarting Antigravity (`[확인]`). Setting `AGY_LAZY_NO_HMR=1` opts out to direct `execPassthrough`.
  - **Layer 1 — Fixed Thin Loader (`scripts/agy-lazy-mcp.mjs`):** Exports `runFixedLoader()` alongside all bootstrap helpers, owns the single persistent `stdin` NDJSON line bus and OS signal handlers so zero frames are lost across HMR-layer reloads, and dynamically imports Layer 2 via cache-busted `pathToFileURL` query strings. When Layer 2 returns `{ action: "reload_hmr", state }`, the loader imports the updated module, preserves `activeChild`, `cachedInitializeFrame`, `cachedInitializedFrame`, and `pendingQueue`, and rolls back to the previous HMR module (recording the failed stamp so polling does not spin) if import or validation throws.
  - **Layer 2 — Hot-Reloadable HMR Runtime (`scripts/agy-lazy-hmr.mjs`):** Uses `node:*` built-ins only and zero directory or file watch handles via lightweight `fsp.stat` / `fsp.readFile` polling (`pollIntervalMs`, default `2000`, `.unref()`'d). Tracks `hmrModulePath` (`mtimeMs`/`size` — triggering `{ action: "reload_hmr", state }` after draining `inFlightIds` without killing the active worker), `plugin.json` `version` (tolerating transient `ENOENT` or parse errors during plugin replacement), the active binary stat, the `PATH` binary stat (`findOnPath`), and global/workspace `inventory.json` stats (`.gemini/config/.agy-lazy/snapshots/inventory.json` and `<workspace>/.agents/.agy-lazy/snapshots/inventory.json`, honoring `--workspace`).
  - **Layer 3 — Hot-Swappable Rust Core Worker (`agy-lazy serve`):** Tracks in-flight client JSON-RPC request IDs only once dispatched to the active worker. On worker fingerprint change, drains in-flight requests (`drainTimeoutMs`, default `15000`) while buffering incoming frames in `pendingQueue`, spawns the replacement worker, replays cached `initialize` (up to `handshakeTimeoutMs`, default `10000`) while swallowing its synthetic reply, replays `notifications/initialized`, closes the old worker's `stdin` with a `500` ms grace before killing it (releasing Windows `.old-*` handles promptly), and flushes `pendingQueue`. On binary resolution failure, spawn error, premature exit, invalid JSON, JSON-RPC `error` response, or handshake timeout, rolls back to the old worker and records the observed fingerprint. On unexpected exit while not retired, shutting down, swapping, or reloading HMR, emits synthetic JSON-RPC 2.0 `-32000` error frames for dropped in-flight IDs, enforces a sliding-window rate cap of `5` respawns per `60000` ms (exiting with code `1` if exceeded), respawns, replays the cached handshake, and flushes `pendingQueue`. Only raw child JSON-RPC 2.0 NDJSON frames (and synthetic `-32000` error frames) are written to `stdout`; all diagnostics go strictly to `stderr`.

### 4. Schema Indexing, Caching & Lazy Downstream MCP Spawn

- **`agy-lazy index [--server <name>] [--force]`** probes downstream MCP servers via live `tools/list` requests and writes discovered descriptors into **`SchemaCache` v2** (`CACHE_SCHEMA_VERSION = 2`: `cached_at_unix_ms`, `ttl_ms`, `cache_scope` in `global | workspace:<id> | extra`, filename hash `sha256("{scope}\0{server_name}")`, scope-namespaced `config_fingerprint`; `[[adr:agy-lazy/20261227015810]]`). When invoked via `agy-lazy sync --index`, indexing probes ONLY `would_proxy_servers` (skipping whitelisted and protected-plugin servers).
- `discovery` caches downstream MCP tool descriptors (default TTL: `schema_cache_ttl_sec`, `3600`, overridden per-server/per-tool when downstream `ttlMs` is provided) so `lazy_find` and `lazy_inspect` do not spawn downstream MCP processes.
- Remote OAuth 2.1 tokens acquired by the pure-Rust PKCE broker are stored owner-only at `~/.gemini/config/.agy-lazy/auth/<server>.json` (POSIX `0700`/`0600` at creation time, Windows `%USERPROFILE%` NTFS ACL under `#![forbid(unsafe_code)]`, redacted `Debug`, zero secret logging; `[[adr:agy-lazy/20261227015810]]`).
- `router` spawns a downstream MCP server only on its first `lazy_call`, enforcing `max_concurrent_servers` (default `8`), `call_timeout_ms` (default `30000`), and idle shutdown after `idle_timeout_sec` (default `300`). On Windows, stdio transport resolves `PATHEXT` (`.cmd`/`.bat`/`.exe`) executables directly without shell injection (`[확인]`).
- `serve` runs a background `idle_timeout_sec` reaper task that periodically calls `shutdown_idle()` without blocking MCP JSON-RPC stdio traffic.
- **Resilient Third-Party `mcp_config.json` Discovery:**
  - Expands `${PLUGIN_ROOT}` placeholders inside plugin-scoped server commands, arguments, and environment values.
  - Accepts `serverUrl` as an official/remote MCP marker alongside `url` (flagging it for OAuth/managed protection rather than aborting discovery), ignores unknown Antigravity-specific keys, skips servers marked `disabled: true`, and warns-and-continues on malformed third-party `mcp_config.json` files so one broken plugin does not break global discovery (`[확인필요]`).
- Supported transports match Antigravity MCP support (`[확인]`): **Stdio** and **Streamable HTTP** (MCP 2025-03-26; legacy HTTP+SSE is unsupported for proxied execution).

### 5. Lock-Free CLI Installer & Wrapper Upgrade Contract

- **Windows CLI Installer (`wrappers/shell/install.ps1`):** After verifying the release archive SHA-256 and ensuring `$InstallDir` exists, sweeps stale `agy-lazy.exe.old-*` and `agy-lazy.exe.new-*` files, stages the extracted binary to `agy-lazy.exe.new-<id>`, and performs an NTFS atomic rename-aside swap (existing `agy-lazy.exe` -> `agy-lazy.exe.old-<id>`, then staged `.new-<id>` -> `agy-lazy.exe`). Any swap failure rolls back `agy-lazy.exe.old-<id>` -> `agy-lazy.exe` and removes the staged file. After swap, best-effort removes `.old-<id>`; if still held by a running process, emits an informational note and defers deletion to the next install.
- **POSIX CLI Installer (`wrappers/shell/install.sh`):** Stages the extracted binary into `.agy-lazy.new.$$` inside `$INSTALL_DIR` (`chmod 0755`, removed by `cleanup()` trap on error or exit if still present) and atomically replaces `${INSTALL_DIR}/agy-lazy` via `mv -f`.
- **Node.js Wrapper (`wrappers/node/bin/agy-lazy.mjs`):** Uses the same SHA-256-verified, race-safe `installStagedBinary` helper when installing into the versioned cache directory (fail-closed on digest mismatch or non-lock error).

## Why

- Non-destructive snapshot projection lets users adopt and roll back `agy-lazy` safely with zero risk of losing existing Antigravity configurations (`[[adr:agy-lazy/20261226190932]]`).

## Verification

- Phase 3 integration tests assert `sync` -> verify projected files -> `restore` produces byte-identical original fixtures and catches corrupted snapshot checksums.
- Phase 3 mock MCP tests verify zero cold spawns during `lazy_find` and clean idle shutdown after `lazy_call`.
