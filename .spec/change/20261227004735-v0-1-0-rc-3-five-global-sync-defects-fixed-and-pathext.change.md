---
id: change:agy-lazy/20261227004735
title: v0.1.0-rc.3 five global sync defects fixed and PATHEXT resolution
status: active
created: 2026-12-27T00:47:35Z
updated: 2026-12-27T00:47:35Z
---

# v0.1.0-rc.3 five global sync defects fixed and PATHEXT resolution

Governing specs: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]]. Evidence: [[evidence:agy-lazy/20261227004734]].

## Change

Prerelease `v0.1.0-rc.3` resolves 5 real-world global `sync --scope global --index` defects discovered after `v0.1.0-rc.2` (PR #22 and this evidence PR) under the Pre-1.0 Zero-Legacy policy:

- **Already-Disabled Plugin Exclusion (`crates/discovery`, `crates/cli`, #22):**
  - Exported `read_disabled_plugins_from_config(scope_dir)` reading `config.json` (`plugins.<name>.enabled == false`) and skipped disabled plugins in `scan_scope`, `scan_plugin_capabilities` (also honoring `external_meta` `enabled: Some(false)` and manifest disabled flags), and `collect_disabled_plugins` while preserving entries already tracked in `prev_inventory.disabled_plugins` (`[확인]`).
- **Broadened Remote HTTPS OAuth/Managed Detection (`crates/discovery`, #22):**
  - Replaced the static vendor suffix allowlist with automatic `oauth_managed` classification for any non-loopback `https://` server lacking static auth headers (`Authorization`, `X-API-Key`, `Api-Key`, `X-Auth-Token`, case-insensitive), keeping loopback (`localhost`, `127.0.0.1`, `[::1]`, `::1`), `http://`, and static-auth servers proxyable (`[확인]`).
- **Native Ownership & Zero Duplication (`crates/agy-adapter`, #22):**
  - Propagated protection reasons from any protected plugin to its MCP servers inside `evaluate_protection`, filtered `build_effective_keep_servers` strictly to top-level servers so plugin-owned servers are never copied into top-level `mcp_config.json`, and read `plan.pinned_servers` directly in `render_plugins_config` (`[확인]`).
- **Top-Level `disabled: true` Preservation & Meta-Server Deduplication (`crates/agy-adapter`, #22):**
  - Updated `render_mcp_config` to preserve pre-existing top-level `disabled: true` entries verbatim across `sync`/`restore` and omit duplicate top-level `agy-lazy` on global scope when `plugins/agy-lazy/mcp_config.json` is already installed (`[확인]`).
- **Scoped `sync --index` (`crates/cli`, #22):**
  - Added `compute_proxy_server_names` and `allowed_servers: Option<&BTreeSet<String>>` on `run_index` so `sync --index` probes strictly `would_proxy_servers` (`[확인]`).
- **Windows `PATHEXT` Stdio Resolution (`crates/router`, #22):**
  - Added shell-free `resolve_command_with_env` / `resolve_spawn_command` for `.COM`/`.EXE`/`.BAT`/`.CMD` executables inside `StdioSession::spawn` (`[확인]`).
- **Version SSOT (#22):**
  - Bumped workspace package, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap/wrapper tests, bug report template placeholder, and `README.md` to `0.1.0-rc.3` (`[확인]`).
- **Real-Machine Verification & Evidence (this change):**
  - Verified read-only global `--dry-run` (`6` plugins to disable, `26` protected incl. `12/12` mandatory plugins + `modootoday-suite`, `9/9` pre-disabled excluded, `8` whitelisted servers, `3` proxied servers, `1` vaulted direct skill `stitch`, `1,485,620` -> `221,932` estimated tokens = `85.06%` savings, zero config mutations) (`[확인]`).
  - Verified sanitized clone round-trip (`2471` pre-sync files, `4` preserved `disabled: true` entries verbatim, zero plugin copies or duplicate `agy-lazy`, vaulted `find`/`inspect` for `skill:stitch` with `16` references, `apps-in-toss` enabled OAuth classification check, and `2471/2471` SHA-256 byte-for-byte restore equality) (`[확인]`).

## Migration

- Pre-1.0 Zero-Legacy applies (`[[sot:agy-lazy/versioning-and-release]]`): no compatibility shims or legacy schema fallbacks are kept.
- Restore any existing `v0.1.0-rc.2` global snapshot before re-syncing with `v0.1.0-rc.3` so `render_mcp_config` produces the deduplicated global layout cleanly.
