---
id: change:agy-lazy/20261227013316
title: v0.1.0-rc.4 lock-free Windows/POSIX upgrades and 3-layer live MCP stdio HMR
status: active
created: 2026-12-27T01:33:16Z
updated: 2026-12-27T01:33:16Z
---

# v0.1.0-rc.4 lock-free Windows/POSIX upgrades and 3-layer live MCP stdio HMR

Governing specs: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]]. Evidence: [[evidence:agy-lazy/20261227013315]].

## Change

Prerelease `v0.1.0-rc.4` eliminates Windows file-lock upgrade failures across installers, launchers, wrappers, and `agy-lazy serve` (PR #24) and introduces the 3-layer live MCP stdio HMR supervisor (PR #25) under the Pre-1.0 Zero-Legacy policy:

- **Windows & POSIX Lock-Free CLI Installers (`wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, #24):**
  - `install.ps1` sweeps stale `.old-*`/`.new-*` files, stages into `.new-<id>`, performs an NTFS atomic rename-aside swap (`agy-lazy.exe` -> `.old-<id>`, `.new-<id>` -> `agy-lazy.exe`) with rollback on failure, and best-effort deletes `.old-<id>` (`[확인]`).
  - `install.sh` stages into `.agy-lazy.new.$$` (`chmod 0755`, cleaned up on trap) and replaces `${INSTALL_DIR}/agy-lazy` atomically via `mv -f` (`[확인]`).
- **Plugin Launcher `cwd` Release, Strict Version Match & Race-Safe Cache Rename (`scripts/agy-lazy-mcp.mjs`, #24):**
  - Added `releasePluginRootCwd()`, `binaryMatchesVersion()`, and SHA-256-verified `installStagedBinary()` handling `EPERM`/`EACCES`/`EEXIST`/`EBUSY` races fail-closed (`[확인]`).
- **Node.js Wrapper Race-Safe Cache Rename (`wrappers/node/bin/agy-lazy.mjs`, `wrappers/node/lib/checksum.mjs`, #24):**
  - Exported `digestsEqual` and applied `installStagedBinary()` with constant-time SHA-256 verification and `isMainModule()` guard (`[확인]`).
- **Defensive Server `cwd` Release (`crates/cli/src/main.rs`, #24):**
  - Added `is_inside_self_plugin_dir` so `agy-lazy serve` without `--workspace` shifts `cwd` and default `workspace` to the user home directory when launched inside `plugins/agy-lazy` (case-insensitive on Windows) (`[확인]`).
- **3-Layer Live MCP Stdio HMR Architecture (`scripts/agy-lazy-mcp.mjs`, `scripts/agy-lazy-hmr.mjs`, #25):**
  - Layer 1 Fixed Thin Loader (`runFixedLoader()`) owns the single persistent `stdin` NDJSON line bus and OS signal handlers, dynamically importing Layer 2 via cache-busted `pathToFileURL` with rollback (`AGY_LAZY_NO_HMR=1` opt-out) (`[확인]`).
  - Layer 2 Hot-Reloadable HMR Runtime (`collectWatchFingerprint()`, `defaultInventoryPaths()`, `stopChildGracefully()`, `runHmrSession()`) uses `node:*` built-ins only with zero `fs.watch`/`fs.watchFile` handles, supporting live self-reload, FIFO `pendingQueue` flush before `lineBus` replay, request draining, cached `initialize`/`notifications/initialized` replay, `500` ms old-worker shutdown, broken-candidate rollback, and `-32000` crash auto-respawn capped at `5` per `60` s (`[확인]`).
- **Version SSOT (#24):**
  - Bumped workspace package, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap/wrapper tests, bug report template placeholder, and `README.md` to `0.1.0-rc.4` (`[확인]`).
- **Real-Machine Verification & Evidence (this change):**
  - Confirmed zero regression on read-only global `--dry-run` (`6` plugins to disable, `26` protected incl. `12/12` mandatory + `modootoday-suite`, `9/9` pre-disabled excluded with `0` leaks, `8` whitelisted servers, `3` proxied servers, `1` vaulted direct skill `stitch`, `1,485,620` -> `221,932` estimated tokens = `85.06%` savings, zero config mutations) (`[확인]`).
  - Verified full automated suites: `82` Rust harnessed tests + `8/8` `e2e_cli` suites, `28/28` Node.js tests (`20/20` bootstrap/HMR + `8/8` wrapper), `5/5` Draft 2020-12 schemas, `cargo fmt`/`clippy` clean, and `agy plugin validate --json .` exit `0` (`0` errors) (`[확인]`).

## Migration

- Pre-1.0 Zero-Legacy applies (`[[sot:agy-lazy/versioning-and-release]]`): no compatibility shims or legacy schema fallbacks are kept.
- Upgrading an already-running Windows installation via `install.ps1 -Version 0.1.0-rc.4` performs an NTFS rename-aside swap without terminating active processes; any `.old-<id>` binary left behind is swept automatically on subsequent installs once processes exit.
