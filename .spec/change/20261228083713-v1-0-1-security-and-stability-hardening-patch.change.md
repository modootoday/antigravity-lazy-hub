---
id: change:agy-lazy/20261228083713
title: v1.0.1 Security and Stability Hardening Patch
status: active
created: 2026-12-28T08:37:13Z
updated: 2026-12-28T08:37:13Z
---

# v1.0.1 Security and Stability Hardening Patch

## Change

- `[확인]` Version SSOT bumped from `1.0.0` to `1.0.1` (`Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`).
- `[확인]` Hardened Lua 5.4 sandbox (`crates/policy-lua/src/sandbox.rs`, `policies/default-pinning.lua`): shared `consume_char_class` matching Lua 5.4.7 `lstrlib.c` `classend`, `%bxy` balance-matcher unanchored/unbounded enforcement, `string.gmatch` `allow_caret_anchor = false` across both pattern guards, removal of the `^%s*(.-)%s*$` trim allowlist in favor of two linear passes (`^%s+`, `%s+$`), and `table.move` `i128` range cap + `instructions_used` budget charging.
- `[확인]` Hardened discovery, registry, contracts, and telemetry (`crates/contracts/`, `crates/discovery/`, `crates/registry/`, `crates/telemetry/`): per-arch Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` and Windows `FILE_FLAG_OPEN_REPARSE_POINT` handle checks; mixed-slash UNC/device/drive-relative path rejection; `redact_secrets` UTF-8 char-boundary safety, multi-URL `rfind('@')`, escaped quotes, unquoted `Bearer`/`Basic`, `x-api-key`/`x-auth-token`, and pre-lookahead URL/KV redaction; `frontmatter` mid-token quote comment stripping and strict `\uXXXX` hex check; `BM25F` finite saturation.
- `[확인]` Hardened router and adapter (`crates/router/`, `crates/agy-adapter/`): Unix `leader_reaped`/`pgid_to_signal` PID/PGID reuse guard, quoted/line-buffered stderr secret redaction, `draining` pool tracking + `shutdown_graceful` + idle reaping in `evict_pool_key`, multi-header `WWW-Authenticate` check, `redirect::Policy::none()`, atomic `prune_plugin` staging, `VaultRemovalError` link-rollback propagation, `verify_no_symlink_ancestors` in vault/link/projection rollbacks, and rollback-error gating before `rollback_manifests()`.
- `[확인]` Hardened CLI, self-upgrade, HMR launcher, and installers (`crates/cli/`, `scripts/`, `wrappers/`): untrusted workspace `ws_inventory`, server shadowing, `[storage]`, and JSON `null` overlay blocking; `run_gc` honoring `config_root_override` for global `offload_dir`; Windows `PATHEXT` resolution skipping extensionless shims; `InFlightGuard` panic cleanup and `jsonrpc == "2.0"` notification check; `reload_runtime_once` `client_cwd_slot` re-read; upfront symlink/non-regular `bin_dest` rejection and surfaced rollback errors in `upgrade.rs`; env-passed zip paths + 5-quote escaping against PowerShell Unicode smart-quote injection; `sidecarPrewritten` guard in `installStagedBinary`; `runHmrSession` TDZ fix and `defaultInventoryPaths` `USERPROFILE`/`HOME` priority; `install.sh` pre-`mv` tab-delimited rollback logging.
- `[확인]` Independent multi-round `pro` delta verification converged to `0 High, 0 Medium` across all 4 tracks:
  - Round 1: `3 High, 20 Medium` -> fixed with regression tests.
  - Round 2: `1 High, 8 Medium` -> fixed with regression tests.
  - Round 3: `0 High, 3 Medium` -> Router/Adapter (`0H/0M/11L`) & JS/Shell (`0H/0M/6L`) passed; Core & CLI fixed.
  - Round 4: CLI (`0H/0M/3L`) passed; Core Sandbox (`1H/1M`) fixed (`consume_char_class` + `table.move` charging).
  - Round 5: Core Sandbox (`0H/1M`) fixed (`has_dangerous_quantifiers` `allow_caret_anchor`).
  - Round 6: Core Sandbox confirmed Round 5 fixed; pre-existing `^%s*(.-)%s*$` allowlist removed and replaced with linear 2-pass trim.
- `[확인]` Related governance/contracts: [[sot:agy-lazy/versioning-and-release]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/agy-adapter-contract]].

## Migration

- No breaking schema or CLI migrations (strict SemVer 2.0.0 `PATCH` release).
- Targeted `agy-lazy index --server <name>` now exits non-zero when the requested server probe fails (bulk `index` continues returning `0` with `failed_servers`).
- Untrusted workspace configs that override `[storage]` or nullify optional sections/keys are now rejected with `AGY_LAZY_POLICY_DENIED`; run `agy-lazy trust` for legitimate local workspaces.
