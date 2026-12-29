# Changelog

All notable changes to `antigravity-lazy-hub` (`agy-lazy`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Pre-1.0 versions (`v0.x`, `v0.x-rc`) enforce the **Zero-Legacy** policy defined in [[sot:agy-lazy/versioning-and-release]].

## [Unreleased]

## [1.1.3] - 2026-12-29

Patch release fixing the junction/symlink plugin black hole, multi-MCP config and `.mdc` rule demotion re-sync flip-flops, and missing rule-protected proxied MCP entries in `catalog-index.md` (`[[change:agy-lazy/20261229103600]]`).

### Fixed
- **Junction/Symlink Plugin Black Hole (`crates/cli/src/commands.rs`):** Updated `collect_disabled_plugins` to inspect entries with `fs::symlink_metadata` and reject symlink/reparse directories (both during directory traversal and when re-reading `prev_inventory.disabled_plugins`), preventing linked plugins skipped by discovery from being disabled in `config.json` and lost from both Antigravity and `agy-lazy`.
- **Multi-MCP File Re-Sync Flip-Flop (`crates/discovery/src/capabilities.rs`):** Updated `discover_plugin_mcp_proxy_targets` to track `was_empty_on_disk` per candidate file and reassign eligible previously proxied `inventory_servers` to every empty candidate (including half-restored states such as `mcp_config.json` empty + `mcp.json` populated), falling back to the first candidate only when no candidate is empty on disk. Untouched empty candidates are never backed up on fresh sync.
- **`.mdc` Rule Demotion Re-Sync Flip-Flop (`crates/agy-adapter/src/adapter.rs`):** Extended `keep_already_demoted_rule` to match both `.md` and `.mdc` (case-insensitive) so already-demoted plugin rules such as `cloudflare/rules/workers.mdc` remain tracked and demoted across re-syncs.
- **Catalog-Index Proxied MCPs (`crates/agy-adapter/src/projection.rs`):** Split `is_kept_or_self` into `is_self_or_explicitly_kept` (self, pinned, explicit allowlist, `OAuthManagedMcp`, `AuthProvider`) and `is_kept_or_whitelisted` so actively proxied MCP servers owned by rule/hook-protected plugins (e.g., `arks` with `ProtectionReason::HasRules`) appear under `- **Proxied MCPs:**` in `catalog-index.md`.

## [1.1.2] - 2026-12-29

Full 4-track Zero-Bug hardening patch release resolving all 53 findings (`8 High`, `22 Medium`, `23 Low`) from the `v1.1.1` deep audit across Rust core, router/adapter, CLI, JS launchers/HMR, shell installers, CI/release workflows, and test suites (`[[change:agy-lazy/20261228221831]]`).

### Security
- **Windows PowerShell 5.1 Online Installer (`wrappers/shell/install.ps1`):** Replaced `Invoke-WebRequest` with `[System.Net.HttpWebRequest]` (`AllowAutoRedirect = $false`) handling HTTPS-only redirects (`301/302/303/307/308`), `429` (`Retry-After`), `5xx` retries, and bounded streaming writes with nested `try/finally` disposal.
- **Secret Redaction & HTTP Error Handling (`crates/discovery/src/health.rs`, `crates/router/src/transport.rs`):** Replaced `split_whitespace` redaction with a single-pass quote-aware UTF-8-safe lexer covering `?key=`, `api_key= secret`, `Bearer:secret`, multi-word quoted values, and embedded quotes; capped non-401/403/404 HTTP error reads to 4 KiB and redacted secrets before truncation.
- **OAuth SSRF & Token Hardening (`crates/router/src/oauth.rs`):** Scoped loopback HTTP allowances in `validate_oauth_url_with_policy` to loopback `resource_url`s only; prevented blank `refresh_token` from overwriting valid stored tokens; avoided `PolicyDenied` on non-OAuth HTTP servers with unsafe names; added Unix `O_NOFOLLOW` lock flags (`lock.rs`, `oauth.rs`).
- **Lua 5.4 Sandbox & Pipeline (`crates/policy-lua/`, `policies/default-pinning.lua`):** Capped `string.gsub` `repl` length and worst-case expansion; wrapped `table.insert`/`table.remove` to charge shift ops against `instructions_used`; rejected colliding stringified table keys (`[1]` vs `["1"]`) and post-serialization oversized `call(id, args)` payloads.
- **Symlink, NTFS, Trust & Mode Hardening (`crates/discovery/`, `crates/agy-adapter/`, `crates/cli/`, `crates/contracts/`, `schemas/snapshot.schema.json`):** Shared non-symlink file/dir checks across `scanner.rs` and `capabilities.rs`; hardened `SchemaCache` with `open_regular_no_follow` + `create_new(true)` + Unix `0o600`; added `verify_no_symlink_ancestors` checks on manifest/inventory/Phase-2 mutations; checked Windows `cmd.exe` metacharacters on full junction `link_path`; added backwards-compatible optional `unix_mode` (`<= 0o777`) to `SnapshotEntry`/`VaultSnapshotEntry` to preserve `+x` bits on Unix restore; rejected untrusted workspace `sync`/`sync --dry-run`; blocked NTFS trailing-dot/space `SKILL.md` reads; and widened C1 control-char checks (`\x7f-\x9f`) across JS zip inspection and session-hook sanitizing.

### Fixed
- **Windows MCP Spawning & Pool Lifecycle (`crates/router/src/transport.rs`):** Preferred `PATHEXT` binaries (`.cmd`/`.exe`) over extensionless POSIX scripts (`npx`/`npm`/`pnpm`) on Windows; routed in-flight `evict_server` sessions through `draining`; dropped `_pending_guard` inside the `pool` mutex to prevent double-counting.
- **Domain Profiles, Pinning & Manifests (`policies/default-pinning.lua`, `crates/pinning/`, `crates/discovery/`):** Extracted bare plugin name from `global:plugin:<name>` in `extract_item_keys`; stopped unknown explicit `active_profile` from falling through to marker auto-detection; reused pre-pass `dynamic_excluded` in `PinningEngine` Pass 3; stripped UTF-8 BOM and aligned non-string `authProviderType` predicates; deduplicated rule byte/file counts via `plugin_name_key`.
- **CLI Scope, Cache, Drift & Audit (`crates/cli/`):** Unified cache root resolution for `--scope workspace --config-root <custom> --index`; loaded global-only state for `--scope global` (`sync`/`gc`/`audit`) to prevent cross-scope shadowing/data loss; populated `disable_plugins` and hard-blocked `OfficialMarketplace` in `run_plugin_status_fast`; prevented global vaulted blobs from overwriting workspace companion resources; hardened `run_audit` with overlay stripping, inline `mcpServers`, and symlink guards; repaired corrupt `plugin.json` in `run_upgrade`; normalized disabled-plugin matching and `protected_plugin_blocklist`; validated JSON-RPC object `params` and watched resolved `adapter.snapshot_dir/inventory.json`; resolved relative `telemetry.log_path` against its defining config file's directory across load and untrusted-workspace confinement checks (note: configs under `.agy-lazy/config.toml` should use `"telemetry.jsonl"`, not `".agy-lazy/telemetry.jsonl"`).
- **Adapter Atomicity & Projection (`crates/agy-adapter/`):** Moved `rollback_manifests` above `history`/`manifest`/`inventory` writes (cleaning orphaned history files on failure); preserved pre-existing `"disabled": true` entries in `render_mcp_config`; dropped multiline YAML `trigger:` / empty `description:` continuations in `render_demoted_rule_markdown`.
- **HMR, Launchers, Reproducible Releases & CI (`scripts/`, `wrappers/node/`, `.github/workflows/`, `tests/`):** Suppressed timed-out synthetic `tools/list` probe replies; forwarded `toolsListProbeTimeoutMs` and overrides in `runFixedLoader`; handled synchronous child exit races before `flushPendingQueue`; added stream backpressure in `writeLineSafe`; cleaned `outDir` before `ZipFile::ExtractToDirectory` fallback; resolved absolute `System32\WindowsPowerShell\v1.0\powershell.exe`; guarded `restoreSidecar()`; gated `execPassthrough` signal forwarding on live exit state; checked `isShuttingDown()` after HMR reload; fixed session-hook `PATH`, host target filtering, and C1 sanitizing; made Windows `.zip` and macOS `.tar.gz` archives reproducible; pinned `jsonschema[format-nongpl]` / `rfc3339-validator` in `ci.yml`; derived Lua SPDX ID dynamically; and eliminated remaining `await fsp.writeFile` + `bumpMtime` races and missing `finally` cleanups in `tests/plugin-bootstrap.test.mjs`.

## [1.1.1] - 2026-12-28

Patch release eliminating the last two `Expand-Archive` call sites in favor of single-parser `.NET` `[System.IO.Compression.ZipFile]::ExtractToDirectory`, hardening Windows zip entry inspection, and resolving relative offline archive paths before `.NET` calls (`[[change:agy-lazy/20261228115435]]`).

### Fixed & Hardened
- **Windows Zip Extraction (`crates/cli/src/upgrade.rs`, `wrappers/shell/install.ps1`):** Replaced both remaining `Expand-Archive` invocations with `[System.IO.Compression.ZipFile]::ExtractToDirectory` so Windows PowerShell 5.1 (inheriting PowerShell 7 `PSModulePath`) and PowerShell 7 extract reliably using the same `.NET` zip parser used for inspection.
- **Zip Inspection & Policy Enforcement (`crates/cli/src/upgrade.rs`):** Added control-character, Unix symlink (`0xA000`), and Windows reparse-point (`0x400`) checks directly inside `list_script` (failing closed with `ErrorCode::PolicyDenied`), plus `to_absolute_path` normalization before `.NET` zip calls.
- **Relative Offline Installer Paths & `PSModulePath` Safety (`wrappers/shell/install.ps1`):** Resolved `-ArchivePath` and `-Sha256SumsPath` via `(Resolve-Path -LiteralPath ...).ProviderPath` so relative paths work even when `[Environment]::CurrentDirectory` differs from PowerShell `$PWD`, and replaced `Get-FileHash` with `[System.Security.Cryptography.SHA256]::Create()` so Windows PowerShell 5.1 inheriting PowerShell 7 `PSModulePath` verifies SHA-256 without module-loading errors.
- **Regression Tests (`crates/cli/src/upgrade.rs`, `tests/plugin-bootstrap.test.mjs`):** Added pure-Rust Windows ZIP unit tests (valid multi-entry, PS 5.1/pwsh 7 extraction, Zip-Slip/drive/ADS/control-char/symlink/reparse rejection) and a Windows PowerShell 5.1 relative offline `install.ps1` end-to-end test.

## [1.1.0] - 2026-12-28

Immutable promotion of verified `v1.1.0-rc.1` (`4311200`, 8/8 targets, SPDX 2.3/NTIA `SBOM.spdx.json` with `230` packages / `550` relationships / `218` PURLs / `0` slash licenses, SLSA provenance, `windows-2025` & `macos-15` CI matrix green, and live workstation smoke check) with **zero production code changes** (`[[change:agy-lazy/20261228100052]]`).

### Stability Guarantee
- Promotes `v1.1.0-rc.1` (`[[change:agy-lazy/20261228091957]]`) under strict SemVer 2.0.0 post-1.0 compatibility per [[sot:agy-lazy/versioning-and-release]].

## [1.1.0-rc.1] - 2026-12-28

Release candidate for Milestone B: full SPDX 2.3/NTIA SBOM, Node 24 SHA-pinned Actions, cross-platform CI matrix, repository hygiene, and telemetry/registry/config parity (`[[change:agy-lazy/20261228091957]]`).

### Added
- **Full SPDX 2.3 / NTIA `SBOM.spdx.json` (`.github/workflows/release.yml`):** Walks the resolved binary graph from `agy-lazy-cli` (excluding dev-only crates), emits `licenseDeclared` (normalizing legacy Cargo slash syntax to `OR`), `supplier`, `downloadLocation`, `pkg:cargo/` PURLs, explicit packages for bundled JS plugin scripts (with SHA-256) and vendored Lua 5.4 (`lua-src`), and `DESCRIBES`/`DEPENDS_ON`/`CONTAINS` relationships with post-generation invariant checks.
- **Cross-Platform CI & Supply-Chain Hardening (`.github/workflows/{ci,release}.yml`, `deny.toml`, `.gitattributes`):** Upgraded Actions to Node 24-compatible pinned 40-hex SHAs (`actions/checkout@v5`, `actions/upload-artifact@v6`, `actions/download-artifact@v7`, `actions/attest-build-provenance@v3`); pinned `SPECFOLD_SHA256` with HTTPS-only `curl`; added `cross-platform-test` matrix (`windows-2025`, `macos-15`); added reproducible Unix/macOS tar packaging (`--sort=name --owner=0 --group=0 --numeric-owner --mtime='@0'` / `COPYFILE_DISABLE=1` + `gzip -n`), native `--version` exact smoke checks, pinned `rust-toolchain` in `publish`, fail-closed `wrappers/node/package.json` and `dry_run` checks, idempotent draft release handling, `deny.toml` (`advisory-dbs`), `.gitattributes` LF normalization (`*.ps1` CRLF), and `jsonschema[format-nongpl]` `date-time` checker enforcement.
- **Registry Catalog Epoch (`crates/registry/`):** Added deterministic order-independent `catalog_epoch()` covering indexed items (`doc.tf`, canonical `input_schema`, `server_name` presence tag, length-prefixed slices), `EmbeddingsPack::digest()`, and `RetrievalConfig`, bound into `cursor::query_fingerprint` so stale pagination cursors fail closed on reload.

### Fixed & Changed
- **Telemetry & Pinning Parity (`crates/telemetry/`):** Aligned `TelemetryCalculator` and `TelemetryOptimizer` server-level eager token accounting with `PinningEngine` via shared `ServerEagerAccounting`, and deduplicated `Find.returned_ids` per event across `calculator.rs`, `optimizer.rs`, and `cli/src/runtime.rs`.
- **Finite Config Upper Bounds (`schemas/config.schema.json`, `crates/cli/src/runtime.rs`):** Added matching finite upper bounds for `decay_half_life_days` (`<= 3650`), `demote_after_idle_days` (`<= 3650`), `promote_score_threshold` (`<= 1000000`), and `bm25f_weights.*` (`<= 100`).
- **SpecFold Audit Hygiene (`.spec/`, `README.md`):** Cleared `openitem` and 3 orphan RC change notes (`specfold audit` reduced `15 -> 11` expected root-SoT-governed crate/wrapper gaps) and reconciled `.index-stamp` documentation.

## [1.0.1] - 2026-12-28

Security and stability hardening patch release following the 4-track `v1.0.0` deep audit and multi-round independent Zero-Bug delta verification (`[[change:agy-lazy/20261228083713]]`).

### Security
- **Lua 5.4 Sandbox (`crates/policy-lua/`, `policies/default-pinning.lua`):** Replaced `in_class` scanning with a shared `consume_char_class` helper matching Lua 5.4.7 `lstrlib.c` `classend` (eliminating `[]`/`[^]`/`%f[]` desync bypasses), treated `%bxy` balance matchers as unanchored/unbounded, enforced `allow_caret_anchor = false` for `string.gmatch` across both pattern guards, replaced the `^%s*(.-)%s*$` trim allowlist with two linear passes (`^%s+`, `%s+$`), capped `table.move` ranges with `i128` overflow protection while charging `instructions_used`, and caught `json_to_lua` depth/size overflows inside `try_call`.
- **TOCTOU, Path & Redaction Hardening (`crates/contracts/`, `crates/discovery/`, `crates/registry/`, `crates/telemetry/`):** Added per-arch Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` and Windows `FILE_FLAG_OPEN_REPARSE_POINT` handle checks on health/telemetry locks, telemetry JSONL I/O, and `EmbeddingsPack::from_file`; blocked mixed-slash UNC (`\/`, `/\`), device prefixes, and drive-relative paths in `validate_vault_link_target_path`; fixed non-ASCII UTF-8 slicing panic and multi-URL/escaped-quote/unquoted-scheme/`x-api-key`/`x-auth-token` redaction in `redact_secrets` (including running URL/KV redaction before trailing-colon lookahead).
- **Transport, OAuth & Adapter Isolation (`crates/router/`, `crates/agy-adapter/`):** Enforced `redirect::Policy::none()`, `AGY_LAZY_*` env interpolation denial, case-insensitive workspace scoping, multi-header `WWW-Authenticate` Bearer detection, bounded 1 MiB OAuth reads, concurrent loopback callback with duplicate query rejection, quoted/line-buffered stderr secret redaction, Unix `leader_reaped`/`pgid_to_signal` PID/PGID reuse protection, `draining` pool tracking with `shutdown_graceful`, atomic `prune_plugin` staging, symlink-ancestor re-checks across all vault/link/projection rollbacks, and rollback-error gating before removing manifests.
- **Untrusted Workspace, Self-Upgrade & Installers (`crates/cli/`, `scripts/`, `wrappers/`):** Blocked untrusted workspace `ws_inventory`, server shadowing, `[storage]` overrides, and JSON `null` overlay resets; enforced pre-spawn trust gate in `plugin enable`; hardened `upgrade` with upfront symlink/non-regular `bin_dest` rejection, 2-variant `BinaryRollbackState`, downgrade guard, host-scoped tokens, and surfaced rollback errors; eliminated PowerShell Unicode curly-quote injection via env-passed zip paths and 5-quote escaping; prevented concurrent sidecar clobbering in `installStagedBinary`; and closed the `install.sh` signal/rollback log window.

### Fixed
- Fixed `run_gc --scope global --config-root <dir>` ignoring the override for configured global `output_guard.offload_dir`.
- Fixed Windows `resolve_agy_bin_with_pathext` picking extensionless npm/pnpm POSIX shims ahead of `PATHEXT` `.cmd`/`.exe` wrappers.
- Fixed `runHmrSession` default-parameter TDZ `ReferenceError`, `defaultInventoryPaths` `USERPROFILE`/`HOME` precedence, `failedWorkerFingerprint` path-mismatch backoff, `in_flight` request-ID leak on task panic, `reload_runtime_once` `client_cwd_slot` race, `frontmatter` mid-token quote comment stripping and `\u+123` hex parsing, and `BM25F` `f64` overflow saturation.
- Updated `e2e_cli` fixtures for explicit `--server` non-zero probe failure exit codes and untrusted workspace isolation.

## [1.0.0] - 2026-12-28

First General Availability (GA) release of `antigravity-lazy-hub` (`agy-lazy`). Immutable promotion of verified `v1.0.0-rc.1` (`5c1f5f4`, 8/8 targets + SPDX 2.3 `SBOM.spdx.json` + SLSA provenance + live workstation smoke check) with **zero production code changes**.

### Stability Guarantee
- Activates **strict SemVer 2.0.0 post-1.0 compatibility guarantees** per [[sot:agy-lazy/versioning-and-release]]: `PATCH` for bug/security fixes, `MINOR` for backwards-compatible features, and `MAJOR` for breaking changes.
- Records immutable GA promotion in [[change:agy-lazy/20261228070746]] (backed by [[evidence:agy-lazy/20261228065109]] and [[change:agy-lazy/20261228065109]]).

## [1.0.0-rc.1] - 2026-12-28

Gate 3 GA surface freeze release candidate. Public contracts are frozen for final verification prior to immutable promotion to `v1.0.0`.

### Changed
- **Public Surface Freeze (`[[change:agy-lazy/20261228065109]]`, `[[evidence:agy-lazy/20261228065109]]`):** Froze meta-tool (`lazy_find`, `lazy_inspect`, `lazy_call`), config/telemetry/optimization/snapshot/inventory/audit schemas, CLI commands, `AGY_LAZY_*` error codes, and Lua 5.4 sandbox API.
- **Canonical Human Sign-Off:** Cleared `tags: [ai-drafted]` across all 17 canonical SoTs, ADRs, and plans (`tags: [two-person-pending]` retained on governance SoTs under solo-operator mode). Aligned `[[sot:agy-lazy/versioning-and-release]]` §5 to the 8-target matrix, SPDX 2.3 `SBOM.spdx.json`, and SLSA provenance attestations.
- **Thin Wrapper Retention (`wrappers/node/`):** Retained `@modootoday/agy-lazy` as an active CI-tested zero-dependency ESM thin wrapper, updated its README for all 8 release targets and `AGY_LAZY_BASE_URL`, and documented optional npm OIDC Trusted Publishing.

## [0.4.0] - 2026-12-28

Wave 3 release adding self-upgrade UX, plugin-vs-binary version-skew diagnostics, unified OS home precedence, ARM64/offline/proxy installer parity, and supply-chain hardening (SHA-pinned Actions, SPDX 2.3 SBOM, SLSA provenance).

### Added
- **Self-Upgrade & Version-Skew Diagnostics (`crates/cli/src/upgrade.rs`, `crates/cli/src/commands.rs`, `scripts/agy-lazy-session-hook.mjs`):** Added `agy-lazy upgrade [--version <X.Y.Z>] [--check] [--no-plugin-update] [--base-url <https-url>] [--install-dir] [--plugin-dir]` with HTTPS-only redirect verification, `SHA256SUMS` constant-time checks, archive entry & tar type validation (`--no-same-owner --no-same-permissions`), PowerShell 5.1 fallback, ancestor symlink guards, CSPRNG temp staging, atomic binary swap, and in-place 8-file plugin update (`plugin.json` last). Added `plugin_version_skew` check to `agy-lazy doctor`. Updated `SessionStart` hook to prioritize trusted `v<pluginVersion>` cached binaries and emit a sanitized skew note on mismatch.
- **8-Target Cross-Platform Installers & Loaders (`wrappers/shell/{install.ps1,install.sh}`, `scripts/agy-lazy-mcp.mjs`, `wrappers/node/`):** Expanded release targets to 8 (`aarch64-pc-windows-msvc` and `aarch64-unknown-linux-musl` added). Added `-AddToPath`, `-BaseUrl` (strict `https://` + manual HTTPS-only redirects), `-ArchivePath` + `-Sha256SumsPath` offline install, and `-Proxy` / env proxy fallback to `install.ps1`; added `AGY_LAZY_BASE_URL`, `AGY_LAZY_ARCHIVE_PATH` + `AGY_LAZY_SHA256SUMS_PATH`, and tar type/path preflight to `install.sh`; honored `AGY_LAZY_BASE_URL` and added 2-retry exponential backoff on transient `5xx`/network errors in Node loaders.
- **Supply-Chain Hardening (`.github/workflows/{ci,release}.yml`):** Pinned all 10 GitHub Actions `uses:` entries to full 40-hex commit SHAs; added Node bootstrap/wrapper test suite to CI; expanded `release.yml` to 8 targets; generated SPDX 2.3 `SBOM.spdx.json` (covered by `SHA256SUMS`); and attested release artifacts via `actions/attest-build-provenance`.

### Fixed & Refactored
- **Unified OS Home Precedence & `is_self_server` Dedup (`crates/discovery/src/scanner.rs`, `crates/cli/`):** Consolidated all `HOME`/`USERPROFILE` lookups into `agy_lazy_discovery::resolve_home_dir()` (`USERPROFILE` first on Windows, `HOME` first on Unix) and deduplicated `is_self_server` (also matching `agy-lazy.mjs`).
- **Canon Alignment (`.spec/`):** Updated `[[sot:agy-lazy/versioning-and-release]]`, `[[sot:agy-lazy/agy-adapter-contract]]`, and `[[adr:agy-lazy/20261226190928]]` to reflect the root plugin bundle, 8 targets, SBOM/SLSA provenance, and `agy-lazy upgrade`.

## [0.3.0] - 2026-12-28

Wave 2 architectural release closing the telemetry-to-pinning loop, adding in-process live reload and storage GC, upgrading MCP 2025/2026 protocol & transport reliability, and strengthening search, pinning, and Lua pipelines.

### Added
- **Closed-Loop Telemetry, Storage Lifecycle & `agy-lazy gc` (`crates/contracts/`, `crates/telemetry/`, `crates/agy-adapter/`, `crates/discovery/`, `crates/cli/`, `schemas/config.schema.json`):** Anchored default telemetry globally at `~/.gemini/config/.agy-lazy/telemetry.jsonl` with `--scope global|workspace` on `report`/`optimize`/`gc`; wired `NoopTelemetrySink` when `telemetry.enabled = false`; hydrated `item.search_hits` from telemetry before pinning; added `storage` retention config and `agy-lazy gc [--scope global|workspace] [--dry-run]` (history/orphan `.bak`/refcounted blob GC, scope-isolated symlink-safe offload sweep, orphaned cache & stale health pruning, oversized telemetry compaction); added `telemetry` check to `doctor`; switched `.telemetry.lock` to OS advisory `File::try_lock()`; added lenient JSONL loading and symlink/reparse checks; enabled never-used pinned demotion when `demotion_guard_open`; protected explicit `pinning.pinned` unless `--demote-explicit`.
- **In-Process Live Reload & MCP 2025/2026 (`crates/cli/src/mcp_server.rs`, `crates/router/src/transport.rs`, `scripts/agy-lazy-hmr.mjs`):** Added 2s in-process catalog/config reload sharing a persistent `LazyMcpTransport` (evicting only modified servers while keeping unaffected warm sessions alive); removed `.index-stamp` from HMR `defaultInventoryPaths`; gated `notifications/tools/list_changed` strictly on canonical `tools/list` SHA-256 digest in both `serve` and HMR (failing swap rollback on crash/corrupt stdout during probe); added `protocolVersion` negotiation (`2025-11-25`, `2025-06-18`, `2025-03-26`) + `MCP-Protocol-Version` HTTP header, `notifications/cancelled` abort propagation (race-free `in_flight` insertion), `logging/setLevel`, and `notifications/roots/list_changed`.
- **Layered Config Merge & Full Bounds Validation (`crates/cli/src/runtime.rs`):** Recursively merged trusted workspace overlays over `~/.gemini/config/.agy-lazy/config.{toml,json}`; enforced monotonic protection blocking untrusted overlays from modifying `pinning.excluded`, `lua_policy.enabled`, `adapter.verify_checksums_on_restore`, `adapter.protection`, `mcp_proxy.ignore_servers`, `telemetry.enabled`, or `oauth_broker.enabled`; centralized full `schemas/config.schema.json` bounds, `minLength: 1`, and `uniqueItems: true` validation.
- **Capabilities & `CacheScope` Enforcement (`crates/discovery/`, `crates/agy-adapter/`):** Detected `commands/` (`HasCommands`), `workflows/` (`HasWorkflows`), `.antigravity-plugin/hooks.json`, root `rules.md`, and `.mdc` rules; skipped demoting `trigger: manual`/`glob` rules (`manual` = 0 static bytes); preserved non-UTF-8 rule files and trimmed leading blank lines; expanded `${PLUGIN_ROOT}` in HTTP `headers`; omitted `CacheScope::None`/`Session` tools from persistent disk cache; updated `META_TOOL_OVERHEAD_TOKENS` to `303`.

### Fixed & Improved
- **Search, Pinning & Lua Pipelines (`crates/registry/`, `crates/pinning/`, `crates/policy-lua/`):** Added O(1)-indexed DP Hangul compound splitting (`MAX_COMPOUND_TOKEN_CHARS = 24`, resolving `"파이어베이스배포"`, `"안드로이드프리뷰"`); ran trigram typo rescue per unmatched literal query term (`"firebase deplyo"`); walked `$defs`/`definitions`/bounded `enum` values; added competition-ranked bounded usage boost (`<= 0.0001`); sorted auto-pinning by `(search_hits DESC, estimated_tokens ASC, id ASC)` with server-level eager cost accounting (excluding dynamically policy-excluded siblings); added `call(id, args, opts)` + `try_call(id, args, opts)` with `{ cwd, timeout_ms }` and cooperative cancellation; closed Lua `<literal>-` lazy-quantifier ReDoS bypass (`plain = true`/`%-` allowed); amortized `gc_collect()`.
- **Transport Reliability & Telemetry Accuracy (`crates/router/`):** Fixed `lazy_find` telemetry to record serialized hit tokens instead of full bodies; unified all crates on `agy_lazy_contracts::estimate_tokens_conservative`; added runtime `${ENV_VAR}` interpolation on trusted non-workspace servers; enforced OAuth fail-closed + single reactive 401 refresh-retry; attached bounded 4 KiB `stderr` ring buffer + `try_wait()` exit status and evicted dead warm sessions; guarded `shutdown_idle()` with `in_flight` counter; pruned idle `spawn_locks`; added Windows/Unix process-tree cleanup on `StdioSession::shutdown()`.

## [0.2.0] - 2026-12-28

Wave 1 architectural release restoring full vaulted skill fidelity, rich MCP media and error propagation, atomic OS-locked adapter operations, SoT-aligned indexing, and workspace/loader trust boundaries.

### Added
- **Skill Companion Resources & Executable-Skill Protection (`crates/contracts/`, `crates/discovery/`, `crates/router/`, `crates/cli/`, `schemas/meta-tools.schema.json`, `schemas/config.schema.json`):** Indexed all non-`SKILL.md` companion files (`references/*`, `flows/*`, `assets/*`, etc.) recursively; added `lazy_inspect.resource` (`--resource` CLI flag; `1,059` bytes / `303` conservative tokens, strictly `< 400`) and MCP `resources/list` + `resources/read` (`agy-lazy://skill/<id>/<rel_path>`) backed by SHA-256-verified `vault/blobs/<sha256>` (with exact basename validation, `PinTier::Excluded` blocking, 4 MiB bounded reads, and symlink/reparse guards). Added `adapter.protection.protect_executable_skills` (default `true`) to keep skills containing executable scripts (`scripts/` or `.py`/`.sh`/`.ps1`/`.cmd`/`.bat`/`.mjs`/`.js`/`.ts`/`.rb`/`.exe`) unvaulted on disk.
- **Workspace Trust Gate (`crates/cli/src/trust.rs`, `crates/cli/src/runtime.rs`, `crates/cli/src/main.rs`):** Added `agy-lazy trust [--revoke] [--list]` storing canonical trusted paths in `~/.gemini/config/.agy-lazy/trusted-workspaces.json` (overridable via `AGY_LAZY_TRUST_FILE`). Untrusted workspaces allow safe `.agents/skills/*/SKILL.md` discovery only, skip workspace-sourced MCP servers, reject `extra_mcp_configs`/`extra_skill_dirs`/`lua_policy.script_path`, confine `offload_dir`/`telemetry.log_path`/`retrieval.embeddings_path`/`adapter.snapshot_dir` (against both `<workspace>` and `<workspace>/.agents`) using symlink/reparse ancestor checks, and decouple trust from `--config <ws>/...`. Workspace-sourced stdio MCP spawns clear inherited parent secrets (`env_clear()` + safe OS baseline allowlist + explicit server `env`).
- **OS Advisory File Locking (`crates/agy-adapter/src/lock.rs`, `crates/router/src/oauth.rs`):** Serialized `sync`/`restore`/`restore_snapshot`/`prune_plugin` via pure-std `File::try_lock()` `.snapshot.lock` and cross-process OAuth token refreshes via `File::try_lock()` `.{server}.refresh.lock` (symlink/reparse + Unix `dev`/`ino` checks, zero TOCTOU stale-lock theft races, fresh disk token re-read, and `invalid_grant` revocation preserving freshly rotated tokens).

### Fixed & Security
- **Downstream `isError: true` & Rich MCP Content / `_meta.ui` Preservation (`crates/router/src/{transport,output_guard,dispatcher}.rs`, `crates/cli/src/mcp_server.rs`):** Propagated downstream `isError: true` as `ok: false`, `AGY_LAZY_ROUTER_TOOL_ERROR` (`retryable: false`), and telemetry `ok: false`. Preserved `image`, `audio`, `resource`, `resource_link`, and object `_meta` verbatim through `OutputGuard::apply_mcp_result`, lifting non-text blocks and `_meta` onto the outer MCP `CallToolResult` without duplicating base64 payloads.
- **Adapter Integrity, Refcounted Blob GC, Windows Junctions & Scope Isolation (`crates/agy-adapter/src/{adapter,vault,integrity,projection}.rs`, `crates/discovery/src/{manifest,capabilities,scanner}.rs`, `crates/cli/src/commands.rs`):** Stopped deleting `vault/` before link restore and added refcounted `gc_unreferenced_blobs` preserving `history/*.snapshot.json` blobs; hardened `sync` rollback (retaining `ActiveResyncState` bytes and matching `ErrorKind::NotFound`); enforced `vault_rel_path == vault/blobs/<sha256>`, `inventory.scope == self.scope`, and `plugins/agy-lazy` enabled check before omitting root `meta_server`; fixed Windows NTFS junction duplicate discovery, locale-independent hex reparse tags (`0xa0000003`/`0xa000000c`), `target_is_dir` for dangling symlinks, and `mklink /J` target validation; fixed `skills.json`/`plugins.json` `entries[].include_only`/`disabled_paths` round-trip; isolated `build_projection_plan` by scope; shared `protected_plugin_blocklist_from_eval` between `sync --index` (`would_proxy_servers` only, matching active SoTs) and `build_projection_plan`.
- **Adaptive & Accurate `catalog-index.md` (`crates/agy-adapter/src/{adapter,projection}.rs`):** Listed strictly truly proxied, non-kept, non-whitelisted MCP servers (including proxied MCPs owned by protected plugins via effective `disable_plugins`) and hidden/lazy/vaulted skills using multi-pass adaptive preview sizing (`6 -> 4 -> 3 -> 2 -> 1 -> 0`) within 2,200 chars so late-alphabet sources are not silently dropped.
- **JS Loader / HMR / SessionStart Hook / Installer Integrity (`scripts/agy-lazy-{mcp,hmr,session-hook}.mjs`, `wrappers/node/bin/agy-lazy.mjs`, `wrappers/shell/install.sh`):** Added atomic `<dest>.sha256` sidecar verification with `lstat` symlink/non-file/POSIX `0o022` checks across `ensureBinary` and `findCachedLauncherBinary`; failed closed when `plugin.json` version is unreadable; checked `loadHmrModule` realpath containment inside `PLUGIN_ROOT/scripts/`; replaced predictable PID temp names with CSPRNG / `mktemp`; added `--proto-redir '=https'` to `curl` in `install.sh`.

## [0.1.2] - 2026-12-28

Security and polish patch closing all 6 findings from the independent `v0.1.1` delta audit.

### Security & Fixed
- **Strict `file://` URI Parsing (`crates/cli/src/mcp_server.rs`):** Rejected non-local authorities, query/fragment components, percent-encoded or raw control characters, UNC/double-slash prefixes (blocking outbound Windows SMB/NTLM probes), non-disk Windows prefixes, and `..` traversal before touching the filesystem in `decode_file_uri_to_dir`.
- **Workspace Exclusion Parity (`crates/cli/src/runtime.rs`):** Applied `is_usable_default_workspace` in both `AppRuntime::load_with_overrides` and `set_client_workspace_cwd`, normalizing `\\?\` / case / trailing separators and matching exact `plugins/agy-lazy` path components (allowing sibling repos like `plugins/agy-lazy-fork`).
- **Control-Char Validation, Reparse Guard & Pool Key (`crates/router/src/dispatcher.rs`, `crates/agy-adapter/src/adapter.rs`, `crates/router/src/transport.rs`):** Validated raw `cwd` bytes before trimming; checked Windows `FILE_ATTRIBUTE_REPARSE_POINT` before writing `catalog-index.md` and used `entries.len()` for backup naming; switched `pool_key_for` separator from `@` to `\0`.

## [0.1.1] - 2026-12-28

Patch release closing the three real-world natural-language recall and MCP execution gaps uncovered during live `v0.1.0` testing.

### Added
- **Expanded KR/EN Synonyms & Korean Josa Stripping (`crates/registry/src/synonyms.rs`):** Expanded from 16 to 34 strictly pairwise-disjoint domain clusters (`android`, `preview`, `firebase`, `cloudflare`, `video`, `image`, `audio`, `generate`, `media`, `react`, `performance`, `debug`, `security`, `cloud`, `ai`, `app`, `stack`, `stitch`) and added trailing Korean particle (josa) stripping so pure Korean requests (`"파이어베이스 배포 설정"`, `"안드로이드 앱 빌드 프리뷰"`, `"영상 이미지 생성 미디어"`) rank the right skills #1.
- **Workspace `cwd` Support for Stdio MCP Servers (`crates/contracts/`, `schemas/meta-tools.schema.json`, `crates/router/`, `crates/cli/`):** Added optional `cwd` to `lazy_call` (`LazyCallInput`, `--cwd` CLI flag), `McpTransportPort::call_tool`, and `PipelineRunner::run_pipeline`; added `default_cwd` auto-detection from MCP `initialize` `rootUri`/`workspaceFolders[0].uri` (excluding bare home and `plugins/agy-lazy`); isolated stdio worker pools per normalized `cwd` so repo-scoped servers like `arks` execute reliably (`1,030` bytes / `295` conservative tokens, still `< 400`).
- **Auto-Synced Compact Catalog Map & Recall Rule (`crates/agy-adapter/src/projection.rs`, `crates/agy-adapter/src/adapter.rs`, `rules/AGENTS.md`):** Generated `plugins/agy-lazy/rules/catalog-index.md` (`trigger: always_on`, hard-capped `<= 2,200 chars`) during global `sync` and removed cleanly by `restore`; strengthened `rules/AGENTS.md` to call `lazy_find` with English keywords before handling matching domains and pass workspace `cwd` for repo-scoped tools.

## [0.1.0] - 2026-12-28

First stable pre-1.0 release (**immutable promotion of verified `v0.1.0-rc.16`**, zero functional code changes) per [[sot:agy-lazy/versioning-and-release]].

### Highlights
- **Hybrid Lazy-Loading Core & 3 Unified Meta-Tools:** Bounded-context Rust workspace (`#![forbid(unsafe_code)]`, `#![deny(warnings, dead_code, unused_imports, deprecated)]`) exposing `lazy_find`, `lazy_inspect`, and `lazy_call` within `< 400` static prompt tokens (`288` live), backed by `BM25F` + TDWA 256-dim dense vectors + `RRF (k=60)`, `OutputGuard`, and sandboxed Lua 5.4 `pipeline` execution.
- **Non-Destructive Antigravity Adapter & Content-Addressed Snapshots:** `SNAPSHOT_MANIFEST_VERSION = 2` with pure `vault/blobs/<sha256>` storage (Zero-Legacy verified), timestamped history restore (`restore --list` / `restore --snapshot <id>`), surgical sub-plugin skill vaulting, reversible `trigger: model_decision` plugin rule demotion (`AGENTS.md`/`GEMINI.md` exempted), verified-indexable sub-plugin MCP proxying, and official marketplace protection.
- **3-Layer Zero-Drop HMR MCP Launcher:** Keeps Antigravity's stdio pipe open across binary upgrades, plugin updates, `inventory.json` / `.index-stamp` changes, and self-reloading HMR updates with drain-time `initialize` queuing, post-swap respawn recovery, duplicate response suppression, and manual HTTPS redirect verification.
- **Symmetric `agy-lazy plugin` CLI & Read-Only `SessionStart` Drift Hook:** Mirrors `agy plugin` (`install`, `uninstall`, `list`, `enable`, `disable`, `import`, `validate`, `status`) with strict arg-injection guards, one-step absorption, self-plugin protections, and a fail-open `SessionStart` hook supporting native-first Windows `.exe`/`.cmd` (`ComSpec /d /s /c`) and 2-level SemVer-sorted multi-OS launcher caches.
- **OAuth 2.1 + PKCE Broker, Telemetry & Audit:** Pure-Rust OAuth 2.1 + PKCE (`S256`) broker, scope-partitioned `SchemaCache` v2 with persistent circuit breaking, Exponential-Decay LFU `optimize`, and `audit` per-turn prompt / KV-Cache token accounting.

### Verification (Promoted from `v0.1.0-rc.16`)
- `specfold --no-local check` & `specfold check --guards`: `0 error(s), 0 warning(s)` (34/34 docs)
- Draft 2020-12 JSON Schemas: `7/7 OK`
- `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`: `212 passed, 0 failed`
- `node --test tests/plugin-bootstrap.test.mjs wrappers/node/test/wrapper.test.mjs`: `43/43 pass`
- Independent `RC16 Delta Verifier` (`pro`): `VERDICT: PASS` (`FINDINGS: NONE`)
- Live workstation verification: `blobs=429, non_blobs=0`, `doctor --scope global` (`ok: true`), `plugin status --scope global` (`has_drift: false`), `SessionStart` hook (`{}`, `exit=0`).

## [0.1.0-rc.16] - 2026-12-28

Sixteenth prerelease candidate closing every finding from the `v0.1.0-rc.15` independent delta audit ahead of immutable promotion to `v0.1.0`.

### Fixed
- **Strict Zero-Legacy Blob Hydration (`crates/cli/src/runtime.rs`):** Enforced normalized `vault/blobs/` prefix inside `resolve_vault_file` so `hydrate_vaulted_skills` matches `integrity.rs` and never hydrates pre-rc.9 `vault/<src_rel>` paths.
- **Metadata Merge, Case Sensitivity & Input Polish (`crates/cli/src/plugin_cmd.rs`, `crates/discovery/src/capabilities.rs`, `crates/discovery/src/scanner.rs`, `README.md`):** Made `external_meta` merging non-destructive under `official_marketplace_policy = "all"` (preserving local non-`None` fields and handling case-variant keys on Windows/macOS); scoped ASCII lowercase plugin-name matching strictly to Windows/macOS via `plugin_name_key` (preserving Linux case sensitivity); rejected all ASCII control chars (`< 0x20` and `0x7f`) in `validate_plugin_target_arg`; handled comment-only values and YAML escaped `''` in `strip_yaml_value`; removed unreachable dead flat-root check in `run_plugin_status_fast`; updated `plugin status` doc comments accurately.

## [0.1.0-rc.15] - 2026-12-28

Fifteenth prerelease candidate resolving every HIGH, MEDIUM, LOW, and documentation finding from the final pre-GA audit ahead of immutable promotion to `v0.1.0`.

### Fixed
- **Windows `SessionStart` Hook & Multi-OS Launcher Cache (`scripts/agy-lazy-session-hook.mjs`):** Resolved native `.exe` ahead of `.cmd`/`.bat` shims, handled Windows `.cmd`/`.bat` via `ComSpec /d /s /c` with `windowsVerbatimArguments: true` and metacharacter rejection (fixing Node >= 20.12 CVE-2024-27980 `EINVAL` failure), fixed 2-level `<cacheRoot>/<tag>/<target>/<exe>` lookup and macOS `~/Library/Caches/agy-lazy` path, added descending SemVer sorting (`v0.1.0 > v0.1.0-rc.14 > v0.1.0-rc.9`), and stripped BiDi/zero-width/markdown-link characters in `sanitizeDetail`.
- **HMR `handleUnexpectedExit` Respawn Race (`scripts/agy-lazy-hmr.mjs`):** Added the post-swap `activeState.retired || activeState.exitHandled` respawn guard inside `handleUnexpectedExit`'s `finally` block and gated the `"hot-swapped"` log line on live worker state.
- **Discovery & Protection Parity (`crates/discovery/src/capabilities.rs`, `crates/discovery/src/lib.rs`, `crates/discovery/src/scanner.rs`):** Exported `strip_partial_auth_overlay_entries_json`, respected `AGY_BIN` in `load_agy_plugin_metadata`, detected `.antigravity-plugin/{auth,remote_auth}.json` and inline `plugin.json` `mcpServers` inside `scan_plugin_capabilities`, and normalized `config_disabled`/`excluded`/`external_meta` lookups case-insensitively on Windows/macOS.
- **Symmetric `agy-lazy plugin` Hardening (`crates/cli/src/plugin_cmd.rs`):** Rejected empty, control-char, and `-`-prefixed positional targets across all 6 `agy plugin` forwarding subcommands, extracted safe leaf names for path/URL uninstall pruning, matched `sync`/`dry_run_sync` pinning and direct-skill vault rules exactly, recorded `"disabled": true` servers in `auth_protected`, scanned local `plugins.json`/`config.json` marketplace metadata (falling back to `agy plugin list --json` only under `official_marketplace_policy = "all"` when local metadata is missing), scoped `open_circuits` to the active cache dir, tightened YAML top-level `name:` parsing with inline comment stripping, and aligned `ignore_servers` and `run_plugin_list` case handling.
- **Zero-Legacy Vault Hydration & Integrity (`crates/cli/src/runtime.rs`, `crates/agy-adapter/src/integrity.rs`, `crates/agy-adapter/src/adapter.rs`, `crates/router/src/transport.rs`):** Removed pre-rc.9 legacy `vault/<src_rel>` directory hydration fallback and `resolve_vault_skill_dir`; enforced content-addressed `vault/blobs/` paths in `integrity.rs`; preserved sibling keys when pruning `enabled: false` across case-variant entries in `adapter.rs`; closed the concurrent `pending_spawns` read window before `shutdown_idle()` in `transport.rs`.

### Documentation
- Synced `SOT_INDEX.md` (added ADR-008, ADR-009, `schemas/audit-report.schema.json`, and all evidence/change entries), `.spec/sot/agy-adapter-contract.sot.md` (8 bundled runtime plugin files including `hooks.json` and `scripts/agy-lazy-session-hook.mjs`), and `README.md`.

## [0.1.0-rc.14] - 2026-12-28

Fourteenth prerelease candidate rewriting `plugin status` to a true zero-spawn, zero-hydration fast path (`< 100ms` vs `11.3s`) and resolving all findings from the final pre-GA delta audit.

### Fixed
- **Zero-Spawn Fast `plugin status` (`crates/cli/src/plugin_cmd.rs`, `crates/cli/src/main.rs`):** Removed `AppRuntime::load` (vault blob hydration, BM25F/TDWA vectors, Lua VM) and `agy plugin list --json` (`9.7s`) from `plugin status` and `plugin list`'s drift check; fixed server-name vs plugin-name key mismatch in `new_proxy_plugin_mcp_servers` / `unabsorbed_plugins`; respected pinned skills and servers to eliminate pre-sync false drift.
- **`plugin uninstall` Ghost State Pruning (`crates/agy-adapter/src/adapter.rs`, `crates/cli/src/plugin_cmd.rs`):** Added `AntigravityAdapter::prune_plugin` so uninstalling an absorbed plugin removes its `entries`, `vault_entries`, `vaulted_skills`, `servers`, `skills`, `disabled_plugins`, and `config.json` disable flag while preserving `history/` and `vault/blobs/`.
- **Self-Plugin & Async Plugin CLI Fixes (`crates/cli/src/plugin_cmd.rs`):** Enforced `is_self_plugin_target` in `plugin disable` (blocking path/URL forms), switched `absorb_after_plugin_change` / `run_plugin_import` to pure `async fn`, and surfaced `failed_servers` in `plugin install` / `import` JSON output.
- **Multi-File Capability Scan (`crates/discovery/src/capabilities.rs`, `crates/discovery/src/scanner.rs`):** Scanned all 4 `PLUGIN_MCP_CONFIG_CANDIDATES` in `scan_plugin_capabilities` with shared `strip_partial_auth_overlay_entries_json` helper so `oauth_managed_servers` and `mcp_server_count` cover `.antigravity-plugin/mcp_config.json`, `mcp.json`, and `com.google.antigravity/mcp_config.json`.
- **HMR Post-Swap Crash Recovery, Hook Hardening & Pool Guard (`scripts/agy-lazy-hmr.mjs`, `scripts/agy-lazy-session-hook.mjs`, `crates/router/src/transport.rs`):** Respawned `newState` if it crashes during post-swap cleanup and suppressed stale `list_changed` notifications; added `realpathSync` `isMain`, control-char/backtick sanitization, full drift fallback summary, Windows `.cmd`/`.bat` + launcher cache fallback, and stdout `EPIPE` guard in `agy-lazy-session-hook.mjs`; dropped `_pending_guard` immediately after `pool.insert` while holding the pool mutex.

## [0.1.0-rc.13] - 2026-12-28

Thirteenth prerelease candidate fixing an open-stdin event-loop hang in the `SessionStart` drift hook discovered during live workstation verification.

### Fixed
- **`SessionStart` Hook Open-Stdin Exit (`scripts/agy-lazy-session-hook.mjs`):** Called `process.stdin.unref()` after starting non-blocking drain and exited cleanly in the `process.stdout.write` callback so an open stdin pipe never holds the Node.js event loop alive after emitting `{}` or `injectSteps`.

## [0.1.0-rc.12] - 2026-12-27

Twelfth prerelease candidate adding a symmetric `agy-lazy plugin` CLI surface mirroring `agy plugin` with one-step absorption and a strictly read-only `SessionStart` drift notification hook.

### Added
- **Symmetric `agy-lazy plugin` CLI (`crates/cli/src/plugin_cmd.rs`):**
  - Added `install`, `uninstall`, `list`, `enable`, `disable`, `import`, `validate`, and `status` mirroring `agy plugin`.
  - `install` / `import` absorb newly installed plugins in one step via `index` + `sync` (opt-out with `--no-sync` / `--no-index`); `uninstall` / `disable` enforce self-plugin safety guards (`PolicyDenied` on active snapshot unless `--force` / refusing to disable `agy-lazy`); `list --json` classifies each plugin's `agy_lazy_state` (`self`, `absorbed_disabled`, `absorbed_surgical`, `protected`, `unabsorbed`, `user_disabled`).
  - `status` performs a zero-mutation, zero-spawn exact drift check against live configs, `inventory.json`, and circuit-breaker state with zero false positives on already-synced environments.
- **Read-Only `SessionStart` Drift Hook (`hooks.json`, `scripts/agy-lazy-session-hook.mjs`):**
  - Runs once at session startup with zero npm dependencies and strict fail-open semantics (`{}` on clean state, timeout, missing binary, or error).
  - Emits Antigravity `injectSteps` (`systemMessage` + inline `metadata.user_markdown`) only when unabsorbed external plugins/skills/MCP servers are detected, instructing on-demand absorption when the user asks instead of mutating disk automatically.
  - Bundled in `release.yml`, `install.ps1`, and `install.sh` in-place plugin updates (keeping `.antigravity-plugin/plugin.json` written last for HMR).

## [0.1.0-rc.11] - 2026-12-27

Eleventh prerelease candidate hardening the 3-layer HMR MCP loader, HTTPS bootstrapper/installers, `inventory.schema.json`, release workflow preflight, and version SSOT across the workspace.

### Fixed
- **HMR Zero-Drop & Lifecycle Hardening (`scripts/agy-lazy-hmr.mjs`, `scripts/agy-lazy-mcp.mjs`):**
  - Forwarded `initialize` requests arriving during drain through `pendingQueue` without overwriting pre-drain `cachedInitializeFrame` / `cachedInitializeId` (and updated `cachedInitializeFrame` / `cachedInitializeId` only for non-null `id` frames on flush), preventing swallowed client `initialize` replies and notification ID desync.
  - Marked `workerState.retired = true` on `onExit` / `onError` during `swapping` or `reloadingHmr`, and respawned via `handleUnexpectedExit(oldState, null, null)` in `performHotSwap`'s `finally` when rollback lands on an exited worker instead of writing to a dead stdin pipe.
  - Added a bounded `suppressedFailedIds` (`4096` cap, preserved across HMR handoff and cleared on ID reuse) to drop late duplicate JSON-RPC responses after drain-timeout `-32000` errors.
  - Paused child `stdout` before removing the handshake data listener in `replayHandshake`, and drained `bufferedLines` before `attachActiveStdout` (`resume()`) on swap/respawn.
  - Passed injected `platform` to `stopChildGracefully` and increased the Windows `taskkill` tree-termination fallback wait to `1500ms` with `clearTimeout` cleanup.
  - Wrapped `runHmrSession` in `runFixedLoader` with `try/catch` + live child tracking so unexpected throws terminate leaked worker processes before rethrowing, and capped `createPersistentLineBus` / `createNdjsonSplitter` lines at `16 MiB` using UTF-8 `Buffer.byteLength`.
- **HTTPS Redirect & Installer Hardening (`scripts/agy-lazy-mcp.mjs`, `wrappers/node/bin/agy-lazy.mjs`, `wrappers/shell/install.sh`):**
  - Replaced `redirect: "follow"` with a manual redirect loop (`redirect: "manual"`, max 10 hops) validating `https:` on every hop, cancelling response bodies on redirect/error paths, sharing an `AbortController` across checksum and archive downloads (30s timeout), and setting `windowsHide: true` on archive extraction commands.
  - Required `--https-only` support when `install.sh` falls back to `wget` (failing closed otherwise), used POSIX/BusyBox-portable `awk` digest validation (`length($1) != 64 || tolower($1) !~ /^[0-9a-f]+$/`), split `HUP` and `TERM` signal traps, and guarded `"${PATH:-}:"` under `set -u`.
- **Schema & Release CI Hygiene (`schemas/inventory.schema.json`, `.github/workflows/release.yml`):**
  - Allowed `["string", "null"]` for `vaultedLinkEntry.backed_up_at` in `schemas/inventory.schema.json`.
  - Used `grep -Fq "## [${tag_version}]"` for fixed-string changelog matching and ensured `chmod +x "$bin_path"` on fallback `specfold` downloads in `.github/workflows/release.yml`.

### Changed
- **Documentation & Version SSOT:** updated `README.md` highlights to `v0.1.0-rc.11` and bumped `Cargo.toml`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.11`.

## [0.1.0-rc.10] - 2026-12-27

Tenth prerelease candidate implementing [[adr:agy-lazy/20261227074000]]: reversible surgical plugin rule demotion to Antigravity's native `trigger: model_decision` progressive disclosure and verified-indexable sub-plugin MCP proxying ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]]).

### Added
- **Surgical Plugin Rule Demotion (`adapter.protection.demote_plugin_rules`, `demote_plugin_rules_exclude`):** reversibly converts non-junction, non-`"agy-lazy"`, enabled plugin `rules/*.md` files from `trigger: always_on` (or implicit frontmatter-less always-on) to `trigger: model_decision`, backing up every original file in `snapshot.json` `entries[]` with SHA-256 verification and rendering idempotently from preserved baseline bytes.
- **Verified-Indexable Sub-Plugin MCP Proxying (`adapter.protection.proxy_plugin_mcp_servers`, `proxy_plugin_mcp_exclude`):** keeps protected plugins enabled while reversibly removing non-whitelisted, non-`"agy-lazy"`, non-junction, non-`auth.json` plugin MCP servers from `plugins/<P>/mcp_config.json` only when `>= 1` verified tool is cached in `SchemaCache`, serving them through `agy-lazy_hub` while keeping OAuth/unindexed servers native.
- **Conditional Rule Audit Accounting:** upgraded `measure_plugin_rules_bytes` and `agy-lazy audit` to score `trigger: model_decision` rules at their real 1-line conditional pointer byte cost and compute `before_rules_tokens` from snapshot backups when present.
- **Regression Coverage:** added `rc10_conditional_rules_and_verified_subplugin_mcp_targets`, `demote_plugin_rules_and_proxy_plugin_mcp_round_trip_is_idempotent_and_restores_bit_for_bit`, and `e2e_rc10_rule_demotion_subplugin_mcp_proxy_audit_and_restore`.

### Changed
- **Version SSOT:** bumped `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.10`.

## [0.1.0-rc.9] - 2026-12-27

Ninth prerelease candidate resolving Critical/High/Medium findings from a full multi-crate and live-runtime adversarial audit across snapshot/vault safety, prompt/KV-cache audit accuracy, router/OAuth/Lua sandboxing, `doctor` integrity verification, HMR zero-drop lifecycle handling, installers, and release preflight.

### Fixed
- **Snapshot v2, Content-Addressed Vault & Discovery Safety (Track A):**
  - Stored newly vaulted files under immutable content-addressed `vault/blobs/<sha256>` (preserving older checkpoint integrity on re-sync while retaining legacy `vault/<rel_path>` read compatibility).
  - Merged active `snapshot.json` vault entries/links when restoring an older history snapshot so files vaulted in later checkpoints are never permanently deleted.
  - Replaced lowercase-only map keys with platform-aware `path_map_key()`, keyed `vaulted_skills` by `source_rel_path`, rejected `vault_links`/`vault_entries` prefix collisions, added `verify_no_symlink_ancestors()` checks across sync/restore, validated manifests/inventory before writing backups/vault, and added best-effort rollback + accurate `source_rel_path` error reporting in `remove_vaulted_originals`.
  - Fixed `validate_snapshot_id` 18-byte OOB panic (`crates/contracts`), case-insensitive `"agy-lazy"` self-plugin guards, frontmatter `name` matching (with inline `# comment` stripping) in `is_plugin_skill_pinned`, junction/symlink warnings in `preview_plugin_skill_targets`, and pre-vault flat-root `skills/SKILL.md` discovery in `scanner.rs`/`capabilities.rs`.
- **Audit Accuracy, Hydration, Router, Lua Sandbox & Doctor (Track B):**
  - Hydrated `inventory.vaulted_links` from verified target paths alongside content-addressed `vault/blobs/<sha256>` (via `snapshot.json`) and preserved `vaulted_links`/`disabled_plugins` in `merge_inventories`.
  - Counted active plugin `mcp_config.json` servers in `agy-lazy audit`'s `after_per_turn.mcp_schema_tokens`, included `vaulted_links` in vaulted IDs, merged `inv.skills` with live `app.skills`, respected `is_plugin_manifest_disabled`, and warned on unindexed servers and skipped junction plugins.
  - Redacted credentials (`Bearer`/`Basic`, URL userinfo, API keys/tokens, `sk-`/`ghp_`/`gho_`/`AIza`/`xoxb-`) and added `sync_all()`, temp cleanup, and clock-rollback guards in `.server-health.json` (`ServerHealthStore`).
  - Made `sync --index` probe all active non-self servers consistently with standalone `agy-lazy index` and respect `--config-root` overrides.
  - Fixed `parse_www_authenticate` UTF-8 slicing panic, evicted `StdioSession` on both `RouterTimeout` and `RouterTransportError`, added unified `Instant` deadline + incremental SSE chunk reading + HTTP 404 session clearing + error-body truncation + `pending_spawns` concurrency guard in `transport.rs`, and fixed `PinTier::Excluded` pagination counts in `dispatcher.rs`.
  - Added `rawset` to `FORBIDDEN_GLOBALS`, guarded C-side Lua `string.{find,match,gmatch,gsub}` against ReDoS (allowing anchored `^%s*(.-)%s*$`), wrapped pipeline `spawn_blocking` in outer `tokio::time::timeout`, and validated finite non-negative `retrieval.bm25f_weights`.
  - Added `--scope` and read-only SHA-256 `snapshot_integrity` verification (plus `custom_meta_limit` enforcement) to `agy-lazy doctor`.
- **HMR Loader, Installers & Release Hygiene (Track C):**
  - Paused child `stdout` before `removeListener("data")` (and resumed after `on("data")`) during HMR reload, emitted `-32000` JSON-RPC errors and cleared `inFlightIds` on drain timeout or exit, prevented duplicate `initialize` replay during drain, avoided freezing fingerprints on rollback, added 16 MiB NDJSON line cap, checked pre-exited child state, escalated `stopChildGracefully` to `SIGKILL`/`taskkill /T /F`, cleaned up `activeChild` on loader throws, and added `AbortSignal.timeout(30_000)` + post-redirect `https:` validation + safe `Promise.allSettled` cleanup to `fetch` downloads.
  - Upgraded `wrappers/shell/install.ps1` (TLS 1.2 guard, rollback-covered staging, atomic temp+move plugin updates, normalized `PATH` check), `wrappers/shell/install.sh` (non-zero signal exit, `tmp_plugin` trap cleanup, strict 2-column 64-hex `SHA256SUMS` check, `+x` preserved on `scripts/*.mjs`, `curl --proto '=https'` timeouts), `.github/workflows/release.yml` (preflight version check extended to `install.ps1`/`install.sh`), and added `.gitattributes` (`*.sh text eol=lf`).

### Changed
- **Version SSOT:** bumped `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.9`.

## [0.1.0-rc.8] - 2026-12-27

Eighth prerelease candidate implementing [[adr:agy-lazy/20261227062117]]: surgical sub-plugin skill vaulting (preserving enabled plugins' auth, hooks, rules, agents, and OAuth MCP), real per-turn Antigravity prompt & KV-Cache cost auditing (`agy-lazy audit`), and persistent downstream MCP indexing circuit breaking ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]]).

### Added
- **Sub-Plugin Surgical Skill Vaulting (`adapter.protection.vault_plugin_skills`, `vault_plugin_skills_exclude`):** keeps protected plugins enabled while reversibly vaulting non-pinned skills under `plugins/<P>/skills/` (nested and flat-root layouts) into `<snapshot_dir>/vault/` with SHA-256 verification and `SNAPSHOT_MANIFEST_VERSION = 2` history; hydrates vaulted plugin skills under canonical `skill:<plugin>:<name>` IDs.
- **Real Prompt & KV-Cache Auditor (`agy-lazy audit`, `schemas/audit-report.schema.json`):** measures true per-turn Antigravity system-prompt tokens (skill index lines, full `rules/*.md`, MCP JSON schemas, meta-tools), computes multi-turn KV-Cache effective token savings, and ranks `top_remaining_hogs` plus `unhealthy_servers`.
- **Persistent Indexing Circuit Breaker (`mcp_proxy.{ignore_servers, circuit_breaker_threshold, circuit_breaker_cooldown_sec}`):** persists secret-free failure counts in `<cache_dir>/.server-health.json`, opens the circuit after `2` consecutive failures for `1800s` (`skipped_circuit_open`, bypassed by `--force`), supports explicit `ignore_servers` (`skipped_ignored`), and surfaces open circuits in `agy-lazy doctor`.
- **Regression Coverage:** added `audit_report_matches_draft_2020_12_schema`, `kv_cache_math_and_hog_ranking_are_deterministic`, `server_health_store_tracks_failures_opens_circuit_expires_and_resets`, `discover_plugin_skill_vault_targets_handles_nested_and_flat_root_and_exclusions`, `subplugin_skill_vaulting_keeps_plugin_enabled_and_restores_bit_for_bit`, `e2e_rc8_subplugin_skill_vault_audit_and_restore`, and `e2e_rc8_index_circuit_breaker_opens_and_force_resets` (`20/20` E2E suites).

### Changed
- **Version SSOT:** bumped `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.8`.

## [0.1.0-rc.7] - 2026-12-27

Seventh prerelease candidate fixing global `SchemaCache` routing so `global`-scoped MCP tool schemas are shared across all workspaces and live `agy-lazy serve` sessions regardless of `cwd`, and adding `.index-stamp` polling for zero-`fs.watch` live HMR reloads after `index` / `sync --index` ([[sot:agy-lazy/agy-adapter-contract]]).

### Fixed
- **Scope-Partitioned Global `SchemaCache` (`crates/discovery`, `crates/cli`):** `global`-scoped MCP servers (`source == "global"` or `global:*`) now read and write `~/.gemini/config/.agy-lazy/cache/` exclusively (never `<workspace>/.agy-lazy/cache/`), ensuring tools indexed from any repo are immediately visible to Antigravity's global `agy-lazy serve` (`cwd = $HOME`). `workspace` and `extra` servers continue using `<workspace>/.agy-lazy/cache/`.

### Added
- **HMR `.index-stamp` Auto-Reload (`crates/discovery`, `scripts/agy-lazy-hmr.mjs`):** `SchemaCache::store_scoped` atomically updates `<cache_dir>/.index-stamp`, and `defaultInventoryPaths()` polls both global and workspace `.index-stamp` files alongside `inventory.json` (zero `fs.watch` handles) so `index` and `sync --index` hot-reload the running MCP worker automatically.
- **Regression Coverage:** added `scope_partitioned_cache_isolates_global_and_workspace_and_writes_index_stamp`, `e2e_rc7_global_index_visible_from_different_workspace` (`18/18` E2E suites), and HMR `.index-stamp` fingerprint/path assertions (`30/30` Node.js tests).

### Changed
- **Version SSOT:** bumped `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.7`.

## [0.1.0-rc.6] - 2026-12-27

Sixth prerelease candidate introducing `SNAPSHOT_MANIFEST_VERSION = 2` with UTC backup timestamps (`snapshot_id`, `created_at`, `updated_at`, per-entry `backed_up_at`), immutable `<snapshot_dir>/history/` archives with point-in-time `restore --list` / `restore --snapshot <id>`, idempotent re-sync (preserving original pre-first-sync `.bak` files and unioning vaulted skills/links), and release-bundled in-place live plugin updates for zero-restart HMR ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261227043001]]).

### Added
- **Timestamped Immutable Backup History & Point-in-Time Restore (`schemas/snapshot.schema.json`, `crates/contracts`, `crates/agy-adapter`, `crates/cli`):** bumped `SNAPSHOT_MANIFEST_VERSION` `1 -> 2` with `snapshot_id` (`YYYYMMDDTHHMMSSmmmZ[-NN]`), `created_at`, `updated_at`, and per-entry `backed_up_at` across `entries[]`, `vault_entries[]`, and `vault_links[]` (optional on `inventory.json` `vaulted_links[]`). Writes immutable timestamped backups (`<snapshot_id>__<idx>_<sanitized>.bak`) and `<snapshot_dir>/history/<checkpoint_id>.snapshot.json` archives before updating active `snapshot.json`. Added `agy-lazy restore --list` and `agy-lazy restore --snapshot <snapshot_id>`.
- **In-Place Live Plugin Update (`.github/workflows/release.yml`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`):** release archives now bundle the 6 plugin runtime files under `plugin/` covered by `SHA256SUMS`. `install.ps1` (opt-out `-NoPluginUpdate`) and `install.sh` (opt-out `AGY_LAZY_NO_PLUGIN_UPDATE=1`) update an already-installed `plugins/agy-lazy` in-place without renaming the directory (avoiding Windows Antigravity directory-watcher `Access is denied` errors), writing `.antigravity-plugin/plugin.json` last so Layer 2/3 HMR hot-reloads cleanly.
- **Regression Coverage:** added `double_sync_preserves_original_backups_timestamps_vault_entries_and_links`, `double_sync_fails_closed_if_existing_backup_or_vault_is_tampered`, `sync_after_restore_captures_fresh_timestamped_baseline_and_preserves_history`, `e2e_rc6_double_sync_preserves_baseline_and_timestamped_history_restore` (`17/17` E2E suites), and `install.ps1` in-place plugin update order/skip tests (`30/30` Node.js tests).

### Fixed
- **Double-Sync Snapshot Clobber (`crates/agy-adapter/src/adapter.rs`, `crates/agy-adapter/src/projection.rs`):** when both `inventory.json` and `snapshot.json` exist, `sync()` now verifies baseline backups and previously vaulted files fail-closed, preserves original pre-first-sync backups and `backed_up_at` timestamps verbatim, reconciles `config.json` baseline for previously disabled plugins while keeping unrelated live edits, preserves pre-existing `disabled: true` `mcp_config.json` entries, and unions `vault_entries`, `vault_links`, `inventory.vaulted_skills`, and `inventory.vaulted_links`.

### Changed
- **Zero-Legacy `SNAPSHOT_MANIFEST_VERSION` `1 -> 2` Cutover:** v1 snapshot manifests are rejected by both Draft 2020-12 `schemas/snapshot.schema.json` and Rust `SnapshotManifest::validate()` with no compatibility shims.
- **Version SSOT:** bumped `Cargo.toml`, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `wrappers/node/package.json`, `wrappers/shell/install.ps1`, `wrappers/shell/install.sh`, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `tests/plugin-bootstrap.test.mjs`, and `wrappers/node/test/wrapper.test.mjs` to `0.1.0-rc.6`.

## [0.1.0-rc.5] - 2026-12-27

Fifth prerelease candidate completing the Phase 1–3 optimization suite across 13 merged PRs (`#27`–`#39`, ending at `73e490f`): component-level protection (`official_marketplace_policy`, `AuthProvider`), safe NTFS junction/symlink vaulting with Windows reparse-tag preservation, pre-indexed BM25F + TDWA + RRF hybrid retrieval, byte-canonical meta-tools with `OutputGuard` and MCP 2025/2026 `listChanged` hints, pure-Rust OAuth 2.1 broker, workspace-marker domain profiles, sandboxed `LuaPipelineExecutor`, and exponential-decay LFU `TelemetryOptimizer` ([[plan:agy-lazy/20261227015812]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]], [[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261227032358]], [[evidence:agy-lazy/20261227032357]]).

### Added
- **Spec-First Canon & Draft 2020-12 Schemas (`#27` `7c0a879`):** added ADR-005/006/007, RC5 plan, canonical SoT updates, and `optimization-plan.schema.json` (`6/6` Draft 2020-12 schemas valid).
- **Exponential-Decay LFU Telemetry Optimizer (`#31` `5e9d676`):** added `TelemetryOptimizer` emitting `session_boundary` `OptimizationPlan` recommendations with decay half-life, idle demotion, and promote thresholds.
- **Discovery v2 (`#32` `56e4cae`):** added auth manifest detection, workspace marker scanning, skill link (symlink/junction) discovery, and `SchemaCache` v2.
- **AuthProvider Protection & Safe Link Vaulting (`#33` `e03de1b`):** added `AuthProvider` protection, safe link vaulting (including dangling targets), and duplicate skill deduplication in `crates/agy-adapter`.
- **Hybrid Retrieval Registry (`#34` `7d8d3e3`):** implemented pre-indexed BM25F, TDWA dense vectors, reciprocal rank fusion (RRF), KR synonym expansion, and cursor v2.
- **OutputGuard, Hints & Pure-Rust OAuth 2.1 (`#35` `81b299d`):** added byte-canonical sorted meta-tools (`1,006` B / `288` conservative tokens `< 400`), `OutputGuard` truncation/offloading, MCP 2025/2026 `capabilities.tools.listChanged: true` hints, and pure-Rust OAuth 2.1 broker.
- **Domain Profiles & Sandboxed Pipeline (`#36` `3ec9207`):** added workspace-marker domain profiles (`rust-core` detected on `[".spec", "Cargo.toml"]`) and sandboxed `LuaPipelineExecutor`.
- **CLI Phase 1–3 Wiring (`#37` `d04cd8f`):** wired Phase 1–3 crates into `agy-lazy`, added `optimize`, `profile`, and `auth` subcommands, and multiplexed `notifications/tools/list_changed`.
- **HMR `list_changed` & RC5 Docs (`#29` `07a642d`, `#30` `094fafc`):** emitted `notifications/tools/list_changed` after live HMR worker swaps and updated plugin routing rules and `README.md`.
- **RC5 E2E & Benchmark Suites (`#38` `6c00a77`):** added `8` new RC5 E2E suites (`16/16` total), 205-item debug search latency benchmark, meta-tool schema budget assertion, and 5-turn token savings benchmark.

### Changed
- **Atomic Zero-Legacy Cutover (`#28` `06b8d8f`, `schemas/config.schema.json`, `crates/contracts`, `crates/agy-adapter`, `crates/cli`):** replaced `adapter.protection.whitelist_official_marketplace` with `adapter.protection.official_marketplace_policy` (`"all" | "capabilities_only" | "none"`, default `"capabilities_only"`) with zero dual-field shims.
- **Shared Kernel RC5 Contracts (`#28` `06b8d8f`, `crates/contracts`):** added `OfficialMarketplacePolicy`, `ProtectionReason::AuthProvider`, `PluginCapabilitySummary.{has_auth_providers, auth_providers}`, `VaultLinkKind` / `VaultLinkEntry` (strict safe path validator allowing dangling targets), `Bm25fWeights`, `RetrievalConfig`, `OutputGuardConfig`, `OAuthBrokerConfig`, `WorkspaceProfileConfig`, `TelemetryConfig.{decay_half_life_days, demote_after_idle_days, promote_score_threshold}`, `PolicyContext.{workspace_markers, active_profile}`, `LazyFindInput.include_schema`, `LazyFindResultItem.input_schema`, `LazyCallInput.{pipeline, select, max_result_chars}` with `validate_xor()`, `LazyCallOutput.{truncated, offloaded_path, original_chars}`, `CacheScope` / `McpCacheMetadata` / `McpToolDescriptor.{ttl_ms, cache_scope}`, `OptimizationAction` / `ApplyTiming` / `OptimizationRecommendation` / `OptimizationPlan`, and secret-free `AuthServerStatus`.
- **Workspace Dependencies (`#28` `06b8d8f`, `Cargo.toml`):** enabled `"net"` on `tokio` and promoted locked pure-Rust crates (`base64 = "0.22"`, `url = "2.5"`, `getrandom = "0.4"`) with zero OpenSSL / `native-tls` dependencies.
- **Version SSOT (`#28` `06b8d8f`):** bumped workspace package, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap/wrapper tests, bug report template placeholder, and `README.md` to `0.1.0-rc.5`.
- **Canon Precision (`#28` `06b8d8f`):** tightened [[sot:agy-lazy/versioning-and-release]] to state `replaces whitelist_official_marketplace with official_marketplace_policy`.

### Fixed
- **Windows NTFS Junction Preservation (`#39` `73e490f`):** replaced `file_type().is_symlink()` check in `crates/agy-adapter/src/vault.rs` with direct `fsutil reparsepoint query` tag inspection (`0xA000_0003` -> `Junction`, `0xA000_000C` -> `Symlink`, no `cmd.exe`), preventing Windows junctions from downgrading to `SymbolicLink` across `sync`/`restore`.
- **MCP Stdio EOF Notification Drain (`#39` `73e490f`):** drained queued `notify_rx` frames after EOF loop exit in `crates/cli/src/mcp_server.rs` to eliminate a `tokio::select!` EOF race.

### Verified
- **Real-machine read-only `--dry-run` (`capabilities_only` vs `all`):** `capabilities_only` saved `1,286,220` estimated tokens (`1,485,230` -> `199,010`, `86.60%`, `9` `would_disable_plugins`, `23` `protected_plugins` incl. `auth_provider: 9`, `has_rules: 9`, `has_hooks: 6`, `oauth_managed_mcp: 5`, `has_agents: 4`, `has_sidecars: 1`, `self_plugin: 1`, `8` `whitelisted_servers`, `3` `would_proxy_servers`, `6` `would_vault_links` all serialized as `link_type: "junction"` after `#39`); `all` saved `1,263,298` (`1,485,230` -> `221,932`, `85.06%`, `6` `would_disable_plugins`, `26` `protected_plugins`). Delta: `chrome-devtools-plugin`, `google-antigravity-sdk`, `modern-web-guidance-plugin` (`22,922` tokens / `1.54` pp). `0` truly pre-disabled plugin leaks across both policies; `profile --detect`: `rust-core` (`[".spec", "Cargo.toml"]`); `optimize --dry-run`: `apply_timing: "session_boundary"`, `baseline_net_savings_ratio: 0.9781`; `auth status`: `[]`.
- **Sanitized real-machine clone round-trip & live junction proof:** `2,469/2,469` regular files SHA-256 identical on `restore`, `4/4` verbatim `disabled: true` top-level MCP servers, `0` plugin copies / `0` duplicate `agy-lazy`, live junction sentinel untouched, `6/6` junctions (1 live + 5 dangling) restored identically, KR synonym `find "배포"` hit `7` (`total=7`); junction downgrade caught in clone test was fixed in `#39` (`73e490f`) and live-verified with `fsutil` tag `0xA000_0003` (`Junction`).
- **Benchmarks & full suites:** `149` Rust unit/integration tests (`adapter 22`, `cli 13`, `contracts 10`, `discovery 17`, `pinning 7`, `policy-lua 18`, `registry 15`, `router 34`, `telemetry 13`, `doc-tests 0`) + `16/16` E2E suites + `29/29` Node.js tests (`21/21` bootstrap/HMR + `8/8` wrapper); meta-tools `3` (`1,006` B / `288` cons tokens `< 400`, byte-canonical, `capabilities.tools.listChanged: true`); 205-item debug search `warm_median_ms=4.12–4.40`; 5-turn benchmark `53,920` -> `5,877` (`89.1%` net savings, `break_even_turn: 1`); `6/6` Draft 2020-12 schemas valid; `agy plugin validate --json .` exit `0` (`0` errors).

## [0.1.0-rc.4] - 2026-12-27

Fourth prerelease candidate eliminating Windows file-lock upgrade failures across the CLI installers, root plugin launcher, Node.js wrapper, and `agy-lazy serve`, and introducing the 3-layer live MCP stdio HMR supervisor ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261227013316]], [[evidence:agy-lazy/20261227013315]]).

### Added
- **3-Layer Live MCP Stdio HMR Architecture (`scripts/agy-lazy-mcp.mjs`, `scripts/agy-lazy-hmr.mjs`):**
  - **Layer 1 — Fixed Thin Loader (`scripts/agy-lazy-mcp.mjs`):** added `DEFAULT_HMR_MODULE_PATH` and `runFixedLoader()` owning the single persistent `stdin` NDJSON line bus and OS signal handlers, dynamically importing Layer 2 via cache-busted `pathToFileURL` query strings with fail-safe rollback on broken HMR module reloads (`AGY_LAZY_NO_HMR=1` opts out to direct `execPassthrough`).
  - **Layer 2 — Hot-Reloadable HMR Runtime (`scripts/agy-lazy-hmr.mjs`):** added `collectWatchFingerprint()`, `defaultInventoryPaths()`, `stopChildGracefully()`, and `runHmrSession()` using `node:*` built-ins only and zero directory/file watch handles (`fsp.stat`/`fsp.readFile` polling over `hmrModulePath`, `plugin.json` version, resolved binary, `PATH` binary, and global/workspace `inventory.json`, honoring `--workspace`).
  - Supports live HMR self-reload without killing the active Rust worker, in-flight request draining with zero-drop `pendingQueue` buffering, cached `initialize`/`notifications/initialized` replay (swallowing synthetic init replies for strict stdout purity), graceful old-worker shutdown (`500` ms grace to release Windows `.old-*` handles), fail-safe rollback on broken worker binaries, and unexpected crash auto-respawn with synthetic `-32000` error frames (capped at `5` respawns per `60` s).

### Fixed
- **Windows & POSIX Lock-Free CLI Installers (`wrappers/shell/install.ps1`, `wrappers/shell/install.sh`):**
  - `install.ps1` sweeps stale `agy-lazy.exe.old-*` and `agy-lazy.exe.new-*` files, stages into `agy-lazy.exe.new-<id>`, performs an NTFS atomic rename-aside swap (`agy-lazy.exe` -> `.old-<id>`, `.new-<id>` -> `agy-lazy.exe`) with automatic rollback on failure, and best-effort deletes `.old-<id>` (printing an informational note if held by a running process).
  - `install.sh` stages into `.agy-lazy.new.$$` (`chmod 0755`, removed by `cleanup()` trap if still present) and atomically replaces `${INSTALL_DIR}/agy-lazy` via `mv -f`.
- **Plugin Launcher `cwd` Release, Strict Version Match & Race-Safe Cache Rename (`scripts/agy-lazy-mcp.mjs`):**
  - Added `releasePluginRootCwd()` to shift `cwd` inside `PLUGIN_ROOT` to `os.homedir()` (case-insensitive on Windows) before spawning `agy-lazy`.
  - Added `binaryMatchesVersion()` so `PATH` candidates are reused strictly when `--version` outputs `agy-lazy <manifest-version>` (falling back to the versioned cache directory otherwise).
  - Added `installStagedBinary()` handling `EPERM`/`EACCES`/`EEXIST`/`EBUSY` only after constant-time SHA-256 verification confirms the existing target matches the staged binary (fail-closed on mismatch).
- **Node.js Wrapper Race-Safe Cache Rename (`wrappers/node/bin/agy-lazy.mjs`, `wrappers/node/lib/checksum.mjs`):** exported `digestsEqual` and applied `installStagedBinary` with SHA-256 verification (zero external dependencies, `node:*` built-ins only), guarding main execution with `isMainModule()`.
- **Defensive Server `cwd` Release (`crates/cli/src/main.rs`):** added `is_inside_self_plugin_dir` so `agy-lazy serve` without `--workspace` shifts `cwd` and default `workspace` to the user home directory when launched inside `plugins/agy-lazy` (case-insensitive on Windows).
- **Version SSOT:** bumped workspace package, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap/wrapper tests, bug report template placeholder, and `README.md` to `0.1.0-rc.4`.

### Verified
- **Real-machine read-only `sync --scope global --dry-run`:** zero regression vs `v0.1.0-rc.3` — `6` active non-protected plugins to disable, `26` protected plugins (`12/12` mandatory plugins + `modootoday-suite` `oauth_managed_mcp`; `9/9` pre-disabled plugins excluded with `0` leaks), `8` whitelisted native MCP servers, `3` proxied servers (`cua-driver`, `tweaks-studio`, `windows-mcp`), `1` vaulted direct skill (`stitch`), `1,485,620` -> `221,932` estimated tokens (`1,263,688` saved / `85.06%`), `1` expected warning (`existing snapshot.json detected; running sync will overwrite the current snapshot`), zero config timestamps mutated.
- **Lock-free upgrade & 3-layer HMR verification:** NTFS rename-aside swap (`install.ps1`), SHA-256 race-safe staged cache rename (`installStagedBinary` / `digestsEqual`), plugin-dir `cwd` release (`releasePluginRootCwd` / `is_inside_self_plugin_dir`), strict `PATH` version match (`binaryMatchesVersion`), zero-`fs.watch` polling, FIFO `pendingQueue` reload ordering, live HMR self-reload + rollback, broken-candidate rollback, and `-32000` crash auto-respawn all verified (`PR #24`, `PR #25`).
- **5-turn benchmark & full suites:** `3` meta-tools (`245` estimated tokens `< 400`), `89.86%` net savings (`break_even_turn: 1`, `inversion_detected: false`), `82` Rust harnessed tests (`adapter 14`, `cli 6`, `contracts 7`, `discovery 13`, `pinning 6`, `policy-lua 9`, `registry 7`, `router 14`, `telemetry 6`) + `8/8` `e2e_cli` suites, `28/28` Node.js tests (`tests/plugin-bootstrap.test.mjs`: `20/20`, `wrappers/node/test/*.test.mjs`: `8/8`), `5/5` Draft 2020-12 schemas, `cargo fmt`/`clippy` exit `0`, and `agy plugin validate --json .` exit `0` (`0` errors).

## [0.1.0-rc.3] - 2026-12-27

Third prerelease candidate fixing 5 real-world global `sync --scope global --index` defects: skipping already-disabled plugins across discovery and capability scanning, broadening remote `https://` OAuth/managed MCP detection, eliminating plugin-owned server duplication and duplicate top-level `agy-lazy` entries, preserving pre-existing `disabled: true` top-level MCP servers, scoping `sync --index` strictly to `would_proxy_servers`, and resolving Windows `PATHEXT` executables without shell injection ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[change:agy-lazy/20261227004735]], [[evidence:agy-lazy/20261227004734]]).

### Fixed
- **Already-Disabled Plugin Exclusion (`crates/discovery`, `crates/cli`):** added and exported `read_disabled_plugins_from_config(scope_dir)` reading `config.json` (`plugins.<name>.enabled == false`); skipped disabled plugins in `scan_scope`, `scan_plugin_capabilities` (also honoring `external_meta` `enabled: Some(false)` and manifest disabled flags), and `collect_disabled_plugins` (preserving entries already tracked in `prev_inventory.disabled_plugins`).
- **Broadened Remote HTTPS OAuth/Managed Detection (`crates/discovery`):** replaced the static vendor suffix allowlist with automatic `oauth_managed` classification for any non-loopback `https://` server lacking static auth headers (`Authorization`, `X-API-Key`, `Api-Key`, `X-Auth-Token`, case-insensitive), while keeping loopback (`localhost`, `127.0.0.1`, `[::1]`, `::1`), `http://`, and static-auth servers proxyable.
- **Native Ownership & Zero Duplication (`crates/agy-adapter`):** `evaluate_protection` now propagates protection reasons from any protected plugin to its MCP servers (adding them to `whitelisted_servers` and `keep_server_names`, excluding them from `would_proxy_servers`); `build_effective_keep_servers` filters strictly to top-level servers so plugin-owned servers (`workspace:plugin:*`, `global:plugin:*`) are never copied into top-level `mcp_config.json`; `render_plugins_config` reads `plan.pinned_servers` directly.
- **Top-Level `disabled: true` Preservation & Meta-Server Deduplication (`crates/agy-adapter`):** `render_mcp_config` preserves existing top-level entries marked `disabled: true` verbatim across `sync`/`restore` and omits duplicate top-level `agy-lazy` on global scope when `plugins/agy-lazy/mcp_config.json` is already installed.
- **Scoped `sync --index` (`crates/cli`):** added `compute_proxy_server_names` and `allowed_servers: Option<&BTreeSet<String>>` on `run_index` so `sync --index` probes ONLY `would_proxy_servers` (skipping whitelisted, protected-plugin, and pre-disabled servers).
- **Windows `PATHEXT` Stdio Resolution (`crates/router`):** added shell-free `resolve_command_with_env` / `resolve_spawn_command` for `.COM`/`.EXE`/`.BAT`/`.CMD` executables inside `StdioSession::spawn`.
- **Version SSOT:** bumped workspace package, `Cargo.lock`, `.antigravity-plugin/plugin.json`, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap/wrapper tests, bug report template placeholder, and `README.md` to `0.1.0-rc.3`.

### Verified
- **Real-machine read-only `sync --scope global --dry-run`:** `6` active non-protected plugins to disable, `26` protected plugins (`12/12` mandatory plugins + `modootoday-suite` protected; `9/9` pre-disabled plugins excluded incl. `apps-in-toss` and `datalab-extension-mcp`), `8` whitelisted native MCP servers, `3` proxied servers (`cua-driver`, `tweaks-studio`, `windows-mcp`), `1` vaulted direct skill (`stitch`), `1,485,620` -> `221,932` estimated tokens (`1,263,688` saved / `85.06%`), `1` expected warning (`existing snapshot.json detected; running sync will overwrite the current snapshot`), zero config timestamps mutated.
- **Sanitized real-machine clone round-trip:** `2,471` pre-sync files, `0` pre-disabled leaks, top-level `mcp_config.json` kept strictly to the `4` verbatim `disabled: true` entries (zero plugin-owned copies, zero duplicate `agy-lazy`), vaulted `find`/`inspect` verified (`skill:stitch`, `16` references), `apps-in-toss` enabled sub-check verified (`oauth_managed_mcp`), and `2,471/2,471` SHA-256 byte-for-byte equality on `restore`.
- **5-turn benchmark & full suites:** `3` meta-tools (`245` estimated tokens `< 400`), `89.86%` net savings (`break_even_turn: 1`, `inversion_detected: false`), `79` Rust harnessed tests + `8/8` `e2e_cli` suites, `16/16` Node.js tests, `5/5` Draft 2020-12 schemas, and `agy plugin validate --json .` exit `0` (`0` errors).

## [0.1.0-rc.2] - 2026-12-27

Second prerelease candidate hardening real-machine global `sync`/`restore` safety with plugin capability protection, official/partner marketplace & OAuth/managed MCP whitelisting, reversible direct skill vaulting, resilient third-party discovery, and zero-mutation `sync --dry-run` ([[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[change:agy-lazy/20261226233950]], [[evidence:agy-lazy/20261226233950]]).

### Added
- **Draft 2020-12 Schema Contracts (`schemas/`):**
  - `config.schema.json`: added `adapter.protection` (`protect_hooks_rules_agents`, `whitelist_official_marketplace`, `vault_direct_skills`, `protected_plugins`, `protected_servers`).
  - `inventory.schema.json`: added `vaulted_skills` (`vaultedSkillEntry` with SHA-256 digest and relative source/vault paths).
  - `snapshot.schema.json`: added `vault_entries` with strict 64-character lowercase hex SHA-256 validation (`^[0-9a-f]{64}$`).
- **Canonical SoTs:** updated [[sot:agy-lazy/agy-adapter-contract]] and [[sot:agy-lazy/hybrid-pinning-policy]] for official marketplace & OAuth/managed MCP whitelisting, capability protection (hooks/rules/agents/sidecars/themes + `agy-lazy`), reversible `<snapshot_dir>/vault/skills/<name>` vaulting, resilient third-party `mcp_config.json` discovery, and `sync --dry-run`.
- **Shared Kernel (`crates/contracts`, `7` passed):** added `AdapterProtectionConfig`, `ProtectionReason`, `PluginCapabilitySummary`, `ProtectedPluginRecord`, `WhitelistedServerRecord`, `VaultedSkillEntry`, `VaultSnapshotEntry`, and `SyncDryRunReport`; extended `AdapterConfig`, `ManagedInventory`, `SnapshotManifest`, `ProjectionPlan`, and `AdapterProjectionPort::dry_run_sync`; tightened strict relative-path and SHA-256 validation across snapshot and vault entries.
- **Resilient Discovery (`crates/discovery`, `11` passed):** added `${PLUGIN_ROOT}` expansion, `serverUrl` and unknown-key tolerance, OAuth/managed MCP marker detection, disabled `plugin.json` skipping, non-fatal malformed plugin warnings, read-only `agy plugin list --json` metadata parsing, plugin capability scanning, and symlink-safe direct skill directory discovery.
- **Protection Engine, Skill Vault & Dry-Run (`crates/agy-adapter`, `13` passed):** added single-SSOT `evaluate_protection`, native retention of whitelisted servers in `mcp_config.json`, SHA-256 verified direct skill vaulting and byte-for-byte rollback under `<snapshot_dir>/vault/skills/<name>`, fail-closed tamper rejection, and zero-mutation `dry_run_sync`.
- **CLI Dry-Run & Vault Hydration (`crates/cli`, `3` unit tests + `8/8` `e2e_cli` suites passed):** added `agy-lazy sync --dry-run` (skips `--index` for zero mutation and zero downstream MCP spawns), wired plugin capability/marketplace scanning and direct skill discovery into projection planning, and added `hydrate_vaulted_skills` so vaulted skills remain discoverable via `find` and `inspect` after `sync`.
- **Version SSOT:** bumped workspace package, root plugin manifest, `@modootoday/agy-lazy`, `install.sh`, `install.ps1`, bootstrap tests, wrapper test fixtures, and bug report template placeholder to `0.1.0-rc.2`.

### Verified
- **Real-machine read-only `sync --scope global --dry-run`:** `9` pure-skill plugins to disable, `32` protected plugins (`12/12` mandatory plugins protected), `9` whitelisted native MCP servers, `8` proxied servers, `1` vaulted direct skill (`stitch`), `2,086,340` -> `391,041` estimated tokens (`1,695,299` saved / `81.26%`), `0` warnings, zero filesystem mutations.
- **Sanitized real-machine clone round-trip:** `303` pre-sync files, `19` vaulted direct-skill files, vaulted `find`/`inspect` verified (`skill:stitch`, `16` references), and `303/303` SHA-256 byte-for-byte equality on `restore`.
- **5-turn benchmark & full suites:** `3` meta-tools (`245` estimated tokens `< 400`), `89.86%` net savings (`break_even_turn: 1`, `inversion_detected: false`), `75` Rust harnessed tests + `8/8` `e2e_cli` suites, `16/16` Node.js tests, `5/5` Draft 2020-12 schemas, and `agy plugin validate --json .` exit `0` (`0` errors).

## [0.1.0-rc.1] - 2026-12-26

First prerelease candidate delivering the complete hybrid lazy-loading hub for Google Antigravity (`agy`) under the Pre-1.0 Zero-Legacy policy ([[sot:agy-lazy/versioning-and-release]], [[change:agy-lazy/20261226200416]], [[evidence:agy-lazy/20261226200415]]).

### Added
- **Spec-First Canon & Governance:** SpecFold canonical documents (8 SoTs, 4 ADRs, 1 Plan), 5 JSON Schema Draft 2020-12 contracts (`meta-tools`, `config`, `inventory`, `telemetry-report`, `snapshot`), AI execution assets, and GitHub CI/Release/Ruleset definitions.
- **Shared Kernel (`crates/contracts`):** Pure domain DTOs, canonical `AGY_LAZY_*` error codes, `ManagedInventory` contract, and Hexagonal Port traits (incl. `list_tools`) with Draft 2020-12 contract tests.
- **Discovery & Catalog (`crates/discovery`, `crates/registry`):** Non-spawning `SKILL.md` / `mcp_config.json` / `skills.json` / `plugins.json` discovery with workspace walk-up precedence, `ManagedInventory` merging, self-server anti-recursion filtering, TTL/fingerprint schema cache, and Lucene-IDF BM25 ranked search with deterministic cursors and excluded-tier `total` consistency.
- **Hybrid Pinning & Lua 5.4 Sandbox (`crates/pinning`, `crates/policy-lua`, `crates/telemetry`):** 3-tier pinning (`pinned`, `lazy`, `excluded`) with token budget demotion, vendored Lua 5.4 sandbox (`classify(item, ctx)`) with instruction/memory limits and fail-closed `lazy` fallback, net token savings calculator, break-even estimator, inversion detector, and JSONL telemetry sink.
- **Meta-Tool Router & Antigravity Adapter (`crates/router`, `crates/agy-adapter`):** Exact 3 unified meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call` — `245` estimated tokens `< 400` budget), lazy Stdio + Streamable HTTP (`rustls-tls`) MCP transport pool with idle eviction and ephemeral paginated `tools/list` probing (`nextCursor` pagination, cleanup), official Antigravity JSON projection (`mcp_config.json`, `skills.json` `entries`, `plugins.json` `entries`, non-destructive global `config.json`) with `ManagedInventory` (`inventory.json`) and self-recursion blocking, and two-phase SHA-256 verified `sync`/`restore` with atomic writes.
- **CLI Composition Root & E2E Suite (`crates/cli`):** `agy-lazy` binary providing `serve`, `index [--server <name>] [--force]`, `sync [--scope workspace|global] [--index]`, `restore [--scope workspace|global]`, `find`, `inspect`, `call`, `report`, and `doctor` subcommands, live MCP `tools/list` schema probing, background `idle_timeout_sec` reaper task inside `serve`, strict `stdout` (MCP JSON-RPC 2.0 / query JSON) and `stderr` (logs/errors) separation, plus cross-platform E2E tests (`7/7` suites) and 5-turn token savings benchmark (`89.86%` net savings, `break_even_turn: 1`, `inversion_detected: false`).
- **Root Antigravity Plugin & Thin Wrappers (`.antigravity-plugin`, `mcp_config.json`, `rules`, `scripts`, `assets`, `wrappers/node`, `wrappers/shell`):** Self-bootstrapping `agy-lazy` plugin promoted to repository root for direct remote install (`agy plugin install https://github.com/modootoday/antigravity-lazy-hub`, `assets/logo.svg`, `${PLUGIN_ROOT}/scripts/agy-lazy-mcp.mjs`), zero-dependency `@modootoday/agy-lazy` Node.js ESM bootstrapper, and SHA-256 verifying `install.sh` / `install.ps1` installers aligned to `0.1.0-rc.1`.
