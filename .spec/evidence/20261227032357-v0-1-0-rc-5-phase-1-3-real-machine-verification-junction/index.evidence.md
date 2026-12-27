---
id: evidence:agy-lazy/20261227032357
title: "v0.1.0-rc.5 Phase 1-3 real-machine verification, junction preservation, and benchmarks"
status: active
created: 2026-12-27T03:23:57Z
updated: 2026-12-27T03:23:57Z
---

# v0.1.0-rc.5 Phase 1-3 real-machine verification, junction preservation, and benchmarks

Governing specs: [[sot:agy-lazy/agy-adapter-contract]], [[sot:agy-lazy/hybrid-pinning-policy]], [[sot:agy-lazy/meta-tool-protocol]], [[sot:agy-lazy/versioning-and-release]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], [[adr:agy-lazy/20261227015810]], [[plan:agy-lazy/20261227015812]].

## What was measured

Verified the `v0.1.0-rc.5` release branch (`main` @ `73e490f`, incorporating all 13 merged PRs `#27`–`#39`) on Windows with zero secrets, zero user-specific filesystem paths, and zero raw `config.json` payloads recorded:

- **Merged PRs:** `#27` (`7c0a879`), `#28` (`06b8d8f`), `#29` (`07a642d`), `#30` (`094fafc`), `#31` (`5e9d676`), `#32` (`56e4cae`), `#33` (`e03de1b`), `#34` (`7d8d3e3`), `#35` (`81b299d`), `#36` (`3ec9207`), `#37` (`d04cd8f`), `#38` (`6c00a77`), `#39` (`73e490f`).
- **Scope:** (1) real-machine read-only `--dry-run` comparing `capabilities_only` vs `all` policies plus `profile --detect`, `optimize --dry-run`, and `auth status`, (2) sanitized real-machine clone `sync`/`restore` round-trip (`2,469` regular files + `6` NTFS junctions), (3) junction reparse-tag fix and live re-verification (`#39`), and (4) full automated suites, meta-tool budget, 205-item search latency, and 5-turn token savings benchmarks.

### 1. Real-Machine Read-Only Preview (`sync --scope global --dry-run`)

Executed without `--index` against the global Antigravity config root (initially at `6c00a77`, junction serialization re-verified at `73e490f` after `#39`). `config.json`, `mcp_config.json`, `plugins.json`, `skills/`, `plugins/`, and `.agy-lazy/snapshots/{snapshot,inventory}.json` timestamps were unchanged before and after (`added=0`, `removed=0`, `changed=1`, where only `remote_plugin_sync_state.json` changed mtime with identical size `9063` B; `0` references to that filename exist in the repo, confirming external host updates).

| Metric | `capabilities_only` (default) | `all` | Status |
| --- | ---: | ---: | --- |
| `estimated_tokens_before` | `1,485,230` | `1,485,230` | `[확인]` |
| `estimated_tokens_after` | `199,010` | `221,932` | `[확인]` |
| `estimated_tokens_saved` (`%`) | `1,286,220` (`86.60%`) | `1,263,298` (`85.06%`) | `[확인]` |
| `would_disable_plugins` | `9` | `6` | `[확인]` |
| `protected_plugins` | `23` | `26` | `[확인]` |
| `whitelisted_servers` | `8` | `8` | `[확인]` |
| `would_proxy_servers` | `3` | `3` | `[확인]` |
| `would_vault_skills` | `0` | `0` | `[확인]` |
| `would_vault_links` | `6` | `6` | `[확인]` |
| `warnings` | `1` (existing `snapshot.json`) | `1` (existing `snapshot.json`) | `[확인]` |

- **Policy delta (`capabilities_only` − `all`):** `chrome-devtools-plugin`, `google-antigravity-sdk`, `modern-web-guidance-plugin` (`3` plugins, `22,922` tokens / `1.54` pp) `[확인]`.
- **Pre-disabled leak check:** active snapshot partitions the `15` disabled entries in `config.json` into `9` truly pre-disabled (`003_config.json.bak`) and `6` disabled by prior live sync (`dev-engineering-kit`, `dev-web-kit`, `media-studio`, `personal-infra`, `tweaks-studio`, `x-mod-skills`). Truly pre-disabled leaks: **`0`** in `would_disable_plugins`, **`0`** in `protected_plugins`, **`0`** in `whitelisted_servers` under both policies; the `6` prior-sync-disabled entries remain in `would_disable_plugins` by design with `0` leaks into `protected_plugins` or `whitelisted_servers` `[확인]`.
- **`protected_plugins` reason breakdown:**
  - `capabilities_only` (`23`): `auth_provider: 9`, `has_rules: 9`, `has_hooks: 6`, `oauth_managed_mcp: 5`, `has_agents: 4`, `has_sidecars: 1`, `self_plugin: 1` `[확인]`.
  - `all` (`26`): same capability reasons plus `official_marketplace: 16` `[확인]`.
- **Protection coverage (100% both policies):** GWS + `stitch` (`7/7`: `gcalendar`, `gdocs`, `gdrive`, `gmail`, `gsheets`, `gslides`, `stitch`), OAuth (`5/5`: `cloudflare`, `gemini-api`, `google-cloud-developer`, `google-developer-knowledge`, `modootoday-suite`), and Hooks/Rules/Agents/Sidecars (`7/7`: `agent-guard`, `arks`, `context-weaver`, `model-router`, `ultra-core`, `ultra-relay`, `x-ws-github`, plus `agy-lazy`, `android-cli-plugin`, `firebase`, `ultra-suite`) `[확인]`.
- **`whitelisted_servers` (`8`, identical both):** `StitchMCP`, `arks`, `cloudflare`, `developer-knowledge`, `gemini-api-docs`, `knowledge`, `ledger`, `modoo-today-skills` `[확인]`.
- **`would_proxy_servers` (`3`, identical both):** `cua-driver`, `tweaks-studio`, `windows-mcp` `[확인]`.
- **`would_vault_links` (`6`, identical both; `link_type: "junction"` verified after `#39`):** `skills/arks-change-id`, `skills/arks-merge-order`, `skills/arks-parallel-lane`, `skills/arks-stacked-pr`, `skills/cua-driver`, `skills/steward` `[확인]`.

Other read-only CLI checks (all exit `0`):

| Command | Key Output | Status |
| --- | --- | --- |
| `profile --detect` | `auto_detect: true`, `configured_profile: null`, `detected_profiles: ["rust-core"]`, `resolved_profile: "rust-core"`, `workspace_markers: [".spec", "Cargo.toml"]` | `[확인]` |
| `optimize --dry-run` | `schema_version: 1`, `apply_timing: "session_boundary"`, `current_pinned_tokens: 0`, `projected_pinned_tokens: 0`, `max_pinned_tokens: 2000`, `inversion_detected: false`, `baseline_net_savings_ratio: 0.9781`, `recommendations: []` (`half_life_days: 7.0`, `demote_after_idle_days: 14.0`, `promote_score_threshold: 3.0`) | `[확인]` |
| `auth status` | `[]` | `[확인]` |

### 2. Sanitized Real-Machine Clone Round-Trip & Junction Fix (`#39`)

Constructed an isolated sanitized clone (`41` plugins, `2,422` files, `30` sanitized `mcp_config.json`, `14` sanitized auth manifests, `8` build/dep dirs skipped, `12` sensitive files skipped, `0` nested links, `15` `enabled: false` entries, `4` verbatim `disabled: true` top-level MCP servers + `2` active dummy stdio servers, synthetic `stitch/SKILL.md`, and `6` synthetic NTFS junctions: `1` live `cua-driver` pointing at a sentinel directory + `5` dangling links). Baseline: `2,469` regular files (SHA-256) + `6` NTFS junctions. Temp clone and sentinels were deleted afterward (`temp_leftovers=0`).

| Phase | Verified Result | Status |
| --- | --- | --- |
| Post-`sync` top-level `mcp_config.json` | Strictly `4/4` verbatim `disabled: true` keys (`GitKraken`, `context7`, `korean-law`, `shadcn`); `0` plugin copies; `0` duplicate `agy-lazy` | `[확인]` |
| Post-`sync` plugin/skill handling | `15/15` pre-disabled untouched (`leaked=0`); `newly_disabled=3` (`chrome-devtools-plugin`, `google-antigravity-sdk`, `modern-web-guidance-plugin`); live junction sentinel untouched; `6/6` junctions vaulted (`target_exact=6/6`) | `[확인]` |
| Post-`sync` `find "배포" --include-schema --limit 3` | Exit `0`, `count=3` (`total=7`, `truncated=true`); KR synonym expansion hit `skill:cloudflare:cloudflare-one-migrations`, `skill:modern-web-guidance-plugin:chrome-extensions`, `skill:cloudflare:frameworks-on-cloudflare` | `[확인]` |
| Post-`sync` `optimize --dry-run` | Exit `0`, `apply_timing: "session_boundary"`, `baseline_net_savings_ratio: 0.9888`, `inversion_detected: false`, `recommendations: []` | `[확인]` |
| Post-`restore` integrity | `2,469/2,469` regular files SHA-256 identical (`0` mismatched, `0` missing; only `3` `.agy-lazy/snapshots/` artifacts retained); `6/6` junctions restored (`sameTarget=true`, `missing=0`, `unexpected=0`); `post_restore_sentinel_untouched=true` | `[확인]` |
| Defect found & fixed in `#39` (`73e490f`) | Clone run at `6c00a77` detected `detect_link_kind()` downgrading all `6/6` NTFS junctions to `link_type: "symlink"` because Rust std `file_type().is_symlink()` returns `true` for junctions on Windows. `#39` inspects `fsutil reparsepoint query` directly (no `cmd.exe`), mapping `0xA000_0003` -> `Junction` and `0xA000_000C` -> `Symlink`; live Windows test asserts `fsutil` tag `Some(0xA000_0003)` across dry-run, sync manifest, and restore, and real-config read-only `--dry-run` now emits `"link_type": "junction"` for all `6/6` real junctions | `[확인]` |

PR `#39` also drained pending `notify_rx` frames on EOF in `crates/cli/src/mcp_server.rs` to eliminate a `tokio::select!` EOF notification-drain race `[확인]`.

### 3. Benchmarks, Meta-Tool Budget, and Full Suite Counts

| Metric / Suite | Measured Result | Gate | Status |
| --- | --- | --- | --- |
| Exposed meta-tools | `3` (`lazy_find`, `lazy_inspect`, `lazy_call`), byte-canonical sorted `tools/list`, `capabilities.tools.listChanged: true` | Exactly `3` | `[확인]` |
| Meta-tool schema budget | `1,006` bytes / `288` conservative tokens (`ceil(bytes / 3.5)`) | `< 400` tokens | `[확인]` |
| 205-item debug search (0 spawns) | `kr_synonym_ms=7.53`, `typo_query_ms=2.83`, `warm_median_ms=4.12–4.40` (samples: `2.17, 3.53, 4.40, 5.73, 15.37`) | — | `[확인]` |
| 5-turn token savings benchmark | `53,920 -> 5,877` (`48,043` saved / `89.1%` net savings, `break_even_turn: 1`, `inversion_detected: false`) | `>= 30%`, no inversion | `[확인]` |
| Rust unit/integration tests | `149` passed, `0` failed, `0` ignored (`adapter 22`, `cli 13`, `contracts 10`, `discovery 17`, `pinning 7`, `policy-lua 18`, `registry 15`, `router 34`, `telemetry 13`, `doc-tests 0`) | All pass | `[확인]` |
| CLI E2E integration suites | `16/16` passed (`8` existing + `8` RC5 suites) | All pass | `[확인]` |
| Node.js bootstrap/HMR & wrapper tests | `29/29` passed (`21/21` `tests/plugin-bootstrap.test.mjs` + `8/8` `wrappers/node/test/*.test.mjs`) | All pass | `[확인]` |
| JSON Schema Draft 2020-12 | `6/6` valid (`config`, `inventory`, `meta-tools`, `optimization-plan`, `snapshot`, `telemetry-report`) | `6/6` | `[확인]` |
| Formatting, lint & plugin manifest | `cargo fmt --all -- --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS, `agy plugin validate --json .` exit `0` (`0` errors) | Exit `0` | `[확인]` |

## How to read it

- Default `capabilities_only` saves `1,286,220` estimated tokens (`86.60%`) vs `1,263,298` (`85.06%`) under `all` — an extra `22,922` tokens (`1.54` pp) by unpinning pure-skill official marketplace plugins while still protecting `100%` of GWS + `stitch`, OAuth, hooks/rules/agents/sidecars, and `agy-lazy` `[확인]`.
- Static `--dry-run` token numbers are heuristic estimates and will vary across live sessions depending on active plugins, pinned items, and MCP server startup counts `[추정]`.
- The sanitized clone round-trip at `6c00a77` surfaced the NTFS junction downgrade bug (`link_type: "symlink"`), which `#39` (`73e490f`) resolved and verified via both automated Windows `fsutil` reparse-tag assertions (`0xA000_0003`) and real-config read-only `--dry-run` (`6/6` `"link_type": "junction"`) `[확인]`.
- Debug search latency (`warm_median_ms=4.12–4.40` ms over 205 items) includes debug-build overhead; release-build latency is expected to be lower `[추정]`.
- Reproduction commands:
  - `cargo test --workspace --locked`
  - `node --test wrappers/node/test/*.test.mjs tests/plugin-bootstrap.test.mjs`
  - `agy-lazy sync --scope global --dry-run`
  - `agy-lazy profile --detect`
  - `agy-lazy optimize --dry-run`
  - `agy-lazy auth status`
  - `agy plugin validate --json .`
