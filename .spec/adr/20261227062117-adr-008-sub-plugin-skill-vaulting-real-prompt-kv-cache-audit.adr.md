---
id: adr:agy-lazy/20261227062117
title: "ADR-008: Sub-Plugin Skill Vaulting, Real Prompt/KV-Cache Audit, and Indexing Circuit Breaker"
status: active
created: 2026-12-27T06:21:17Z
updated: 2026-12-27T06:21:17Z
decision_makers: [role:project-owner]
---

# ADR-008: Sub-Plugin Skill Vaulting, Real Prompt/KV-Cache Audit, and Indexing Circuit Breaker

## Context

Live `v0.1.0-rc.7` measurement on a real Google Antigravity workstation showed three remaining gaps after whole-plugin disabling and direct-skill/junction vaulting (`[확인]`):

1. **Protected plugins still inject ~10,322 skill-index tokens/turn.** Under `official_marketplace_policy = "capabilities_only"`, plugins carrying `auth.json`, `hooks.json`, `rules/`, `agents/`, `sidecars`, or OAuth MCP servers remain enabled — forcing all of their bundled `skills/` (e.g., `cloudflare`: 24 skills / 2,123 tok, `stitch`: 9 / 1,782 tok, `firebase`: 13 / 1,635 tok, `gemini-api`: 6 / 1,087 tok, `arks`: 8 / 984 tok, `google-cloud-developer`: 5 / 811 tok) into every system prompt.
2. **Global `rules/*.md` (~9,716 tokens/turn) and real per-turn prompt accounting are invisible to `agy-lazy report`.** `agy-lazy report` sums full `SKILL.md` bodies rather than the actual Antigravity prompt injection surface (skill index lines + `rules/*.md` + full MCP JSON schemas), and lacks KV-Cache prefix economics.
3. **Broken downstream MCP servers fail repeatedly on every `sync --index`.** Missing binaries or closed stdio servers (e.g., `windows-mcp`, `tweaks-studio`) produce repeated spawn errors and latency on every index run.

## Decision

1. **Sub-Plugin Surgical Skill Vaulting (`adapter.protection.vault_plugin_skills`, default `true`):**
   - Keep protected plugins **enabled** so `auth.json`, `hooks.json`, `rules/`, `agents/`, `sidecars`, themes, and OAuth MCP servers work natively with zero breakage.
   - Reversibly vault non-pinned skills under `plugins/<P>/skills/` (both nested `plugins/<P>/skills/<dir>/SKILL.md` and flat-root `plugins/<P>/skills/SKILL.md` layouts like `android-cli-plugin`) into `<snapshot_dir>/vault/plugins/<P>/skills/...` using the existing `SNAPSHOT_MANIFEST_VERSION = 2` SHA-256 checksum pipeline, immutable timestamped history archives, and fail-closed `restore`.
   - Never vault skills inside `"agy-lazy"`, plugins listed in `adapter.protection.vault_plugin_skills_exclude`, symlink/reparse directories, already-disabled plugins, or any skill pinned as `PinTier::Pinned`.
   - Hydrate vaulted plugin skills into the `agy-lazy` catalog under canonical plugin-namespaced IDs (`skill:<plugin>:<name>`, `source: "<scope>:plugin:<plugin>"`) so `lazy_find` / `lazy_inspect` / `lazy_call` continue serving every vaulted skill.
2. **Real System-Prompt & KV-Cache Cost Auditor (`agy-lazy audit`, `schemas/audit-report.schema.json`):**
   - Measure actual Antigravity per-turn system prompt tokens (skill index lines `name+path+description`, full `rules/*.md`, full MCP tool JSON schemas, `agy-lazy` meta-tools, and `agy-lazy` `rules/AGENTS.md`) instead of full `SKILL.md` body sizes.
   - Include KV-Cache cost modeling comparing eager static loading, dynamic `tools[]` mutation (prefix invalidation penalty), and `agy-lazy`'s byte-canonical fixed 3-meta-tool layout (`cache_read_discount = 0.90`).
   - Emit ranked `top_remaining_hogs` (across `plugin_skills`, `plugin_rules`, `mcp_server`, `direct_skill`) and `unhealthy_servers`.
3. **Persistent Indexing Circuit Breaker (`mcp_proxy.{ignore_servers, circuit_breaker_threshold, circuit_breaker_cooldown_sec}`):**
   - Persist secret-free per-server indexing failure state in `<cache_dir>/.server-health.json` (error summaries truncated to `<= 240` chars).
   - After `circuit_breaker_threshold` (default `2`) consecutive failures, open the circuit for `circuit_breaker_cooldown_sec` (default `1800`) and skip the server cleanly during `index` / `sync --index` (`skipped_circuit_open`). `--force` bypasses the open circuit to re-probe.
   - Explicit `mcp_proxy.ignore_servers` entries are skipped unconditionally (`skipped_ignored`).

### Alternatives Considered
- **Disabling protected plugins outright:** Rejected — breaks Google Workspace auth, `hooks.json`, `agents/`, and OAuth MCP servers.
- **Mutating `rules/*.md` automatically:** Rejected for `v0.1.0-rc.8` — plugin rules can enforce safety/governance invariants; `agy-lazy audit` measures and surfaces them cleanly first without silent behavioral loss.

## Consequences

- Protected plugins keep 100% of their auth/hooks/rules/agents/MCP capabilities while moving ~85–90% of remaining skill-index overhead into `agy-lazy`'s lazy catalog (`[추정]`).
- `restore` remains strictly bit-for-bit reversible via `SNAPSHOT_MANIFEST_VERSION = 2` SHA-256 verification.
- Re-installing or updating a third-party plugin via `agy plugin install` may recreate its `skills/` directory; running `agy-lazy sync` safely re-vaults them (idempotent re-sync).
- Persistent circuit breaking eliminates repetitive spawn noise on broken local servers while preserving `--force` recovery.
