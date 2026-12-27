---
id: adr:agy-lazy/20261227015807
title: "ADR-005: Component-Level Protection, Workspace-Marker Lua Profiles, and Reparse-Point Safe Vaulting"
status: active
created: 2026-12-27T01:58:07Z
updated: 2026-12-27T01:59:23Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-005: Component-Level Protection, Workspace-Marker Lua Profiles, and Reparse-Point Safe Vaulting

## Context

Live inspection of the local Antigravity installation (41 plugins under `~/.gemini/config/plugins/` and 6 direct junctions under `~/.gemini/config/skills/`) revealed three concrete gaps in the `v0.1.0-rc.4` adapter and pinning model (`[확인]`):

1. **Auth manifest mismatch:** Zero installed `plugin.json` or `.antigravity-plugin/plugin.json` files declare `authProviders`. Real authentication metadata lives in three sibling shapes:
   - `<plugin>/auth.json` (`$.providers.<name>` — OAuth2 on `gcalendar`, `gdocs`, `gdrive`, `gmail`, `gsheets`, `gslides`; API key + MCP on `stitch`; optional API key on `scientific-literature`).
   - `<plugin>/remote_auth.json` (`$.providers.<name>` — OAuth2 subset omitting `clientSecret`, `clis`, `delivery`, `env`, and `identity`).
   - `<plugin>/mcp_config.json` (`mcpServers.<name>.authProviderType` on `google-cloud-developer` and `google-developer-knowledge`).
   Additionally, capability discovery inspected only root `plugin.json`, missing `.antigravity-plugin/plugin.json` (used by `agy-lazy` and `datalab-extension-mcp`).
2. **Coarse official-marketplace blanket protection:** A boolean `whitelist_official_marketplace` kept skill-only and non-auth official plugins pinned natively instead of protecting only capability-bearing plugins (hooks, rules, agents, sidecars, themes, OAuth-managed MCP servers, and auth providers).
3. **Unvaulted reparse points & duplicate direct skills:** Direct skill discovery skipped reparse-point entries and required `SKILL.md`. On the real machine, 5 of 6 junctions under `~/.gemini/config/skills/` are dangling (`arks-change-id`, `arks-merge-order`, `arks-parallel-lane`, `arks-stacked-pr`, `steward`), 4 of which duplicate plugin-scoped skills under `arks/skills/*`, while `cua-driver` resolves to a valid external `SKILL.md`.

## Options Considered

1. **Option A: Keep boolean `whitelist_official_marketplace` and ignore junctions.**
   - Leaves dozens of official skill-only plugins permanently exposed in the prompt and silently leaves duplicate/dangling direct skill junctions unmanaged.
2. **Option B (Selected): Component-level `official_marketplace_policy`, `ProtectionReason::AuthProvider`, workspace-marker Lua domain profiles, and reparse-point safe vaulting.**
   - Preserves `#![forbid(unsafe_code)]`, zero new crates, and Pre-1.0 Zero-Legacy cleanliness.

## Decision

Adopt **Option B** as governed by [[sot:agy-lazy/agy-adapter-contract]] and [[sot:agy-lazy/hybrid-pinning-policy]]:

### 1. Real Auth Manifest Detection & `official_marketplace_policy`

- Capability scanning MUST inspect both `plugin.json` and `.antigravity-plugin/plugin.json`, plus sibling `auth.json` (`$.providers.*`), `remote_auth.json` (`$.providers.*`), and `mcp_config.json` `authProviderType`.
- Replace `adapter.protection.whitelist_official_marketplace` directly (zero compatibility shims or aliases under Pre-1.0 Zero-Legacy [[sot:agy-lazy/versioning-and-release]]) with `adapter.protection.official_marketplace_policy`:
  - `"all"`: Protect all official-marketplace plugins (`official_marketplace`), OAuth-managed MCP servers (`oauth_managed_mcp`), and auth-provider plugins (`auth_provider`).
  - **`"capabilities_only"` (default):** Do NOT apply blanket `official_marketplace` protection. Protect plugins and their servers when they carry OAuth-managed MCP markers (`oauth_managed_mcp`) or auth-provider manifests (`auth_provider`), alongside `self_plugin`, explicit allowlists, and `protect_hooks_rules_agents`.
  - `"none"`: Skip official-marketplace, OAuth, and auth-provider auto-protection while retaining `self_plugin`, explicit allowlists, and `protect_hooks_rules_agents`.
- Add `ProtectionReason::AuthProvider` (`auth_provider`) and `has_auth_providers` / `auth_providers` capability metadata.

### 2. Workspace-Marker Lua Domain Profiles

- Shallow root inspection (`detect_workspace_markers(workspace)`, no recursive crawl) emits sorted, deduplicated markers grounded in installed plugins:
  - Rust: `Cargo.toml`
  - Node/Web: `package.json`
  - Cloudflare: `wrangler.toml`, `wrangler.json`, `wrangler.jsonc`
  - Firebase: `firebase.json`, `apphosting.yaml`, `.firebaserc`, `firestore.rules`
  - Android: `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts`, `AndroidManifest.xml`
  - Stitch/Design: `.stitch`, `DESIGN.md`
  - GCP: `app.yaml`, `cloudbuild.yaml`, `.gcloudignore`
  - Arks / SpecFold: `.arks`, `.spec`
- Extend `PolicyContext` with `workspace_markers` (exposed to Lua as a read-only 1-indexed proxy array) and optional `active_profile`.
- `policies/default-pinning.lua` maps markers to domain profiles (`rust-core`, `cloudflare-worker`, `firebase-app`, `android`, `design`), unions active sets on multi-marker repositories, keeps shared core (`agy-lazy`, `agent-guard`, `x-ws-github`, `dev-engineering-kit`, `context-weaver`) active-eligible, sleeps unmatched Workspace Google and science/bio plugins as `"lazy"`, and falls back conservatively when no marker matches.

### 3. Safe Reparse-Point / Junction Vaulting & Duplicate Detection

- Enable `adapter.protection.vault_links` (default `true`).
- Record vaulted links in `snapshot.json` (`vault_links[]`) and `inventory.json` (`vaulted_links[]`) with `{ link_type: "junction" | "symlink", relative_path, target_path }`.
- **Dangling targets MUST be allowed cleanly** during vaulting and restore because real-world direct junctions are frequently dangling (`5/6` observed `[확인]`). Path validation still strictly rejects traversal (`..`), `\0`, control characters, alternate data streams (`:` outside Windows drive prefix index `0..=1`), device prefixes (`\\?\`, `\\.\`), and shell metacharacters (`& | < > ^ % ! "`).
- Detection uses pure-safe Rust (`is_reparse_or_symlink(meta)` checking `FILE_ATTRIBUTE_REPARSE_POINT = 0x0400` on Windows and `is_symlink()` on Unix), including inside recursive regular-file collectors so nested links are never followed or deleted.
- **Removal order & safety:** Commit `snapshot.json` and `inventory.json` first, re-verify `is_reparse_or_symlink()` immediately before unlink (TOCTOU guard), and call `fs::remove_dir` (Windows junction/dir symlink) or `fs::remove_file` (Unix symlink / Windows file symlink). **NEVER** call `remove_dir_all` on a link.
- **Restore:** Create missing parent directories, restore junctions via `cmd /C mklink /J` after strict metacharacter validation (or `std::os::unix::fs::symlink` on POSIX), and verify link metadata and target post-restore.
- **Duplicate direct `skills/` vs plugin skill detection:** Match by canonical target path under `plugins/<p>/skills/<dir>` first, then normalized skill `name`. Vault duplicate links safely (pointer only; plugin target untouched), keep full SHA-256 content vaulting for duplicate regular directories, and deduplicate `skills.json` entries preferring plugin-scoped paths over bare `skills`.

## Consequences

- Official skill-only plugins become eligible for lazy indexing under the default `capabilities_only` policy while auth-bearing plugins remain protected (`[확인]`).
- Workspace-aware Lua profiles prevent cross-domain prompt bloat without hardcoding repository lists inside Rust.
- Dangling and duplicate junctions can be vaulted and restored bit-for-bit without deleting external targets or risking command injection.
