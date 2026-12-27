---
id: adr:agy-lazy/20261227074000
title: "ADR-009: Surgical Plugin Rule Demotion to model_decision and Verified-Indexable Sub-Plugin MCP Proxying"
status: active
created: 2026-12-27T07:40:00Z
updated: 2026-12-27T07:40:00Z
decision_makers: [role:project-owner]
---

# ADR-009: Surgical Plugin Rule Demotion to `model_decision` and Verified-Indexable Sub-Plugin MCP Proxying

## Context

After `v0.1.0-rc.9` eliminated critical bugs and fixed `agy-lazy audit` to report real active plugin MCP schemas (`[확인]`), only two large static prompt surfaces remained on a live Google Antigravity workstation:

1. **Always-on plugin `rules/*.md` (~9,433–9,717 tokens/turn):** Antigravity injects `trigger: always_on` and frontmatter-less `rules/*.md` files verbatim on every turn (`google-cloud-developer`: 4,094 tok, `arks`: 1,511 tok, `firebase`: 737 tok). In contrast, Antigravity's native `trigger: model_decision` rules inject only a single conditional pointer line (`- file:///...: <description>`), loading the full file on demand without losing safety or governance coverage.
2. **Verified-indexable active plugin MCP servers (~5,552 tokens/turn):** Non-OAuth/ADC plugin MCP servers (`developer-knowledge`: 1,669 tok, `knowledge`: 1,669 tok, `arks`: 900 tok, `gemini-api-docs`: 771 tok, `ledger`: 543 tok) were kept eagerly mounted in Antigravity even though `agy-lazy_hub` already cached their schemas and verified live `lazy_call` execution.

## Decision

1. **Surgical Plugin Rule Demotion (`adapter.protection.demote_plugin_rules`, default `true`, `demote_plugin_rules_exclude: []`):**
   - Reversibly converts non-junction, non-`"agy-lazy"`, enabled plugin `rules/*.md` files from `trigger: always_on` (or implicit no-frontmatter always-on) to `trigger: model_decision`, preserving the full rule body verbatim.
   - Backs up every original rule file into `snapshot.json` `entries[]` with immutable timestamped `.bak` files and SHA-256 verification so `restore` / `restore --snapshot <id>` restores every byte identically.
   - Re-sync renders deterministically from the preserved baseline bytes (`active_resync`), preventing double-prepended frontmatter.
   - Upgrades `agy-lazy audit` to score `trigger: model_decision` rules at their real 1-line conditional index byte cost and read pre-demotion `before_rules_tokens` from snapshot backups when present.
2. **Verified-Indexable Sub-Plugin MCP Proxying (`adapter.protection.proxy_plugin_mcp_servers`, default `true`, `proxy_plugin_mcp_exclude: []`):**
   - Keeps protected plugins **enabled** (`hooks.json`, `agents/`, `sidecars`, `rules/` intact) while reversibly removing non-whitelisted, non-`"agy-lazy"`, non-junction, non-`auth.json` plugin MCP servers from `plugins/<P>/mcp_config.json` **only when verified indexable (`>= 1` tool cached in `SchemaCache`)**.
   - Backs up original `plugins/<P>/mcp_config.json` in `snapshot.json` `entries[]` with SHA-256 verification and serves every proxied tool through `agy-lazy_hub` (`inventory.json`).
   - OAuth 401/403 and `auth.json` servers (0 cached tools) automatically stay 100% native.

### Alternatives Considered
- **Deleting or vaulting plugin `rules/*.md` completely:** Rejected — removes safety/governance rules from agent awareness. Native `trigger: model_decision` keeps rules discoverable with zero behavioral loss.
- **Proxying unindexed/OAuth plugin MCP servers:** Rejected — breaks Antigravity's native OAuth token injection and leaves 0-tool servers unusable.

## Consequences

- Combined with RC8 sub-plugin skill vaulting, live per-turn system prompt overhead drops from ~72k tokens to ~3.5k–4.5k tokens (**>93% reduction**) with full bit-for-bit reversibility.
- Junction/symlink plugins remain untouched to protect external source repositories.
