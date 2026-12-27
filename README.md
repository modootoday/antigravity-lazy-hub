# `antigravity-lazy-hub` (`agy-lazy`)

Hybrid lazy-loading hub for **Google Antigravity (`agy`)** skills (`SKILL.md`) and MCP tools. Exposes high-frequency essentials natively (`pinned`) and routes the remaining catalog through **3 unified meta-tools** (`lazy_find`, `lazy_inspect`, `lazy_call`) to reduce system prompt bloat without causing token inversion.

> **Current Version: `v0.1.0-rc.10`.** Bounded-context Rust core, Lua 5.4 sandbox, non-destructive Antigravity adapter, CLI Composition Root, root Antigravity plugin bundle, and thin wrappers are active per [[sot:agy-lazy/conventions]] and [[plan:agy-lazy/20261226190935]].

## Install Directly in Google Antigravity (`agy`)

```bash
agy plugin install https://github.com/modootoday/antigravity-lazy-hub
```

The root plugin bundle (`.antigravity-plugin/plugin.json`, `mcp_config.json`, `rules/AGENTS.md`, `assets/logo.svg`, `scripts/agy-lazy-mcp.mjs`) self-bootstraps the checksum-verified `agy-lazy` binary from GitHub Releases on first launch (`[[sot:agy-lazy/agy-adapter-contract]]`).

## RC5 Highlights (Phase 1–3)

Per [[plan:agy-lazy/20261227015812]], [[adr:agy-lazy/20261227015807]], [[adr:agy-lazy/20261227015809]], and [[adr:agy-lazy/20261227015810]]:

- **Protection & Safe Vaulting:** `official_marketplace_policy` (`"all" | "capabilities_only" | "none"`, default `"capabilities_only"`), workspace-marker Lua domain profiles (`rust-core`, `cloudflare-worker`, `firebase-app`, `android`, `design`), and dangling-tolerant junction/symlink safe vaulting (`vault_links`).
- **Hybrid Retrieval & Compact Execution:** `BM25F` + TDWA 256-dim dense vectors + `RRF (k=60)` + KR/EN synonyms, byte-canonical 3 meta-tools (`< 400 tokens`), one-shot `lazy_find` `include_schema`, `OutputGuard` (`select`, `max_result_chars`, offloading), and sandboxed Lua 5.4 `pipeline` batching (mutually exclusive with `id`/`arguments`).
- **MCP 2025/2026 & Telemetry:** `notifications/tools/list_changed` live updates, `SchemaCache` v2 (`ttlMs`/`cacheScope`), pure-Rust OAuth 2.1 + PKCE (`S256`) broker (`rustls-tls`), and Exponential-Decay LFU session-boundary optimization plans.
- **CLI Commands:** `agy-lazy optimize`, `agy-lazy profile`, and `agy-lazy auth` alongside `serve`, `index`, `sync`, `restore`, `find`, `inspect`, `call`, `report`, and `doctor`.

## Canonical Documentation Map

- **Sources of Truth (`sot`):** <!-- spec:count find type=sot -->8<!-- /spec:count --> documents (see [SOT_INDEX.md](SOT_INDEX.md))
- **Architecture Decisions (`adr`):** <!-- spec:count find type=adr -->9<!-- /spec:count --> records (see [SOT_INDEX.md](SOT_INDEX.md))
- **Roadmaps (`plan`):** <!-- spec:count find type=plan -->2<!-- /spec:count --> active plans ([[plan:agy-lazy/20261226190935]], [[plan:agy-lazy/20261227015812]])
- **Evidence (`evidence`):** <!-- spec:count find type=evidence -->5<!-- /spec:count --> benchmark records ([[evidence:agy-lazy/20261226200415]], [[evidence:agy-lazy/20261226233950]], [[evidence:agy-lazy/20261227004734]], [[evidence:agy-lazy/20261227013315]], [[evidence:agy-lazy/20261227032357]])
- **Changes (`change`):** <!-- spec:count find type=change -->10<!-- /spec:count --> release records ([[change:agy-lazy/20261226200416]], [[change:agy-lazy/20261226233950]], [[change:agy-lazy/20261227004735]], [[change:agy-lazy/20261227013316]], [[change:agy-lazy/20261227032358]])

| Entry Document | Canonical Source | Purpose |
| --- | --- | --- |
| [GOVERNANCE.md](GOVERNANCE.md) | [[sot:agy-lazy/project-governance]], [[sot:agy-lazy/agent-governance]], [[sot:agy-lazy/versioning-and-release]] | Spec-First gates, roles, `git`/`gh` PR rules, SemVer/RC/GA & Zero-Legacy policy, runners |
| [CONVENTIONS.md](CONVENTIONS.md) | [[sot:agy-lazy/conventions]] | Naming, Bounded Contexts, SRP, Dependency Rule, language boundaries, testing |
| [SOT_INDEX.md](SOT_INDEX.md) | [[sot:agy-lazy/documentation-architecture]] | Single-source registry mapping all SoTs, ADRs, plans, and JSON Schemas |
| [CHANGELOG.md](CHANGELOG.md) | [[sot:agy-lazy/versioning-and-release]] | Release notes source extracted by GitHub Releases workflow |

## Verification

```bash
specfold --no-local check
specfold check --guards
```
