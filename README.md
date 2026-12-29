# `antigravity-lazy-hub` (`agy-lazy`)

Hybrid lazy-loading hub for **Google Antigravity (`agy`)** skills (`SKILL.md`) and MCP tools. Exposes high-frequency essentials natively (`pinned`) and routes the remaining catalog through **3 unified meta-tools** (`lazy_find`, `lazy_inspect`, `lazy_call`) to reduce system prompt bloat without causing token inversion.

> **Current Version: `v1.1.3` (Patch).** Bounded-context Rust core, Lua 5.4 sandbox, non-destructive Antigravity adapter, CLI Composition Root, root Antigravity plugin bundle, 3-layer HMR MCP launcher, symmetric `agy-lazy plugin` CLI, read-only `SessionStart` drift hook, and thin wrappers are active per [[sot:agy-lazy/conventions]] and [[plan:agy-lazy/20261226190935]].

## Install Directly in Google Antigravity (`agy`)

```bash
agy plugin install https://github.com/modootoday/antigravity-lazy-hub
```

The root plugin bundle (`.antigravity-plugin/plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `assets/logo.svg`, `scripts/agy-lazy-mcp.mjs`, `scripts/agy-lazy-hmr.mjs`, `scripts/agy-lazy-session-hook.mjs`) self-bootstraps the checksum-verified `agy-lazy` binary from GitHub Releases on first launch (`[[sot:agy-lazy/agy-adapter-contract]]`).

## Plugin Management & Drift Detection (`agy-lazy plugin`)

`agy-lazy plugin` mirrors `agy plugin` while adding one-step absorption and safety guards:

```bash
agy-lazy plugin install <target>      # install + index + sync (--no-sync / --no-index supported)
agy-lazy plugin uninstall <name>      # uninstall + sync cleanup (protects active snapshot)
agy-lazy plugin list --json           # list plugins with agy_lazy_state & drift summary
agy-lazy plugin enable <name>         # enable + warn if managed in disabled_plugins
agy-lazy plugin disable <name>        # disable (refuses to disable agy-lazy)
agy-lazy plugin import [source]       # import from gemini/claude + index + sync
agy-lazy plugin validate [target]     # passthrough to agy plugin validate
agy-lazy plugin status --scope global # zero-mutation drift check (zero-spawn by default)
```

A read-only `SessionStart` hook (`hooks.json` → `scripts/agy-lazy-session-hook.mjs`) runs `agy-lazy plugin status --scope global` once per new session and emits a single inline notice **only** when unabsorbed external plugins/skills/MCP servers are detected (fail-open `{}` otherwise). Nothing is modified automatically until the user asks to absorb/sync.

## Architecture & Highlights (`v1.1.3`)

Per [[sot:agy-lazy/agy-adapter-contract]], [[adr:agy-lazy/20261227062117]], [[adr:agy-lazy/20261227074000]], and [[plan:agy-lazy/20261227015812]]:

- **3-Layer Zero-Drop HMR MCP Launcher (`scripts/agy-lazy-mcp.mjs`, `scripts/agy-lazy-hmr.mjs`):** Keeps Antigravity's stdio pipe open across binary upgrades, plugin updates, `inventory.json` changes, and self-reloading HMR edits (while in-process live reload polls config, catalog, and `.index-stamp`) using `stdout` pause/resume hygiene, drain-time `initialize` queuing, duplicate response suppression, and HTTPS-only manual redirect verification.
- **Surgical Plugin Protection, Vaulting & Rule Demotion:** Supports `official_marketplace_policy`, `vault_plugin_skills` (keeping enabled plugins' auth, hooks, and OAuth MCP intact), `demote_plugin_rules` (reversibly converting `always_on` plugin rules to `trigger: model_decision`), `proxy_plugin_mcp_servers` (proxying verified-indexable sub-plugin MCP servers), and explicit `AGENTS.md`/`GEMINI.md` exemption.
- **Timestamped Snapshots, Audit & Point-in-Time Restore:** Uses `SNAPSHOT_MANIFEST_VERSION = 2` with immutable content-addressed vault blobs, `agy-lazy restore --list` / `agy-lazy restore --snapshot <id>`, and `agy-lazy audit` for per-turn Antigravity prompt and KV-Cache token accounting.
- **Hybrid Retrieval, Lua Pipeline & OAuth 2.1 Broker:** Combines `BM25F` + TDWA 256-dim dense vectors + `RRF (k=60)` + KR/EN synonyms, 3 byte-canonical meta-tools (`lazy_find`, `lazy_inspect`, `lazy_call`), `OutputGuard` truncation/offloading, sandboxed Lua 5.4 `pipeline` batching, pure-Rust OAuth 2.1 + PKCE (`S256`), and persistent indexing circuit breaking (`doctor`, `optimize`, `profile`, `auth`).

## Canonical Documentation Map

- **Sources of Truth (`sot`):** <!-- spec:count find type=sot -->8<!-- /spec:count --> documents (see [SOT_INDEX.md](SOT_INDEX.md))
- **Architecture Decisions (`adr`):** <!-- spec:count find type=adr -->9<!-- /spec:count --> records (see [SOT_INDEX.md](SOT_INDEX.md))
- **Roadmaps (`plan`):** <!-- spec:count find type=plan -->2<!-- /spec:count --> active plans ([[plan:agy-lazy/20261226190935]], [[plan:agy-lazy/20261227015812]])
- **Evidence (`evidence`):** <!-- spec:count find type=evidence -->6<!-- /spec:count --> benchmark records ([[evidence:agy-lazy/20261226200415]], [[evidence:agy-lazy/20261226233950]], [[evidence:agy-lazy/20261227004734]], [[evidence:agy-lazy/20261227013315]], [[evidence:agy-lazy/20261227032357]], [[evidence:agy-lazy/20261228065109]])
- **Changes (`change`):** <!-- spec:count find type=change -->18<!-- /spec:count --> release records (see [SOT_INDEX.md](SOT_INDEX.md): [[change:agy-lazy/20261226200416]], [[change:agy-lazy/20261226233950]], [[change:agy-lazy/20261227004735]], [[change:agy-lazy/20261227013316]], [[change:agy-lazy/20261227032358]], [[change:agy-lazy/20261227043001]], [[change:agy-lazy/20261227054301]], [[change:agy-lazy/20261227062517]], [[change:agy-lazy/20261227071000]], [[change:agy-lazy/20261227074100]], [[change:agy-lazy/20261228065109]], [[change:agy-lazy/20261228070746]], [[change:agy-lazy/20261228083713]], [[change:agy-lazy/20261228091957]], [[change:agy-lazy/20261228100052]], [[change:agy-lazy/20261228115435]], [[change:agy-lazy/20261228221831]], [[change:agy-lazy/20261229103600]])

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
