---
id: adr:agy-lazy/20261226190932
title: "ADR-003: Google Antigravity SKILL.md and mcp_config.json Non-Destructive Adapter"
status: active
created: 2026-12-26T19:09:32Z
updated: 2026-12-26T19:38:32Z
tags: [ai-drafted]
decision_makers: [role:project-owner]
---

# ADR-003: Google Antigravity SKILL.md and mcp_config.json Non-Destructive Adapter

## Context

Google Antigravity automatically discovers customizations from workspace `.agents/` directories, `skills.json`/`plugins.json`, and `~/.gemini/config/mcp_config.json` (`[확인]`). Overwriting those files destructively risks corrupting user setups, and eagerly spawning every downstream MCP server during discovery wastes RAM, CPU, and startup time.

## Options Considered

1. **Option A: In-place mutation of user `mcp_config.json` and `skills.json`.**
   - Unacceptable rollback risk if a configuration changes or `agy-lazy` is uninstalled.
2. **Option B (Selected): Non-destructive checksummed snapshot projection (`sync` / `restore`) + native `agy-lazy` plugin + cached lazy MCP spawning.**
   - Captures SHA-256-verified backups before projecting the slimmed configuration.
   - Guarantees bit-for-bit restoration via `agy-lazy restore`.
   - Uses cached MCP descriptors for `lazy_find`/`lazy_inspect` and spawns downstream Stdio/Streamable HTTP servers only on first `lazy_call`.

## Decision

Adopt **Option B** as specified in [[sot:agy-lazy/agy-adapter-contract]]. The bundled native plugin uses the compliant identifier `agy-lazy` (avoiding forbidden `antigravity-`/`gemini-`/`claude-`/`cursor-` prefixes `[확인]`).

## Consequences

- Safe opt-in and lossless rollback for developers testing `agy-lazy` alongside existing Antigravity plugins.
- Fast startup and low idle process count even when indexing dozens of downstream MCP servers.
