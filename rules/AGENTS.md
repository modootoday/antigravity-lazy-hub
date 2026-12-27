# `agy-lazy` Tool & Skill Routing Rule

Use the 3 unified `agy-lazy` meta-tools for non-pinned skills (`SKILL.md`) and MCP tools:

1. **Discover (`lazy_find`):** Search by keyword, `kind` (`all`, `skill`, `mcp_tool`), or `source`. Pass `include_schema: true` for one-shot search + stripped schema (skips `lazy_inspect`). Follow `next_cursor` when `truncated` is `true`.
2. **Inspect (`lazy_inspect`):** Fetch the full MCP `input_schema` or `SKILL.md` runbook for an `id` when `include_schema` was omitted or truncated.
3. **Execute (`lazy_call`):**
   - Single call: pass `id` and validated `arguments`; use `select` (dot-paths, `[]`) and `max_result_chars` for compact OutputGuard responses. Respect `retryable` in error envelopes.
   - Multi-tool batch: pass `pipeline` (sandboxed Lua 5.4 script calling `call(id, args)`) without `id`/`arguments` (mutually exclusive).
4. **Plugin Management:** Install and absorb external plugins in one step via `agy-lazy plugin install <target>`. When `SessionStart` reports unabsorbed drift, never auto-mutate; run `agy-lazy sync --scope global --index` only when the user asks to absorb/sync.

Pinned skills and tools remain directly available in context; call them natively without extra meta-tool hops.
