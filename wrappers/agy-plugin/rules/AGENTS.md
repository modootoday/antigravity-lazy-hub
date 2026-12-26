# `agy-lazy` Tool & Skill Routing Rule

Use the 3 unified `agy-lazy` meta-tools for non-pinned skills (`SKILL.md`) and MCP tools:

1. **Discover (`lazy_find`):** Search by keyword, `kind` (`all`, `skill`, `mcp_tool`), or `source` before assuming a capability is unavailable. Follow `next_cursor` when `truncated` is `true`.
2. **Inspect (`lazy_inspect`):** Fetch the full MCP `input_schema` or `SKILL.md` runbook for the selected `id` before calling it.
3. **Execute (`lazy_call`):** Invoke an MCP tool or retrieve a skill runbook with validated `arguments`. Respect `retryable` in error envelopes.

Pinned skills and tools remain directly available in context; call them natively without extra meta-tool hops.
